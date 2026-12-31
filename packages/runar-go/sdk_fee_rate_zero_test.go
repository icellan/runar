package runar

import (
	"math"
	"strings"
	"testing"
)

// Fee rate 0 is a valid rate and a negative rate is refused, as in the
// TypeScript SDK (user decision 2026-12-28).
//
// Test proves: an explicit 0 gives fee 0 in the estimators, both builders and
// Deploy; a rate that is left out still means 100; a negative rate is an error
// from both builders, Deploy and a terminal call, with nothing broadcast.
// Test does not prove: that a miner accepts a transaction without a fee.

const feeRateChange = "76a914ffffffffffffffffffffffffffffffffffffffff88ac"

func feeRateUtxo() UTXO {
	return UTXO{Txid: strings.Repeat("ab", 32), Satoshis: 100_000, Script: feeRateChange}
}

func TestFeeRate_ZeroIsUsed(t *testing.T) {
	if got := EstimateDeployFee(1, 25, 0); got != 0 {
		t.Errorf("EstimateDeployFee at rate 0 = %d", got)
	}
	if got := EstimateCallFee(25, 1, 1, 0); got != 0 {
		t.Errorf("EstimateCallFee at rate 0 = %d", got)
	}
	if EstimateDeployFee(1, 25) != 23 || EstimateCallFee(25, 1, 1) != EstimateCallFee(25, 1, 1, 100) {
		t.Error("an omitted rate must mean 100")
	}
	if got := SelectUtxos([]UTXO{feeRateUtxo(), feeRateUtxo()}, 100_000, 25, 0); len(got) != 1 {
		t.Errorf("SelectUtxos at rate 0 took %d coins, want 1", len(got))
	}
	tx, _, err := BuildDeployTransaction("51", []UTXO{feeRateUtxo()}, 50_000, "", feeRateChange, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.Outputs) != 2 || tx.Outputs[1].Satoshis != 50_000 {
		t.Errorf("deploy change at rate 0: %+v", tx.Outputs)
	}
	_, _, change, err := BuildCallTransaction(feeRateUtxo(), "51", "51", 60_000, "", feeRateChange, nil, 0)
	if err != nil || change != 40_000 {
		t.Errorf("call change at rate 0 = %d, err %v; want 40000", change, err)
	}
}

func TestFeeRate_NegativeIsRefused(t *testing.T) {
	_, _, err := BuildDeployTransaction("51", []UTXO{feeRateUtxo()}, 50_000, "", feeRateChange, -1)
	if err == nil || !strings.Contains(err.Error(), "invalid fee rate") {
		t.Errorf("BuildDeployTransaction: %v", err)
	}
	_, _, _, err = BuildCallTransaction(feeRateUtxo(), "51", "51", 60_000, "", feeRateChange, nil, -1)
	if err == nil || !strings.Contains(err.Error(), "invalid fee rate") {
		t.Errorf("BuildCallTransaction: %v", err)
	}
}

func TestFeeRate_ProviderRate(t *testing.T) {
	artifact := makeArtifact("51", ABI{Methods: []ABIMethod{{Name: "settle", IsPublic: true}}})
	signer, _ := NewLocalSigner(strings.Repeat("00", 31) + "03")
	addr, _ := signer.GetAddress()
	for _, rate := range []int64{0, -1} {
		provider := NewMockProvider("testnet")
		provider.SetFeeRate(rate)
		coin := feeRateUtxo()
		coin.Script = BuildP2PKHScript(addr)
		provider.AddUtxo(addr, coin)
		_, _, err := NewRunarContract(artifact, nil).Deploy(provider, signer, DeployOptions{Satoshis: 100_000})
		if rate == 0 && (err != nil || len(provider.GetBroadcastedTxs()) != 1) {
			t.Errorf("Deploy of the whole coin at rate 0: %v", err)
		}
		if rate < 0 && (err == nil || !strings.Contains(err.Error(), "invalid fee rate") || len(provider.GetBroadcastedTxs()) != 0) {
			t.Errorf("Deploy at rate %d: %v", rate, err)
		}
	}

	provider := NewMockProvider("testnet")
	provider.SetFeeRate(-1)
	c, err := FromUtxo(artifact, UTXO{Txid: strings.Repeat("d0", 32), Satoshis: 60_000, Script: "51"})
	if err != nil {
		t.Fatal(err)
	}
	opts := CallOptions{TerminalOutputs: []TerminalOutput{{ScriptHex: feeRateChange, Satoshis: 1}}}
	if _, err := c.PrepareCall("settle", nil, provider, signer, &opts); err == nil || !strings.Contains(err.Error(), "invalid fee rate") {
		t.Errorf("terminal call at rate -1: %v", err)
	}
}

// WalletProviderOptions.FeeRate is a float64 and 0 means "not set". A rate
// below 1 used to become 0, which now is a rate of its own.
func TestFeeRate_WalletProvider(t *testing.T) {
	for in, want := range map[float64]int64{0: 100, 0.5: 1, 50: 50, 100.2: 101} {
		if got, err := NewWalletProvider(WalletProviderOptions{FeeRate: in}).GetFeeRate(); err != nil || got != want {
			t.Errorf("FeeRate %v: got %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []float64{-0.5, -1, math.NaN(), math.Inf(1)} {
		if got, err := NewWalletProvider(WalletProviderOptions{FeeRate: in}).GetFeeRate(); err == nil {
			t.Errorf("FeeRate %v: accepted as %d", in, got)
		}
	}
}
