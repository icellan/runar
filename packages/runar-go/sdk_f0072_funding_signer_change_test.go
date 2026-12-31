package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type f0072Provider struct {
	*MockProvider
	asked []string
}

func (p *f0072Provider) GetUtxos(address string) ([]UTXO, error) {
	p.asked = append(p.asked, address)
	return p.MockProvider.GetUtxos(address)
}

// F-0072: with FundingSigner set, the funding coins are looked up at the funding
// signer's address, and the caller must say where the change goes. The SDK used
// to look at the method signer's address and pay the change there.
func f0072Setup(t *testing.T) (method, funder Signer, funderAddress string, provider *f0072Provider) {
	t.Helper()
	provider = &f0072Provider{MockProvider: NewMockProvider("testnet")}
	signers := []Signer{}
	for _, k := range []struct{ key, txid string }{{"03", "a1"}, {"07", "b2"}} {
		s, err := NewLocalSigner(strings.Repeat("00", 31) + k.key)
		if err != nil {
			t.Fatal(err)
		}
		address, _ := s.GetAddress()
		pub, _ := s.GetPublicKey()
		provider.AddUtxo(address, UTXO{Txid: strings.Repeat(k.txid, 32), Satoshis: 100_000, Script: BuildP2PKHScript(pub)})
		signers = append(signers, s)
	}
	funderAddress, _ = signers[1].GetAddress()
	return signers[0], signers[1], funderAddress, provider
}

func f0072Trivial() *RunarArtifact {
	return makeArtifact("51", ABI{Methods: []ABIMethod{{Name: "spend", IsPublic: true}}})
}

// sha256 of the call built from conformance/sdk-call/stateful-merge-prepared.json; the same in all seven SDKs.
const f0072CallTxSHA256 = "db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf"

const f0072NoChange = "FundingSigner is set without ChangeAddress"

func TestF0072_DeployUsesFunderCoinsAndNamedChange(t *testing.T) {
	method, funder, funderAddress, provider := f0072Setup(t)
	c := NewRunarContract(f0072Trivial(), nil)
	if _, _, err := c.Deploy(provider, method, DeployOptions{Satoshis: 1_000, FundingSigner: funder}); err == nil || !strings.Contains(err.Error(), f0072NoChange) {
		t.Fatalf("want the ChangeAddress refusal, got %v", err)
	}
	if len(provider.asked) != 0 || len(provider.GetBroadcastedTxs()) != 0 {
		t.Fatal("the refusal must come before the lookup and the broadcast")
	}
	_, tx, err := c.Deploy(provider, method, DeployOptions{Satoshis: 1_000, FundingSigner: funder, ChangeAddress: funderAddress})
	if err != nil {
		t.Fatal(err)
	}
	if len(provider.asked) != 1 || provider.asked[0] != funderAddress {
		t.Fatalf("coins looked up at %v, want %s", provider.asked, funderAddress)
	}
	if got := tx.Outputs[1].Script; got != BuildP2PKHScript(funderAddress) {
		t.Fatalf("change pays %s", got)
	}
}

func TestF0072_StatelessCall(t *testing.T) {
	method, funder, funderAddress, provider := f0072Setup(t)
	c, err := FromUtxo(f0072Trivial(), UTXO{Txid: strings.Repeat("c3", 32), Satoshis: 1_000, Script: "51"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PrepareCall("spend", nil, provider, method, &CallOptions{FundingSigner: funder}); err == nil || !strings.Contains(err.Error(), f0072NoChange) {
		t.Fatalf("want the ChangeAddress refusal, got %v", err)
	}
	// TerminalOutputs: no change output and no lookup, so no address is needed.
	if _, err := c.PrepareCall("spend", nil, provider, method, &CallOptions{
		FundingSigner: funder, TerminalOutputs: []TerminalOutput{{ScriptHex: "51", Satoshis: 900}},
	}); err != nil {
		t.Fatal(err)
	}
	if len(provider.asked) != 0 {
		t.Fatalf("unexpected lookup at %v", provider.asked)
	}
	p, err := c.PrepareCall("spend", nil, provider, method, &CallOptions{FundingSigner: funder, ChangeAddress: funderAddress})
	if err != nil {
		t.Fatal(err)
	}
	if len(provider.asked) != 1 || provider.asked[0] != funderAddress || !strings.Contains(p.TxHex, strings.Repeat("b2", 32)) ||
		!strings.Contains(p.TxHex, BuildP2PKHScript(funderAddress)) {
		t.Fatalf("asked %v, tx %s", provider.asked, p.TxHex)
	}
}

// The covenant of a stateful method commits to the change output, and the
// validating MockProvider runs it on the go-sdk interpreter.
func TestF0072_StatefulCall(t *testing.T) {
	dir := filepath.Join("..", "..", "conformance", "sdk-call")
	var g struct{ OwnAddress, OtherAddress, OtherPrivKeyHex string }
	var v n286Vector
	for name, dst := range map[string]any{"n426-change-address-guard.json": &g, "stateful-merge-prepared.json": &v} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}
	var art RunarArtifact
	if err := json.Unmarshal(v.Artifact, &art); err != nil {
		t.Fatal(err)
	}
	method, _ := NewLocalSigner(v.PrivKeyHex)
	funder, _ := NewLocalSigner(g.OtherPrivKeyHex)
	provider := NewMockProvider("testnet")
	provider.AddUtxo(g.OwnAddress, v.FundingUtxo)
	provider.AddUtxo(g.OtherAddress, UTXO{Txid: strings.Repeat("cd", 32), OutputIndex: 1, Satoshis: 90_000, Script: BuildP2PKHScript(g.OtherAddress)})
	cu := v.ContractUtxo
	provider.AddContractUtxo(cu.Script, &cu)
	c, err := FromUtxo(&art, cu)
	if err != nil {
		t.Fatal(err)
	}
	args := []interface{}{nil}
	if _, _, err := c.Call(v.Method, args, provider, method, &CallOptions{FundingSigner: funder}); err == nil || !strings.Contains(err.Error(), f0072NoChange) {
		t.Fatalf("want the ChangeAddress refusal, got %v", err)
	}
	methodPub, _ := method.GetPublicKey()
	if _, _, err := c.Call(v.Method, args, provider, method, &CallOptions{
		FundingSigner: funder, ChangeAddress: g.OtherAddress, ChangePubKey: methodPub,
	}); err == nil || !strings.Contains(err.Error(), ChangeAddressMismatchMessage(g.OtherAddress)) {
		t.Fatalf("want the N-426 refusal, got %v", err)
	}
	if _, _, err := c.Call(v.Method, args, provider, method, &CallOptions{FundingSigner: funder, ChangeAddress: g.OtherAddress}); err != nil {
		t.Fatal(err)
	}
	txs := provider.GetBroadcastedTxs()
	raw, _ := hex.DecodeString(txs[len(txs)-1])
	if sum := sha256.Sum256(raw); len(txs) != 1 || hex.EncodeToString(sum[:]) != f0072CallTxSHA256 {
		t.Fatalf("%d txs, the last is %x", len(txs), sum)
	}
}
