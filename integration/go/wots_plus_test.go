//go:build integration

package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

// RFC 8391 verifyWOTSPlus on a live node: PostQuantumWOTSPlusWallet binds the
// spend with a real ECDSA signature over the spending input, and an RFC 8391
// WOTS+ key (XMSS-leaf public key) signs sha256 of that signature. The node
// must accept the honest spend and reject every forgery below.

var wotsPlusArtifact *runar.RunarArtifact
var wotsPlusOnce sync.Once

func getWOTSPlusArtifact(t *testing.T) *runar.RunarArtifact {
	wotsPlusOnce.Do(func() {
		var err error
		wotsPlusArtifact, err = helpers.CompileToSDKArtifact(
			"examples/ts/post-quantum-wots-plus-wallet/PostQuantumWOTSPlusWallet.runar.ts",
			map[string]interface{}{},
		)
		if err != nil {
			t.Fatalf("compile PostQuantumWOTSPlusWallet: %v", err)
		}
	})
	return wotsPlusArtifact
}

func wotsPlusTestKey() runar.WOTSPlusKeyPair {
	ots := make([]byte, 20)
	ots[19] = 5 // OTS address type 0, leaf 5
	lt := make([]byte, 20)
	lt[15], lt[19] = 1, 5 // L-tree address type 1, leaf 5
	return runar.WotsPlusKeygen(bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x01}, 32), ots, lt)
}

// wotsPlusSpend deploys a fresh wallet, builds the spend, lets tweak alter the
// WOTS+ signature / digest, and returns the raw spend tx.
func wotsPlusSpend(t *testing.T, tweak func(digest, wotsSig []byte) []byte) string {
	t.Helper()
	kp := wotsPlusTestKey()
	ecdsaWallet := helpers.NewWallet()
	funder := helpers.NewWallet()

	artifact := getWOTSPlusArtifact(t)
	contract := runar.NewRunarContract(artifact, []interface{}{
		ecdsaWallet.PubKeyHashHex(),
		hex.EncodeToString([]byte(runar.Sha256(runar.ByteString(kp.PubKey)))),
	})
	helpers.RPCCall("importaddress", funder.Address, "", false)
	if _, err := helpers.FundWallet(funder, 1.0); err != nil {
		t.Fatalf("fund: %v", err)
	}
	provider := helpers.NewBatchRPCProvider()
	signer, err := helpers.SDKSignerFromWallet(funder)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	if _, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 10000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	provider.MineAll()

	utxo := helpers.SDKUtxoToHelper(contract.GetCurrentUtxo())
	receiver := funder.P2PKHScript()
	tx, err := helpers.BuildSpendTx(utxo, receiver, 9000)
	if err != nil {
		t.Fatalf("build spend tx: %v", err)
	}
	ecdsaSigHex, err := helpers.SignInput(tx, 0, ecdsaWallet.PrivKey)
	if err != nil {
		t.Fatalf("sign input: %v", err)
	}
	ecdsaSig, _ := hex.DecodeString(ecdsaSigHex)
	digest := sha256.Sum256(ecdsaSig)
	wotsSig := runar.WotsPlusSign(digest[:], kp)
	if tweak != nil {
		wotsSig = tweak(digest[:], wotsSig)
	}
	unlock := helpers.EncodePushBytes(wotsSig) +
		helpers.EncodePushBytes(kp.PubKey) +
		helpers.EncodePushBytes(ecdsaSig) +
		helpers.EncodePushBytes(ecdsaWallet.PubKeyBytes)
	spendHex, err := helpers.SpendContract(utxo, unlock, receiver, 9000)
	if err != nil {
		t.Fatalf("spend contract: %v", err)
	}
	return spendHex
}

func TestWOTSPlus_ScriptSize(t *testing.T) {
	n := len(getWOTSPlusArtifact(t).Script) / 2
	if n < 30000 || n > 50000 {
		t.Fatalf("expected a ~40 KB script, got %d bytes", n)
	}
	t.Logf("PostQuantumWOTSPlusWallet script: %d bytes", n)
}

func TestWOTSPlus_ValidSpend(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ is slow, skipping in short mode")
	}
	txid := helpers.AssertTxAccepted(t, wotsPlusSpend(t, nil))
	t.Logf("honest RFC 8391 WOTS+ spend accepted: %s", txid)
}

func TestWOTSPlus_TamperedSig_Rejected(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ is slow, skipping in short mode")
	}
	// The control is the untouched signature.
	helpers.AssertOnlyChangeTxRejected(t, func(_, sig []byte) []byte {
		sig[100] ^= 0xff
		return sig
	}, nil, func(tweak func(digest, wotsSig []byte) []byte) string {
		return wotsPlusSpend(t, tweak)
	})
}

func TestWOTSPlus_WrongDigest_Rejected(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ is slow, skipping in short mode")
	}
	// The control is the untouched signature.
	helpers.AssertOnlyChangeTxRejected(t, func(digest, _ []byte) []byte {
		other := append([]byte{}, digest...)
		other[0] ^= 0xff
		return runar.WotsPlusSign(other, wotsPlusTestKey())
	}, nil, func(tweak func(digest, wotsSig []byte) []byte) string {
		return wotsPlusSpend(t, tweak)
	})
}

func TestWOTSPlus_ShortSig_Rejected(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ is slow, skipping in short mode")
	}
	// Signature truncated by one byte: the sig length gate must fire on-chain.
	// The control is the untouched signature.
	helpers.AssertOnlyChangeTxRejected(t, func(_, sig []byte) []byte {
		return sig[:len(sig)-1]
	}, nil, func(tweak func(digest, wotsSig []byte) []byte) string {
		return wotsPlusSpend(t, tweak)
	})
}
