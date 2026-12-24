package runar

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// F-0582: WalletProvider.GetUtxos used to
//   - swallow a signer GetPublicKey / hex-decode error, which silently turned
//     the P2PKH ownership filter OFF and returned every spendable output;
//   - turn a malformed wallet outpoint into a funding UTXO at vout 0
//     (parseOutpoint defaults a missing dot to vout 0 and ignores the
//     fmt.Sscanf error).
// Both now return an error.
//
// What this proves: the errors above are returned from GetUtxos; well-formed
// outpoints still parse. What it does not prove / does not change: the address
// argument is still ignored (the TypeScript reference ignores it too, so
// filtering by it would diverge across SDKs). A provider with no signer is an
// error (part 2 of F-0582; TestWalletProvider_GetUtxos_NoSigner). The output
// below carries the signer's own P2PKH script, so the ownership filter keeps it
// and the outpoint is actually parsed.

type f0582FailingSigner struct {
	Signer
	pubKey string
	err    error
}

func (s f0582FailingSigner) GetPublicKey() (string, error) { return s.pubKey, s.err }

func f0582Provider(t *testing.T, signer Signer, outpoint string) *WalletProvider {
	t.Helper()
	w := newMockWalletClient("")
	if signer == nil {
		signer = NewMockSigner(w.pubKey, "")
	}
	pubKeyBytes, _ := hex.DecodeString(w.pubKey)
	w.listedOutputs = []WalletOutput{{
		Satoshis:      10000,
		LockingScript: "76a914" + walletHash160Hex(pubKeyBytes) + "88ac",
		Spendable:     true,
		Outpoint:      outpoint,
	}}
	return NewWalletProvider(WalletProviderOptions{Wallet: w, Signer: signer})
}

func TestF0582_GetUtxos_MalformedOutpointIsAnError(t *testing.T) {
	good := strings.Repeat("aa", 32)
	for name, outpoint := range map[string]string{
		"non-numeric vout":   good + ".x",
		"abc.x":              "abc.x",
		"no dot":             good,
		"empty vout":         good + ".",
		"empty txid":         ".1",
		"negative vout":      good + ".-1",
		"vout with trailing": good + ".1z",
		"extra dot":          good + ".1.2",
		"short txid":         "abc.1",
		"non-hex txid":       strings.Repeat("zz", 32) + ".1",
		"vout overflow":      good + ".99999999999",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f0582Provider(t, nil, outpoint).GetUtxos(""); err == nil {
				t.Fatalf("GetUtxos accepted malformed outpoint %q", outpoint)
			}
		})
	}
}

func TestF0582_GetUtxos_WellFormedOutpointStillParses(t *testing.T) {
	good := strings.Repeat("aa", 32)
	utxos, err := f0582Provider(t, nil, good+".7").GetUtxos("")
	if err != nil || len(utxos) != 1 || utxos[0].Txid != good || utxos[0].OutputIndex != 7 {
		t.Fatalf("got %+v, %v", utxos, err)
	}
}

func TestF0582_GetUtxos_SignerErrorsAreNotSwallowed(t *testing.T) {
	good := strings.Repeat("aa", 32) + ".0"
	boom := errors.New("wallet locked")
	t.Run("GetPublicKey error", func(t *testing.T) {
		_, err := f0582Provider(t, f0582FailingSigner{err: boom}, good).GetUtxos("")
		if !errors.Is(err, boom) {
			t.Fatalf("want the signer error, got %v", err)
		}
	})
	t.Run("pubkey not hex", func(t *testing.T) {
		if _, err := f0582Provider(t, f0582FailingSigner{pubKey: "not-hex"}, good).GetUtxos(""); err == nil {
			t.Fatal("expected an error for a non-hex signer public key")
		}
	})
}
