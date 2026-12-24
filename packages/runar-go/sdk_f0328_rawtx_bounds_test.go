package runar

import (
	"strings"
	"testing"
)

// F-0328 round 2 (review of d3fb62ea1): the Go SDK parses raw transactions with
// go-sdk's NewTransactionFrom{Hex,Bytes}, which allocates `make([]byte, l)`
// with l taken straight from a script-length varint before reading anything.
// A 0xff varint of 2^64-1 or 2^63 panicked ("makeslice: len out of range"),
// and 0xfe 2^31 allocated 2 GiB before failing. The item's own test hex
// reached that panic through ComputeOpPushTx, LocalSigner.Sign and every
// other Go call site of the upstream parser.
//
// Proves: ComputeOpPushTx, ComputeOpPushTxPreimageWithSigHash, LocalSigner.Sign
// and parseRawTxBounded return an error (no panic) for hostile input-script and
// output-script lengths, and a well-formed tx (plain and extended format) still
// parses to the same transaction.
// Does not prove: the provider call sites end to end (they call the same
// parseRawTxBounded helper; covered by reading).
var f0328Hostile = map[string]string{
	"input script ff 2^64-1": "01000000" + "01" + strings.Repeat("00", 36) + "ff" + strings.Repeat("ff", 8),
	"input script ff 2^63":   "01000000" + "01" + strings.Repeat("00", 36) + "ff" + "0000000000000080",
	"input script fe 2^31":   "01000000" + "01" + strings.Repeat("00", 36) + "fe" + "00000080",
	"output script ff max": "01000000" + "01" + strings.Repeat("00", 36) + "00" + "ffffffff" +
		"01" + "e803000000000000" + "ff" + strings.Repeat("ff", 8),
	"input count ff max": "01000000" + "ff" + strings.Repeat("ff", 8),
}

func TestF0328_HostileVarintLengthsAreErrorsNotPanics(t *testing.T) {
	signer, err := NewLocalSigner(strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, hex := range f0328Hostile {
		for label, call := range map[string]func() error{
			"ComputeOpPushTx": func() error { _, _, e := ComputeOpPushTx(hex, 0, "51", 1000); return e },
			"Preimage": func() error {
				_, e := ComputeOpPushTxPreimageWithSigHash(hex, 0, "51", 1000, -1, 0x41)
				return e
			},
			"LocalSigner.Sign":  func() error { _, e := signer.Sign(hex, 0, "51", 1000, nil); return e },
			"parseRawTxBounded": func() error { _, e := parseRawTxBounded(hex); return e },
		} {
			if err := f0321NoPanic(t, name+" / "+label, call); err == nil {
				t.Errorf("%s / %s: accepted", name, label)
			}
		}
	}
}

func TestF0328_WellFormedTxStillParses(t *testing.T) {
	tx, err := parseRawTxBounded(f0321TxHex)
	if err != nil {
		t.Fatalf("plain tx refused: %v", err)
	}
	if tx.Hex() != f0321TxHex {
		t.Fatalf("round trip changed the tx: %s", tx.Hex())
	}
	// Extended format (BIP-239): the marker, then inputs carrying the source
	// satoshis and locking script.
	ef := "01000000" + "0000000000ef" + "01" + strings.Repeat("11", 32) + "00000000" + "00" + "ffffffff" +
		"e803000000000000" + "0151" + "01" + "e803000000000000" + "0151" + "00000000"
	efTx, err := parseRawTxBounded(ef)
	if err != nil {
		t.Fatalf("extended-format tx refused: %v", err)
	}
	if len(efTx.Inputs) != 1 || efTx.Inputs[0].SourceTxSatoshis() == nil || *efTx.Inputs[0].SourceTxSatoshis() != 1000 {
		t.Fatalf("extended-format tx misparsed")
	}
	if _, err := parseRawTxBounded(f0321TxHex + "00"); err == nil {
		t.Fatal("trailing byte accepted")
	}
}
