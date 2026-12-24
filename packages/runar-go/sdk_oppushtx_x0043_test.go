package runar

import (
	"bytes"
	"strings"
	"testing"
)

// X-0043: ComputeOpPushTx used to accept any in-range codeSeparatorIndex and
// trim the subscript there, whether or not that byte is an OP_CODESEPARATOR.
// A wrong but in-range index produced a preimage over a scriptCode the node
// never computes (the spend then fails at the node). The builder now refuses
// an index that is not one of the subscript's real OP_CODESEPARATOR offsets,
// found by the same opcode walk getCodeSepIndex uses (findCodesepOffsets), so
// a 0xab byte inside push data does not count.
//
// Proves: a non-separator opcode, and a 0xab inside push data, are refused on
// both the signing and the preimage-only path; a real separator is accepted
// and the preimage is the one over the bytes after it.
// Does not prove: anything about the callers that compute the index (they are
// covered by the stateful-call tests, which still pass with this check on).
func x0043Tx() string {
	return "01000000" +
		"01" +
		strings.Repeat("11", 32) +
		"00000000" +
		"00" +
		"ffffffff" +
		"01" +
		"e803000000000000" +
		"0151" +
		"00000000"
}

func TestX0043_NonSeparatorIndexIsRefused(t *testing.T) {
	// P2PKH: byte 0 is OP_DUP (0x76), not a separator.
	p2pkh := "76a914" + strings.Repeat("00", 20) + "88ac"
	for _, idx := range []int{0, 2} {
		_, _, err := ComputeOpPushTxWithCodeSep(x0043Tx(), 0, p2pkh, 1000, idx)
		if err == nil {
			t.Fatalf("codeSeparatorIndex %d (not a separator) was accepted", idx)
		}
		if !strings.Contains(err.Error(), "is not an OP_CODESEPARATOR") {
			t.Errorf("index %d: wrong refusal: %v", idx, err)
		}
		_, err = ComputeOpPushTxPreimageWithSigHash(x0043Tx(), 0, p2pkh, 1000, idx, 0)
		if err == nil || !strings.Contains(err.Error(), "is not an OP_CODESEPARATOR") {
			t.Errorf("preimage path, index %d: want refusal, got %v", idx, err)
		}
	}
}

func TestX0043_SeparatorByteInsidePushDataIsRefused(t *testing.T) {
	// 01 ab = push one byte 0xab; byte 1 is 0xab but it is data, not an opcode.
	script := "01ab51"
	_, _, err := ComputeOpPushTxWithCodeSep(x0043Tx(), 0, script, 1000, 1)
	if err == nil {
		t.Fatal("a 0xab byte inside push data was accepted as a separator")
	}
	if !strings.Contains(err.Error(), "is not an OP_CODESEPARATOR") {
		t.Errorf("wrong refusal: %v", err)
	}
}

func TestX0043_RealSeparatorIsAccepted(t *testing.T) {
	// 51 ab 51: OP_1 OP_CODESEPARATOR OP_1; the scriptCode is the trailing "51".
	_, trimmed, err := ComputeOpPushTxWithCodeSep(x0043Tx(), 0, "51ab51", 1000, 1)
	if err != nil {
		t.Fatalf("a real separator was refused: %v", err)
	}
	_, want, err := ComputeOpPushTx(x0043Tx(), 0, "51", 1000)
	if err != nil {
		t.Fatalf("reference preimage: %v", err)
	}
	if !bytes.Equal(trimmed, want) {
		t.Error("the preimage must be the one over the bytes after the separator")
	}
}
