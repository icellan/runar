package runar

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// F-0060: a 1-byte inscription field is built as `01 <byte>` in all seven SDKs
// and read back in that form and as OP_1..OP_16 / OP_1NEGATE. This tier, Java
// and Zig used to build the opcode form, which stays readable.
//
// Proves: for each of the 17 values, an envelope whose data field or content
// type field is the OP_N opcode parses to exactly what the direct-push form
// parses to and is stripped cleanly; FromUtxo recovers it and keeps the
// locking script byte for byte; OP_RESERVED (0x50) and OP_NOP (0x61) are
// still not pushes; every 1-byte value 0x00..0xff this tier builds
// round-trips; the builder writes the listed bytes for a 1-byte field and at
// each change of push form. Does not prove: the other six SDKs (each asserts
// the same bytes).

const (
	f0060Head = "0063036f726451"         // OP_FALSE OP_IF PUSH3 "ord" OP_1
	f0060CT   = "0a746578742f706c61696e" // PUSH10 "text/plain"
	f0060Data = "026869"                 // PUSH2 "hi"
)

func f0060OpN() [][2]string {
	var out [][2]string
	for n := 1; n <= 16; n++ {
		out = append(out, [2]string{fmt.Sprintf("%02x", 0x50+n), fmt.Sprintf("%02x", n)})
	}
	return append(out, [2]string{"4f", "81"})
}

func TestF0060_OpNDataField(t *testing.T) {
	for _, p := range f0060OpN() {
		op, b := p[0], p[1]
		opn := f0060Head + f0060CT + "00" + op + "68"
		direct := f0060Head + f0060CT + "00" + "01" + b + "68"
		for _, s := range []string{direct, opn} {
			got := ParseInscriptionEnvelope(s)
			if got == nil || got.ContentType != "text/plain" || got.Data != b {
				t.Fatalf("%s: got %+v, want text/plain %s", s, got, b)
			}
		}
		if s := StripInscriptionEnvelope("51" + opn + "52"); s != "5152" {
			t.Fatalf("op %s: strip returned %q", op, s)
		}
	}
}

func TestF0060_OpNContentTypeField(t *testing.T) {
	for _, p := range f0060OpN() {
		op, b := p[0], p[1]
		opn := f0060Head + op + "00" + f0060Data + "68"
		want := ParseInscriptionEnvelope(f0060Head + "01" + b + "00" + f0060Data + "68")
		if want == nil {
			t.Fatalf("direct form for %s did not parse", b)
		}
		got := ParseInscriptionEnvelope(opn)
		if got == nil || *got != *want {
			t.Fatalf("op %s: got %+v, want %+v", op, got, want)
		}
		if s := StripInscriptionEnvelope("51" + opn + "52"); s != "5152" {
			t.Fatalf("op %s: strip returned %q", op, s)
		}
	}
}

func TestF0060_NeighboursAreNotPushes(t *testing.T) {
	for _, op := range []string{"50", "61"} {
		for _, s := range []string{f0060Head + f0060CT + "00" + op + "68", f0060Head + op + "00" + f0060Data + "68"} {
			if got := ParseInscriptionEnvelope(s); got != nil {
				t.Fatalf("%s parsed as %+v", s, got)
			}
			if got := StripInscriptionEnvelope(s); got != s {
				t.Fatalf("%s stripped to %q", s, got)
			}
		}
	}
}

func TestF0060_EveryOneByteValueRoundTrips(t *testing.T) {
	for i := 0; i < 256; i++ {
		b := fmt.Sprintf("%02x", i)
		got := ParseInscriptionEnvelope(BuildInscriptionEnvelope("text/plain", b))
		if got == nil || got.ContentType != "text/plain" || got.Data != b {
			t.Fatalf("data %s: got %+v", b, got)
		}
	}
}

func TestF0060_FromUtxoKeepsOpNScriptVerbatim(t *testing.T) {
	artifact := makeArtifact("aabbccdd", ABI{
		Constructor: ABIConstructor{Params: []ABIParam{}},
		Methods:     []ABIMethod{{Name: "unlock", Params: []ABIParam{}, IsPublic: true}},
	})
	script := "aabbccdd" + f0060Head + f0060CT + "00" + "55" + "68"
	contract, err := FromUtxo(artifact, UTXO{Txid: strings.Repeat("ab", 32), Satoshis: 1, Script: script})
	if err != nil {
		t.Fatalf("FromUtxo: %v", err)
	}
	insc := contract.GetInscription()
	if insc == nil || insc.ContentType != "text/plain" || insc.Data != "05" {
		t.Fatalf("inscription: got %+v", insc)
	}
	if got := contract.GetLockingScript(); got != script {
		t.Fatalf("locking script re-encoded: got %s want %s", got, script)
	}
}

func TestF0060_BuilderPushesTheByte(t *testing.T) {
	for _, p := range f0060OpN() {
		b := p[1]
		if got, want := BuildInscriptionEnvelope("text/plain", b), f0060Head+f0060CT+"00"+"01"+b+"68"; got != want {
			t.Errorf("data %s: got %s, want %s", b, got, want)
		}
		if b == "81" {
			continue // not a UTF-8 string, so not a content type
		}
		n, _ := strconv.ParseUint(b, 16, 8)
		if got, want := BuildInscriptionEnvelope(string(rune(n)), "6869"), f0060Head+"01"+b+"00"+f0060Data+"68"; got != want {
			t.Errorf("content type %s: got %s, want %s", b, got, want)
		}
	}
}

func TestF0060_BuilderPushForms(t *testing.T) {
	for n, prefix := range map[int]string{
		0: "00", 2: "02", 75: "4b", 76: "4c4c", 255: "4cff", 256: "4d0001", 65535: "4dffff", 65536: "4e00000100",
	} {
		data := strings.Repeat("ab", n)
		if got := BuildInscriptionEnvelope("text/plain", data); got != f0060Head+f0060CT+"00"+prefix+data+"68" {
			t.Errorf("%d bytes: got %.80s", n, got)
		}
	}
}
