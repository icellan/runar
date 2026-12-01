package runar

import (
	"fmt"
	"strings"
	"testing"
)

// F-0059: an inscription envelope with empty data or an empty content type
// must parse back. BuildInscriptionEnvelope emits OP_0 (0x00) for an empty
// field; the reader only understood 0x01..0x4e, so ParseInscriptionEnvelope
// returned nil and StripInscriptionEnvelope left the envelope in the script.
//
// Proves: empty data, empty content type, both empty, and data lengths at
// each push-opcode boundary (1, 75, 76, 255, 256, 65535, 65536 bytes) are
// found, parsed back and stripped, also when embedded between other opcodes.
// Does not prove: 1-byte payloads 0x01..0x10 / 0x81, which this tier builds
// as OP_1..OP_16 / OP_1NEGATE (F-0060, a separate item); the 1-byte case here
// uses 0xff / 0xab, which are pushed directly. Builder bytes are unchanged.

func f0059RoundTrip(t *testing.T, contentType, data string) {
	t.Helper()
	envelope := BuildInscriptionEnvelope(contentType, data)
	for _, script := range []string{envelope, "51" + envelope + "52"} {
		got := ParseInscriptionEnvelope(script)
		if got == nil {
			t.Fatalf("ct=%q len(data)=%d: ParseInscriptionEnvelope returned nil", contentType, len(data)/2)
		}
		if got.ContentType != contentType || got.Data != data {
			t.Fatalf("ct=%q len(data)=%d: got ct=%q len(data)=%d", contentType, len(data)/2, got.ContentType, len(got.Data)/2)
		}
	}
	if s := StripInscriptionEnvelope("51" + envelope + "52"); s != "5152" {
		t.Fatalf("ct=%q len(data)=%d: strip left %d hex chars", contentType, len(data)/2, len(s))
	}
}

func TestF0059_EmptyData(t *testing.T) {
	if env := BuildInscriptionEnvelope("text/plain", ""); env != "0063036f7264510a746578742f706c61696e000068" {
		t.Fatalf("builder bytes moved: %s", env)
	}
	f0059RoundTrip(t, "text/plain", "")
}

func TestF0059_EmptyContentType(t *testing.T) {
	if env := BuildInscriptionEnvelope("", "0a0b"); env != "0063036f726451000002"+"0a0b68" {
		t.Fatalf("builder bytes moved: %s", env)
	}
	f0059RoundTrip(t, "", "0a0b")
}

func TestF0059_BothEmpty(t *testing.T) {
	if env := BuildInscriptionEnvelope("", ""); env != "0063036f72645100000068" {
		t.Fatalf("builder bytes moved: %s", env)
	}
	f0059RoundTrip(t, "", "")
}

func TestF0059_PushBoundaries(t *testing.T) {
	for _, n := range []int{1, 75, 76, 255, 256, 65535, 65536} {
		t.Run(fmt.Sprintf("%d", n), func(t *testing.T) {
			f0059RoundTrip(t, "application/octet-stream", strings.Repeat("ff", n))
			f0059RoundTrip(t, "", strings.Repeat("ab", n))
		})
	}
}

// F-0059 negative: a push opcode that is not two hex digits is not OP_0.
// Proves: an envelope whose content-type or data push byte is non-hex
// ("zz", "0z", " 0", "+0") is not found, parsed or stripped.
// Does not prove: non-hex bytes elsewhere (PUSHDATA length bytes, the walker
// outside the envelope) are rejected.
func TestF0059_NonHexPushOpcodeDoesNotParse(t *testing.T) {
	for _, s := range []string{
		"0063036f726451zz00zz68",
		"0063036f7264510z000068",
		"0063036f726451 0000068",
		"0063036f726451+0000068",
	} {
		if got := ParseInscriptionEnvelope(s); got != nil {
			t.Errorf("%q: parsed as ct=%q data=%q, want nil", s, got.ContentType, got.Data)
		}
		if got := StripInscriptionEnvelope(s); got != s {
			t.Errorf("%q: strip returned %q, want input unchanged", s, got)
		}
	}
}
