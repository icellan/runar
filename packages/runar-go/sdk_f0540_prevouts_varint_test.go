package runar

import (
	"encoding/hex"
	"strings"
	"testing"
)

// F-0540: extractAllPrevouts / readVarintBytes must (a) decode every varint
// width the way readVarIntHex does, (b) refuse malformed or truncated input
// instead of silently returning a short prevouts blob (which feeds
// hashPrevouts for calls).

// buildTxHex builds version | varint(len(inputs)) | inputs | 00 outputs | locktime.
// Each input is txid(32) | vout(4) | <scriptLenVarintHex> | script | sequence(4).
func f0540Input(txidByte byte, vout uint32, scriptLenVarintHex string, scriptLen int) string {
	txid := strings.Repeat(hex.EncodeToString([]byte{txidByte}), 32)
	return txid + toLittleEndian32(int(vout)) + scriptLenVarintHex + strings.Repeat("51", scriptLen) + "ffffffff"
}

func f0540Tx(inputs ...string) string {
	return "01000000" + writeVarIntHex(len(inputs)) + strings.Join(inputs, "") + "00" + "00000000"
}

func f0540Outpoint(txidByte byte, vout uint32) string {
	return strings.Repeat(hex.EncodeToString([]byte{txidByte}), 32) + toLittleEndian32(int(vout))
}

func TestF0540_ExtractAllPrevouts_WellFormedWidths(t *testing.T) {
	cases := []struct {
		name      string
		lenHex    string
		scriptLen int
	}{
		{"0xfc one-byte max", "fc", 0xfc},
		{"0xfd three-byte min", "fdfd00", 0xfd},
		{"0xfd 0x0100", "fd0001", 0x100},
		{"0xfe five-byte (non-minimal)", "fe05000000", 5},
		{"0xff nine-byte (non-minimal)", "ff0500000000000000", 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := f0540Tx(
				f0540Input(0xaa, 1, "00", 0),
				f0540Input(0xbb, 2, tc.lenHex, tc.scriptLen),
			)
			got, err := extractAllPrevouts(tx)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			want := f0540Outpoint(0xaa, 1) + f0540Outpoint(0xbb, 2)
			if got != want {
				t.Fatalf("prevouts mismatch\n got %s\nwant %s", got, want)
			}
		})
	}
}

// The final input's scriptSig length is encoded fd xx xx and the tx is
// otherwise well formed: every outpoint must come back.
func TestF0540_ExtractAllPrevouts_FinalInputFdScriptLen(t *testing.T) {
	tx := f0540Tx(
		f0540Input(0x01, 0, "00", 0),
		f0540Input(0x02, 7, "fd2c01", 300),
	)
	got, err := extractAllPrevouts(tx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := f0540Outpoint(0x01, 0) + f0540Outpoint(0x02, 7); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestF0540_ExtractAllPrevouts_RefusesMalformed(t *testing.T) {
	good := f0540Tx(f0540Input(0x01, 0, "00", 0), f0540Input(0x02, 7, "fd2c01", 300))
	cases := map[string]string{
		"non-hex":                "zz" + good[2:],
		"odd length":             good + "0",
		"too short for version":  "0100",
		"truncated mid-outpoint": good[:8+2+40],
		"truncated mid-script":   good[:len(good)-120],
		"fd varint cut short":    "01000000" + "01" + f0540Outpoint(0x01, 0) + "fd2c",
		"fe varint cut short":    "01000000" + "01" + f0540Outpoint(0x01, 0) + "fe0100",
		"ff varint cut short":    "01000000" + "01" + f0540Outpoint(0x01, 0) + "ff01000000",
		"ff huge script length":  "01000000" + "01" + f0540Outpoint(0x01, 0) + "ffffffffffffffffff" + "ffffffff",
		"input count overruns":   "01000000" + "05" + f0540Input(0x01, 0, "00", 0),
	}
	for name, txHex := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := extractAllPrevouts(txHex)
			if err == nil {
				t.Fatalf("expected error, got prevouts %q", got)
			}
		})
	}
}

func TestF0540_ReadVarintBytes_Boundaries(t *testing.T) {
	type tc struct {
		name    string
		data    []byte
		wantVal uint64
		wantLen int
		wantErr bool
	}
	cases := []tc{
		{"0x00", []byte{0x00}, 0, 1, false},
		{"0xfc", []byte{0xfc}, 0xfc, 1, false},
		{"fd exactly at buffer end", []byte{0xfd, 0xfd, 0x00}, 0xfd, 3, false},
		{"fd short by one", []byte{0xfd, 0xfd}, 0, 0, true},
		{"fe exactly at buffer end", []byte{0xfe, 0x78, 0x56, 0x34, 0x12}, 0x12345678, 5, false},
		{"fe short by one", []byte{0xfe, 0x78, 0x56, 0x34}, 0, 0, true},
		{"ff low bytes", []byte{0xff, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0}, 0x12345678, 9, false},
		{"ff full 8 bytes", []byte{0xff, 1, 0, 0, 0, 1, 0, 0, 0}, 0x100000001, 9, false},
		{"ff short by one", []byte{0xff, 1, 0, 0, 0, 0, 0, 0}, 0, 0, true},
		{"empty", nil, 0, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			val, n, err := readVarintBytes(c.data, 0)
			if c.wantErr {
				if err == nil {
					t.Fatalf("expected error, got (%d, %d)", val, n)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if val != c.wantVal || n != c.wantLen {
				t.Fatalf("got (%d, %d) want (%d, %d)", val, n, c.wantVal, c.wantLen)
			}
		})
	}
}

// readVarintBytes and readVarIntHex are one reader: they agree on every width,
// including a 0xff varint whose value needs more than 4 bytes (review round 2:
// the hex reader used to keep only the low 4 bytes of it) and non-minimal
// encodings, which both accept.
func TestF0540_ReadVarintBytes_AgreesWithHexReader(t *testing.T) {
	for _, h := range []string{
		"00", "fc",
		"fdfd00", "fdffff",
		"fe00000100", "feffffffff",
		"ff7856341200000000",
		"ff0100000001000000", // 0x100000001: needs the high 4 bytes
		"fd0100",             // non-minimal: 1 in the 3-byte form
		"fe01000000",         // non-minimal: 1 in the 5-byte form
		"ff0100000000000000", // non-minimal: 1 in the 9-byte form
	} {
		raw, _ := hex.DecodeString(h)
		bv, bn, err := readVarintBytes(raw, 0)
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		hv, hn := readVarIntHex(h, 0)
		if uint64(hv) != bv || bn*2 != hn {
			t.Errorf("%s: bytes reader (%d, %d bytes) vs hex reader (%d, %d chars)", h, bv, bn, hv, hn)
		}
	}
	// A varint that starts mid-string.
	if v, n := readVarIntHex("aabb"+"fdfd00", 4); v != 0xfd || n != 6 {
		t.Errorf("offset read: got (%d, %d)", v, n)
	}
}

// A hex string too short for its varint prefix is refused with a clear panic
// (readVarIntHex has no error return and its only caller, the deprecated
// InsertUnlockingScript, already panics on malformed input), never read past
// the end of the string or decoded as a smaller value.
func TestF0540_ReadVarIntHex_ShortStringPanicsClearly(t *testing.T) {
	for _, h := range []string{"fd01", "fd", "fe010000", "ff01000000", "ff0100000001000000"[:16], ""} {
		t.Run(h, func(t *testing.T) {
			defer func() {
				rec := recover()
				msg, ok := rec.(string)
				if !ok || !strings.Contains(msg, "readVarIntHex") {
					t.Fatalf("want a readVarIntHex panic message, got %T %v", rec, rec)
				}
			}()
			readVarIntHex(h, 0)
		})
	}
}
