package compiler

// F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
// table: the state reader, the pinned state-section length, the two state
// writers, and the constructor-slot growth. If one drifts, a contract deploys and
// its funds lock. This compiles one contract per fixed-width type and reads the
// width each copy put in the script, so a drift in any copy fails here.
//
// Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
//   reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
//   state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
//   writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
//   slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
//                 OP_VERIFY; the length exceeds the template by the push header
//                 plus w minus the one-byte placeholder
//
// Does not prove: that the script runs on chain, that other tiers agree (the
// conformance suite does that), or anything about the push-data framed types
// (ByteString, Sig, SigHashPreimage), which have no fixed width.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

const f1770State = `import { StatefulSmartContract } from 'runar-lang';
class WidthTie extends StatefulSmartContract {
  v: @T;
  tail: bigint;
  constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }
  public update(next: @T) { this.v = next;@O }
}
`

const f1770Slot = `import { StatefulSmartContract, assert } from 'runar-lang';
class WidthTieSlot extends StatefulSmartContract {
  readonly k: @T;
  note: ByteString;
  constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }
  public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }
}
`

var f1770Pin = regexp.MustCompile(`7604(.{8})819c69`)

func f1770Hex(t *testing.T, source, typ, extra string) string {
	t.Helper()
	src := strings.ReplaceAll(strings.ReplaceAll(source, "@T", typ), "@O", extra)
	r := CompileFromSourceStrWithResult(src, "WidthTie.runar.ts", CompileOptions{})
	if !r.Success {
		t.Fatalf("%s does not compile:\n%s", typ, errorMessages(r))
	}
	return r.Artifact.Script
}

func f1770Push(n int) string {
	if n <= 16 {
		return fmt.Sprintf("%02x", 0x50+n)
	}
	if n > 127 {
		return fmt.Sprintf("02%02x00", n)
	}
	return fmt.Sprintf("01%02x", n)
}

func TestF1770_StateWidthTablesAgree(t *testing.T) {
	for _, c := range []struct {
		typ   string
		width int
		raw   bool // a raw byte type, else a script number
	}{
		{"bigint", 8, false},
		{"RabinSig", 8, false},
		{"RabinPubKey", 8, false},
		{"boolean", 1, false},
		{"PubKey", 33, true},
		{"Addr", 20, true},
		{"Ripemd160", 20, true},
		{"Sha256", 32, true},
		{"Point", 64, true},
		{"P256Point", 64, true},
		{"P384Point", 96, true},
	} {
		w := f1770Push(c.width)
		for _, extra := range []string{"", " this.addOutput(1000n, next, this.tail);"} {
			// The state after `v` is `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
			rest := 8
			if extra == "" {
				rest += 32
			}
			script := f1770Hex(t, f1770State, c.typ, extra)
			// The control has every other occurrence of these patterns and none for `v`.
			// (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
			// plain `at least one` would miss a drifted Sha256 reader.)
			other := "PubKey"
			if c.typ == other {
				other = "Addr"
			}
			control := f1770Hex(t, f1770State, other, extra)
			added := func(needle string) int { return strings.Count(script, needle) - strings.Count(control, needle) }
			if added("82"+f1770Push(c.width+rest)+"947f77"+w+"7f") != 1 {
				t.Errorf("%s%s: the state reader does not use width %d", c.typ, extra, c.width)
			}
			if strings.Count(script, "82"+f1770Push(1+c.width+rest)+"9d") != 1 {
				t.Errorf("%s%s: the pinned state length does not use width %d", c.typ, extra, c.width)
			}
			if c.raw {
				// One check at method entry, one in the writer.
				if added("82"+w+"9d") != 2 {
					t.Errorf("%s%s: the state writer does not check width %d", c.typ, extra, c.width)
				}
			} else if added(w+"80") != 1 {
				t.Errorf("%s%s: the state writer does not use width %d", c.typ, extra, c.width)
			}
		}

		script := f1770Hex(t, f1770Slot, c.typ, "")
		m := f1770Pin.FindStringSubmatch(script)
		if m == nil {
			t.Errorf("%s: no code-part length pin", c.typ)
			continue
		}
		le, _ := hex.DecodeString(m[1])
		growth := int(binary.LittleEndian.Uint32(le)) - len(script)/2
		want := 0
		if c.raw {
			want = c.width // one-byte push header, minus the placeholder
			if c.width > 75 {
				want++ // OP_PUSHDATA1
			}
		}
		if growth != want {
			t.Errorf("%s: constructor slot growth %d, want %d", c.typ, growth, want)
		}
	}
}
