package compiler_test

// F-0166 (CL-BUG-038): ByteString indexing `data[i]` must read the byte
// UNSIGNED (0..255) on chain, the way the source and TestContract read it.
//
// A bare OP_BIN2NUM decodes the one-byte string sign-magnitude, so 0x80 read
// as -0 and 0x81..0xff as -1..-127: `assert(data[0n] < 100n)` ACCEPTED
// data = ff. The fix pads `<00> OP_CAT` before OP_BIN2NUM.
//
// What this proves: the Go tier's compiled bytes, executed on the go-sdk
// consensus interpreter, reject the high-bit bytes the source rejects, read
// 0xff as 255 (not -127) at a non-zero index, and keep the low-byte controls;
// and the locking script is byte-identical to the TS, Rust and Python pins
// (packages/runar-testing/src/__tests__/f0166-bytestring-index-unsigned-vm.test.ts).
// What it does not prove: anything about Ruby, Zig or Java (they refuse the
// construct), nor an explicit `bigint` type for `data[i]` in the typechecker.

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/icellan/runar/compilers/go/compiler"
)

const f0166GuardSrc = `import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdx extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString): void {
    const v: bigint = data[0n];
    assert(v < 100n);
  }
}
`

const f0166EqSrc = `import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdxEq extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString, want: bigint): void {
    const v: bigint = data[1n];
    assert(v === want);
  }
}
`

// OP_0 OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM <100>
// OP_LESSTHAN. Before F-0166: 007f77517f758101649f.
const f0166GuardHex = "007f77517f7501007e8101649f"

func f0166Compile(t *testing.T, src string) (*script.Script, string) {
	t.Helper()
	res := compiler.CompileFromSourceStrWithResult(src, "ByteIdx.runar.ts")
	if res.Artifact == nil || res.Artifact.Script == "" {
		var msgs []string
		for _, d := range res.Diagnostics {
			msgs = append(msgs, d.FormatMessage())
		}
		t.Fatalf("compile: %s", strings.Join(msgs, "; "))
	}
	lock, err := script.NewFromHex(res.Artifact.Script)
	if err != nil {
		t.Fatalf("parse locking script: %v", err)
	}
	return lock, res.Artifact.Script
}

func f0166Spend(t *testing.T, lock *script.Script, data string, want *big.Int) error {
	t.Helper()
	unlock := &script.Script{}
	b, err := hex.DecodeString(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := unlock.AppendPushData(b); err != nil {
		t.Fatal(err)
	}
	if want != nil {
		if err := unlock.AppendPushData(compiler.ScriptNumBytesForTest(want)); err != nil {
			t.Fatal(err)
		}
	}
	return interpreter.NewEngine().Execute(
		interpreter.WithScripts(lock, unlock),
		interpreter.WithAfterGenesis(),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
	)
}

func TestF0166_ByteStringIndex_PinnedHex(t *testing.T) {
	_, h := f0166Compile(t, f0166GuardSrc)
	if h != f0166GuardHex {
		t.Fatalf("locking script = %s, want %s (TS/Rust/Python pin)", h, f0166GuardHex)
	}
}

func TestF0166_ByteStringIndex_GuardReadsUnsigned(t *testing.T) {
	lock, _ := f0166Compile(t, f0166GuardSrc)
	cases := []struct {
		data    string
		accepts bool
	}{
		{"ff00", false}, // the attack: read -127 < 100 before the fix
		{"c800", false}, // 200
		{"8000", false}, // 128 (read -0 before)
		{"0000", true},
		{"0500", true},
		{"6300", true},  // 99
		{"6400", false}, // 100
		{"7f00", false}, // 127
	}
	for _, c := range cases {
		err := f0166Spend(t, lock, c.data, nil)
		if (err == nil) != c.accepts {
			t.Errorf("data=%s: accepted=%v, want %v (err=%v)", c.data, err == nil, c.accepts, err)
		}
	}
}

func TestF0166_ByteStringIndex_ValueAtNonZeroIndex(t *testing.T) {
	lock, _ := f0166Compile(t, f0166EqSrc)
	cases := []struct {
		data    string
		want    int64
		accepts bool
	}{
		{"aaffbb", 255, true},
		{"aaffbb", -127, false}, // the old decode
		{"aa80bb", 128, true},
		{"aa80bb", 0, false}, // old: -0 == 0
		{"aac8bb", 200, true},
		{"aa7fbb", 127, true},
		{"aa00bb", 0, true},
	}
	for _, c := range cases {
		err := f0166Spend(t, lock, c.data, big.NewInt(c.want))
		if (err == nil) != c.accepts {
			t.Errorf("data=%s want=%d: accepted=%v, expected %v (err=%v)", c.data, c.want, err == nil, c.accepts, err)
		}
	}
}
