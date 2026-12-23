package runar

import (
	"fmt"
	"strings"
	"testing"
)

// F-0389 (AG-BUG-080) -- the BabyBear, KoalaBear and Merkle mocks accepted
// operands that the emitted script refuses.
//
// The script gates every operand of the public field builtins to [0, p)
// (R-119), the Merkle index to [0, 2^depth) and the sha256/hash256 proof to
// exactly 32*depth bytes (R-120), and the Poseidon2 leaf and sibling limbs to
// [0, p) (F-0046). The mocks in runar.go had none of these, so a native Go
// contract test passed for a witness that no node accepts: a proof for leaf 2
// was also a proof for index 6, 10, ... and for a blob with trailing bytes.
//
// Each refusal row runs the emitted script twice with the SAME `expected`: once
// with the canonical operands, where it must accept, and once with the bad
// ones, where it must refuse. `expected` is the value the ungated computation
// yields for the bad operands, so the second refusal is the gate and not a
// wrong result. The mock must then refuse the same operands, naming the rule.
//
// What this does not prove: anything about the other six tiers' off-chain
// mocks, or about runar.go functions outside these three families.

const (
	f0389BbP int64 = 2013265921
	f0389KbP int64 = 2130706433
)

type f0389Row struct {
	name      string
	builtin   string
	retTy     string
	argTys    []string
	callExtra []string
	good, bad [][]byte
	expected  []byte
	mock      func()
	refusal   string
}

func f0389Panic(fn func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprint(r)
		}
	}()
	fn()
	return ""
}

func f0389Rows() []f0389Row {
	nums := func(vs ...int64) [][]byte {
		out := make([][]byte, len(vs))
		for i, v := range vs {
			out[i] = numI(v)
		}
		return out
	}
	field := func(name, builtin string, good, bad []int64, expected int64, mock func(), refusal string) f0389Row {
		tys := make([]string, len(good))
		for i := range tys {
			tys[i] = "bigint"
		}
		return f0389Row{name: name, builtin: builtin, retTy: "bigint", argTys: tys,
			good: nums(good...), bad: nums(bad...), expected: numI(expected), mock: mock, refusal: refusal}
	}
	const bbMsg, kbMsg = "0 <= x < 2013265921", "0 <= x < 2130706433"

	rows := []f0389Row{
		field("bbFieldAdd(p+5, 7)", "bbFieldAdd", []int64{5, 7}, []int64{f0389BbP + 5, 7}, 12,
			func() { BbFieldAdd(f0389BbP+5, 7) }, bbMsg),
		field("bbFieldAdd(9, -1)", "bbFieldAdd", []int64{9, f0389BbP - 1}, []int64{9, -1}, 8,
			func() { BbFieldAdd(9, -1) }, bbMsg),
		field("bbFieldSub(-1, 3)", "bbFieldSub", []int64{f0389BbP - 1, 3}, []int64{-1, 3}, f0389BbP-4,
			func() { BbFieldSub(-1, 3) }, bbMsg),
		field("bbFieldMul(p+2, 3)", "bbFieldMul", []int64{2, 3}, []int64{f0389BbP + 2, 3}, 6,
			func() { BbFieldMul(f0389BbP+2, 3) }, bbMsg),
		field("bbFieldInv(p+1)", "bbFieldInv", []int64{1}, []int64{f0389BbP + 1}, 1,
			func() { BbFieldInv(f0389BbP + 1) }, bbMsg),
		field("kbFieldAdd(p+5, 7)", "kbFieldAdd", []int64{5, 7}, []int64{f0389KbP + 5, 7}, 12,
			func() { KbFieldAdd(f0389KbP+5, 7) }, kbMsg),
		field("kbFieldSub(-1, 3)", "kbFieldSub", []int64{f0389KbP - 1, 3}, []int64{-1, 3}, f0389KbP-4,
			func() { KbFieldSub(-1, 3) }, kbMsg),
		field("kbFieldMul(p+2, 3)", "kbFieldMul", []int64{2, 3}, []int64{f0389KbP + 2, 3}, 6,
			func() { KbFieldMul(f0389KbP+2, 3) }, kbMsg),
		field("kbFieldInv(p+1)", "kbFieldInv", []int64{1}, []int64{f0389KbP + 1}, 1,
			func() { KbFieldInv(f0389KbP + 1) }, kbMsg),
	}

	// Ext4: adding p to one limb leaves every component's residue unchanged, so
	// each limb position is a row whose ungated result is the canonical one.
	mul := map[string][4]func(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64{
		"bb": {BbExt4Mul0, BbExt4Mul1, BbExt4Mul2, BbExt4Mul3},
		"kb": {KbExt4Mul0, KbExt4Mul1, KbExt4Mul2, KbExt4Mul3},
	}
	inv := map[string][4]func(a0, a1, a2, a3 int64) int64{
		"bb": {BbExt4Inv0, BbExt4Inv1, BbExt4Inv2, BbExt4Inv3},
		"kb": {KbExt4Inv0, KbExt4Inv1, KbExt4Inv2, KbExt4Inv3},
	}
	for _, f := range []struct {
		prefix, msg string
		p           int64
	}{{"bb", bbMsg, f0389BbP}, {"kb", kbMsg, f0389KbP}} {
		for k := 0; k < 4; k++ {
			m, iv := mul[f.prefix][k], inv[f.prefix][k]
			for pos := 0; pos < 8; pos++ {
				good := []int64{1, 2, 3, 4, 5, 6, 7, 8}
				bad := append([]int64(nil), good...)
				bad[pos] += f.p
				rows = append(rows, field(fmt.Sprintf("%sExt4Mul%d limb %d + p", f.prefix, k, pos),
					fmt.Sprintf("%sExt4Mul%d", f.prefix, k), good, bad, m(1, 2, 3, 4, 5, 6, 7, 8),
					func() { m(bad[0], bad[1], bad[2], bad[3], bad[4], bad[5], bad[6], bad[7]) }, f.msg))
			}
			for pos := 0; pos < 4; pos++ {
				good := []int64{1, 2, 3, 4}
				bad := append([]int64(nil), good...)
				bad[pos] += f.p
				rows = append(rows, field(fmt.Sprintf("%sExt4Inv%d limb %d + p", f.prefix, k, pos),
					fmt.Sprintf("%sExt4Inv%d", f.prefix, k), good, bad, iv(1, 2, 3, 4),
					func() { iv(bad[0], bad[1], bad[2], bad[3]) }, f.msg))
			}
		}
	}

	leaf := Sha256(ByteString("leaf"))
	proof := Cat(Sha256(ByteString("sib0")), Sha256(ByteString("sib1")))
	for _, v := range []struct {
		builtin string
		fn      func(ByteString, ByteString, int64, int64) ByteString
	}{{"merkleRootSha256", MerkleRootSha256}, {"merkleRootHash256", MerkleRootHash256}} {
		v := v
		root := v.fn(leaf, proof, 2, 2)
		row := func(name string, badProof ByteString, badIndex int64, refusal string) f0389Row {
			return f0389Row{name: v.builtin + " " + name, builtin: v.builtin, retTy: "ByteString",
				argTys: []string{"ByteString", "ByteString", "bigint"}, callExtra: []string{"2n"},
				good:     [][]byte{bs(leaf), bs(proof), numI(2)},
				bad:      [][]byte{bs(leaf), bs(badProof), numI(badIndex)},
				expected: bs(root),
				mock:     func() { v.fn(leaf, badProof, badIndex, 2) }, refusal: refusal}
		}
		rows = append(rows,
			row("index 2 + 2^2", proof, 6, "outside [0, 2^2)"),
			row("index 2 - 2^2", proof, -2, "outside [0, 2^2)"),
			row("proof + 1 byte", proof+"\x00", 2, "expected exactly 64"),
			row("proof + 1 sibling", proof+leaf, 2, "expected exactly 64"),
		)
	}

	// merkleRootPoseidon2KB, depth 1: 8 leaf limbs, 8 sibling limbs, index.
	pGood := []int64{1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18, 1}
	pRoot := MerkleRootPoseidon2KBv(append(append([]int64(nil), pGood...), 1)...)
	for _, b := range []struct {
		name    string
		pos     int
		add     int64
		refusal string
	}{
		{"leaf limb 0 + p", 0, f0389KbP, kbMsg},
		{"leaf limb 7 - p", 7, -f0389KbP, kbMsg},
		{"sibling limb 7 + p", 15, f0389KbP, kbMsg},
		{"index 1 + 2^1", 16, 2, "outside [0, 2^1)"},
		{"index 1 - 2^1", 16, -2, "outside [0, 2^1)"},
	} {
		bad := append([]int64(nil), pGood...)
		bad[b.pos] += b.add
		tys := make([]string, len(pGood))
		for i := range tys {
			tys[i] = "bigint"
		}
		rows = append(rows, f0389Row{name: "merkleRootPoseidon2KB " + b.name, builtin: "merkleRootPoseidon2KB",
			retTy: "bigint", argTys: tys, callExtra: []string{"1n"},
			good: nums(pGood...), bad: nums(bad...), expected: numB(pRoot),
			mock: func() { MerkleRootPoseidon2KBv(append(append([]int64(nil), bad...), 1)...) }, refusal: b.refusal})
	}
	return rows
}

func TestF0389_MocksRefuseWhatTheScriptRefuses(t *testing.T) {
	for _, r := range f0389Rows() {
		r := r
		t.Run(r.name, func(t *testing.T) {
			c := agreementCase{builtin: r.builtin, argTys: r.argTys, retTy: r.retTy, callExtra: r.callExtra}
			lock := compileAgreement(t, c)
			c.args = r.good
			if err := runAgreement(t, lock, c, r.expected); err != nil {
				t.Fatalf("control: the script refused canonical operands: %v", err)
			}
			c.args = r.bad
			if err := runAgreement(t, lock, c, r.expected); err == nil {
				t.Fatal("the script ACCEPTED the out-of-domain operands; this row no longer describes a gate")
			}
			if got := f0389Panic(r.mock); !strings.Contains(got, r.refusal) {
				t.Errorf("mock must refuse with %q, got %q (empty = it returned a value)", r.refusal, got)
			}
		})
	}
}

// The depth bounds are compile-time in the script, so the comparison is with
// the compiler: it refuses these depths, and a mock that loops zero times
// returns the leaf as its own root.
func TestF0389_MerkleMocksRefuseDepthsTheCompilerRefuses(t *testing.T) {
	leaf := Sha256(ByteString("leaf"))
	var kbLeaf [8]int64
	for name, fn := range map[string]func(){
		"merkleRootSha256 depth 0":       func() { MerkleRootSha256(leaf, "", 0, 0) },
		"merkleRootSha256 depth -1":      func() { MerkleRootSha256(leaf, "", 0, -1) },
		"merkleRootSha256 depth 65":      func() { MerkleRootSha256(leaf, ByteString(make([]byte, 32*65)), 0, 65) },
		"merkleRootHash256 depth 0":      func() { MerkleRootHash256(leaf, "", 0, 0) },
		"merkleRootPoseidon2KB depth 0":  func() { MerkleRootPoseidon2KB(kbLeaf, nil, 0, 0) },
		"merkleRootPoseidon2KB depth 33": func() { MerkleRootPoseidon2KB(kbLeaf, make([]int64, 8*33), 0, 33) },
	} {
		if got := f0389Panic(fn); !strings.Contains(got, "depth must be between 1 and") {
			t.Errorf("%s: want a depth refusal, got %q", name, got)
		}
	}
	// The ends of each range still work, including a set top bit at depth 64.
	MerkleRootSha256(leaf, ByteString(make([]byte, 32*64)), 1<<62, 64)
	MerkleRootPoseidon2KB(kbLeaf, make([]int64, 8*32), 1<<32-1, 32)
}

// The emitted script does not gate the LEAF length, so the mock must not
// either: both hash leaf || sibling as given. A 32-byte-leaf gate would change
// the emitted bytes in every tier and is not part of this fix.
func TestF0389_MerkleMockAgreesOnALeafThatIsNot32Bytes(t *testing.T) {
	proof := Cat(Sha256(ByteString("sib0")), Sha256(ByteString("sib1")))
	for _, n := range []int{0, 31, 33, 64} {
		leaf := ByteString(strings.Repeat("\xaa", n))
		for index := int64(0); index < 4; index++ {
			root := MerkleRootSha256(leaf, proof, index, 2)
			tamper := []byte(root)
			tamper[0] ^= 0xff
			checkAgreement(t, agreementCase{builtin: "merkleRootSha256", mock: "MerkleRootSha256",
				argTys: []string{"ByteString", "ByteString", "bigint"},
				args:   [][]byte{bs(leaf), bs(proof), numI(index)}, callExtra: []string{"2n"},
				retTy: "ByteString", want: bs(root), tamper: tamper})
		}
	}
}
