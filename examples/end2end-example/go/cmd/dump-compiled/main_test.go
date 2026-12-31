package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"

	gocompiler "github.com/icellan/runar/compilers/go/compiler"
)

// captureMain runs main() from the example's root directory (it reads
// PriceBet.runar.go relative to the cwd) and returns what it printed.
func captureMain(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	main()
	w.Close()
	os.Stdout = old
	return <-done
}

// F-0692: section 6 is advertised as "Artifact JSON (deployment bundle)" but
// printed a human summary. The section must decode as the artifact, and its
// script must equal the hex printed in section 5.
//
// Proves: the text between the section 6 header and the section 7 header is
// one JSON document that decodes into the artifact, whose script equals the
// hex of section 5 and whose ABI lists the contract's public methods.
// Does not prove: that this hand-built artifact matches the SDK's full
// artifact schema (it carries only version, compiler, contract, abi, script,
// asm), or anything about sections 7-10.
func TestDumpCompiledSection6IsArtifactJSON(t *testing.T) {
	out := captureMain(t)

	sec := func(n string) string {
		re := regexp.MustCompile(`(?m)^  ` + n + `\. .*$`)
		loc := re.FindStringIndex(out)
		if loc == nil {
			t.Fatalf("section %s header not found", n)
		}
		return out[loc[1]:]
	}
	// Section 5: reassemble the hex from the "  0000: <chunk>" lines.
	s5 := sec("5")
	s5 = s5[:strings.Index(s5, "  6. ")]
	lineRe := regexp.MustCompile(`(?m)^  [0-9a-f]{4}: ([0-9a-f]+)$`)
	var hexParts []string
	for _, m := range lineRe.FindAllStringSubmatch(s5, -1) {
		hexParts = append(hexParts, m[1])
	}
	wantHex := strings.Join(hexParts, "")
	if wantHex == "" {
		t.Fatal("no script hex found in section 5")
	}

	// Section 6: everything up to the next separator line + section 7 header.
	s6 := sec("6")
	end := strings.Index(s6, "  7. ")
	if end < 0 {
		t.Fatal("section 7 header not found")
	}
	body := s6[:end]
	// Drop the trailing separator line that precedes the section 7 header.
	if i := strings.LastIndex(body, sep); i >= 0 {
		body = body[:i]
	}
	body = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), sep))

	var a artifact
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("section 6 is not artifact JSON: %v\n---\n%s", err, body)
	}
	if rest, _ := io.ReadAll(dec.Buffered()); strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("trailing non-JSON text in section 6: %q", rest)
	}
	if a.Script != wantHex {
		t.Fatalf("artifact script != section 5 hex\n got %s\nwant %s", a.Script, wantHex)
	}
	if a.ContractName != "PriceBet" {
		t.Fatalf("contract name = %q", a.ContractName)
	}
	public := map[string]bool{}
	for _, m := range a.ABI.Methods {
		if m.IsPublic {
			public[m.Name] = true
		}
	}
	if !public["settle"] || !public["cancel"] {
		t.Fatalf("ABI public methods = %v, want settle and cancel", public)
	}
}

// F-0544: section 5 is advertised as the raw locking script bytes. The tool
// skipped constant folding, the EC optimizer and the peephole pass, so it
// printed a longer script than the one the compiler deploys.
func TestDumpCompiledPrintsTheDeployableScript(t *testing.T) {
	out := captureMain(t)
	var got strings.Builder
	for _, m := range regexp.MustCompile(`(?m)^  [0-9a-f]{4}: ([0-9a-f]+)$`).FindAllStringSubmatch(out, -1) {
		got.WriteString(m[1])
	}
	result := gocompiler.CompileFromSourceStrWithResult(mustRead(t, "../../PriceBet.runar.go"), "PriceBet.runar.go",
		gocompiler.CompileOptions{ConstructorArgs: map[string]interface{}{
			"alicePubKey":  alicePubKeyHex,
			"bobPubKey":    bobPubKeyHex,
			"oraclePubKey": float64(12345),
			"strikePrice":  float64(50000),
		}})
	if !result.Success {
		t.Fatalf("compile failed: %v", result.Diagnostics)
	}
	if got.String() != result.ScriptHex {
		t.Fatalf("dump prints %d bytes, the compiler deploys %d", got.Len()/2, len(result.ScriptHex)/2)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// replayCancel symbolically executes the emitted script's cancel path. The
// initial stack is the unlocking script for cancel(aliceSig, bobSig): the
// parameters in declaration order (first one deepest), then the method
// selector 1 on top. It returns, for every executed opcode, its 1-based index
// in the script, its display name and the stack afterwards, plus every
// (signature, public key) pair a CHECKSIG consumed.
type traceRow struct {
	idx   int
	op    string
	stack string
}

func replayCancel(t *testing.T, asm []string) (rows []traceRow, pairs [][2]string) {
	t.Helper()
	stack := []string{"aliceSig", "bobSig", "1"}
	pop := func() string {
		if len(stack) == 0 {
			t.Fatal("replay: stack underflow")
		}
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v
	}
	// matchingElse returns the index of the OP_ELSE (or OP_ENDIF) paired with
	// the OP_IF at i.
	matchingElse := func(i int) int {
		depth := 0
		for j := i; j < len(asm); j++ {
			switch asm[j] {
			case "OP_IF":
				depth++
			case "OP_ENDIF":
				depth--
				if depth == 0 {
					return j
				}
			case "OP_ELSE":
				if depth == 1 {
					return j
				}
			}
		}
		t.Fatal("replay: unmatched OP_IF")
		return -1
	}
	for pc := 0; pc < len(asm); pc++ {
		tok := asm[pc]
		name := tok
		switch {
		case tok == "OP_DUP":
			v := pop()
			stack = append(stack, v, v)
		case tok == "OP_0":
			stack = append(stack, "0")
		case tok == "OP_1":
			stack = append(stack, "1")
		case tok == "OP_NUMEQUAL":
			b, a := pop(), pop()
			stack = append(stack, map[bool]string{true: "true", false: "false"}[a == b])
		case tok == "OP_NUMEQUALVERIFY":
			b, a := pop(), pop()
			if a != b {
				t.Fatalf("replay: OP_NUMEQUALVERIFY failed on %s, %s", a, b)
			}
		case tok == "OP_SWAP":
			n := len(stack)
			stack[n-1], stack[n-2] = stack[n-2], stack[n-1]
		case tok == "OP_VERIFY":
			if v := pop(); v != "true" {
				t.Fatalf("replay: OP_VERIFY on %s", v)
			}
		case tok == "OP_CHECKSIG" || tok == "OP_CHECKSIGVERIFY":
			pk, sig := pop(), pop()
			pairs = append(pairs, [2]string{sig, pk})
			if tok == "OP_CHECKSIG" {
				stack = append(stack, "true")
			}
		case tok == "OP_ELSE" || tok == "OP_ENDIF":
			// no stack effect; reaching either is an executed step
		case tok == "OP_IF":
			if pop() == "false" {
				stack2 := append([]string(nil), stack...)
				rows = append(rows, traceRow{pc + 1, name, strings.Join(stack2, ", ")})
				pc = matchingElse(pc) - 1 // next iteration executes the OP_ELSE
				continue
			}
		case strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">"):
			switch strings.Trim(tok, "<>") {
			case alicePubKeyHex:
				name, tok = "push <alicePK>", "alicePK"
			case bobPubKeyHex:
				name, tok = "push <bobPK>", "bobPK"
			default:
				t.Fatalf("replay: unexpected push %s", tok)
			}
			stack = append(stack, tok)
		default:
			t.Fatalf("replay: opcode %s is not handled; extend the replay", tok)
		}
		rows = append(rows, traceRow{pc + 1, name, strings.Join(stack, ", ")})
	}
	return rows, pairs
}

// F-1007: the printed cancel-path trace paired each signature with the other
// party's key (it started from [bobSig, aliceSig, 1], so the first
// CHECKSIGVERIFY consumed bobSig against alicePK) and listed opcodes the
// script does not contain.
//
// Proves: the opcode-by-opcode rows printed in section 9 are exactly the
// opcodes the emitted script executes on the cancel path (same index, same
// opcode, same stack after each), starting from the unlocking script
// <aliceSig> <bobSig> 1 that cancel(aliceSig, bobSig) takes; that replay's
// two CHECKSIGs consume (aliceSig, alicePK) and (bobSig, bobPK); and the
// section 8 and 9 scriptSig lines use the same order.
// Does not prove: real signature validity (the replay is symbolic), anything
// about the settle path, or that the compiled script is what the SDK deploys
// (TestDumpCompiledPrintsTheDeployableScript covers that).
func TestDumpCompiledCancelTraceReplaysTheEmittedPath(t *testing.T) {
	out := captureMain(t)

	between := func(from, to string) string {
		i := strings.Index(out, from)
		j := strings.Index(out, to)
		if i < 0 || j < 0 || j < i {
			t.Fatalf("section markers %q .. %q not found in order", from, to)
		}
		return out[i:j]
	}
	asmRe := regexp.MustCompile(`(?m)^\s+(\d+): +(\S+)$`)
	var asm []string
	for _, m := range asmRe.FindAllStringSubmatch(between("  4. BITCOIN SCRIPT ASM", "  5. BITCOIN SCRIPT HEX"), -1) {
		asm = append(asm, m[2])
	}
	if len(asm) == 0 {
		t.Fatal("no ASM found in section 4")
	}

	want, pairs := replayCancel(t, asm)

	trace := between("  9. OPCODE-BY-OPCODE STACK TRACE", "  10. SIZE COMPARISON")
	rowRe := regexp.MustCompile(`(?m)^ *(\d+) +(OP_\w+|push <\w+>) +\[ (.*) \]$`)
	var got []traceRow
	for _, m := range rowRe.FindAllStringSubmatch(trace, -1) {
		var idx int
		fmt.Sscanf(m[1], "%d", &idx)
		got = append(got, traceRow{idx, m[2], m[3]})
	}
	if len(got) != len(want) {
		t.Fatalf("printed trace has %d rows, the emitted cancel path executes %d\nprinted: %v\nreplay:  %v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: printed %+v, replay of the emitted script gives %+v", i, got[i], want[i])
		}
	}

	if len(pairs) != 2 || pairs[0] != [2]string{"aliceSig", "alicePK"} || pairs[1] != [2]string{"bobSig", "bobPK"} {
		t.Errorf("emitted cancel path consumes %v, want [aliceSig alicePK] then [bobSig bobPK]", pairs)
	}

	if !strings.Contains(trace, "scriptSig pushes: <aliceSig> <bobSig> <1>") {
		t.Error("section 9 does not start from scriptSig <aliceSig> <bobSig> <1>")
	}
	if !strings.Contains(out, "scriptSig: <aliceSig> <bobSig> 1 ") {
		t.Error("section 8 TX 2b does not show scriptSig <aliceSig> <bobSig> 1")
	}
}

// onSecp256k1 reports whether the 33-byte compressed point (02|03 || x) decodes
// to a point on secp256k1: x < p and x^3 + 7 is a quadratic residue mod p
// (Euler's criterion), so a y exists.
func onSecp256k1(compressed string) bool {
	b, err := hex.DecodeString(compressed)
	if err != nil || len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return false
	}
	p, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(p) >= 0 {
		return false
	}
	rhs := new(big.Int).Exp(x, big.NewInt(3), p)
	rhs.Add(rhs, big.NewInt(7)).Mod(rhs, p)
	if rhs.Sign() == 0 {
		return true
	}
	exp := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
	return new(big.Int).Exp(rhs, exp, p).Cmp(big.NewInt(1)) == 0
}

// F-1008: the dump labelled "real pubkeys" and "33-byte compressed pubkey" for
// 02 || bb*32, whose x has no y on secp256k1, so no private key exists for it.
//
// Proves: the two public keys the dump bakes into the script decode as
// compressed secp256k1 points (the check itself is exercised against the old
// value and a known-good key), both appear in the printed script hex, and the
// walkthrough prints the same Bob key it bakes.
// Does not prove: that a private key for either point is known to the reader
// (they are the runar.Alice / runar.Bob test keys the native PriceBet tests use).
func TestDumpCompiledBakedPubKeysAreValidCompressedPoints(t *testing.T) {
	if onSecp256k1("02" + strings.Repeat("bb", 32)) {
		t.Fatal("test oracle broken: the old placeholder 02||bb*32 must not decode")
	}
	if !onSecp256k1("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") {
		t.Fatal("test oracle broken: the secp256k1 generator must decode")
	}
	for name, k := range map[string]string{"alicePubKey": alicePubKeyHex, "bobPubKey": bobPubKeyHex} {
		if !onSecp256k1(k) {
			t.Errorf("%s = %s does not decode as a compressed secp256k1 public key", name, k)
		}
	}

	out := captureMain(t)
	i5 := regexp.MustCompile(`(?m)^  5\. `).FindStringIndex(out)
	i6 := regexp.MustCompile(`(?m)^  6\. `).FindStringIndex(out)
	if i5 == nil || i6 == nil {
		t.Fatal("section 5 or 6 header not found")
	}
	s5 := out[i5[0]:i6[0]]
	flat := regexp.MustCompile(`(?m)^  [0-9a-f]{4}: `).ReplaceAllString(s5, "")
	flat = strings.ReplaceAll(flat, "\n", "")
	for name, k := range map[string]string{"alicePubKey": alicePubKeyHex, "bobPubKey": bobPubKeyHex} {
		if !strings.Contains(flat, k) {
			t.Errorf("%s is not baked into the printed script hex", name)
		}
	}
	if strings.Contains(out, strings.Repeat("bb", 8)) {
		t.Error("the walkthrough still prints the invalid bb... placeholder")
	}
}
