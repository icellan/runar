package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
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
		case tok == "OP_CHECKSIG":
			pk, sig := pop(), pop()
			pairs = append(pairs, [2]string{sig, pk})
			stack = append(stack, "true")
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
// (this tool skips the peephole pass, so its opcodes differ from the artifact's
// while their stack effect is the same).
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
