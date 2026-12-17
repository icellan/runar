package runar

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

// X-0044 round 2, review findings B1 and B2, against the conformance probe
// conformance/anf-interpreter/programs/rabin-verdict-probe.anf.json
// (okValid = verifyRabinSig(msg, ...), okInvalid = verifyRabinSig(otherMsg, ...)).
//
// B2: msg and padding passed as []byte or as runar.ByteString (forms the Go
// SDK accepts as method arguments) used to read as EMPTY, so a valid
// signature answered false with no error.
// B1: where the compiled script ABORTS (padding >= 65536, sig >= n, n = 0;
// measured on the real Spend engine by
// conformance/anf-interpreter/rabin-verdict-abort.test.ts) the interpreter
// answered false; it must abort instead, in every mode.
//
// Proves: the verdict for the conformance vector is the same for every
// operand form; the abort inputs return a *ScriptOpcodeError carrying the
// shared diagnostic; an unsupported operand type is refused.
// Does not prove: anything about the compiled script (the conformance suite
// checks that).

var (
	x0044N, _   = new(big.Int).SetString("1852673427797059126777135760139020137744618460251467317973768694675137031965589", 10)
	x0044Sig, _ = new(big.Int).SetString("1011159305375618200267677620818782366501514136804506503535747769708739280075305", 10)
)

const (
	x0044Msg      = "582d3030343420726162696e20766572646963742070726f6265"
	x0044OtherMsg = "582d3030343420726162696e2070726f6265"
	x0044PadAbort = "verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)"
	x0044SigAbort = "verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)"
)

func x0044Probe(t *testing.T) *ANFProgram {
	t.Helper()
	raw, err := os.ReadFile("../../conformance/anf-interpreter/programs/rabin-verdict-probe.anf.json")
	if err != nil {
		t.Fatal(err)
	}
	var anf ANFProgram
	if err := json.Unmarshal(raw, &anf); err != nil {
		t.Fatal(err)
	}
	return &anf
}

func x0044Run(t *testing.T, pk interface{}, args map[string]interface{}) (map[string]interface{}, error) {
	t.Helper()
	state := map[string]interface{}{"okValid": false, "okInvalid": true}
	s, _, _, _, err := ComputeNewStateAndDataOutputs(x0044Probe(t), "probe", state, args, []interface{}{pk, false, true})
	return s, err
}

func x0044Bytes(h string) []byte {
	b, _ := hex.DecodeString(h)
	return b
}

func TestX0044_B2_ByteOperandFormsGiveTheSameVerdict(t *testing.T) {
	forms := map[string]map[string]interface{}{
		"hex string": {"msg": x0044Msg, "sig": x0044Sig, "padding": "0400", "otherMsg": x0044OtherMsg},
		"[]byte":     {"msg": x0044Bytes(x0044Msg), "sig": x0044Sig, "padding": []byte{4, 0}, "otherMsg": x0044Bytes(x0044OtherMsg)},
		"[]byte{4}":  {"msg": x0044Msg, "sig": x0044Sig, "padding": []byte{4}, "otherMsg": x0044OtherMsg},
		"ByteString": {"msg": ByteString(x0044Msg), "sig": x0044Sig, "padding": ByteString("04"), "otherMsg": ByteString(x0044OtherMsg)},
		"uint64 pad": {"msg": x0044Msg, "sig": x0044Sig, "padding": uint64(4), "otherMsg": x0044OtherMsg},
	}
	for name, args := range forms {
		s, err := x0044Run(t, x0044N, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s["okValid"] != true || s["okInvalid"] != false {
			t.Fatalf("%s: okValid=%v okInvalid=%v, want true/false", name, s["okValid"], s["okInvalid"])
		}
	}
}

func TestX0044_B2_UnsupportedOperandIsRefused(t *testing.T) {
	_, err := x0044Run(t, x0044N, map[string]interface{}{"msg": struct{}{}, "sig": x0044Sig, "padding": "04", "otherMsg": x0044OtherMsg})
	if err == nil || !strings.Contains(err.Error(), "unsupported operand") {
		t.Fatalf("want an unsupported-operand refusal, got %v", err)
	}
}

func TestX0044_B1_ScriptAbortsAreReportedAsAborts(t *testing.T) {
	cases := []struct {
		name string
		pk   interface{}
		args map[string]interface{}
		want string
	}{
		{"sig = n", x0044N, map[string]interface{}{"msg": x0044Msg, "sig": x0044N, "padding": "04", "otherMsg": x0044OtherMsg}, x0044SigAbort},
		{"sig = sig + n", x0044N, map[string]interface{}{"msg": x0044Msg, "sig": new(big.Int).Add(x0044Sig, x0044N), "padding": "04", "otherMsg": x0044OtherMsg}, x0044SigAbort},
		{"padding 65536", x0044N, map[string]interface{}{"msg": x0044Msg, "sig": x0044Sig, "padding": "000001", "otherMsg": x0044OtherMsg}, x0044PadAbort},
		{"n = 0, sig = 0, empty padding", big.NewInt(0), map[string]interface{}{"msg": x0044Msg, "sig": big.NewInt(0), "padding": "", "otherMsg": x0044OtherMsg}, x0044SigAbort},
	}
	for _, c := range cases {
		_, err := x0044Run(t, c.pk, c.args)
		if err == nil {
			t.Fatalf("%s: the script aborts, the interpreter returned a state", c.name)
		}
		if _, ok := err.(*ScriptOpcodeError); !ok || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: want *ScriptOpcodeError containing %q, got %T %v", c.name, c.want, err, err)
		}
	}
	// Control: padding 65535 is in range, so the verdict is an answer.
	s, err := x0044Run(t, x0044N, map[string]interface{}{"msg": x0044Msg, "sig": x0044Sig, "padding": "ffff", "otherMsg": x0044OtherMsg})
	if err != nil || s["okValid"] != false {
		t.Fatalf("padding 65535: want okValid=false and no error, got %v %v", s, err)
	}
}
