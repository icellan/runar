package compiler

import (
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

// F-0092: hand-built ANF (CompileFromProgram folds by default) with an outer
// constant `i = 99` and a loop whose iterVar is also `i`. The body reads `i`
// bare. Stack lowering resolves that read to the per-iteration slot, so the
// fold-OFF script sums 5*start + (0+1+2+3+4) — checked on the TS ScriptVM: it
// accepts start=-2 against expectedSum=0 and rejects start=-99. Before the fix
// the folder replaced `i * one` with 99 and the fold-ON script accepted -99.
//
// Proves fold-ON emits the same bytes as fold-OFF for this shape. Does not
// prove source can reach it: the ANF lowerer alpha-renames a loop variable
// that reuses an enclosing name (N-046), so only hand-built ANF collides.
const f0092IterShadowIR = `{"contractName":"IterShadow","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t3","value":{"kind":"update_prop","name":"expectedSum","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"expectedSum","type":"bigint"}]},{"body":[{"name":"one","value":{"kind":"load_const","value":1}},{"name":"i","value":{"kind":"load_const","value":99}},{"name":"t0","value":{"kind":"load_const","value":0}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t0"}},{"name":"t5","value":{"body":[{"name":"t1","value":{"kind":"load_param","name":"start"}},{"name":"t2","value":{"kind":"bin_op","left":"sum","op":"+","right":"t1"}},{"name":"t3","value":{"kind":"bin_op","op":"*","left":"i","right":"one"}},{"name":"t4","value":{"kind":"bin_op","left":"t2","op":"+","right":"t3"}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t4"}}],"count":5,"iterVar":"i","kind":"loop","start":0,"step":1}},{"name":"t6","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t7","value":{"kind":"bin_op","left":"sum","op":"===","right":"t6"}},{"name":"t8","value":{"kind":"assert","value":"t7"}}],"isPublic":true,"name":"verify","params":[{"name":"start","type":"bigint"}]}],"parentClass":"SmartContract","properties":[{"name":"expectedSum","readonly":true,"type":"bigint"}]}`

func TestF0092_FoldOnMatchesFoldOff(t *testing.T) {
	hex := map[bool]string{}
	for _, disable := range []bool{false, true} {
		p, err := ir.LoadIRFromBytes([]byte(f0092IterShadowIR))
		if err != nil {
			t.Fatal(err)
		}
		a, err := CompileFromProgram(p, CompileOptions{DisableConstantFolding: disable})
		if err != nil {
			t.Fatalf("disableConstantFolding=%v: %v", disable, err)
		}
		hex[disable] = a.Script
	}
	if hex[false] != hex[true] {
		t.Fatalf("fold-ON script differs from fold-OFF:\n  on:  %s\n  off: %s", hex[false], hex[true])
	}
}
