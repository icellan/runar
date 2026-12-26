package frontend

import "testing"

// F-1388: the bare-property rule (N-023) looked only at an identifier target,
// so a write through an index (`count[0] = ...`, `count[0]++`) rooted in an
// unshadowed property parsed without the diagnostic. Proves: the write target
// is followed through its index chain, with the N-023 shadowing rules, and
// bare indexed reads stay accepted. Does not prove: anything past the parser
// (validation or stack lowering refused these writes before this rule did).
func TestParseJava_F1388_BareIndexedWrite(t *testing.T) {
	for _, body := range []string{
		"count[0] = Bigint.ONE;",
		"count[0][1] = Bigint.ONE;",
		"count[0] += Bigint.ONE;",
		"count[0]++;",
		"--count[0];",
		"if (this.count.gt(Bigint.ZERO)) { count[0] = Bigint.ONE; }",
		"assertThat((count[0]++).gt(Bigint.ZERO));",
	} {
		errs := bareJavaErrors(bareJavaCounter(body, "", "count", bareJavaDefaultCtor))
		if len(errs) != 1 || !bareJavaContains(errs, bareJavaMsg) {
			t.Errorf("%s: expected only %q, got %v", body, bareJavaMsg, errs)
		}
	}
	for _, c := range [][2]string{
		{"this.count[0] = Bigint.ONE;", ""},
		{"this.count[0]++;", ""},
		{"Bigint count = this.count;\n        count[0] = Bigint.ONE;", ""},
		{"count[0] = Bigint.ONE;", "Bigint count"},
		{"for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { count[0] = Bigint.ONE; }", ""},
		{"this.count = count[0];", ""},
		{"this.count[count] = Bigint.ONE;", ""},
	} {
		if errs := bareJavaErrors(bareJavaCounter(c[0], c[1], "count", bareJavaDefaultCtor)); len(errs) != 0 {
			t.Errorf("%s: expected no errors, got %v", c[0], errs)
		}
	}
}
