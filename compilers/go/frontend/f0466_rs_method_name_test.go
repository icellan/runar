package frontend

import (
	"strings"
	"testing"
)

// F-0466: the name after `fn` on .runar.rs is an identifier. This tier read
// `fn ((&self` as a method named `unknown`.
// What this proves, for this tier: a keyword, `self` included, and a missing name
// are refused, and an ordinary name is accepted. The other tiers:
// conformance/negatives/rs-method-name-keyword-parity.test.ts.
func TestF0466_RustMethodNameIsAnIdentifier(t *testing.T) {
	const src = `use runar::prelude::*;

#[runar::contract]
pub struct P {
    #[readonly]
    pub t: Bigint,
}

impl P {
    pub fn NAME(&self, x: Bigint) { assert!(x == self.t); }
}
`
	errors := func(name string) []Diagnostic {
		return ParseSource([]byte(strings.Replace(src, "NAME", name, 1)), "P.runar.rs").Errors
	}
	for _, name := range []string{"self", "let", "5", "(", ""} {
		if len(errors(name)) == 0 {
			t.Errorf("fn %s was accepted", name)
		}
	}
	if errs := errors("go"); len(errs) != 0 {
		t.Errorf("fn go was refused: %v", errs)
	}
}
