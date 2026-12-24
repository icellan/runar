package frontend

import (
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// F-0183 (CL-BUG-142): .runar.rs and .runar.move block comments nest, as in
// rustc and the Move compiler.
//
// Pre-fix, both lexers ended a block comment at the first `*/`. A method
// commented out around an inner comment (`/* x /* y */ <method> */`) was
// lexed as live code and became a public spending entry point; with an
// `assert!(true)` body it compiled to an always-true dispatch arm in every
// tier. An unclosed `/*` was accepted silently.
//
// What this proves: the commented-out `debug` method is not in the parsed
// method list on either surface (only `unlock` is), with no errors; boundary
// shapes (`/*/`, `/**/`, a `/*` inside a line comment) lex as rustc does; an
// unclosed comment is refused with "unterminated block comment" at the line
// and 0-based column of the outermost `/*`.
// What it does not prove: the emitted bytes and the other six tiers
// (conformance/negatives/f0183-nested-block-comment-parity.test.ts pins
// those against the control contract, fold ON and OFF).
// ---------------------------------------------------------------------------

const f0183RsHead = `use runar::prelude::*;
#[runar::contract]
pub struct RsNest2 {
    #[readonly]
    pub pk: PubKey,
}
impl RsNest2 {
    pub fn unlock(&self, sig: &Sig) {
        assert!(check_sig(sig, self.pk));
    }
}
`

const f0183RsDebug = `impl RsNest2 {
    pub fn debug(&self) {
        assert!(true);
    }
}
`

func f0183Move(inner string) string {
	return `module MvNest {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct MvNest {
        pk: PubKey,
    }

    public fun unlock(contract: &MvNest, sig: Sig) {
        assert!(check_sig(sig, contract.pk), 0);
    }
` + inner + "}\n"
}

const f0183MvDebug = `    public fun debug(contract: &MvNest) {
        assert!(true, 0);
    }
`

func f0183Methods(t *testing.T, r *ParseResult) []string {
	t.Helper()
	if len(r.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", r.Errors)
	}
	if r.Contract == nil {
		t.Fatal("no contract")
	}
	var names []string
	for _, m := range r.Contract.Methods {
		names = append(names, m.Name)
	}
	return names
}

func TestF0183_NestedCommentHidesMethod(t *testing.T) {
	cases := map[string][2]string{
		"rs probe":       {f0183RsHead + "/* disabled /* nested */\n" + f0183RsDebug + "// */\n", "RsNest2.runar.rs"},
		"rs three deep":  {f0183RsHead + "/* a /* b /* c */ d */\n" + f0183RsDebug + "*/\n", "RsNest2.runar.rs"},
		"rs doc comment": {f0183RsHead + "/** doc /* inner */\n" + f0183RsDebug + "*/\n", "RsNest2.runar.rs"},
		"rs /*/ opens":   {f0183RsHead + "/* /*/ */\n" + f0183RsDebug + "*/\n", "RsNest2.runar.rs"},
		"rs /**/ closed": {"/**/" + f0183RsHead + "/***/\n", "RsNest2.runar.rs"},
		"rs // in block": {f0183RsHead + "/* // */\n", "RsNest2.runar.rs"},
		"move probe":     {f0183Move("    /* disabled /* nested */\n" + f0183MvDebug + "    // */\n"), "MvNest.runar.move"},
		"move /*/ opens": {f0183Move("    /* /*/ */\n" + f0183MvDebug + "    */\n"), "MvNest.runar.move"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := strings.Join(f0183Methods(t, ParseSource([]byte(c[0]), c[1])), ",")
			if got != "unlock" {
				t.Fatalf("methods = %q, want only unlock", got)
			}
		})
	}
}

func TestF0183_LineCommentOpenerIsNotAComment(t *testing.T) {
	// A `/*` inside a line comment opens nothing: the method after it is live.
	src := f0183RsHead + "// /* not an opener\n" + f0183RsDebug
	got := strings.Join(f0183Methods(t, ParseSource([]byte(src), "RsNest2.runar.rs")), ",")
	if got != "unlock,debug" {
		t.Fatalf("methods = %q, want unlock,debug", got)
	}
}

func TestF0183_UnterminatedBlockCommentIsRefused(t *testing.T) {
	cases := []struct {
		name, src, file string
		line, col       int
	}{
		{"rs plain", f0183RsHead + "/* tail", "RsNest2.runar.rs", 12, 0},
		{"rs one level open", f0183RsHead + "/* a /* b */\n", "RsNest2.runar.rs", 12, 0},
		{"rs lone opener", f0183RsHead + "/*", "RsNest2.runar.rs", 12, 0},
		{"rs in a body", strings.Replace(f0183RsHead, "assert!(check_sig", "/* assert!(check_sig", 1), "RsNest2.runar.rs", 9, 8},
		{"move plain", f0183Move("") + "/* tail", "MvNest.runar.move", 13, 0},
		{"move one level open", f0183Move("") + "/* a /* b */\n", "MvNest.runar.move", 13, 0},
		{"move in a body", strings.Replace(f0183Move(""), "assert!(check_sig", "/* assert!(check_sig", 1), "MvNest.runar.move", 10, 8},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ParseSource([]byte(c.src), c.file)
			for _, d := range r.Errors {
				if d.Message == UnterminatedBlockCommentMsg {
					if d.Loc == nil || d.Loc.Line != c.line || d.Loc.Column != c.col {
						t.Fatalf("wrong location %+v, want %d:%d", d.Loc, c.line, c.col)
					}
					return
				}
			}
			t.Fatalf("want %q, got %v", UnterminatedBlockCommentMsg, r.Errors)
		})
	}
}
