package frontend

import (
	"strings"
	"testing"
)

// F-0788 (CL-BUG-274): parseReplace accepted any {"const": X}, while the
// pattern side refuses everything but INFINITY and G. applyReplace has an arm
// for exactly those two and falls through (mutating nothing) for any other
// name, yet applyECRules still reported a rewrite, so optimizeMethodEC's
// uncapped `for {}` sweep re-matched the same binding forever. Only the
// embedded rules file and SetECRulesForTesting feed the parser, so this is a
// test-input hazard, but a hang is the wrong way to learn a rule file is bad.
//
// Proves: a rule whose replace constant is not INFINITY or G is refused when
// the rules are loaded, with an error naming the constant, and the two valid
// names still load. Does not prove the sweep loop is bounded for other
// non-mutating replaces (none is reachable through the parser now).

func TestParseECRules_RefusesUnknownReplaceConst(t *testing.T) {
	const bad = `[{"name":"bad-const","match":{"func":"ecNegate","args":["$p"]},` +
		`"replace":{"const":"NOT_A_CONSTANT"},"supported":["go"]}]`
	_, err := parseECRulesJSON([]byte(bad))
	if err == nil {
		t.Fatal("expected the rule parser to refuse an unknown replace constant")
	}
	if !strings.Contains(err.Error(), "NOT_A_CONSTANT") {
		t.Fatalf("error should name the constant, got: %v", err)
	}
}

func TestParseECRules_AcceptsInfinityAndGReplaceConst(t *testing.T) {
	for _, c := range []string{"INFINITY", "G"} {
		js := `[{"name":"ok","match":{"func":"ecNegate","args":["$p"]},` +
			`"replace":{"const":"` + c + `"},"supported":["go"]}]`
		if _, err := parseECRulesJSON([]byte(js)); err != nil {
			t.Fatalf("replace const %s should load: %v", c, err)
		}
	}
}
