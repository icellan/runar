package frontend

import (
	"strings"
	"testing"
)

// F-0789 (CL-BUG-278): the Java `assert` keyword statement is not Rúnar's
// assertion. docs/formats/java.md says the Rúnar Java subset has no
// assertion statement and every assertion is `assertThat(...)`; javac parses
// `assert` as an AssertTree (which the Java tier refuses), and a JVM runs it
// only under `-ea`, so a native-Java test of the contract skips it.
//
// Before the fix the Go tier read `assert (x == target);` as a call to the
// Rúnar builtin `assert` and compiled it (`76009c7c009c77`, the same bytes as
// TS, Rust, Python, Ruby and Zig), while `assert flag;` was taken as a local
// variable `flag` of type `assert` and `assert x == target;` failed with an
// unrelated "expected ';'" diagnostic.
//
// What this proves: the Go tier refuses the statement at its own line (17)
// with the shared sentence naming assertThat, for the parenthesized, bare
// and message-carrying forms; `assertThat(...)` still parses.
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0789-java-assert-statement-parity.test.ts), or anything on chain.

const f0789Head = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;

class JAssert extends SmartContract {
    @Readonly Bigint target;

    JAssert(Bigint target) {
        super(target);
        this.target = target;
    }

    @Public
    void unlock(Bigint x) {
`

func f0789Src(stmt string) string {
	return f0789Head + "        boolean flag = x == target; " + stmt + "\n    }\n}\n"
}

func TestF0789_JavaAssertStatementRefused(t *testing.T) {
	for _, stmt := range []string{
		"assert (x == target);",
		"assert(flag);",
		"assert flag;",
		"assert x == target;",
		`assert x == target : "m";`,
	} {
		res := ParseSource([]byte(f0789Src(stmt)), "JAssert.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, JavaAssertStatementMsg) && strings.Contains(e.Message, ":17:") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q at line 17, got errors %v", stmt, JavaAssertStatementMsg, res.Errors)
		}
	}
}

func TestF0789_JavaAssertThatStillParses(t *testing.T) {
	res := ParseSource([]byte(f0789Src("assertThat(flag);")), "JAssert.runar.java")
	if len(res.Errors) != 0 {
		t.Fatalf("assertThat must parse, got %v", res.Errors)
	}
}
