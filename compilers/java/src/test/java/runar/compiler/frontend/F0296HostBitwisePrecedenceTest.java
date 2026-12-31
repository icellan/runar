package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

// F-0296, F-0909: Ruby gives `^` and `|` one level, Zig gives `&`, `^` and `|`
// one level, and Ruby binds `~` tighter than `**`. A mix that the shared ladder
// groups differently is refused at its second operator; the rest still parses.
// All tiers: conformance/negatives/f0296-rb-zig-bitwise-precedence-parity.test.ts.
class F0296HostBitwisePrecedenceTest {
    private static final Map<String, String[]> SRC = Map.of(
        "T.runar.rb", new String[] {
            "require 'runar'\n\nclass T < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public a: Bigint, b: Bigint, c: Bigint\n  def unlock(a, b, c)\n    assert((",
            ") == @k)\n  end\nend\n"},
        "T.runar.zig", new String[] {
            "const runar = @import(\"runar\");\n\npub const T = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: runar.Bigint,\n\n    pub fn init(k: runar.Bigint) T {\n        return .{ .k = k };\n    }\n\n    pub fn unlock(self: *const T, a: runar.Bigint, b: runar.Bigint, c: runar.Bigint) void {\n        runar.assert((",
            ") == self.k);\n    }\n};\n"});

    /** File, expression, start of the one diagnostic ("" = parses). */
    private static final String[][] ROWS = {
        {"T.runar.rb", "a | b ^ c", "T.runar.rb:13:18: ambiguous operator precedence in .runar.rb: `a | b ^ c` groups differently in Ruby "},
        {"T.runar.rb", "~a ** 2", "T.runar.rb:13:15: ambiguous operator precedence in .runar.rb: `~a ** b` groups differently in Ruby "},
        {"T.runar.zig", "a | b ^ c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a | b ^ c` groups differently in Zig "},
        {"T.runar.zig", "a | b & c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a | b & c` groups differently in Zig "},
        {"T.runar.zig", "a ^ b & c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a ^ b & c` groups differently in Zig "},
        {"T.runar.rb", "a ^ b | c", ""},
        {"T.runar.rb", "a | b & c", ""},
        {"T.runar.rb", "a | (b ^ c)", ""},
        {"T.runar.rb", "-a ** 2", ""},
        {"T.runar.zig", "a & b ^ c", ""},
        {"T.runar.zig", "a ^ b | c", ""},
        {"T.runar.zig", "a | (b & c)", ""},
    };

    @Test
    void hostBitwisePrecedence() {
        for (String[] r : ROWS) {
            String src = SRC.get(r[0])[0] + r[1] + SRC.get(r[0])[1];
            if (r[2].isEmpty()) {
                assertDoesNotThrow(() -> ParserDispatch.parse(src, r[0]), r[1]);
                continue;
            }
            Exception e = assertThrows(Exception.class, () -> ParserDispatch.parse(src, r[0]), r[1]);
            assertTrue(e.getMessage().startsWith(r[2]), r[1] + ": " + e.getMessage());
            assertTrue(e.getMessage().indexOf(r[0] + ":", 1) < 0, r[1] + ": more than one error: " + e.getMessage());
        }
    }
}
