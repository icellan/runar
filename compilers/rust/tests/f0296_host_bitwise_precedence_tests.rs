//! F-0296, F-0909: Ruby gives `^` and `|` one level, Zig gives `&`, `^` and `|`
//! one level, and Ruby binds `~` tighter than `**`. A mix that the shared ladder
//! groups differently is refused at its second operator; the rest still parses.
//! All tiers: conformance/negatives/f0296-rb-zig-bitwise-precedence-parity.test.ts.

use runar_compiler_rust::frontend::parser::parse_source;

/// File, text before and after the expression.
const SRC: &[(&str, &str, &str)] = &[
    (
        "T.runar.rb",
        "require 'runar'\n\nclass T < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public a: Bigint, b: Bigint, c: Bigint\n  def unlock(a, b, c)\n    assert((",
        ") == @k)\n  end\nend\n",
    ),
    (
        "T.runar.zig",
        "const runar = @import(\"runar\");\n\npub const T = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: runar.Bigint,\n\n    pub fn init(k: runar.Bigint) T {\n        return .{ .k = k };\n    }\n\n    pub fn unlock(self: *const T, a: runar.Bigint, b: runar.Bigint, c: runar.Bigint) void {\n        runar.assert((",
        ") == self.k);\n    }\n};\n",
    ),
];

/// File, expression, start of the one diagnostic ("" = parses).
const ROWS: &[(&str, &str, &str)] = &[
    ("T.runar.rb", "a | b ^ c", "T.runar.rb:13:18: ambiguous operator precedence in .runar.rb: `a | b ^ c` groups differently in Ruby "),
    ("T.runar.rb", "~a ** 2", "T.runar.rb:13:15: ambiguous operator precedence in .runar.rb: `~a ** b` groups differently in Ruby "),
    ("T.runar.zig", "a | b ^ c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a | b ^ c` groups differently in Zig "),
    ("T.runar.zig", "a | b & c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a | b & c` groups differently in Zig "),
    ("T.runar.zig", "a ^ b & c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a ^ b & c` groups differently in Zig "),
    ("T.runar.rb", "a ^ b | c", ""),
    ("T.runar.rb", "a | b & c", ""),
    ("T.runar.rb", "a | (b ^ c)", ""),
    ("T.runar.rb", "-a ** 2", ""),
    ("T.runar.zig", "a & b ^ c", ""),
    ("T.runar.zig", "a ^ b | c", ""),
    ("T.runar.zig", "a | (b & c)", ""),
];

#[test]
fn f0296_host_bitwise_precedence() {
    for (file, expr, want) in ROWS {
        let (_, head, tail) = SRC.iter().find(|s| s.0 == *file).unwrap();
        let r = parse_source(&format!("{head}{expr}{tail}"), Some(file));
        let got: Vec<String> = r.errors.iter().map(|e| e.format_message()).collect();
        if want.is_empty() {
            assert!(got.is_empty(), "{expr}: {got:?}");
        } else {
            assert!(got.len() == 1 && got[0].starts_with(want), "{expr}: want {want}, got {got:?}");
        }
    }
}
