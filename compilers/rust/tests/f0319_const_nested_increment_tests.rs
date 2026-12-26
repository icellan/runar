//! F-0319 (CL-BUG-083, AG-BUG-078): `++` / `--` on a `const` local is refused inside
//! an expression too. The const-reassignment pass (N-342) only looked at `s++;` as a
//! whole statement, so `const s = x; let y = s++;` compiled and advanced a constant.
//!
//! What this proves, for this tier: a return value, a declaration initializer, a call
//! argument, an if condition and an operand are each refused once, at the enclosing
//! statement's line; the same program with `let` is accepted.
//! What it does not prove: the other tiers and the remaining positions
//! (conformance/negatives/f0319-const-nested-increment-parity.test.ts).

use runar_compiler_rust::frontend::parser::parse_source;

const SRC: &str = r#"import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  private h(v: bigint): bigint {
    KW s: bigint = v;
    return s++;
  }
  public u(x: bigint) {
    KW s: bigint = x;
    let y: bigint = s++;
    y = this.h(--s);
    if (-(s--) > 3n) {
      assert(this.n === s++);
    }
    assert(y + s === this.n);
  }
}
"#;

fn refused_lines(kw: &str) -> Vec<usize> {
    let res = parse_source(&SRC.replace("KW", kw), Some("P.runar.ts"));
    let mut lines: Vec<usize> = res
        .errors
        .iter()
        .map(|e| {
            assert_eq!(e.message, "Cannot assign to 's' because it is a constant.");
            e.loc.as_ref().expect("located").line
        })
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn f0319_nested_increment_of_const_is_refused() {
    assert_eq!(refused_lines("const"), [7, 11, 12, 13, 14]);
    assert!(refused_lines("let").is_empty());
}
