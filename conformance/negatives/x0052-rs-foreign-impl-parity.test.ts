import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * X-0052 — on `.runar.rs`, only the contract struct's own impl blocks hold
 * contract methods.
 *
 * Every tier merged every `impl` block in the file into the contract. A
 * `pub fn backdoor(&self) { assert!(true); }` in a test module, or in an impl
 * for a helper type, became a public OP_TRUE spending path: the P2PK contract
 * below went from `00ac` to `76009c637500ac67519d5168` in all seven tiers.
 *
 * The rule, in every tier's parser:
 *   - an item under `#[cfg(test)]` is IGNORED (a module, an impl block, a
 *     struct, or one function in the contract's own impl block): rustc leaves
 *     it out of the contract type, so the script is the one without it;
 *   - an impl block for another type, and an impl block inside another item (a
 *     module, a function, a macro body), is REFUSED. rustc may or may not add
 *     such a block to the contract type, and dropping it silently could remove
 *     a spending path the author wants;
 *   - a second contract struct, and a contract struct inside another item, is
 *     REFUSED: the fields and the name of one were mixed with the impl of the
 *     other;
 *   - anything but functions in an impl block is REFUSED;
 *   - any other `#[cfg(...)]`, and every `#[cfg_attr(...)]`, on a top-level item
 *     or on an impl member is REFUSED: the compiler does not evaluate
 *     conditions, and `#[cfg_attr(all(), cfg(test))]` is a `#[cfg(test)]`. On a
 *     field of the contract struct `#[cfg(test)]` is REFUSED too;
 *   - a raw string literal (`r"..."`, `r#"..."#`, `br`, `cr`) is REFUSED.
 *
 * What this proves, per tier: the rows below, with the shared sentences for the
 * refusals, and the no-backdoor hex for the ignored items.
 * What it does NOT prove: that the other formats have no such shape.
 *
 * The Zig rows fail locally until runar-zig is rebuilt with Zig 0.16.0.
 */

const TIERS = buildSourceTiers();
const BACKDOOR = 'pub fn backdoor(&self) { assert!(true); }';
const CONTRACT = `use runar::prelude::*;

#[runar::contract]
pub struct U {
    #[readonly]
    pub owner: PubKey,
}
`;
const IMPL = `
impl U {
    pub fn unlock(&self, sig: &Sig) {
        assert!(check_sig(sig, &self.owner));
    }
}
`;
const P2PK = CONTRACT + IMPL;
const HEX = '00ac';

const IGNORED: Array<{ name: string; text: string }> = [
  { name: 'control: no extra item', text: P2PK },
  { name: 'impl U in a #[cfg(test)] module', text: `${P2PK}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    impl U { ${BACKDOOR} }\n    #[test]\n    fn t() { let a = [1, 2]; assert_eq!(a[0], 1); }\n}\n` },
  { name: 'the test module comes before the contract', text: `use runar::prelude::*;\n#[cfg(test)]\nmod tests { use super::*; impl U { ${BACKDOOR} } }\n${P2PK.replace('use runar::prelude::*;\n', '')}` },
  { name: '#[cfg(test)] impl U', text: `${P2PK}\n#[cfg(test)]\nimpl U { ${BACKDOOR} }\n` },
  { name: '#[allow(dead_code)] around #[cfg(test)]', text: `${P2PK}\n#[allow(dead_code)]\n#[cfg(test)]\n#[allow(unused)]\nimpl U { ${BACKDOOR} }\n` },
  { name: '#[cfg(test)] fn inside the contract impl', text: `${CONTRACT}\nimpl U {\n    #[cfg(test)]\n    ${BACKDOOR}\n    pub fn unlock(&self, sig: &Sig) { assert!(check_sig(sig, &self.owner)); }\n}\n` },
  { name: '#[cfg(test = "x")] impl U', text: `${P2PK}\n#[cfg(test = "x")]\nimpl U { ${BACKDOOR} }\n` },
  { name: 'a second contract struct in a #[cfg(test)] module', text: `${P2PK}\n#[cfg(test)]\nmod tests { #[runar::contract] pub struct V { #[readonly] pub q: i64 } impl V { ${BACKDOOR} } }\n` },
  { name: '#[cfg(test)] use with braces, then the contract impl', text: `${CONTRACT}\n#[cfg(test)]\nuse runar::{mock_sig, mock_pub_key};\n${IMPL}` },
  { name: '#[cfg(test)] const, then the contract impl', text: `${CONTRACT}\n#[cfg(test)]\nconst K: [u8; 2] = [1, 2];\n${IMPL}` },
  // `const` / `static` / `use` / `type` items end at `;`, not at a `}`.
  { name: '#[cfg(test)] const with a block operand inside the contract impl', text: `${CONTRACT}\nimpl U {\n    #[cfg(test)]\n    pub(crate) const K: i64 = {1} + { ${BACKDOOR} 2 };\n    pub fn unlock(&self, sig: &Sig) { assert!(check_sig(sig, &self.owner)); }\n}\n` },
  { name: '#[cfg(test)] static with a block operand at the top level', text: `${P2PK}\n#[cfg(test)]\nstatic K: i64 = {1} + { impl U { ${BACKDOOR} } 2 };\n` },
  { name: '#[cfg(test)] const fn, then the contract impl', text: `${CONTRACT}\n#[cfg(test)]\nconst fn k() -> i64 { 1 }\n${IMPL}` },
  { name: 'a closing brace in a string of the test module', text: `${P2PK}\n#[cfg(test)]\nmod tests { #[test] fn t() { let a = "}}"; } impl U { ${BACKDOOR} } }\n` },
  { name: 'strings that end in an escaped backslash or an escaped quote', text: `${P2PK}\nconst A: &str = "\\\\"; const B: &str = " impl U { ${BACKDOOR} } // ";\nconst C: &str = "\\""; const D: &str = " impl U { ${BACKDOOR} } // ";\nconst E: &str = "\\u{22}"; const F: &str = " impl U { ${BACKDOOR} } // ";\n` },
  { name: 'a raw string in a comment; r, br and cr as ordinary names', text: `${P2PK}\n// r"\\"\n/* r#"x"# */\npub struct Other { pub r: i64, pub br: i64, pub cr: i64 }\n` },
  { name: 'a helper struct without an impl block', text: `${P2PK}\npub struct Other { pub x: i64 }\n` },
  { name: 'two impl blocks of the contract struct', text: `${CONTRACT}\nimpl U { fn ok(&self, sig: &Sig) -> bool { check_sig(sig, &self.owner) } }\nimpl U { pub fn unlock(&self, sig: &Sig) { assert!(self.ok(sig)); } }\n` },
];

const FOREIGN = "impl block for 'Other' is not allowed in a contract file: only the contract struct 'U' may have impl blocks";
const NESTED = 'impl block inside another item (module, function or macro)';
const CFG = 'conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is';

const SECOND = 'more than one contract struct in the file';
const INNER = 'contract struct inside another item (module, function or macro)';

const REFUSED: Array<{ name: string; text: string; needle: string }> = [
  { name: 'impl for a helper struct', text: `${P2PK}\npub struct Other { pub x: i64 }\nimpl Other { ${BACKDOOR} }\n`, needle: FOREIGN },
  { name: 'impl for a helper struct before the contract', text: `use runar::prelude::*;\nimpl Other { ${BACKDOOR} }\n${P2PK.replace('use runar::prelude::*;\n', '')}`, needle: FOREIGN },
  { name: 'a second contract struct', text: `${P2PK}\n#[runar::contract]\npub struct V { #[readonly] pub q: i64 }\nimpl V { ${BACKDOOR} }\n`, needle: "impl block for 'U' is not allowed in a contract file: only the contract struct 'V' may have impl blocks" },
  { name: 'a second contract struct, no impl block for the first', text: `${CONTRACT}\n#[runar::contract]\npub struct V { #[readonly] pub q: PubKey }\nimpl V { pub fn go(&self, sig: &Sig) { assert!(check_sig(sig, &self.q)); } }\n`, needle: SECOND },
  { name: 'a second contract struct of another kind', text: `${CONTRACT}\n#[runar::stateful_contract]\npub struct U { pub n: i64 }\nimpl U { pub fn go(&self) { assert!(true); } }\n`, needle: SECOND },
  { name: 'the contract struct in a module', text: `use runar::prelude::*;\nmod m {\n    #[runar::contract]\n    pub struct U { #[readonly] pub owner: PubKey }\n}\n${IMPL}`, needle: INNER },
  { name: 'the contract struct in the parentheses of a macro call', text: `use runar::prelude::*;\nm!( #[runar::contract] pub struct U { #[readonly] pub owner: PubKey } );\n${IMPL}`, needle: INNER },
  // The native tiers already refused this one with their own sentence.
  { name: 'a const that holds a pub fn inside the contract impl', text: `${CONTRACT}\nimpl U {\n    const K: i64 = { ${BACKDOOR} 1 };\n    pub fn unlock(&self, sig: &Sig) { assert!(check_sig(sig, &self.owner)); }\n}\n`, needle: '' },
  { name: 'impl for a same-named struct in a module', text: `${P2PK}\nmod h { pub struct U {} impl U { ${BACKDOOR} } }\n`, needle: NESTED },
  { name: 'impl in a macro body', text: `${P2PK}\nmacro_rules! m { () => { impl U { ${BACKDOOR} } } }\n`, needle: NESTED },
  { name: 'impl in the parentheses of a macro call', text: `${P2PK}\nm!( impl U { ${BACKDOOR} } );\n`, needle: NESTED },
  { name: '#[cfg(all(test, unix))] impl U', text: `${P2PK}\n#[cfg(all(test, unix))]\nimpl U { ${BACKDOOR} }\n`, needle: CFG },
  { name: '#[cfg(not(test))] impl U', text: `${P2PK}\n#[cfg(not(test))]\nimpl U { ${BACKDOOR} }\n`, needle: CFG },
  { name: '#[cfg(debug_assertions)] fn inside the contract impl', text: `${CONTRACT}\nimpl U {\n    #[cfg(debug_assertions)]\n    ${BACKDOOR}\n    pub fn unlock(&self, sig: &Sig) { assert!(check_sig(sig, &self.owner)); }\n}\n`, needle: CFG },
  { name: '#[cfg_attr(all(), cfg(test))] impl U', text: `${P2PK}\n#[cfg_attr(all(), cfg(test))]\nimpl U { ${BACKDOOR} }\n`, needle: CFG },
  { name: '#[cfg_attr(all(), cfg(test))] fn inside the contract impl', text: `${CONTRACT}\nimpl U {\n    #[cfg_attr(all(), cfg(test))]\n    ${BACKDOOR}\n    pub fn unlock(&self, sig: &Sig) { assert!(check_sig(sig, &self.owner)); }\n}\n`, needle: CFG },
  // The native tiers refuse the raw identifier itself, so no shared sentence.
  { name: '#[r#cfg(test)] impl U', text: `${P2PK}\n#[r#cfg(test)]\nimpl U { ${BACKDOOR} }\n`, needle: '' },
  // A raw string has no escapes, so `r"\"` ends at its second quote. Read as an
  // ordinary string it ran on, and the text of the next string became code.
  // `r#"` was already refused by the five native tiers, for the `#`.
  { name: 'raw string ending in a backslash in a test module', text: `${P2PK}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    const A: &str = r"\\"; const B: &str = r" } impl U { ${BACKDOOR} } mod z { // ";\n}\n`, needle: '' },
  ...['r', 'br', 'cr'].map((p) => ({ name: `${p}"..." ending in a backslash at the top level`, text: `${P2PK}\nconst A: &str = ${p}"\\"; const B: &str = r" impl U { ${BACKDOOR} } // ";\n`, needle: '' })),
  { name: 'raw string in a statement of the contract', text: P2PK.replace('assert!(check', 'let x = r"00"; assert!(check'), needle: '' },
  ...['r', 'br', 'cr'].map((p) => ({ name: `${p}#"..."# with a quote inside, in a test module`, text: `${P2PK}\n#[cfg(test)]\nmod tests { fn t() { let s = ${p}#"x"; } } impl U { ${BACKDOOR} } #[cfg(test)] mod z { fn q() { let t = "y"#; } }\n`, needle: '' })),
  { name: '#[cfg(test)] on a contract struct field', text: `${CONTRACT.replace('PubKey,\n', 'PubKey,\n    #[cfg(test)]\n    pub counter: i64,\n')}${IMPL}`, needle: CFG },
  { name: '#[cfg(not(test))] on a contract struct field', text: `${CONTRACT.replace('PubKey,\n', 'PubKey,\n    #[readonly]\n    #[cfg(not(test))]\n    pub limit: i64,\n')}${IMPL}`, needle: CFG },
  { name: '#[cfg_attr(test, readonly)] on a contract struct field', text: `${CONTRACT.replace('#[readonly]', '#[cfg_attr(test, readonly)]')}${IMPL}`, needle: CFG },
  { name: 'a #[cfg(test)] module that is never closed', text: `${CONTRACT}\n#[cfg(test)]\nmod tests {\n${IMPL}`, needle: 'unterminated #[cfg(test)] item' },
];

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'x0052-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(text: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), 'U.runar.rs');
  writeFileSync(path, text);
  return path;
}
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

describe('X-0052: only the contract struct\'s own impl blocks hold contract methods (.runar.rs)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const row of IGNORED) {
    it(`compiles to ${HEX}: ${row.name}`, () => {
      const path = write(row.text);
      const got = each((t) => {
        const j = judge(t, path);
        return j.verdict === 'accepted' ? compileHex(t, path) : `REFUSED: ${j.diag.slice(-300)}`;
      });
      expect(got).toEqual(each(() => HEX));
    }, 900_000);
  }

  for (const row of REFUSED) {
    it(`refused: ${row.name}`, () => {
      const path = write(row.text);
      const got = each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return j.diag.includes(row.needle) ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 400)}`;
      });
      expect(got).toEqual(each(() => 'refused'));
    }, 900_000);
  }
});
