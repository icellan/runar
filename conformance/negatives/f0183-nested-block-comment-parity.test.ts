import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0183 (CL-BUG-142) — `.runar.rs` and `.runar.move` block comments nest,
// as they do in rustc and in the Move compiler, in all seven tiers.
//
// The defect. In Rust and in Move, `/* a /* b */ c */` is ONE comment: every
// `/*` opens a level and every `*/` closes one. Every tier's `.runar.rs` and
// `.runar.move` lexer ended a block comment at the FIRST `*/`, so the text
// after an inner `*/` was lexed as live code. A method "commented out" with
// a nested comment inside became a public entry point that rustc, the Move
// compiler and the native tests never see:
//
//   /* disabled /* nested */
//   impl RsNest2 { pub fn open(&self) { assert!(true); } }
//   // */
//
// compiled at HEAD e2be4724c, in all seven tiers, fold ON and OFF, to
// `76009c637500ac67519d5168` — selector 0 the signature check, selector 1
// `OP_1 OP_NUMEQUALVERIFY OP_1`, an always-true arm (anyone can spend). The
// same contract without the comment compiles to `00ac`. The `.runar.move`
// twin (a `public fun debug` in the same comment) compiled to the same
// bytes. An unclosed `/*` (plain or nested) was accepted silently by every
// tier on both surfaces; rustc and the Move compiler refuse it.
//
// The rule, the same in every tier: after `/*` the depth is 1; a `/*`
// consumes both characters and adds one, a `*/` consumes both and removes
// one, and the comment ends when the depth reaches 0. Pairs never overlap,
// so `/*/` does not close and `/**/` does. Nothing else is special inside a
// comment (rustc does not see strings or `//` there). End of file with the
// depth above 0 is refused with "unterminated block comment".
//
// What this proves, per tier, fold ON and fold OFF:
//   - the audit probe RsNest2 (verbatim) and its `debug`-named variants on
//     .runar.rs and .runar.move compile to the hex of the same contract
//     written WITHOUT the commented-out method, and that control hex is one
//     value across all seven tiers; equal bytes mean the dispatch table has
//     one method, so no `debug`/`open` entry point exists;
//   - boundary shapes (`/**/`, `/***/`, `/* // */`, `/* /*/ */ */`, a
//     doc comment containing a nested comment, a `/*` inside a line comment)
//     compile to the control hex;
//   - an unclosed comment (plain, nested with one level left open, at the
//     end of the file or in the middle of a method) is refused with the
//     shared sentence "unterminated block comment", located in every tier
//     at the outermost `/*` as `<file>:<line>:<column>: ` (1-based line,
//     0-based column).
// What it does NOT prove:
//   - the ABI of each tier's artifact directly (the per-tier unit tests
//     check the parsed method list; here equal bytes stand in for it);
//   - spend behaviour (the pre-fix execution is recorded in the remediation
//     report; the fixed program is byte-identical to its control);
//   - the other surfaces: Solidity, Go, Java and TypeScript block comments
//     do not nest in their own languages and are deliberately unchanged.

const MSG = 'unterminated block comment';

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0183-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

// --- .runar.rs ------------------------------------------------------------

const RS_HEAD = `use runar::prelude::*;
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
`;

/** The control: the same contract with no commented-out method. */
const RS_CONTROL = RS_HEAD;

/** Verbatim audit probe RsNest2.runar.rs (combo_rust_parsers / E-EXEC b2). */
const RS_NEST2 = `${RS_HEAD}/* disabled /* nested */
impl RsNest2 {
    pub fn open(&self) {
        assert!(true);
    }
}
// */
`;

const RS_DEBUG_IMPL = `impl RsNest2 {
    pub fn debug(&self) {
        assert!(true);
    }
}`;

// --- .runar.move ----------------------------------------------------------

const mv = (inner: string) => `module MvNest {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct MvNest {
        pk: PubKey,
    }

    public fun unlock(contract: &MvNest, sig: Sig) {
        assert!(check_sig(sig, contract.pk), 0);
    }
${inner}}
`;

const MV_CONTROL = mv('');
const MV_DEBUG_FUN = `    public fun debug(contract: &MvNest) {
        assert!(true, 0);
    }
`;

interface Same {
  name: string;
  text: string;
  fileName: string;
  control: string;
}

const SAME: Same[] = [
  { name: 'rs: audit probe RsNest2 (verbatim)', text: RS_NEST2, fileName: 'RsNest2.runar.rs', control: RS_CONTROL },
  {
    name: 'rs: pub fn debug inside /* ... /* ... */ ... */',
    text: `${RS_HEAD}/* debug entry point, disabled /* see below */\n${RS_DEBUG_IMPL}\n*/\n`,
    fileName: 'RsNest2.runar.rs',
    control: RS_CONTROL,
  },
  {
    name: 'rs: three levels deep',
    text: `${RS_HEAD}/* a /* b /* c */ d */\n${RS_DEBUG_IMPL}\n*/\n`,
    fileName: 'RsNest2.runar.rs',
    control: RS_CONTROL,
  },
  {
    name: 'rs: a doc block comment holding a nested comment',
    text: `${RS_HEAD}/** doc /* inner */\n${RS_DEBUG_IMPL}\n*/\n`,
    fileName: 'RsNest2.runar.rs',
    control: RS_CONTROL,
  },
  {
    name: 'rs: /*/ does not close, then two closers',
    text: `${RS_HEAD}/* /*/ */\n${RS_DEBUG_IMPL}\n*/\n`,
    fileName: 'RsNest2.runar.rs',
    control: RS_CONTROL,
  },
  { name: 'rs: /**/ and /***/ are closed comments', text: `/**/${RS_HEAD}/***/\n`, fileName: 'RsNest2.runar.rs', control: RS_CONTROL },
  {
    name: 'rs: // inside a block comment does not hide its */',
    text: `${RS_HEAD}/* // */\n`,
    fileName: 'RsNest2.runar.rs',
    control: RS_CONTROL,
  },
  {
    name: 'rs: a /* inside a line comment opens nothing',
    text: RS_HEAD.replace('impl RsNest2 {', '// /* not a comment opener\nimpl RsNest2 {'),
    fileName: 'RsNest2.runar.rs',
    control: RS_CONTROL,
  },
  {
    name: 'move: public fun debug inside /* ... /* ... */ ... */',
    text: mv(`    /* disabled /* nested */\n${MV_DEBUG_FUN}    // */\n`),
    fileName: 'MvNest.runar.move',
    control: MV_CONTROL,
  },
  {
    name: 'move: three levels deep',
    text: mv(`    /* a /* b /* c */ d */\n${MV_DEBUG_FUN}    */\n`),
    fileName: 'MvNest.runar.move',
    control: MV_CONTROL,
  },
  {
    name: 'move: /*/ does not close, then two closers',
    text: mv(`    /* /*/ */\n${MV_DEBUG_FUN}    */\n`),
    fileName: 'MvNest.runar.move',
    control: MV_CONTROL,
  },
  { name: 'move: /**/ and /***/ are closed comments', text: `/**/${mv('    /***/\n')}`, fileName: 'MvNest.runar.move', control: MV_CONTROL },
  {
    name: 'move: a /* inside a line comment opens nothing',
    text: mv('    // /* not a comment opener\n'),
    fileName: 'MvNest.runar.move',
    control: MV_CONTROL,
  },
];

interface Bad {
  name: string;
  text: string;
  fileName: string;
  /** `line:column` of the outermost `/*` (1-based line, 0-based column). */
  at: string;
}

const BAD: Bad[] = [
  { name: 'rs: /* left open at end of file', text: `${RS_HEAD}/* tail`, fileName: 'RsNest2.runar.rs', at: '12:0' },
  { name: 'rs: /* a /* b */ leaves one level open', text: `${RS_HEAD}/* a /* b */\n`, fileName: 'RsNest2.runar.rs', at: '12:0' },
  {
    name: 'rs: the probe with its closing */ removed',
    text: RS_NEST2.replace('// */\n', '\n'),
    fileName: 'RsNest2.runar.rs',
    at: '12:0',
  },
  {
    name: 'rs: /* opened inside a method body',
    text: RS_HEAD.replace('assert!(check_sig(sig, self.pk));', '/* assert!(check_sig(sig, self.pk));'),
    fileName: 'RsNest2.runar.rs',
    at: '9:8',
  },
  { name: 'rs: a lone /* as the last two bytes', text: `${RS_HEAD}/*`, fileName: 'RsNest2.runar.rs', at: '12:0' },
  { name: 'move: /* left open at end of file', text: `${MV_CONTROL}/* tail`, fileName: 'MvNest.runar.move', at: '13:0' },
  { name: 'move: /* a /* b */ leaves one level open', text: `${MV_CONTROL}/* a /* b */\n`, fileName: 'MvNest.runar.move', at: '13:0' },
  {
    name: 'move: /* opened inside a function body',
    text: MV_CONTROL.replace('assert!(check_sig(sig, contract.pk), 0);', '/* assert!(check_sig(sig, contract.pk), 0);'),
    fileName: 'MvNest.runar.move',
    at: '10:8',
  },
  { name: 'move: a lone /* as the last two bytes', text: `${MV_CONTROL}/*`, fileName: 'MvNest.runar.move', at: '13:0' },
];

describe('F-0183: .runar.rs / .runar.move block comments nest in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of SAME) {
    it(`compiles to the control's hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const control = write(c.control, c.fileName);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          expect(ref, `${tier.id} control agrees with the first tier (fold ${off ? 'off' : 'on'})`).toBe(want);
          const r = judge(t, path);
          got[tier.id] =
            r.verdict === 'accepted'
              ? compileHex(t, path) === want
                ? 'same'
                : `differs: ${compileHex(t, path)}`
              : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }

  for (const c of BAD) {
    it(`refused with "${MSG}": ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const r = judge(off ? foldOff(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(`${c.fileName}:${c.at}: ${MSG}`)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : 'ACCEPTED';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
