import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0185 (CL-BUG-158) — a statement after the closing quotes of a .runar.py
// triple-quoted string, on the same line, is never dropped by any tier.
//
// The defect. The TS, Rust and Ruby Python tokenizers skipped a whole source
// line once it started at, or was still inside, a triple-quoted string. The
// audit probe PD1 (below, verbatim) ends its method with
//
//     """And the hash lock."""; assert_(sha256(p) == self.h)
//
// and compiled in those three tiers to `7c00ac77` (OP_SWAP OP_0 OP_CHECKSIG
// OP_NIP): the signature check alone, no OP_SHA256, so a real signature with
// any preimage spent it (E-EXEC: accepted by bitcoin-sv 1.2.3 policy and
// consensus and by @bsv/sdk Spend). CPython runs both statements; Go, Python,
// Zig and Java refused. Fixed per tier by 3fe5ee0a8 (per-tier unit tests:
// packages/runar-compiler/src/__tests__/f0185-py-code-after-docstring.test.ts,
// compilers/rust/tests/f0185_py_code_after_docstring_tests.rs,
// compilers/ruby/test/test_f0185_py_code_after_docstring.rb). This file is
// the cross-tier gate those per-tier tests do not give.
//
// The rule every tier must meet, per probe, fold ON and fold OFF: either the
// tier refuses, or it compiles to the control's hex (the same contract with
// the hash lock on its own line), and the control is one value across all
// seven tiers and differs from the contract without the hash lock. A tier
// that compiles to any other hex fails the gate.
//
// What this proves, per tier, fold ON and OFF:
//   - REFUSED: PD1 and its variants (` ; `, no separator, `'''`, a multi-line
//     string closing on the code's line, r/b/f prefixes, an empty `""""""`, a
//     four-quote close, a backslash continuation, two strings and a statement
//     separated by `;`, a dedented docstring, class- and module-level
//     docstrings followed by code) are refused by all seven tiers, located at
//     the same `PD1.runar.py:<line>:<column>: ` (1-based line, 0-based column)
//     where every tier agrees on it;
//   - KEPT: honest docstrings (alone, with a trailing comment, multi-line,
//     class- and module-level) and `"""` inside `#` comments compile to the
//     control's hex in all seven tiers (the hash lock is present);
//   - KNOWN DIVERGENCE (pinned, not endorsed): two triple-quoted strings on
//     one line (`"""a""" """b"""`, valid Python) are refused by ts, rust and
//     ruby and compiled WITH the hash lock by go, python, zig and java. Safe
//     either way; parity needs a user decision (widen three tiers or narrow
//     four), recorded in the F-0185 remediation report.
// What it does NOT prove:
//   - that the refusing tiers share one diagnostic sentence: ts/rust/ruby say
//     "expected a line break between statements", the others mostly
//     "Unexpected character ';'"; only the verdict and location are gated;
//   - spend behaviour (the fixed program is byte-identical to its control);
//   - anything about escaped quotes inside triple-quoted strings (F-0216) or
//     about invalid-Python shapes every tier accepts identically with the
//     lock present (a string juxtaposed with an expression, an over- or
//     under-indented docstring line), which are logged in the report.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const FILE = 'PD1.runar.py';

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0185-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), FILE);
  writeFileSync(path, text);
  return path;
}

const HEAD = `from runar import SmartContract, PubKey, Sig, ByteString, public, assert_, check_sig, sha256

class PD1(SmartContract):
    pk: PubKey
    h: ByteString

    def __init__(self, pk: PubKey, h: ByteString):
        super().__init__(pk, h)
        self.pk = pk
        self.h = h

    @public
    def unlock(self, sig: Sig, p: ByteString):
        assert_(check_sig(sig, self.pk))
`;
const LOCK = 'assert_(sha256(p) == self.h)';
const I = '        ';

/** The hash lock on its own line: the program every accepting tier must emit. */
const CONTROL = `${HEAD}${I}${LOCK}\n`;
/** The same contract with the hash lock deleted: what the defect compiled to. */
const NO_LOCK = HEAD;
/** Pinned so a change to either program is a visible edit here. */
const CONTROL_HEX = '7c00ada80087';
const NO_LOCK_HEX = '7c00ac77';

/** Verbatim audit probe PD1.runar.py (DYN-27 / E-EXEC b2). */
const PD1 = `${HEAD}${I}"""And the hash lock."""; ${LOCK}`;

const cls = (doc: string) => CONTROL.replace('class PD1(SmartContract):\n', `class PD1(SmartContract):\n    ${doc}\n`);

interface Refused {
  name: string;
  text: string;
  /** `line:column` every tier reports; null where tiers disagree on it. */
  at: string | null;
}

const REFUSED: Refused[] = [
  { name: 'audit probe PD1 (verbatim)', text: PD1, at: '15:32' },
  { name: '"""doc""" ; stmt', text: `${HEAD}${I}"""doc""" ; ${LOCK}\n`, at: '15:18' },
  { name: '"""doc""" stmt (no separator)', text: `${HEAD}${I}"""doc""" ${LOCK}\n`, at: '15:18' },
  { name: "'''doc'''; stmt", text: `${HEAD}${I}'''doc'''; ${LOCK}\n`, at: '15:17' },
  { name: 'multi-line """ closing line; stmt', text: `${HEAD}${I}"""doc\n${I}more"""; ${LOCK}\n`, at: '16:15' },
  { name: "multi-line ''' closing line; stmt", text: `${HEAD}${I}'''doc\n${I}more'''; ${LOCK}\n`, at: '16:15' },
  { name: 'r"""doc"""; stmt', text: `${HEAD}${I}r"""doc"""; ${LOCK}\n`, at: '15:18' },
  { name: 'b"""doc"""; stmt', text: `${HEAD}${I}b"""doc"""; ${LOCK}\n`, at: '15:18' },
  { name: 'f"""doc"""; stmt', text: `${HEAD}${I}f"""doc"""; ${LOCK}\n`, at: '15:18' },
  { name: 'multi-line r""" closing line; stmt', text: `${HEAD}${I}r"""doc\n${I}more"""; ${LOCK}\n`, at: '16:15' },
  { name: '""""""; stmt (empty docstring)', text: `${HEAD}${I}""""""; ${LOCK}\n`, at: '15:14' },
  { name: '"""a""""; stmt (four-quote close)', text: `${HEAD}${I}"""a""""; ${LOCK}\n`, at: '15:15' },
  { name: '"""a"""; """b"""; stmt', text: `${HEAD}${I}"""a"""; """b"""; ${LOCK}\n`, at: '15:15' },
  { name: 'dedented """doc"""; stmt', text: `${HEAD}    """doc"""; ${LOCK}\n`, at: '15:13' },
  { name: '"""doc""" \\ continuation', text: `${HEAD}${I}"""doc""" \\\n${I}${LOCK}\n`, at: '15:18' },
  { name: 'class docstring; property', text: CONTROL.replace('class PD1(SmartContract):\n    pk: PubKey\n', 'class PD1(SmartContract):\n    """C."""; pk: PubKey\n'), at: '4:12' },
  { name: 'module docstring; import', text: `"""M."""; import os\n${CONTROL}`, at: '1:8' },
  // zig reports the column of the second, unterminated string (15:19); the
  // others the `;` (15:17). Verdict only.
  { name: '"""doc"""; """unterminated', text: `${HEAD}${I}"""doc"""; """never\n${I}${LOCK}\n`, at: null },
];

const KEPT: Array<{ name: string; text: string }> = [
  { name: 'control', text: CONTROL },
  { name: 'docstring alone, lock on the next line', text: `${HEAD}${I}"""doc"""\n${I}${LOCK}\n` },
  { name: 'docstring + trailing comment', text: `${HEAD}${I}"""doc"""  # c\n${I}${LOCK}\n` },
  { name: 'multi-line docstring, lock on the next line', text: `${HEAD}${I}"""doc\n${I}more"""\n${I}${LOCK}\n` },
  { name: '""" inside a trailing comment', text: `${HEAD}${I}${LOCK}  # trailing """ in a comment\n` },
  { name: '""" inside a full-line comment', text: `${HEAD}${I}# """ full-line comment\n${I}${LOCK}\n` },
  { name: '""" opened and closed in comments', text: `${HEAD}${I}# """ open\n${I}${LOCK}\n${I}# """ close\n` },
  { name: 'class docstring alone', text: cls('"""C."""') },
  { name: 'module docstring alone', text: `"""M."""\n${CONTROL}` },
];

/** Two triple-quoted strings on one line: valid Python, split across tiers. */
const TWO = `${HEAD}${I}"""a""" """b"""\n${I}${LOCK}\n`;
const TWO_REFUSING = ['ruby', 'rust', 'ts'];

type Row = string;

/** One tier's answer: 'refused@L:C', 'refused', 'lock' (control hex) or the wrong hex. */
function answer(t: Tier, path: string, control: string, at: string | null): Row {
  const r = judge(t, path);
  if (r.verdict === 'rejected') {
    if (at === null) return 'refused';
    return r.diag.includes(`${FILE}:${at}: `) ? `refused@${at}` : `refused elsewhere: ${r.diag.slice(-240)}`;
  }
  const hex = compileHex(t, path);
  return hex === control ? 'lock' : `WRONG HEX ${hex}`;
}

describe('F-0185: no statement after a closing triple quote is dropped, in any tier (.runar.py)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('the control carries the hash lock and is one hex across all seven tiers', () => {
    const control = write(CONTROL);
    const noLock = write(NO_LOCK);
    for (const off of [false, true]) {
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        expect(compileHex(t, control), `${tier.id} control (fold ${off ? 'off' : 'on'})`).toBe(CONTROL_HEX);
        expect(compileHex(t, noLock), `${tier.id} no-lock (fold ${off ? 'off' : 'on'})`).toBe(NO_LOCK_HEX);
      }
    }
    expect(CONTROL_HEX).not.toBe(NO_LOCK_HEX);
  }, 900_000);

  for (const c of REFUSED) {
    it(`refused by every tier: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, Row> = {};
      const want: Record<string, Row> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          want[key] = c.at === null ? 'refused' : `refused@${c.at}`;
          got[key] = answer(off ? foldOff(tier) : tier, path, CONTROL_HEX, c.at);
        }
      }
      expect(got).toEqual(want);
    }, 900_000);
  }

  for (const c of KEPT) {
    it(`compiles with the hash lock in every tier: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, Row> = {};
      const want: Record<string, Row> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          want[key] = 'lock';
          got[key] = answer(off ? foldOff(tier) : tier, path, CONTROL_HEX, null);
        }
      }
      expect(got).toEqual(want);
    }, 900_000);
  }

  it('KNOWN DIVERGENCE: """a""" """b""" is refused by ts/rust/ruby and compiled WITH the lock by the others', () => {
    const path = write(TWO);
    const got: Record<string, Row> = {};
    const want: Record<string, Row> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        want[key] = TWO_REFUSING.includes(tier.id) ? 'refused@15:16' : 'lock';
        got[key] = answer(off ? foldOff(tier) : tier, path, CONTROL_HEX, '15:16');
      }
    }
    expect(got).toEqual(want);
  }, 900_000);
});
