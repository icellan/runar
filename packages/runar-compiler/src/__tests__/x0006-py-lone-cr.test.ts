import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * X-0006 — a lone carriage return (`\r` not followed by `\n`) is a line break
 * in a .runar.py source, as it is in CPython and in the Go, Python, Zig and
 * Java tiers.
 *
 * The tokenizer split lines on `\n` only. A lone `\r` therefore did not end a
 * `#` comment, and the statement after it, which every editor shows on its own
 * line, became part of the comment: `"""D."""  # c\r        assert_(check_sig
 * (sig, self.owner))` compiled to `827700a0`, the method with the check_sig
 * deleted. Lone CRs without a comment were refused instead of compiled.
 *
 * Rule: before tokenizing, every `\r` not followed by `\n` becomes `\n`. LF and
 * CRLF sources are unchanged by construction.
 *
 * Expected hex below is what the Go, Python, Zig and Java tiers emit for the
 * same source (fold ON and OFF give the same bytes for these contracts).
 *
 * What this proves: the reference tier keeps the statement after a lone CR in
 * every listed placement (after a comment, a statement, a docstring, a
 * comment-only line, a decorator, `def ...:`, inside parentheses, at EOF, in a
 * CRLF file, in an all-CR file), and refuses the shapes the other four tiers
 * refuse (inconsistent indent after the CR, a lone CR inside a one-line
 * literal), fold ON and OFF.
 * What it does NOT prove: anything about the other six tiers (Rust and Ruby
 * have their own x0006 tests), nor about the other eight surface formats.
 */

const HEAD =
  'from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n' +
  'class Escrow(SmartContract):\n' +
  '    owner: PubKey\n\n' +
  '    def __init__(self, owner: PubKey):\n' +
  '        super().__init__(owner)\n' +
  '        self.owner = owner\n\n' +
  '    @public\n' +
  '    def claim(self, sig: Sig):\n';
const TAIL = '        assert_(len(sig) > 0)\n';
const I = '        ';
const C = 'assert_(check_sig(sig, self.owner))';
const WITH_CHECK = '7600ad827700a0';
const LEN_THEN_CHECK = '76827700a2697600ad827700a0';

// [name, source, expected hex] — expected hex from go/py/zig/java.
const KEPT: Array<[string, string, string]> = [
  ['docstring + comment + CR', HEAD + `${I}"""D."""  # c\r${I}${C}\n` + TAIL, WITH_CHECK],
  ['statement + comment + CR', HEAD + `${I}assert_(len(sig) >= 0)  # c\r${I}${C}\n` + TAIL, LEN_THEN_CHECK],
  ['statement + comment + CR, check last', HEAD + `${I}assert_(len(sig) >= 0)  # c\r${I}${C}\n`, '76827700a26900ac'],
  ['statement + CR, no comment', HEAD + `${I}assert_(len(sig) >= 0)\r${I}${C}\n` + TAIL, LEN_THEN_CHECK],
  ['docstring + CR, no comment', HEAD + `${I}"""D."""\r${I}${C}\n` + TAIL, WITH_CHECK],
  ['comment-only line + CR', HEAD + `${I}# c\r${I}${C}\n` + TAIL, WITH_CHECK],
  ['multi-line docstring close + CR', HEAD + `${I}"""D.\n${I}more."""\r${I}${C}\n` + TAIL, WITH_CHECK],
  ['multi-line docstring close + comment + CR', HEAD + `${I}"""D.\n${I}more."""  # c\r${I}${C}\n` + TAIL, WITH_CHECK],
  ['decorator + comment + CR', HEAD.replace('    @public\n', '    @public  # c\r') + `${I}${C}\n` + TAIL, WITH_CHECK],
  ['decorator + CR', HEAD.replace('    @public\n', '    @public\r') + `${I}${C}\n` + TAIL, WITH_CHECK],
  ['def + CR', HEAD.replace('def claim(self, sig: Sig):\n', 'def claim(self, sig: Sig):\r') + `${I}${C}\n` + TAIL, WITH_CHECK],
  ['def + comment + CR', HEAD.replace('def claim(self, sig: Sig):\n', 'def claim(self, sig: Sig):  # c\r') + `${I}${C}\n` + TAIL, WITH_CHECK],
  ['CR inside parentheses', HEAD + `${I}assert_(check_sig(sig,\r${I}    self.owner))\n` + TAIL, WITH_CHECK],
  ['comment + CR inside parentheses', HEAD + `${I}assert_(check_sig(sig,  # c\r${I}    self.owner))\n` + TAIL, WITH_CHECK],
  ['comment + CR, code at EOF', HEAD + `${I}assert_(len(sig) > 0)  # c\r${I}${C}`, '76827700a06900ac'],
  ['CRLF file with one lone CR', (HEAD + `${I}assert_(len(sig) >= 0)  # c\r${I}${C}\n` + TAIL).replace(/\n/g, '\r\n'), LEN_THEN_CHECK],
  ['all-CR file', (HEAD + `${I}${C}\n` + TAIL).replace(/\n/g, '\r'), WITH_CHECK],
  // Controls: already compiled with the check before the fix.
  ['control: LF', HEAD + `${I}"""D."""  # c\n${I}${C}\n` + TAIL, WITH_CHECK],
  ['control: CRLF', (HEAD + `${I}${C}\n` + TAIL).replace(/\n/g, '\r\n'), WITH_CHECK],
  ['control: CR CR LF', HEAD + `${I}assert_(len(sig) >= 0)  # c\r\r\n${I}${C}\n` + TAIL, LEN_THEN_CHECK],
  ['control: CR inside a multi-line docstring', HEAD + `${I}"""D.\r${I}more."""\n${I}${C}\n` + TAIL, WITH_CHECK],
  ['control: CR at EOF', HEAD + `${I}${C}\n${I}assert_(len(sig) > 0)\r`, WITH_CHECK],
];

// Refused by go/py/zig/java; ts/rs/rb compiled them with the check dropped
// (indent rows) or with a different literal (string row).
const REFUSED: Array<[string, string]> = [
  ['comment + CR + dedent', HEAD + `${I}assert_(len(sig) >= 0)  # c\r    ${C}\n` + TAIL],
  ['comment + CR + deeper indent', HEAD + `${I}assert_(len(sig) >= 0)  # c\r            ${C}\n` + TAIL],
  ['CR inside a one-line bytes literal', HEAD + `${I}assert_(sig != b'ab\rcd')\n${I}${C}\n` + TAIL],
];

describe('X-0006: a lone CR is a line break in .runar.py', () => {
  for (const disableConstantFolding of [false, true]) {
    const mode = disableConstantFolding ? 'fold OFF' : 'fold ON';
    for (const [name, src, hex] of KEPT) {
      it(`${mode}: ${name} keeps every statement`, () => {
        const r = compile(src, { fileName: 'Escrow.runar.py', disableConstantFolding });
        expect(r.success, `${name}: ${JSON.stringify(r.diagnostics.map((d) => d.message))}`).toBe(true);
        expect(r.scriptHex).toBe(hex);
      });
    }
    for (const [name, src] of REFUSED) {
      it(`${mode}: ${name} is refused`, () => {
        const r = compile(src, { fileName: 'Escrow.runar.py', disableConstantFolding });
        expect(r.success, `${name} compiled to ${r.scriptHex}`).toBe(false);
      });
    }
  }
});
