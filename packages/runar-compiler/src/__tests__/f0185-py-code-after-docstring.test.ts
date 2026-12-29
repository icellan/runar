import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';
import { parse } from '../passes/01-parse.js';
import { PY_STATEMENT_LINE_BREAK } from '../errors.js';

/**
 * F-0185 (CL-BUG-158) — code after the closing quotes of a .runar.py
 * triple-quoted string, on the same line, is refused, never skipped.
 *
 * The Python tokenizer skipped a whole line once it started at, or was still
 * inside, a triple-quoted string. `"""Verify."""; assert_(check_sig(sig,
 * self.owner))` therefore compiled to `827700a0` — the same bytes as the
 * method with the check_sig deleted — so anyone could spend with any
 * non-empty signature. The two-line form, whose CLOSING line carries the
 * `; assert_(...)`, dropped it the same way.
 *
 * Rule (shared with the Go, Python, Zig and Java tiers, which already refuse
 * these shapes): after the closing triple quote only whitespace or a `#`
 * comment may follow on that line; anything else is refused with
 * PY_STATEMENT_LINE_BREAK at its first character.
 *
 * What this proves: the reference tier refuses the single-line, two-line,
 * `'''`, method-, class- and module-docstring shapes with that diagnostic and
 * fails compile; honest docstrings (alone on their line, followed by a
 * `# comment` or trailing whitespace, multi-line) still compile and keep the
 * check_sig (`7600ad827700a0`).
 * What it does NOT prove: anything about the other six tiers (their own
 * f0185 tests).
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
const CHECK = 'assert_(check_sig(sig, self.owner))';
const WITH_CHECK = '7600ad827700a0';

const claim = (docLines: string): string => HEAD + docLines + TAIL;

const REFUSED: Array<[string, string, number]> = [
  ['single-line """', claim(`        """Verify."""; ${CHECK}\n`), 12],
  ["single-line '''", claim(`        '''Verify.'''; ${CHECK}\n`), 12],
  ['two-line """ closing line', claim(`        """Verify\n        more."""; ${CHECK}\n`), 13],
  ["two-line ''' closing line", claim(`        '''Verify\n        more.'''; ${CHECK}\n`), 13],
  ['no semicolon', claim(`        """Verify.""" ${CHECK}\n`), 12],
  ['class docstring', HEAD.replace('class Escrow(SmartContract):\n', 'class Escrow(SmartContract):\n    """C."""; x: PubKey\n') + `        ${CHECK}\n`, 4],
  ['module docstring', '"""M."""; import os\n' + claim(`        ${CHECK}\n`), 1],
  // Offset guards: trailing whitespace after the dropped code, a tab before
  // it, and CRLF line endings.
  ['80 trailing spaces after the code', claim(`        """Verify."""; ${CHECK}${' '.repeat(80)}\n`), 12],
  ['tab before the code', claim(`        """Verify."""\t${CHECK}\n`), 12],
  ['CRLF', claim(`        """Verify."""; ${CHECK}\n`).replace(/\n/g, '\r\n'), 12],
  // Deliberate known divergence: two triple-quoted strings alone on one line.
  // ts/rs/rb refuse it (anything after a close other than ' ', '\t' or a
  // comment is refused); go/py/zig/java accept it. Kept as a refusal so no
  // tier ever scans on past a close; widening the other tiers is out of scope.
  ['two triple-quoted strings on one line', claim(`        """a""" """b"""\n        ${CHECK}\n`), 12],
  // Only ' ' and '\t' count as whitespace after a close, identically in every
  // tier; any other character, alone or before a comment, is refused.
  ...(['\u00a0', '\ufeff', '\0'] as const).flatMap((ch): Array<[string, string, number]> => {
    const tag = `U+${ch.codePointAt(0)!.toString(16).padStart(4, '0')}`;
    return [
      [`${tag} alone after the close`, claim(`        """D."""${ch}\n        ${CHECK}\n`), 12],
      [`${tag} before a comment`, claim(`        """D."""${ch}# c\n        ${CHECK}\n`), 12],
    ];
  }),
];

// X-0008: U+0085, FF and U+2028 are now refused before the tokenizer, on
// every surface, with the shared separator diagnostic (they used to be rows of
// REFUSED above, refused with PY_STATEMENT_LINE_BREAK at line 12). Same
// sources, still refused, now at the separator's exact line and column.
const SEPARATOR_REFUSED: Array<[string, string, string]> = (['\u0085', '\f', '\u2028'] as const).flatMap(
  (ch): Array<[string, string, string]> => {
    const hex = ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0');
    const tag = `U+${hex}`;
    const diag = `line separator U+${hex} at line 12, column 17 is not allowed in a source file`;
    return [
      [`${tag} alone after the close`, claim(`        """D."""${ch}\n        ${CHECK}\n`), diag],
      [`${tag} before a comment`, claim(`        """D."""${ch}# c\n        ${CHECK}\n`), diag],
    ];
  },
);

const ACCEPTED: Array<[string, string]> = [
  ['docstring alone', claim(`        """Verify."""\n        ${CHECK}\n`)],
  ['docstring + comment', claim(`        """Verify."""  # c\n        ${CHECK}\n`)],
  ["''' docstring + trailing spaces", claim(`        '''Verify.'''   \n        ${CHECK}\n`)],
  ['two-line docstring + comment', claim(`        """Verify\n        more."""  # c\n        ${CHECK}\n`)],
  ['two-line docstring alone', claim(`        """Verify\n        more."""\n        ${CHECK}\n`)],
  // F-0216: an escaped quote does not close the string.
  ['escaped quotes, one line', claim(`        """a \\""" """\n        ${CHECK}\n        """# end"""\n`)],
  ['escaped quotes, later line', claim(`        """a\n        b \\"""\n        """\n        ${CHECK}\n        """# end"""\n`)],
];

describe('F-0185: no statement after a closing triple quote is dropped (.runar.py)', () => {
  for (const [name, src, line] of REFUSED) {
    it(`refuses ${name}`, () => {
      const errs = parse(src, 'Escrow.runar.py').errors;
      const hit = errs.find((e) => e.message === PY_STATEMENT_LINE_BREAK);
      expect(hit, `${name}: ${JSON.stringify(errs.map((e) => e.message))}`).toBeDefined();
      expect(hit!.loc?.line).toBe(line);
      const r = compile(src, { fileName: 'Escrow.runar.py' });
      expect(r.success, `${name} compiled to ${r.scriptHex}`).toBe(false);
    });
  }
  for (const [name, src, diag] of SEPARATOR_REFUSED) {
    it(`refuses ${name} (X-0008 separator diagnostic)`, () => {
      const errs = parse(src, 'Escrow.runar.py').errors;
      expect(errs.map((e) => e.message), name).toEqual([diag]);
      expect(errs[0]!.loc?.line).toBe(12);
      const r = compile(src, { fileName: 'Escrow.runar.py' });
      expect(r.success, `${name} compiled to ${r.scriptHex}`).toBe(false);
    });
  }
  for (const [name, src] of ACCEPTED) {
    it(`accepts ${name} and keeps the check_sig`, () => {
      const r = compile(src, { fileName: 'Escrow.runar.py' });
      expect(r.success, JSON.stringify(r.diagnostics)).toBe(true);
      expect(r.scriptHex).toBe(WITH_CHECK);
    });
  }
});
