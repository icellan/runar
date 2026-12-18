/**
 * F-0682 (CL-BUG-512): the Blackjack page's `.card-back::after` rule wrote its
 * glyph as `content: "♦"`, the JavaScript escape. A CSS escape is a
 * backslash followed by 1-6 hex digits, and `u` is not a hex digit, so the CSS
 * tokenizer reads a literal `u` and then `2666`: the dealer's face-down card
 * showed the text "u2666" instead of a diamond.
 *
 * No CSS parser is resolvable from the repo root, so this decodes the string
 * token itself, following the CSS Syntax Level 3 rules for a quoted string:
 * `\` + up to six hex digits (and one optional following whitespace) is one
 * code point; `\` + any other character is that character; `\` + newline is
 * removed.
 *
 * What this proves: the `content` string of `.card-back::after` in the page's
 * inline <style> decodes to the single code point U+2666. What it does not
 * prove: how a browser paints it (font coverage, the 15% white opacity), or
 * anything about the page's other rules.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const html = readFileSync(
  join(REPO, 'examples/end2end-example/webapp-blackjack/static/index.html'),
  'utf8',
);

/** Value of a quoted CSS string token, escapes resolved (CSS Syntax 3, 4.3.5 / 4.3.7). */
function cssStringValue(token: string): string {
  const q = token[0];
  if (q !== '"' && q !== "'") throw new Error(`not a CSS string: ${token}`);
  const body = token.slice(1, -1);
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c !== '\\') {
      out += c;
      continue;
    }
    const hex = /^[0-9a-fA-F]{1,6}/.exec(body.slice(i + 1));
    if (hex) {
      let cp = parseInt(hex[0], 16);
      if (cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) cp = 0xfffd;
      out += String.fromCodePoint(cp);
      i += hex[0].length;
      if (/^[ \t\n\f]|^\r\n?/.test(body.slice(i + 1))) i += body.slice(i + 1, i + 3) === '\r\n' ? 2 : 1;
    } else if (body[i + 1] === '\n') {
      i += 1; // line continuation
    } else if (i + 1 < body.length) {
      out += body[++i];
    }
  }
  return out;
}

describe('F-0682: Blackjack card-back glyph', () => {
  it('the decoder follows CSS, not JavaScript, escapes', () => {
    expect(Array.from(cssStringValue('"\\2666"'), (ch) => ch.codePointAt(0))).toEqual([0x2666]);
    expect(Array.from(cssStringValue('"\\2666 "'), (ch) => ch.codePointAt(0))).toEqual([0x2666]);
    expect(Array.from(cssStringValue('"\\u2666"'), (ch) => ch.codePointAt(0))).toEqual([
      0x75, 0x32, 0x36, 0x36, 0x36,
    ]);
    expect(cssStringValue('"♦"')).toBe('♦');
  });

  it('.card-back::after content is the single code point U+2666', () => {
    const styles = [...html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((x) => x[1]!);
    expect(styles.length).toBeGreaterThan(0);
    const rule = styles
      .join('\n')
      .match(/\.card-back::after\s*\{([^}]*)\}/);
    expect(rule, '.card-back::after rule not found').not.toBeNull();
    const decl = rule![1]!.match(/content\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*;/);
    expect(decl, 'content declaration not found').not.toBeNull();
    const value = cssStringValue(decl![1]!);
    expect(Array.from(value, (ch) => ch.codePointAt(0))).toEqual([0x2666]);
  });
});
