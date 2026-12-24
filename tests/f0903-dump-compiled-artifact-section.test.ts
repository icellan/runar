/**
 * F-0903: the artifact section of dump-compiled.ts must not advertise JSON it
 * does not print.
 *
 * What this proves: running the demo script, the text of its section 6 either
 * makes no "JSON" / "deployment bundle" claim, or (if it does) contains a
 * parseable JSON object carrying the ABI and the script. Also that the file's
 * header list says the same thing about item 6.
 * What it does not prove: that the printed summary values are right (they are
 * read straight off the compiled artifact) or anything about sections 1-5, 7, 8.
 */
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = join(dirname(fileURLToPath(import.meta.url)), '..', 'examples', 'end2end-example', 'ts');

function claimsJson(text: string): boolean {
  return /json|deployment bundle/i.test(text);
}

function firstJsonObject(text: string): unknown {
  const start = text.indexOf('{');
  if (start < 0) return undefined;
  try {
    return JSON.parse(text.slice(start));
  } catch {
    return undefined;
  }
}

describe('F-0903: dump-compiled.ts artifact section', () => {
  it('does not advertise artifact JSON unless it prints a parseable artifact', async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => {
      lines.push(a.map(String).join(' '));
    });
    try {
      await import('../examples/end2end-example/ts/dump-compiled.js');
    } finally {
      spy.mockRestore();
    }
    const out = lines.join('\n');
    const s6 = out.indexOf('  6. ');
    const s7 = out.indexOf('  7. ');
    expect(s6).toBeGreaterThan(-1);
    expect(s7).toBeGreaterThan(s6);
    const section = out.slice(s6, s7);
    const [titleLine] = section.split('\n');

    if (claimsJson(titleLine!)) {
      const obj = firstJsonObject(section) as { abi?: unknown; script?: unknown } | undefined;
      expect(obj, 'section 6 claims JSON but prints no parseable object').toBeDefined();
      expect(obj!.abi).toBeDefined();
      expect(obj!.script).toBeDefined();
    }
  });

  it('header list item 6 matches the section title claim', () => {
    const src = readFileSync(join(here, 'dump-compiled.ts'), 'utf8');
    const m = /^ \*\s+6\.\s+(.*)$/m.exec(src);
    expect(m).not.toBeNull();
    // The section prints a field/ABI summary, so the header must not call it JSON.
    expect(/json/i.test(m![1]!)).toBe(false);
  });
});
