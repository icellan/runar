/**
 * F-0820: move.md and the README declared stateless contracts with
 * `resource struct`, which makes a contract stateful in every tier, and
 * move.md said that a field of a `resource struct` is mutable without `&mut`,
 * which it is not. The documented Counter did not compile.
 *
 * Proves: each full `module` block of the two pages compiles, and it is
 * stateful exactly when its struct has a `&mut` field. The Move P2Blake3PKH
 * example gives the same script as the .runar.ts one.
 * Does not prove: the fragments that are not a full module.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from 'runar-compiler';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');

const modules = ['docs/formats/move.md', 'README.md'].flatMap((page) =>
  [...read(page).matchAll(/```move\n(module (\w+) \{[\s\S]*?)```/g)]
    .filter((m) => /public fun/.test(m[1]!))
    .map((m) => ({ page, name: m[2]!, src: m[1]! })),
);

describe('F-0820: Move snippets', () => {
  it('finds the modules', () => expect(modules.length).toBeGreaterThan(8));

  for (const { page, name, src } of modules) {
    it(`${page} ${name}`, () => {
      const r = compile(src, { fileName: `${name}.runar.move` });
      expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
      const struct = /struct \w+ \{([\s\S]*?)\n    \}/.exec(src)![1]!;
      expect(r.contract!.parentClass).toBe(/&mut/.test(struct) ? 'StatefulSmartContract' : 'SmartContract');
    });
  }

  it('P2Blake3PKH.runar.move matches the .runar.ts example', () => {
    const hex = (p: string) => compile(read(p), { fileName: p }).artifact!.script;
    const same = hex('examples/move/p2blake3pkh/P2Blake3PKH.runar.move') === hex('examples/ts/p2blake3pkh/P2Blake3PKH.runar.ts');
    expect(same).toBe(true);
  });
});
