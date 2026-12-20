/**
 * F-1205 (CX-DOC-023): AttributedToken and CompanionVerifier described the
 * category as "constrained to 1..16" so that it always bakes as ONE opcode byte,
 * and CompanionVerifier fixed its offsets on that basis. Nothing constrains it.
 *
 * What the code does: both constructors store whatever they are given, `revoke`
 * asserts only `category >= 1`, and the SDK's `resolveSlotLayout` /
 * `RunarContract` report the encoding they find instead of refusing a value.
 * A category of 0 bakes as OP_0, -1 as OP_1NEGATE, and 17 or more as a push of
 * two or more bytes; only 1..16 bake as the single OP_N byte the verifier's
 * fixed offsets assume.
 *
 * Proves: (1) executed against the compiled artifact, the endpoints 1 and 16
 * reserve exactly one byte (op-n, 0x51 and 0x60), 0, -1, 17, 127 and 128 do not,
 * and no value is refused by the SDK construction path (so the range really is
 * not enforced there); (2) both sources now call the range a deployer
 * precondition that nothing enforces, and no longer say the category "is
 * constrained to" it.
 * Does not prove: that an out-of-range token is rejected anywhere (it is not,
 * and this item does not add enforcement: that would be a behaviour change),
 * or that no emitted byte moved (the comment edits keep every code line where
 * it was; IR, hex and source map are compared before and after outside this
 * test).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract, resolveSlotLayout } from 'runar-sdk';
import { BOB, CHARLIE } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const normalize = (s: string) => s.replace(/\n\s*(\*(?!\/)|\/\/)/g, ' ').replace(/\s+/g, ' ');

const TOKEN = 'examples/ts/companion-verifier/AttributedToken.runar.ts';
const VERIFIER = 'examples/ts/companion-verifier/CompanionVerifier.runar.ts';

const artifact = compile(read(TOKEN), { fileName: 'AttributedToken.runar.ts' }).artifact!;
const argsFor = (category: bigint): unknown[] => [BOB.pubKey, 10n, 1n, CHARLIE.pubKey, category, 'deadbeef'];
const categorySlot = (category: bigint) =>
  resolveSlotLayout(artifact, argsFor(category)).slots.find((s) => s.name === 'category')!;

describe('F-1205: the category range is a deployer precondition, and the sources say so', () => {
  it('1 and 16 reserve exactly one byte as OP_N (0x51 and 0x60)', () => {
    for (const [category, opcode] of [[1n, '51'], [16n, '60']] as const) {
      const slot = categorySlot(category);
      expect(slot.encoding).toBe('op-n');
      expect(slot.byteLength).toBe(1);
      const script = new RunarContract(artifact, argsFor(category)).getLockingScript() as string;
      expect(script.slice(slot.byteOffset * 2, slot.byteOffset * 2 + 2)).toBe(opcode);
    }
  });

  it('values outside 1..16 do not bake as the one-byte OP_N slot, and construction does not refuse them', () => {
    const outside: Array<[bigint, string, number]> = [
      [0n, 'op-0', 1], [-1n, 'op-1negate', 1], [17n, 'scriptnum-push', 2], [127n, 'scriptnum-push', 2], [128n, 'scriptnum-push', 3],
    ];
    for (const [category, encoding, byteLength] of outside) {
      const slot = categorySlot(category);
      expect(slot.encoding, `category ${category}`).toBe(encoding);
      expect(slot.byteLength, `category ${category}`).toBe(byteLength);
      expect(() => new RunarContract(artifact, argsFor(category)).getLockingScript(), `category ${category}`).not.toThrow();
    }
  });

  for (const file of [TOKEN, VERIFIER]) {
    it(`${file}: says nothing enforces 1..16 and does not call it a constraint`, () => {
      const text = normalize(read(file));
      expect(text).not.toMatch(/is constrained to 1\.\.16/);
      expect(text).not.toMatch(/enum is constrained to 1\.\.16/);
      expect(text).toMatch(/DEPLOYER PRECONDITION/);
      expect(text).toMatch(/nothing enforces/i);
    });
  }

  it('AttributedToken names where the check is and is not made', () => {
    const text = normalize(read(TOKEN));
    expect(text).toMatch(/revoke` asserts only `category >= 1`/);
    expect(text).toMatch(/resolveSlotLayout/);
  });
});
