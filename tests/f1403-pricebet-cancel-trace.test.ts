/**
 * F-1403: the two PriceBet regtest demos narrated different dispatch logic for
 * `cancel`, and neither matched the emitted script, which is
 * `OP_DUP OP_0 OP_NUMEQUAL OP_IF <settle> OP_ELSE OP_1 OP_NUMEQUALVERIFY ...`.
 *
 * Proves: the compiled dispatch has that shape and both printed cancel traces
 * name the same comparison, the OP_ELSE branch and the OP_1 selector check.
 * Does not prove: the stack columns of the narration.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const read = (p: string) => readFileSync(resolve(__dirname, '..', 'examples/end2end-example/ts', p), 'utf8');

function cancelTrace(file: string): string {
  const src = read(file);
  const start = src.indexOf("heading('Script execution trace (cancel path)')");
  expect(start).toBeGreaterThan(-1);
  return src.slice(start).split(/\n\s*\}|Rebuild/)[0]!;
}

describe('F-1403: PriceBet cancel trace matches the emitted dispatch', () => {
  it('the compiled dispatch is selector-0 IF, else selector-1 verify', () => {
    const asm = compile(read('PriceBet.runar.ts'), { fileName: 'PriceBet.runar.ts' }).artifact!.asm;
    expect(asm.startsWith('OP_DUP OP_0 OP_NUMEQUAL OP_IF OP_DROP ')).toBe(true);
    expect(asm).toContain('OP_ELSE OP_1 OP_NUMEQUALVERIFY OP_SWAP ');
  });

  for (const file of ['regtest-demo.ts', 'regtest-demo-settle.ts']) {
    it(`${file} narrates that dispatch`, () => {
      const trace = cancelTrace(file);
      expect(trace).toContain('OP_DUP OP_0 OP_NUMEQUAL');
      expect(trace).toContain('OP_ELSE (cancel)');
      expect(trace).toContain('OP_1 OP_NUMEQUALVERIFY');
      expect(trace).not.toContain('OP_DROP');
      expect(trace).not.toContain('OP_DUP OP_1');
    });
  }
});
