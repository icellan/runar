/**
 * F-0313: spec/semantics.md section 6.1 showed the single-method unlocking
 * script as `<param_n> ... <param_2> <param_1>`, i.e. the LAST parameter
 * pushed first and the first parameter on top of the stack. Both the compiler
 * (05-stack-lower.ts: "The first parameter is at the bottom, last parameter at
 * the top") and the SDK (buildUnlockingScript pushes args in declaration
 * order) do the opposite, and P2PKH's `unlock(sig, pubKey)` only works that
 * way: OP_HASH160 hashes the TOP element, which must be pubKey.
 *
 * Proves: the spec line gives `<param_1> <param_2> ... <param_n>`, and the
 * SDK really emits the unlocking script for unlock(sig, pubKey) as sig then
 * pubKey (first parameter first, so deepest).
 * Does not prove: the layout of multi-method dispatch (section 6.2) or of
 * stateful methods, whose unlocking scripts carry extra implicit pushes.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';
import { RunarContract } from '../packages/runar-sdk/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-0313: spec/semantics.md unlocking-script parameter order', () => {
  it('section 6.1 lists the first parameter first (deepest), the last on top', () => {
    const line = read('spec/semantics.md')
      .split('\n')
      .find((l) => l.startsWith('Unlocking Script: <param'));
    expect(line).toBeDefined();
    expect(line).toBe('Unlocking Script: <param_1> <param_2> ... <param_n>');
  });

  it('the SDK pushes unlock(sig, pubKey) as <sig> then <pubKey>', () => {
    const art: any = (compile(read('examples/ts/p2pkh/P2PKH.runar.ts'), {
      fileName: 'P2PKH.runar.ts',
    } as any) as any).artifact;
    const c = new RunarContract(art, ['11'.repeat(20)]);
    const sig = 'aa'.repeat(71);
    const pub = 'bb'.repeat(33);
    const script = c.buildUnlockingScript('unlock', [sig, pub]);
    expect(script).toBe('47' + sig + '21' + pub);
  });
});
