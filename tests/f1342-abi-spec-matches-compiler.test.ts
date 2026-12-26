/**
 * F-1342: spec/abi.md must match what the compiler emits and the SDK pushes.
 *
 * Proves: the dispatch index counts public methods only (compiled contract with
 * a private method first), the §7.2 / §7.3 ABI examples are the compiler's
 * output for the shipped contracts, and two stale sentences are gone. Does not
 * prove: the rest of abi.md.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';
import { RunarContract } from '../packages/runar-sdk/src/contract.js';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const spec = read('spec/abi.md');

function exampleJson(heading: string): any {
  const from = spec.indexOf(heading);
  return JSON.parse(/```json\n([\s\S]*?)```/.exec(spec.slice(from))![1]!);
}

function abiOf(path: string) {
  return compile(read(path), { fileName: path.split('/').pop()! }).artifact!.abi;
}

describe('F-1342: abi.md', () => {
  it('the selector indexes public methods, not abi.methods', () => {
    const source = `import { SmartContract, assert } from 'runar-lang';
class Dispatch extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private twice(x: bigint): bigint { return x + x; }
  public first(x: bigint) { assert(this.twice(x) === this.k); }
  public second(x: bigint) { assert(x === this.k); }
}`;
    const artifact = compile(source, { fileName: 'Dispatch.runar.ts' }).artifact!;
    expect(artifact.abi.methods.findIndex((m) => m.name === 'second')).toBe(2);
    const unlock = new RunarContract(artifact, [4n]).buildUnlockingScript('second', [4n]);
    expect(unlock).toBe('5451'); // OP_4, then selector OP_1
    expect(spec).toContain('position of the method among the `isPublic` methods');
  });

  it('§7.4 lists the intent witnesses the compiler puts after txPreimage', () => {
    const source = `import { StatefulSmartContract, requireOutputP2PKH, extractPrevOutputScript, assert, len, ByteString } from 'runar-lang';
class Intent extends StatefulSmartContract {
  readonly h: ByteString;
  constructor(h: ByteString) { super(h); this.h = h; }
  public go() {
    requireOutputP2PKH(0n, this.h, 1n);
    assert(len(extractPrevOutputScript(0n, this.h)) > 0n);
  }
}`;
    const artifact = compile(source, { fileName: 'Intent.runar.ts' }).artifact!;
    const names = artifact.abi.methods[0]!.params.map((p) => p.name);
    const after = names.slice(names.indexOf('txPreimage') + 1);
    expect(after.sort()).toEqual(['_prevOutScript_0', '_serialisedOutputs']);
    const section = spec.slice(spec.indexOf('### 7.4'), spec.indexOf('## 8.'));
    expect(section).toContain('| `_prevOutScript_<i>` | `ByteString` |');
    expect(section).toContain('| `_serialisedOutputs` | `ByteString` |');
    expect(section).toContain('usesCodePart: true');
    expect(spec).not.toContain('abi.stateFields');
    expect(spec).not.toContain('and is the top-most stack item');
  });

  it('§7.2 is the ABI of the shipped 2-of-3 multisig', () => {
    expect(exampleJson('### 7.2')).toEqual(abiOf('examples/ts/multisig-2of3/MultiSig2of3.runar.ts'));
  });

  it('§7.3 is the ABI of the shipped counter', () => {
    expect(exampleJson('### 7.3')).toEqual(abiOf('examples/ts/stateful-counter/Counter.runar.ts'));
  });

  it('no longer says arguments are matched by name or that nothing is width-checked', () => {
    expect(spec).not.toContain('replaces placeholders by name');
    expect(spec).not.toContain('no tier emits a length check');
    expect(spec).not.toContain('<amount> <txPreimage>');
  });
});
