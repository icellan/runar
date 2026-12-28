/**
 * F-0182 (CL-BUG-125): a mutable state field's deploy-time value must come
 * from the constructor argument the compiler declares in
 * `stateFields[].ctorParamIndex`.
 *
 * `stateFields[].index` is the declaration position among ALL properties
 * (initialized ones included), so it is not a constructor-argument position
 * once an initialized property precedes the field. A name match is not one
 * either: the constructor parameter may be named differently (`this.count =
 * c`) or even be the name of ANOTHER property (`this.limit = count; this.count
 * = x`). Each contract below compiles; before the fix the SDK seeded the state
 * from the wrong argument and deployed it (for `Own`, the backup key took
 * control of the UTXO).
 *
 * What this proves: the TS SDK seeds state and builds the deployed locking
 * script from the right argument for the four reviewer shapes plus an
 * initializer overridden by a constructor parameter and a FixedArray state
 * field preceding a constructor-seeded field; and it refuses an artifact
 * whose field carries neither `initialValue` nor a valid `ctorParamIndex`,
 * while still restoring such an artifact from a UTXO (state comes from the
 * chain there). What it does not prove: the other six SDKs (each has its own
 * test, plus the cross-SDK sdk-output fixtures), or anything on a node.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';

const HEADER =
  "import { StatefulSmartContract, assert, checkSig, PubKey, Sig, FixedArray } from 'runar-lang';\n";

const SOURCES: Record<string, string> = {
  Idx: `export class Idx extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
  Own: `export class Own extends StatefulSmartContract {
  readonly tag: bigint = 7n;
  owner: PubKey;
  readonly backup: PubKey;
  constructor(owner: PubKey, backup: PubKey) { super(owner, backup); this.owner = owner; this.backup = backup; }
  public take(sig: Sig) { assert(checkSig(sig, this.owner)); }
}`,
  Ren: `export class Ren extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(c: bigint, l: bigint) { super(c, l); this.count = c; this.limit = l; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
  Crs: `export class Crs extends StatefulSmartContract {
  readonly limit: bigint;
  count: bigint;
  constructor(count: bigint, x: bigint) { super(count, x); this.limit = count; this.count = x; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
  Dflt: `export class Dflt extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint = 5n;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
  Arr: `export class Arr extends StatefulSmartContract {
  slots: FixedArray<bigint, 2> = [0n, 0n];
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; this.slots[0] = this.count; assert(this.count <= this.limit); }
}`,
};

function build(name: string): RunarArtifact {
  const r = compile(HEADER + SOURCES[name]!, { fileName: `${name}.runar.ts` });
  if (!r.success || !r.artifact) {
    throw new Error(`${name}: ${r.diagnostics.map(d => d.message).join('; ')}`);
  }
  return r.artifact as unknown as RunarArtifact;
}

const A = '02' + '11'.repeat(32);
const B = '03' + '22'.repeat(32);
// The hidden `_spentOutpointHash` state field, last, as deployed.
const ZERO_32 = '00'.repeat(32);
// OP_RETURN, then count = 1 as num2bin-le8, then that field.
const COUNT_ONE_TAIL = '6a0100000000000000' + ZERO_32;
const COUNT_99_TAIL = '6a6300000000000000' + ZERO_32;

describe('F-0182: state fields are seeded from constructorArgs[ctorParamIndex]', () => {
  it('compiler declares ctorParamIndex from the deploy-time property list', () => {
    const cpi = (n: string) =>
      Object.fromEntries(build(n).stateFields!.map(f => [f.name, [f.index, (f as { ctorParamIndex?: number }).ctorParamIndex]]));
    expect(cpi('Idx')).toEqual({ count: [1, 0], _spentOutpointHash: [3, undefined] });
    expect(cpi('Own')).toEqual({ owner: [1, 0] });
    expect(cpi('Ren')).toEqual({ count: [1, 0], _spentOutpointHash: [3, undefined] });
    expect(cpi('Crs')).toEqual({ count: [1, 1], _spentOutpointHash: [2, undefined] });
    expect(cpi('Dflt')).toEqual({ count: [1, 0], _spentOutpointHash: [3, undefined] });
    // The FixedArray field has an initialValue, so no ctorParamIndex; its
    // two expanded leaves push `count` to declaration index 2.
    expect(cpi('Arr')).toEqual({ slots: [0, undefined], count: [2, 0], _spentOutpointHash: [4, undefined] });
  });

  it('initialized property before the field: (1, 99) deploys count = 1', () => {
    const c = new RunarContract(build('Idx'), [1n, 99n]);
    expect(c.state.count).toBe(1n);
    expect(c.getLockingScript().endsWith(COUNT_ONE_TAIL)).toBe(true);
  });

  it('PubKey state field: the owner key, not the backup key, is deployed', () => {
    const c = new RunarContract(build('Own'), [A, B]);
    expect(c.state.owner).toBe(A);
    // PubKey state is serialized raw (33 bytes, no push header).
    expect(c.getLockingScript().endsWith('6a' + A)).toBe(true);
    expect(c.getLockingScript().includes(B)).toBe(false);
  });

  it('renamed constructor parameter: (1, 99) deploys count = 1', () => {
    const c = new RunarContract(build('Ren'), [1n, 99n]);
    expect(c.state.count).toBe(1n);
    expect(c.getLockingScript().endsWith(COUNT_ONE_TAIL)).toBe(true);
  });

  it('crossed names: param "count" seeds limit, so (99, 1) deploys count = 1', () => {
    const c = new RunarContract(build('Crs'), [99n, 1n]);
    expect(c.state.count).toBe(1n);
    expect(c.getLockingScript().endsWith(COUNT_ONE_TAIL)).toBe(true);
    expect(c.getLockingScript().endsWith(COUNT_99_TAIL)).toBe(false);
  });

  it('initializer overridden by a constructor parameter takes the argument', () => {
    const c = new RunarContract(build('Dflt'), [1n, 99n]);
    expect(c.state.count).toBe(1n);
    expect(c.getLockingScript().endsWith(COUNT_ONE_TAIL)).toBe(true);
  });

  it('FixedArray before the field: count still comes from argument 0', () => {
    const c = new RunarContract(build('Arr'), [1n, 99n]);
    expect(c.state.count).toBe(1n);
    expect(c.state.slots).toEqual([0n, 0n]);
    // State order is declaration order: slots[0], slots[1], count, then the hidden field.
    expect(c.getLockingScript().endsWith('6a' + '00'.repeat(16) + '0100000000000000' + ZERO_32)).toBe(true);
  });

  describe('fail closed on an artifact that does not declare the argument', () => {
    const withField = (patch: Record<string, unknown> | null): RunarArtifact => {
      const a = structuredClone(build('Idx')) as unknown as { stateFields: Record<string, unknown>[] };
      const f = a.stateFields[0]!;
      delete f.ctorParamIndex;
      if (patch) Object.assign(f, patch);
      return a as unknown as RunarArtifact;
    };

    it('refuses a legacy field with neither initialValue nor ctorParamIndex', () => {
      expect(() => new RunarContract(withField(null), [1n, 99n])).toThrow(
        /state field 'count' of Idx has neither initialValue nor ctorParamIndex/,
      );
    });

    it.each([[-1], [2], [1.5], ['0'], [null]])('refuses ctorParamIndex %j', bad => {
      expect(() => new RunarContract(withField({ ctorParamIndex: bad }), [1n, 99n])).toThrow(
        /state field 'count' of Idx has ctorParamIndex .* not a constructor argument position/,
      );
    });

    it('refuses a field carrying both initialValue and ctorParamIndex', () => {
      expect(() =>
        new RunarContract(withField({ ctorParamIndex: 0, initialValue: 0n }), [1n, 99n]),
      ).toThrow(/carries both initialValue and ctorParamIndex/);
    });

    it('refuses a FixedArray state field carrying both initialValue and ctorParamIndex', () => {
      const a = structuredClone(build('Arr')) as unknown as { stateFields: Record<string, unknown>[] };
      a.stateFields[0]!.ctorParamIndex = 0;
      expect(() => new RunarContract(a as unknown as RunarArtifact, [1n, 99n])).toThrow(
        /state field 'slots' of Arr carries both initialValue and ctorParamIndex/,
      );
    });

    it('treats initialValue null as absent: refused as legacy without ctorParamIndex', () => {
      expect(() => new RunarContract(withField({ initialValue: null }), [1n, 99n])).toThrow(
        /state field 'count' of Idx has neither initialValue nor ctorParamIndex/,
      );
    });

    it('treats initialValue null as absent: seeded from ctorParamIndex when present', () => {
      const c = new RunarContract(withField({ initialValue: null, ctorParamIndex: 0 }), [1n, 99n]);
      expect(c.state.count).toBe(1n);
      expect(c.getLockingScript().endsWith(COUNT_ONE_TAIL)).toBe(true);
    });

    it('refuses a FixedArray state field with no array initialValue', () => {
      const a = structuredClone(build('Arr')) as unknown as { stateFields: Record<string, unknown>[] };
      delete a.stateFields[0]!.initialValue;
      expect(() => new RunarContract(a as unknown as RunarArtifact, [1n, 99n])).toThrow(
        /FixedArray state field 'slots' of Arr has no array initialValue/,
      );
    });

    it('still restores a legacy artifact from a UTXO (state comes from the chain)', () => {
      const deployed = new RunarContract(build('Idx'), [1n, 99n]).getLockingScript();
      const restored = RunarContract.fromUtxo(withField(null), {
        txid: '00'.repeat(32),
        outputIndex: 0,
        satoshis: 1000,
        script: deployed,
      });
      expect(restored.state.count).toBe(1n);
    });
  });
});
