import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildIrTiers, type Tier } from './tier-harness.js';

/**
 * F-0209 -- the constructor ABI of an artifact compiled from an ANF IR.
 *
 * `constructorSlots[].paramIndex` counts the properties without an initial
 * value. Zig took `abi.constructor.params` from the IR's `constructor` method
 * instead, so an IR with those params swapped gave an ABI whose first argument
 * landed in the second property's slot.
 *
 * WHAT THIS PROVES: six tiers write [h: Sha256, k: bigint] and the slots
 * [0, 1] for a constructor method with its params in order, swapped, cut short,
 * wrongly typed or missing. With an initialized FixedArray before them, the
 * slot of `h` still selects the ABI param `h` in all six. Zig refuses the same
 * IR when the array elements have no initial value.
 *
 * WHAT IT DOES NOT PROVE: that the other five handle uninitialized elements:
 * they group them into one ABI param while the slots count each one. Anything about TypeScript, whose `--from-ir` artifact
 * has no ABI. Anything about a `runar-zig` not built from this source.
 */

const H = { name: 'h', type: 'Sha256' };
const K = { name: 'k', type: 'bigint' };
const CONSTRUCTORS: Record<string, { name: string; type: string }[] | null> = {
  'in order': [H, K],
  swapped: [K, H],
  'cut short': [H],
  'wrongly typed': [{ name: 'h', type: 'bigint' }, K],
  missing: null,
};

function irWith(params: { name: string; type: string }[] | null) {
  const b = (name: string, value: object) => ({ name, value });
  const constructor = params && { name: 'constructor', isPublic: false, params, body: [] };
  return {
    contractName: 'C',
    parentClass: 'SmartContract',
    properties: [{ ...H, readonly: true }, { ...K, readonly: true }],
    methods: [
      ...(constructor ? [constructor] : []),
      {
        name: 'go',
        isPublic: true,
        params: [{ name: 'p', type: 'ByteString' }, { name: 'x', type: 'bigint' }],
        body: [
          b('t0', { kind: 'load_param', name: 'p' }),
          b('t1', { kind: 'call', func: 'sha256', args: ['t0'] }),
          b('t2', { kind: 'load_prop', name: 'h' }),
          b('t3', { kind: 'bin_op', op: '===', left: 't1', right: 't2', result_type: 'bytes' }),
          b('t4', { kind: 'assert', value: 't3' }),
          b('t5', { kind: 'load_param', name: 'x' }),
          b('t6', { kind: 'load_prop', name: 'k' }),
          b('t7', { kind: 'bin_op', op: '>', left: 't5', right: 't6' }),
          b('t8', { kind: 'assert', value: 't7' }),
        ],
      },
    ],
  };
}

/** `arr__0`, `arr__1`, h, k, with a method that reads only `h`. */
function arrayIr(initialized: boolean) {
  const ir: any = irWith([H, K]);
  ir.properties.unshift(
    ...[0, 1].map((index) => ({
      name: `arr__${index}`,
      type: 'bigint',
      readonly: true,
      ...(initialized ? { initialValue: 3 } : {}),
      syntheticArrayChain: [{ base: 'arr', index, length: 2 }],
    })),
  );
  const go = ir.methods[1];
  go.params = go.params.slice(0, 1);
  go.body = go.body.slice(0, 5);
  return ir;
}

const TIERS = buildIrTiers().filter((t) => t.id !== 'ts');

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0209-ctor-abi-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function artifactFromIr(tier: Tier, irFile: string): any {
  if (tier.cmd === null) throw new Error(`${tier.id}: compiler not built`);
  const out = `${irFile}.${tier.id}.json`;
  const args =
    tier.id === 'zig' ? ['compile-ir', irFile]
    : tier.id === 'java' ? ['--ir', irFile, '--emit-artifact', out]
    : ['--ir', irFile];
  const r = spawnSync(tier.cmd, [...tier.prefix, ...args], {
    cwd: tier.cwd, timeout: tier.timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) throw new Error(`${tier.id}: exit ${r.status}: ${r.stderr}`);
  return JSON.parse(tier.id === 'java' ? readFileSync(out, 'utf8') : r.stdout);
}

describe('F-0209: the constructor ABI of an IR input follows the properties', () => {
  it('has all six tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(TIERS).toHaveLength(6);
  });

  for (const [shape, params] of Object.entries(CONSTRUCTORS)) {
    for (const tier of TIERS) {
      it(`${tier.id}: constructor params ${shape}`, () => {
        const irFile = join(dir, `${shape.replace(/ /g, '-')}.ir.json`);
        writeFileSync(irFile, JSON.stringify(irWith(params)));
        const artifact = artifactFromIr(tier, irFile);
        expect(artifact.abi.constructor.params).toEqual([H, K]);
        expect(artifact.constructorSlots.map((s: any) => s.paramIndex)).toEqual([0, 1]);
      }, 200_000);
    }
  }

  for (const tier of TIERS) {
    it(`${tier.id}: the slot of h selects the ABI param h after an initialized FixedArray`, () => {
      const irFile = join(dir, 'array.ir.json');
      writeFileSync(irFile, JSON.stringify(arrayIr(true)));
      const artifact = artifactFromIr(tier, irFile);
      const { params } = artifact.abi.constructor;
      expect(params).toEqual([H, K]);
      expect(artifact.constructorSlots.map((s: any) => params[s.paramIndex].name)).toEqual(['h']);
    }, 200_000);
  }

  it('zig: refuses an uninitialized FixedArray element', () => {
    const irFile = join(dir, 'array-uninitialized.ir.json');
    writeFileSync(irFile, JSON.stringify(arrayIr(false)));
    const zig = TIERS.find((t) => t.id === 'zig')!;
    expect(() => artifactFromIr(zig, irFile)).toThrow(/a constructor parameter cannot be a FixedArray/);
  }, 200_000);
});
