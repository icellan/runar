import { afterAll, describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO, buildIrTiers, judge, missingTierIds } from './tier-harness.js';
import { isCiEnv } from '../env.js';
import { compileFromANF, loadANFFromJSON } from '../../packages/runar-compiler/src/index.js';

/**
 * F-0054 (CL-BUG-093, AG-BUG-027) — the TS `--ir` path compiled three call
 * names that no Rúnar surface spells and no other tier accepts:
 * `poseidon2KBPermute`, `poseidon2KBCompress` and `poseidon2MerkleRoot`.
 *
 * Poseidon2 KoalaBear is scoped to the Go tier by project policy (CLAUDE.md,
 * "EVM/STARK proof-system primitives"); the rule for the other tiers is
 * "refuse it, or match Go byte for byte" (conformance/go-only-parity/). Go has
 * no callable builtin of any of these names — its Poseidon2 builtin is
 * `merkleRootPoseidon2KB` — and refuses all three at stack
 * lowering ("call to unknown function"). So there is no Go reference to match,
 * and refusing is the only conforming answer.
 *
 * What TS did instead, measured before the fix: it emitted a script for every
 * probe below. The lowering popped the 16 (or 4) arguments and pushed ONE
 * stack-map slot, while the permute emitter leaves 16 items and compress 8, so
 * every later PICK/ROLL depth in the method was 15 (or 7) slots off. The
 * Merkle arm ran the 3-item emitter with a 4-argument ABI that matches no
 * other tier's `merkleRootPoseidon2KB` (8 leaf limbs + 8*depth sibling limbs +
 * index), and without the canonical-limb gates of F-0046 or Go's root pack.
 *
 * What this proves: every available tier's `--ir` CLI refuses each probe with
 * a non-empty diagnostic (no crash), TS included, and TS's refusal is the
 * policy diagnostic naming the function; the in-process `compileFromANF` API,
 * which runs no loader, refuses the same programs with the same words. Each
 * tier is first seen ACCEPTING the `asm-raw-script` golden through the same
 * argv, so a refusal is not a mis-driven CLI. The Merkle probe additionally
 * has a one-field control: the same IR with `func` set to `merkleRootSha256`
 * (same 4-argument shape) is ACCEPTED by TS, so the refusal is keyed on the
 * name, not on the program shape.
 * What it does NOT prove: anything about `merkleRootPoseidon2KB`, which TS
 * refuses already on both paths (N-403) and other tiers implement; the
 * correctness of the TS Poseidon2 emitter modules themselves (no test in the
 * repo imports them directly); execution of any script; that the six native
 * tiers refuse for the same REASON (only their exit status and a non-empty
 * diagnostic are checked — they already refused before this fix).
 */

const DIR = mkdtempSync(join(tmpdir(), 'f0054-go-only-poseidon2-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));
const ASM_RAW_SCRIPT_CONTROL = join(REPO, 'conformance/tests/asm-raw-script/expected-ir.json');

type Binding = { name: string; value: Record<string, unknown> };

function program(name: string, params: { name: string; type: string }[], body: Binding[]) {
  return {
    contractName: name,
    properties: [],
    methods: [{ name: 'unlock', isPublic: true, params, body }],
  };
}

/** `unlock(s0..s15, x) { assert(<func>(s0..s15) === x) }` */
function sixteenArgProbe(func: string) {
  const params = [...Array.from({ length: 16 }, (_, i) => ({ name: `s${i}`, type: 'bigint' })), { name: 'x', type: 'bigint' }];
  const body: Binding[] = params.map((p, i) => ({ name: `t${i}`, value: { kind: 'load_param', name: p.name } }));
  body.push({ name: 't17', value: { kind: 'call', func, args: Array.from({ length: 16 }, (_, i) => `t${i}`) } });
  body.push({ name: 't18', value: { kind: 'bin_op', op: '===', left: 't17', right: 't16' } });
  body.push({ name: 't19', value: { kind: 'assert', value: 't18' } });
  return program('F0054Probe', params, body);
}

/** `unlock(leaf, proof, index, expected) { assert(<func>(leaf, proof, index, 2) === expected) }` */
function merkleProbe(func: string) {
  const params = [
    { name: 'leaf', type: 'ByteString' },
    { name: 'proof', type: 'ByteString' },
    { name: 'index', type: 'bigint' },
    { name: 'expected', type: 'ByteString' },
  ];
  return program('F0054Probe', params, [
    { name: 't0', value: { kind: 'load_param', name: 'leaf' } },
    { name: 't1', value: { kind: 'load_param', name: 'proof' } },
    { name: 't2', value: { kind: 'load_param', name: 'index' } },
    { name: 't3', value: { kind: 'load_const', value: 2 } },
    { name: 't4', value: { kind: 'call', func, args: ['t0', 't1', 't2', 't3'] } },
    { name: 't5', value: { kind: 'load_param', name: 'expected' } },
    { name: 't6', value: { kind: 'bin_op', op: '===', left: 't4', right: 't5' } },
    { name: 't7', value: { kind: 'assert', value: 't6' } },
  ]);
}

const PROBES: { func: string; ir: ReturnType<typeof program> }[] = [
  { func: 'poseidon2KBPermute', ir: sixteenArgProbe('poseidon2KBPermute') },
  { func: 'poseidon2KBCompress', ir: sixteenArgProbe('poseidon2KBCompress') },
  { func: 'poseidon2MerkleRoot', ir: merkleProbe('poseidon2MerkleRoot') },
];

function write(name: string, ir: unknown): string {
  const p = join(DIR, `${name}.ir.json`);
  writeFileSync(p, JSON.stringify(ir));
  return p;
}

/** The policy refusal, as TS words it (shared by the CLI and the API). */
const policyRe = (func: string) =>
  new RegExp(`call to unknown function "${func}".*scoped to the Go tier by project policy`, 's');

const ALL_TIERS = buildIrTiers();
const TIERS = ALL_TIERS.filter((t) => t.cmd !== null);

describe('F-0054: Go-only Poseidon2 KoalaBear call names on the --ir path', () => {
  it('the matrix is not empty and includes TS', () => {
    expect(TIERS.map((t) => t.id)).toContain('ts');
    if (isCiEnv(process.env)) expect(missingTierIds(ALL_TIERS)).toEqual([]);
  });

  for (const tier of TIERS) {
    it(`${tier.id} ACCEPTS the asm-raw-script control IR (else its refusals are vacuous)`, () => {
      expect(judge(tier, ASM_RAW_SCRIPT_CONTROL).verdict).toBe('accepted');
    });

    for (const { func, ir } of PROBES) {
      it(`${tier.id} refuses an --ir call to ${func} (F-0054)`, () => {
        const { verdict, diag } = judge(tier, write(func, ir));
        expect(verdict, `${tier.id} accepted ${func}: ${diag.slice(0, 200)}`).toBe('rejected');
        if (tier.id === 'ts') expect(diag).toMatch(policyRe(func));
        // Refused for the NAME, not the probe's shape. Zig's IR loader is an
        // error-enum channel with no payload, so its name is the error kind.
        else if (tier.id === 'zig') expect(diag).toMatch(/InvalidBuiltin/);
        else expect(diag).toContain(func);
      });
    }
  }

  for (const { func, ir } of PROBES) {
    it(`TS compileFromANF (no loader) refuses ${func} with the policy diagnostic (F-0054)`, () => {
      const anf = loadANFFromJSON(readFileSync(write(`${func}-api`, ir), 'utf8'));
      expect(() => compileFromANF(anf, { disableConstantFolding: true })).toThrow(policyRe(func));
    });
  }

  // AG-BUG-027 asked for `merkleRootPoseidon2KB` (the real Go name) to be
  // byte-identical with Go or explicitly unsupported. TS has no lowering for
  // it: a well-formed depth-1 call (8 leaf + 8 sibling limbs + index + depth,
  // 18 args, so the loader's arity rule passes) is refused at lowering.
  it('TS --ir refuses a well-formed merkleRootPoseidon2KB call (no lowering, no stack corruption)', () => {
    const params = [...Array.from({ length: 17 }, (_, i) => ({ name: `l${i}`, type: 'bigint' })), { name: 'r', type: 'bigint' }];
    const body: Binding[] = params.map((p, i) => ({ name: `t${i}`, value: { kind: 'load_param', name: p.name } }));
    body.push({ name: 't18', value: { kind: 'load_const', value: 1 } });
    body.push({ name: 't19', value: { kind: 'call', func: 'merkleRootPoseidon2KB', args: [...Array.from({ length: 17 }, (_, i) => `t${i}`), 't18'] } });
    body.push({ name: 't20', value: { kind: 'bin_op', op: '===', left: 't19', right: 't17' } });
    body.push({ name: 't21', value: { kind: 'assert', value: 't20' } });
    const anf = loadANFFromJSON(JSON.stringify(program('F0054Probe', params, body)));
    expect(() => compileFromANF(anf, { disableConstantFolding: true })).toThrow(
      /Unknown builtin function: merkleRootPoseidon2KB/,
    );
  });

  it('control: the Merkle probe with func merkleRootSha256 (one field changed) compiles in TS', () => {
    const anf = loadANFFromJSON(readFileSync(write('merkleRootSha256-control', merkleProbe('merkleRootSha256')), 'utf8'));
    expect(compileFromANF(anf, { disableConstantFolding: true }).scriptHex).toMatch(/^[0-9a-f]+$/);
  });
});
