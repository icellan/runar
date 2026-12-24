import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';
import { compile } from 'runar-compiler';
import { ScriptVM, runStatelessSigned, testKey } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'MultiSig2of3.runar.ts'), 'utf8');

// Mock 33-byte compressed pubkeys and signatures. checkMultiSig is mocked
// in the interpreter — these are placeholders for shape only.
const PK1 = '02' + 'aa'.repeat(32);
const PK2 = '02' + 'bb'.repeat(32);
const PK3 = '02' + 'cc'.repeat(32);
const SIG1 = '30' + '11'.repeat(35);
const SIG2 = '30' + '22'.repeat(35);
const SIG_WRONG = '30' + '99'.repeat(35);

function encodePush(hex: string): string {
  const n = hex.length / 2;
  if (n === 0) return '00';
  if (n < 0x4c) return n.toString(16).padStart(2, '0') + hex;
  if (n < 0x100) return '4c' + n.toString(16).padStart(2, '0') + hex;
  throw new Error('push too large');
}

function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function buildLockingScript(pks: [string, string, string]): string {
  const r = compile(source);
  if (!r.success || !r.scriptHex || !r.artifact) throw new Error('compile failed');
  let s = r.scriptHex.toLowerCase();
  const sorted = [...(r.artifact.constructorSlots ?? [])].sort((a, b) => b.byteOffset - a.byteOffset);
  for (const slot of sorted) {
    const enc = encodePush(pks[slot.paramIndex]!);
    const off = slot.byteOffset * 2;
    s = s.slice(0, off) + enc + s.slice(off + 2);
  }
  return s;
}

describe('MultiSig2of3 (TS)', () => {
  it('the interpreter refuses checkMultiSig (it cannot verify a signature set); spendability is the ScriptVM block below', () => {
    const contract = TestContract.fromSource(source, { pk1: PK1, pk2: PK2, pk3: PK3 });
    const result = contract.call('unlock', { sig1: SIG1, sig2: SIG2 });
    // R-112: this used to assert `typeof result.success === 'boolean'`, which is
    // true of every possible outcome — and the outcome was fixed anyway, because
    // the interpreter's checkMultiSig answered a hardcoded `false`. It refuses
    // now, and the surface path dies earlier still on the array literal; either
    // way the interpreter has no opinion about this contract, and the assertion
    // says so. Real spendability is the ScriptVM block below.
    expect(result.success).toBe(false);
    expect(String(result.error)).toMatch(/not supported|checkMultiSig/i);
  });

  // F-1265: the test above is about the INTERPRETER's refusal, not about what the
  // compiler emits. This one reads the compiled artifact itself: exactly one
  // OP_CHECKMULTISIG, closing the script, fed a signature count of 2 and a key
  // count of 3 with the three keys pulled from the constructor slots, and the
  // slots bound pk1, pk2, pk3 in ascending offset order. Not proved here: that
  // the signatures verify (the ScriptVM tests below own that).
  it('the compiled script ends in OP_CHECKMULTISIG over 2 signatures and 3 constructor keys, bound in order', () => {
    const r = compile(source);
    expect(r.success, (r.diagnostics ?? []).map((d) => d.message).join('; ')).toBe(true);
    const ops = r.artifact!.asm.split(/\s+/);
    expect(ops.filter((o) => o === 'OP_CHECKMULTISIG')).toHaveLength(1);
    expect(ops[ops.length - 1]).toBe('OP_CHECKMULTISIG');
    // ... OP_2 <three key fetches> OP_3 OP_CHECKMULTISIG: m = 2, n = 3.
    expect(ops.slice(-9).join(' ')).toBe(
      'OP_2 OP_6 OP_ROLL OP_6 OP_ROLL OP_6 OP_ROLL OP_3 OP_CHECKMULTISIG',
    );
    const slots = r.artifact!.constructorSlots ?? [];
    expect(slots.map((s) => [s.name, s.paramIndex])).toEqual([
      ['pk1', 0],
      ['pk2', 1],
      ['pk3', 2],
    ]);
    const offsets = slots.map((s) => s.byteOffset);
    expect([...offsets].sort((a, b) => a - b)).toEqual(offsets);
  });

  it('exposes all three pubkeys as readonly state', () => {
    const contract = TestContract.fromSource(source, { pk1: PK1, pk2: PK2, pk3: PK3 });
    expect(contract.state.pk1).toBeDefined();
    expect(contract.state.pk2).toBeDefined();
    expect(contract.state.pk3).toBeDefined();
  });

  // -----------------------------------------------------------------
  // BUG-009 / BUG-003 regression — these execute the COMPILED locking
  // script through ScriptVM (a wrapper around @bsv/sdk's `Spend`, i.e. real
  // secp256k1), not the interpreter. Before the fix any input passed (the
  // script was structurally OP_TRUE). See packages/runar-compiler/src/
  // __tests__/checkmultisig-stack-layout.test.ts for the layout-level coverage.
  // -----------------------------------------------------------------

  it('rejects all-empty signatures', () => {
    const locking = buildLockingScript([PK1, PK2, PK3]);
    const unlocking = encodePush('') + encodePush('');
    const vm = new ScriptVM();
    const r = vm.execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  it('rejects below-threshold (one valid sig, one garbage)', () => {
    const locking = buildLockingScript([PK1, PK2, PK3]);
    const unlocking = encodePush(SIG1) + encodePush(SIG_WRONG);
    const vm = new ScriptVM();
    const r = vm.execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  it('rejects sigs in wrong order (sig2 before sig1)', () => {
    const locking = buildLockingScript([PK1, PK2, PK3]);
    const unlocking = encodePush(SIG2) + encodePush(SIG1); // swapped
    const vm = new ScriptVM();
    const r = vm.execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  it('accepts a valid 2-of-3 unlock (REAL secp256k1 signatures)', () => {
    // ScriptVM wraps @bsv/sdk's `Spend`, so OP_CHECKMULTISIG is real ECDSA and
    // no mock can make a placeholder signature pass. `runStatelessSigned`
    // compiles with real pubkeys baked in, builds the real BIP-143 sighash and
    // produces real DER signatures. `checkInterpreter: false` — the ANF
    // interpreter does not model checkMultiSig.
    const res = runStatelessSigned({
      source,
      fileName: 'MultiSig2of3.runar.ts',
      method: 'unlock',
      args: [{ signWith: 'alice' }, { signWith: 'bob' }],
      constructorArgs: {
        pk1: testKey('alice').pubKey,
        pk2: testKey('bob').pubKey,
        pk3: testKey('charlie').pubKey,
      },
      checkInterpreter: false,
    });
    expect(res.vmAccepted).toBe(true);
  });

  // -----------------------------------------------------------------
  // F-0843: signer-backed matrix. The garbage-filler negatives above
  // (SIG1 = 0x30 + 0x11..., SIG_WRONG) fail on encoding or verification
  // whatever the layout, so "wrong order", "below threshold" and "unrelated
  // signature" are not isolated by them. Every case below uses real DER
  // signatures from named test keys (or a genuinely empty slot), so the
  // verdict comes from OP_CHECKMULTISIG's ordered walk / threshold rule.
  // -----------------------------------------------------------------

  function runSigned(
    keys: [string, string, string],
    signers: [string | null, string | null],
  ) {
    return runStatelessSigned({
      source,
      fileName: 'MultiSig2of3.runar.ts',
      method: 'unlock',
      args: signers.map((n) => (n === null ? new Uint8Array(0) : { signWith: n })),
      constructorArgs: {
        pk1: testKey(keys[0]).pubKey,
        pk2: testKey(keys[1]).pubKey,
        pk3: testKey(keys[2]).pubKey,
      },
      checkInterpreter: false,
    });
  }

  const COMMITTED: [string, string, string] = ['alice', 'bob', 'charlie'];

  it('signed matrix: accepts the ordered committed pair (alice, bob)', () => {
    const r = runSigned(COMMITTED, ['alice', 'bob']);
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(true);
  });

  it.each([
    ['reversed valid signatures (bob, alice)', ['bob', 'alice']],
    ['one valid signature repeated (alice, alice)', ['alice', 'alice']],
    ['one valid signature and one empty slot (alice, empty)', ['alice', null]],
    ['one empty slot and one valid signature (empty, bob)', [null, 'bob']],
    ['one uncommitted signer (alice, dave)', ['alice', 'dave']],
  ] as Array<[string, [string | null, string | null]]>)(
    'signed matrix: rejects %s through the NULLFAIL rule of OP_CHECKMULTISIG',
    (_name, signers) => {
      const r = runSigned(COMMITTED, signers);
      expect(r.reachedEngine).toBe(true);
      expect(r.vmAccepted).toBe(false);
      expect(r.vmError).toMatch(/NULLFAIL/);
    },
  );

  it('signed matrix: a key set with alice committed twice is satisfied by (alice, alice) (duplicate-key hazard)', () => {
    // Documents the hazard, not a feature: the compiler accepts pk1 == pk2 and
    // the script is consensus-valid, so one holder satisfies this "2-of-3".
    const r = runSigned(['alice', 'alice', 'charlie'], ['alice', 'alice']);
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(true);
  });
});
