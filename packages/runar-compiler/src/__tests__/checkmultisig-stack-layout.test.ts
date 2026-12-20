import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../index.js';
// @ts-expect-error vitest resolves this via alias
import { ScriptVM, runStatelessSigned, testKey } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// BUG-009 regression: checkMultiSig stack layout must place sigs, sig-count,
// pubkeys, pubkey-count, and the dummy at the correct depths so that
// OP_CHECKMULTISIG actually runs the signature verification loop.
//
// Before the fix the locking script was structurally OP_TRUE: it accepted any
// (or no) signatures because nSigs was read off as 0 from a stray empty-bytes
// slot. See _review/BUG-003-finding.md (sibling worktree) for the original
// trace.
//
// The accept/reject cases used to be driven by a mocked `checkSigCallback` on
// the hand-rolled ScriptVM. That VM is now a wrapper around the upstream
// @bsv/sdk `Spend` engine, which performs REAL secp256k1 verification, so:
//   - the STRUCTURAL assertions still step the script through ScriptVM;
//   - the ACCEPT cases go through `runStatelessSigned`, which builds real DER
//     signatures over the real BIP-143 sighash;
//   - the REJECT cases stay on ScriptVM — malformed/garbage signatures are now
//     rejected by real crypto instead of by a mock that could be told to lie.
// ---------------------------------------------------------------------------

/** 33-byte compressed pubkey placeholders (constructor args) for the
 *  STRUCTURAL / reject cases, where no valid signature exists anyway. */
const PK1 = new Uint8Array(33); PK1[0] = 0x02; PK1.fill(0xaa, 1);
const PK2 = new Uint8Array(33); PK2[0] = 0x02; PK2.fill(0xbb, 1);
const PK3 = new Uint8Array(33); PK3[0] = 0x02; PK3.fill(0xcc, 1);

/** DER-shaped signature placeholders (varied lengths to expose mis-pops). */
const SIG1 = new Uint8Array(72); SIG1[0] = 0x30; SIG1.fill(0x11, 1);
const SIG2 = new Uint8Array(72); SIG2[0] = 0x30; SIG2.fill(0x22, 1);
const SIG3 = new Uint8Array(72); SIG3[0] = 0x30; SIG3.fill(0x33, 1);

function bytesToHex(b: Uint8Array): string {
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Encode bytes as a Bitcoin Script push. */
function encodePush(b: Uint8Array): string {
  const n = b.length;
  if (n === 0) return '00';
  if (n < 0x4c) return n.toString(16).padStart(2, '0') + bytesToHex(b);
  if (n < 0x100) return '4c' + n.toString(16).padStart(2, '0') + bytesToHex(b);
  throw new Error('push too large for test');
}

/** Compile MultiSig2of3, splice constructor args, and return the substituted
 *  locking script hex (no state, since the contract is stateless). */
function buildMultiSigLockingScript(pks: [Uint8Array, Uint8Array, Uint8Array]): string {
  const source = readFileSync(
    join(__dirname, '../../../../examples/ts/multisig-2of3/MultiSig2of3.runar.ts'),
    'utf8',
  );
  const result = compile(source);
  if (!result.success || !result.scriptHex || !result.artifact) {
    throw new Error('compile failed');
  }
  let script = result.scriptHex.toLowerCase();

  const slots = result.artifact.constructorSlots ?? [];
  // Descending byte-offset order so earlier splices don't shift later ones.
  const sorted = [...slots].sort((a, b) => b.byteOffset - a.byteOffset);
  for (const slot of sorted) {
    const arg = pks[slot.paramIndex]!;
    const enc = encodePush(arg);
    const hexOffset = slot.byteOffset * 2;
    // Replace the 1-byte OP_0 placeholder (2 hex chars) with the encoded value.
    script = script.slice(0, hexOffset) + enc + script.slice(hexOffset + 2);
  }
  return script;
}

/** Build an unlocking script that pushes the supplied sigs in order. */
function buildUnlockingScript(sigs: Uint8Array[]): string {
  return sigs.map(encodePush).join('');
}

/** Step the script through ScriptVM, return the stack snapshots at every
 *  step keyed by the executed opcode name. */
function stepAll(unlocking: string, locking: string) {
  const vm = new ScriptVM();
  vm.loadHex(unlocking, locking);
  const steps: { opcode: string; mainStack: Uint8Array[] }[] = [];
  while (true) {
    const s = vm.step();
    if (!s) break;
    steps.push({ opcode: s.opcode, mainStack: s.mainStack });
    if (s.error) break;
  }
  return steps;
}

describe('BUG-009: checkMultiSig stack layout', () => {
  it('compiles MultiSig2of3 to a real OP_CHECKMULTISIG layout, not OP_TRUE', () => {
    const script = buildMultiSigLockingScript([PK1, PK2, PK3]);
    // The pre-fix layout was 13 bytes of nonsense ending in OP_CHECKMULTISIG.
    // The fixed layout pushes 3 pubkeys (3 * 34 bytes = 102 bytes) plus a few
    // opcodes for sig/key counts, dummy, and ROLLs.
    expect(script.length / 2).toBeGreaterThan(100);
    expect(script.endsWith('ae')).toBe(true); // OP_CHECKMULTISIG
  });

  it('places the right items at the right depths when stepped through ScriptVM', () => {
    const locking = buildMultiSigLockingScript([PK1, PK2, PK3]);
    const unlocking = buildUnlockingScript([SIG1, SIG2]);
    const steps = stepAll(unlocking, locking);

    // Find the OP_CHECKMULTISIG step and look at the stack JUST BEFORE it.
    const cmsIdx = steps.findIndex(s => s.opcode === 'OP_CHECKMULTISIG');
    expect(cmsIdx).toBeGreaterThan(0);
    const beforeStack = steps[cmsIdx - 1]!.mainStack;
    // Layout bottom -> top:
    //   dummy(empty) | sig1 | sig2 | 2 | pk1 | pk2 | pk3 | 3
    expect(beforeStack.length).toBeGreaterThanOrEqual(8);
    const top8 = beforeStack.slice(-8);
    expect(bytesToHex(top8[0]!)).toBe(''); // dummy = empty bytes (OP_0)
    expect(bytesToHex(top8[1]!)).toBe(bytesToHex(SIG1));
    expect(bytesToHex(top8[2]!)).toBe(bytesToHex(SIG2));
    expect(bytesToHex(top8[3]!)).toBe('02'); // OP_2 -> minimal-num 0x02
    expect(bytesToHex(top8[4]!)).toBe(bytesToHex(PK1));
    expect(bytesToHex(top8[5]!)).toBe(bytesToHex(PK2));
    expect(bytesToHex(top8[6]!)).toBe(bytesToHex(PK3));
    expect(bytesToHex(top8[7]!)).toBe('03'); // OP_3
  });

  it('REJECTS DER-shaped but invalid signatures (real ECDSA, no mock)', () => {
    const locking = buildMultiSigLockingScript([PK1, PK2, PK3]);
    const unlocking = buildUnlockingScript([SIG1, SIG2]);
    const r = new ScriptVM().execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  it('REJECTS all-empty signatures', () => {
    const locking = buildMultiSigLockingScript([PK1, PK2, PK3]);
    const unlocking = encodePush(new Uint8Array(0)) + encodePush(new Uint8Array(0));
    const r = new ScriptVM().execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  it('REJECTS a single signature pushed twice (below threshold via dup)', () => {
    const locking = buildMultiSigLockingScript([PK1, PK2, PK3]);
    const unlocking = buildUnlockingScript([SIG1, SIG1]);
    const r = new ScriptVM().execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  it('REJECTS an unrelated third signature (SIG3 was never a committed key)', () => {
    const locking = buildMultiSigLockingScript([PK1, PK2, PK3]);
    const unlocking = buildUnlockingScript([SIG3, SIG2]);
    const r = new ScriptVM().execute(hexToBytes(unlocking), hexToBytes(locking));
    expect(r.success).toBe(false);
  });

  // ---------------------------------------------------------------------------
  // Real-crypto accept/reject. `runStatelessSigned` compiles the contract with
  // the given pubkeys baked in, builds the real BIP-143 sighash, produces real
  // DER signatures from the named test keys, and validates on @bsv/sdk `Spend`.
  // `checkInterpreter: false` — the ANF interpreter does not model checkMultiSig.
  // ---------------------------------------------------------------------------

  const MULTISIG_SOURCE = readFileSync(
    join(__dirname, '../../../../examples/ts/multisig-2of3/MultiSig2of3.runar.ts'),
    'utf8',
  );

  function runRealMultiSig(
    keyNames: [string, string, string],
    signers: [string, string],
  ): boolean {
    const res = runStatelessSigned({
      source: MULTISIG_SOURCE,
      fileName: 'MultiSig2of3.runar.ts',
      method: 'unlock',
      args: [{ signWith: signers[0] }, { signWith: signers[1] }],
      constructorArgs: {
        pk1: testKey(keyNames[0]).pubKey,
        pk2: testKey(keyNames[1]).pubKey,
        pk3: testKey(keyNames[2]).pubKey,
      },
      checkInterpreter: false,
    });
    return res.vmAccepted;
  }

  it('ACCEPTS a real 2-of-3 unlock (sig1->pk1, sig2->pk2)', () => {
    expect(runRealMultiSig(['alice', 'bob', 'charlie'], ['alice', 'bob'])).toBe(true);
  });

  it('ACCEPTS a real 2-of-3 unlock (sig1->pk1, sig2->pk3)', () => {
    expect(runRealMultiSig(['alice', 'bob', 'charlie'], ['alice', 'charlie'])).toBe(true);
  });

  it('ACCEPTS a real 2-of-3 unlock (sig1->pk2, sig2->pk3)', () => {
    expect(runRealMultiSig(['alice', 'bob', 'charlie'], ['bob', 'charlie'])).toBe(true);
  });

  it('REJECTS real sigs supplied out of committed-key order (pk2 then pk1)', () => {
    // OP_CHECKMULTISIG walks the key array forward, so signatures must appear
    // in the same relative order as their committed pubkeys.
    expect(runRealMultiSig(['alice', 'bob', 'charlie'], ['bob', 'alice'])).toBe(false);
  });

  it('REJECTS a real signature from a key that is not committed', () => {
    expect(runRealMultiSig(['alice', 'bob', 'charlie'], ['alice', 'dave'])).toBe(false);
  });

  // F-0843: signer-backed negatives for the cases the garbage-filler tests in
  // the example suites cannot isolate. Every spend below carries only real
  // DER signatures (or a genuinely empty slot), so the rejection comes from
  // OP_CHECKMULTISIG's ordered-walk / threshold semantics, not from encoding.
  // The engine verdict is pinned too: a failing real signature must trip the
  // NULLFAIL rule inside OP_CHECKMULTISIG (reachedEngine === true), not a
  // harness error before the script ran.
  function runRealMultiSigDetailed(
    keyNames: [string, string, string],
    signers: [string | null, string | null],
  ) {
    return runStatelessSigned({
      source: MULTISIG_SOURCE,
      fileName: 'MultiSig2of3.runar.ts',
      method: 'unlock',
      args: signers.map((n) => (n === null ? new Uint8Array(0) : { signWith: n })),
      constructorArgs: {
        pk1: testKey(keyNames[0]).pubKey,
        pk2: testKey(keyNames[1]).pubKey,
        pk3: testKey(keyNames[2]).pubKey,
      },
      checkInterpreter: false,
    });
  }

  it('REJECTS the same real signature twice against distinct committed keys (alice, alice)', () => {
    // One holder cannot satisfy 2-of-3 by repeating a signature: each
    // signature consumes the key it matched, and alice's key appears once.
    const r = runRealMultiSigDetailed(['alice', 'bob', 'charlie'], ['alice', 'alice']);
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(false);
    expect(r.vmError).toMatch(/NULLFAIL/);
  });

  it('REJECTS below-threshold: one real valid signature and one empty slot (alice, empty)', () => {
    const r = runRealMultiSigDetailed(['alice', 'bob', 'charlie'], ['alice', null]);
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(false);
    expect(r.vmError).toMatch(/NULLFAIL/);
  });

  it('REJECTS below-threshold: an empty slot then one real valid signature (empty, bob)', () => {
    const r = runRealMultiSigDetailed(['alice', 'bob', 'charlie'], [null, 'bob']);
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(false);
    expect(r.vmError).toMatch(/NULLFAIL/);
  });

  it('ACCEPTS (alice, alice) when alice is committed under TWO pubkey slots: the duplicate-key hazard', () => {
    // Documents the hazard, not a feature: the compiler accepts a key set with
    // pk1 == pk2 and the script is consensus-valid, so a single holder
    // satisfies this "2-of-3". Contrast with the REJECTS (alice, alice) case
    // above, whose only difference is that bob sits in the second slot.
    const r = runRealMultiSigDetailed(['alice', 'alice', 'charlie'], ['alice', 'alice']);
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(true);
  });
});
