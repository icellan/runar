/**
 * GAP-302 — sighash-type pinning in the auto-injected stateful covenant.
 *
 * Stateful contracts auto-inject `assert(extractSigHashType(txPreimage) === 0x41)`
 * (SIGHASH_ALL | SIGHASH_FORKID) right after the `checkPreimage` assertion.
 * Without it, a spend could use a permissive sighash flag (ANYONECANPAY /
 * SINGLE / NONE) that zeroes out preimage fields a contract may read
 * (extractAmount / extractHashPrevouts / extractSequence).
 *
 * These tests prove (a) the compiled sighash-type check accepts 0x41 and
 * rejects every other flag, exercised directly through the off-chain ScriptVM,
 * and (b) the check is actually auto-injected into stateful contracts.
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { ScriptVM } from '../vm/script-vm.js';
import { afterPreimageChecks } from './helpers/after-preimage-checks.js';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) out[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  return out;
}

function compileHex(source: string, fileName: string, constructorArgs?: Record<string, string>): string {
  const r = compile(source, { fileName, constructorArgs });
  if (!r.success || !r.scriptHex) {
    const errs = r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message).join('\n');
    throw new Error(`compile failed: ${errs}`);
  }
  return r.scriptHex;
}

describe('GAP-302 sighash-type pinning', () => {
  // A stateless guard exercising exactly the codegen the auto-injection emits:
  // extractSigHashType(p) === 0x41. The preimage body is arbitrary — only the
  // trailing 4-byte sighashType field is read.
  //
  // The preimage is a parameter the method asserts with checkPreimage() first
  // (GK-GAP-010; a readonly SigHashPreimage property is refused, R3-GK010-GAPS),
  // and a synthetic preimage cannot pass that check. So the lock under test is
  // the code AFTER the check, split off by an exact structural match
  // (`OP_DUP OP_CODESEPARATOR <blob> OP_VERIFY`, see
  // helpers/after-preimage-checks.ts), run on the pushed preimage: the
  // compiled bytes on the stack an accepting checkPreimage leaves.
  const guardSource = `
import { SmartContract, assert, SigHashPreimage, checkPreimage, extractSigHashType } from 'runar-lang';

class SigGuard extends SmartContract {
  constructor() { super(); }
  public unlock(p: SigHashPreimage) {
    assert(checkPreimage(p));
    assert(extractSigHashType(p) === 0x41n);
  }
}
`;

  function runGuard(sighashTailLE: string): boolean {
    const preimage = 'ab'.repeat(120) + sighashTailLE; // body || sighashType(4 LE)
    const lock = afterPreimageChecks(compileHex(guardSource, 'SigGuard.runar.ts'), ['76ab']);
    const unlock = `4c${(preimage.length / 2).toString(16)}${preimage}`; // OP_PUSHDATA1 (124 bytes)
    const vm = new ScriptVM();
    return vm.execute(hexToBytes(unlock), hexToBytes(lock)).success;
  }

  it('accepts SIGHASH_ALL | FORKID (0x41)', () => {
    expect(runGuard('41000000')).toBe(true);
  });

  it('rejects a tampered sighash type (0x42)', () => {
    expect(runGuard('42000000')).toBe(false);
  });

  it('rejects SIGHASH_NONE | FORKID (0x42 is NONE|FORKID; test SINGLE|ANYONECANPAY|FORKID 0xc3)', () => {
    // 0xc3 = SIGHASH_SINGLE(0x03) | SIGHASH_ANYONECANPAY(0x80) | FORKID(0x40)
    expect(runGuard('c3000000')).toBe(false);
  });

  it('rejects ANYONECANPAY | ALL | FORKID (0xc1)', () => {
    expect(runGuard('c1000000')).toBe(false);
  });

  it('rejects a zero sighash type (0x00)', () => {
    expect(runGuard('00000000')).toBe(false);
  });

  // The auto-injection itself: every stateful method must carry the
  // sighash-type pin, regardless of whether it declares outputs.
  // F-1548: the pinned VALUE, from docs/language-reference.md ("One
  // continuation per input"): mutate-only methods commit to SINGLE|FORKID,
  // a method that declares its own output to ALL|FORKID.
  it.each([
    ['a mutate-only method', 'this.count++;', 0x43n],
    ['a method with addOutput', 'this.addOutput(1000n, this.count + 1n);', 0x41n],
  ])('auto-injects the sighash-type pin into %s', (_label, body, pinned) => {
    const counter = `
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public increment() { ${body} }
}
`;
    const r = compile(counter, { fileName: 'Counter.runar.ts', disableConstantFolding: true });
    expect(r.success).toBe(true);
    const bindings = r.anf!.methods.find((m) => m.name === 'increment')!.body;
    const value = (name: string) => bindings.find((b) => b.name === name)!.value;
    const pins = bindings.flatMap((b) => {
      const v = b.value;
      if (v.kind !== 'bin_op' || v.op !== '===') return [];
      const left = value(v.left);
      if (left.kind !== 'call' || left.func !== 'extractSigHashType') return [];
      const right = value(v.right);
      // The comparison has to be asserted, or it pins nothing.
      expect(bindings.some((a) => a.value.kind === 'assert' && a.value.value === b.name)).toBe(true);
      return right.kind === 'load_const' ? [right.value] : [];
    });
    expect(pins).toEqual([pinned]);
  });
});
