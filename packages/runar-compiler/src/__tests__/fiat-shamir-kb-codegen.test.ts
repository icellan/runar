/**
 * F-0066 (CL-BUG-243, AG-BUG-028): FiatShamirState.emitCheckWitness must not
 * leave a phantom slot on the KBTracker's name stack.
 *
 * The final rawBlock of emitCheckWitness emits OP_NUMEQUAL OP_VERIFY, which
 * consumes `_fs_pow_check` and `_fs_pow_zero` and pushes nothing. TS's
 * KBTracker.rawBlock pushes `produce` whenever it is not null, so passing ''
 * (Go's "no output" sentinel) recorded an extra slot. Every later PICK/ROLL
 * on the same tracker was then one deeper than the real stack.
 *
 * What this proves: after emitCheckWitness on [fs0..fs15, witness], the
 * tracker holds exactly the 16 sponge names; and two following emitObserve
 * calls emit the same ops (same ROLL depths) as Go's reference KBTracker for
 * the same sequence. The Go ops were captured from compilers/go/codegen
 * (FiatShamirState.EmitCheckWitness(t, 16), then pushInt("x", 7),
 * EmitObserve, pushInt("y", 8), EmitObserve).
 *
 * emitSqueeze is deliberately NOT in the Go comparison: TS squeezes from the
 * front of the rate window while Go squeezes from the back, a separate open
 * divergence (F-0418) that would make the ops differ for a reason unrelated
 * to this item.
 *
 * What it does not prove: anything about a compiled contract. This emitter
 * has no importer in the TS compiler (the Fiat-Shamir family is Go-only and
 * TS stack lowering refuses it), so only a direct unit call reaches it. It
 * also does not execute the emitted script.
 */
import { describe, it, expect } from 'vitest';
import type { StackOp } from '../ir/index.js';
import { KBTracker } from '../passes/koalabear-codegen.js';
import { FiatShamirState } from '../passes/fiat-shamir-kb-codegen.js';

const SPONGE = Array.from({ length: 16 }, (_, i) => `fs${i}`);

function summarize(op: StackOp): string {
  const o = op as unknown as { op: string; depth?: number; code?: string; value?: unknown };
  switch (o.op) {
    case 'push': return `push ${String(o.value)}`;
    case 'pick':
    case 'roll': return `${o.op} ${o.depth}`;
    case 'opcode': return `opcode ${o.code}`;
    default: return o.op;
  }
}

describe('F-0066: FiatShamirState.emitCheckWitness tracker stack effect', () => {
  it('consumes the witness and leaves exactly the 16 sponge slots', () => {
    const ops: StackOp[] = [];
    const t = new KBTracker([...SPONGE, 'witness'], (op) => ops.push(op));
    new FiatShamirState().emitCheckWitness(t, 16);
    expect(t.nm.length).toBe(16);
    expect(t.depth).toBe(16);
    expect([...t.nm].sort()).toEqual([...SPONGE].sort());
  });

  it('later observe ROLL depths match the Go reference tracker', () => {
    const ops: StackOp[] = [];
    const t = new KBTracker([...SPONGE, 'witness'], (op) => ops.push(op));
    const fs = new FiatShamirState();
    fs.emitCheckWitness(t, 16);
    const start = ops.length;
    t.pushInt('x', 7n);
    fs.emitObserve(t);
    t.pushInt('y', 8n);
    fs.emitObserve(t);
    // Captured from Go's FiatShamirState / KBTracker for the same sequence.
    expect(ops.slice(start).map(summarize)).toEqual([
      'push 7', 'push 16', 'roll 16', 'drop',
      'push 8', 'push 16', 'roll 16', 'drop',
    ]);
  });
});
