/**
 * F-0092 — the constant folder must treat a loop's iteration variable as
 * shadowing any outer binding of the same name inside the loop body.
 *
 * Hand-built ANF: outer `one = 1`, `i = 99`, then a 5-lap loop with
 * `iterVar: 'i'` whose body reads `i` bare (`t3 = i * one`). Stack lowering
 * resolves that read to the per-iteration slot, so the unfolded script sums
 * 5*start + (0+1+2+3+4); on the ScriptVM it accepts start=-2 against
 * expectedSum=0 and rejects start=-99. Before the fix the folder rewrote
 * `t3` to the outer 99 and the folded script accepted start=-99 instead.
 *
 * What this proves: the folder leaves the iterVar read unfolded, and the
 * folded program compiles to the same bytes as the unfolded one.
 * What this does NOT prove: that source can reach this shape. The ANF lowerer
 * alpha-renames a loop variable that reuses an enclosing name (N-046), so only
 * hand-built ANF fed to the public `foldConstants` export collides.
 */
import { describe, it, expect } from 'vitest';
import { compileFromANF, loadANFFromJSON } from '../index.js';
import { foldConstantsAndPrune } from '../optimizer/constant-fold.js';

const IR = `{"contractName":"IterShadow","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t3","value":{"kind":"update_prop","name":"expectedSum","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"expectedSum","type":"bigint"}]},{"body":[{"name":"one","value":{"kind":"load_const","value":1}},{"name":"i","value":{"kind":"load_const","value":99}},{"name":"t0","value":{"kind":"load_const","value":0}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t0"}},{"name":"t5","value":{"body":[{"name":"t1","value":{"kind":"load_param","name":"start"}},{"name":"t2","value":{"kind":"bin_op","left":"sum","op":"+","right":"t1"}},{"name":"t3","value":{"kind":"bin_op","op":"*","left":"i","right":"one"}},{"name":"t4","value":{"kind":"bin_op","left":"t2","op":"+","right":"t3"}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t4"}}],"count":5,"iterVar":"i","kind":"loop","start":0,"step":1}},{"name":"t6","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t7","value":{"kind":"bin_op","left":"sum","op":"===","right":"t6"}},{"name":"t8","value":{"kind":"assert","value":"t7"}}],"isPublic":true,"name":"verify","params":[{"name":"start","type":"bigint"}]}],"parentClass":"SmartContract","properties":[{"name":"expectedSum","readonly":true,"type":"bigint"}]}`;

describe('F-0092: loop iterVar shadows an outer constant in the folder', () => {
  it('does not fold a body read of the iteration variable', () => {
    const folded = foldConstantsAndPrune(loadANFFromJSON(IR));
    const verify = folded.methods.find((m) => m.name === 'verify')!;
    const loop = verify.body.find((b) => b.value.kind === 'loop')!.value;
    if (loop.kind !== 'loop') throw new Error('unreachable');
    const t3 = loop.body.find((b) => b.name === 't3')!;
    expect(t3.value.kind).toBe('bin_op');
  });

  it('fold-ON bytes equal fold-OFF bytes', () => {
    const off = compileFromANF(loadANFFromJSON(IR)).scriptHex;
    const on = compileFromANF(foldConstantsAndPrune(loadANFFromJSON(IR))).scriptHex;
    expect(off).toBe(
      '510163000054797b7c937c53799593775153797b7c937c527995935253797b7c937c527995935353797b7c937c5279959354537a7b7c937c7b9593009c',
    );
    expect(on).toBe(off);
  });
});
