/**
 * F-0027: the branch lift must not drop a LOCAL reassigned inside a lifted arm.
 *
 * `liftBranchUpdateProps` (04-anf-lower) flattens an if/else chain whose arms
 * each end in a property write into one single-valued `if` per property plus a
 * top-level `update_prop`. It copies an arm's prefix bindings into the flat
 * `if` under FRESH temp names. A local reassigned in the arm (`k = p + 5n`) is
 * a prefix binding named `k`; renamed to a temp, it no longer rebinds `k`, and
 * the excluded `if` never declared `k` as a result. Code after the chain then
 * read the PRE-branch value of `k` on every path:
 *
 *   - `step`  — fail-open AND fail-closed: with c = 0, p = 1 the source says
 *     k = 6, the script compared against the stale 1. `want = 1` (a guard
 *     bypass) spent; the honest `want = 6` was rejected.
 *   - `step2` — fail-closed: `ok` stayed `false`, so the method was unspendable.
 *
 * The fix refuses to lift an arm that rebinds a non-temp name, so the `if`
 * takes the declared-results path like any other.
 *
 * PROVES: for the TS tier, in both fold modes, the compiled script's verdict
 * on `@bsv/sdk`'s real `Spend` (behind `enableBroadcastValidation`) matches
 * the source for both arms and both directions (accept honest, reject stale),
 * and the property write in the arm still lands in the continuation state.
 *
 * DOES NOT PROVE: the other six tiers execute correctly — they have no shared
 * VM here; each tier has its own ANF-level test for the same shape, and
 * cross-tier byte identity is the conformance suite's job. It also does not
 * cover every arm prefix shape (a local rebound in then / else / middle else-if /
 * else-if condition-setup position, a reassigned parameter, and an arm-declared
 * const and a reassigned-then-dead local as controls). Rejections are asserted as "the spend throws", not by
 * failing opcode.
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

/** The reviewer's Lift3 probe (DYN-12: step, step2), plus the other rebind positions and a control. */
const LIFT3 = `import { StatefulSmartContract, assert } from 'runar-lang';

class Lift3 extends StatefulSmartContract {
  a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }

  public step(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      k = p + 5n;
      this.a = 1n;
    } else {
      this.a = 2n;
    }
    assert(k === want);
  }

  public step2(c: bigint) {
    let ok = false;
    if (c === 0n) {
      ok = true;
      this.a = 1n;
    } else {
      ok = true;
      this.a = 2n;
    }
    assert(ok);
  }

  public step3(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else {
      k = p + 7n;
      if (c === 1n) {
        this.a = 2n;
      } else {
        this.a = 3n;
      }
    }
    assert(k === want);
  }

  public step4(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else if (c === 1n) {
      k = p + 7n;
      this.a = 2n;
    } else {
      this.a = 3n;
    }
    assert(k === want);
  }

  public step5(c: bigint, p: bigint) {
    if (c === 0n) {
      const v: bigint = p + 5n;
      this.a = v;
    } else if (c === 1n) {
      const w: bigint = p + 7n;
      this.a = w;
    } else {
      assert(false);
    }
  }

  public step7(flag: bigint, n: bigint) {
    let x = n;
    if (flag > 0n) {
      x = x + 1n;
      this.a = this.a + x;
    } else {
      this.a = this.a - 1n;
    }
  }

  public step6(c: bigint, p: bigint, want: bigint) {
    if (c === 0n) {
      p = p + 5n;
      this.a = 1n;
    } else if (c === 1n) {
      this.a = 2n;
    } else {
      assert(false);
    }
    assert(p === want);
  }
}
`;

/** Compile -> deploy -> call; resolves to the post-state, rejects if the spend is invalid. */
async function spend(
  disableConstantFolding: boolean,
  method: string,
  args: bigint[],
): Promise<Record<string, unknown>> {
  const r = compile(LIFT3, { fileName: 'Lift3.runar.ts', disableConstantFolding });
  if (!r.success || !r.artifact) {
    throw new Error(`compile failed: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  }
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const c = new RunarContract(r.artifact as never, [9n]);
  c.connect(provider, signer);
  await c.deploy({ satoshis: 1000 });
  await c.call(method, args, { satoshis: 1000 });
  return c.state as Record<string, unknown>;
}

describe.each([
  ['fold OFF', true],
  ['fold ON', false],
])('F-0027 local rebind inside a property-write arm (%s)', (_label, foldOff) => {
  it('step: c=0, p=1 accepts want=6 (the reassigned k)', async () => {
    expect((await spend(foldOff, 'step', [0n, 1n, 6n])).a).toBe(1n);
  });

  it('step: c=0, p=1 rejects want=1 (the stale pre-branch k)', async () => {
    await expect(spend(foldOff, 'step', [0n, 1n, 1n])).rejects.toThrow();
  });

  it('step: c=1, p=1 keeps k=1 on the arm that does not reassign', async () => {
    expect((await spend(foldOff, 'step', [1n, 1n, 1n])).a).toBe(2n);
    await expect(spend(foldOff, 'step', [1n, 1n, 6n])).rejects.toThrow();
  });

  it('step2: both arms set ok=true, so both spend', async () => {
    expect((await spend(foldOff, 'step2', [0n])).a).toBe(1n);
    expect((await spend(foldOff, 'step2', [5n])).a).toBe(2n);
  });

  it('step3: a rebind ahead of an else-if chain survives', async () => {
    expect((await spend(foldOff, 'step3', [0n, 1n, 1n])).a).toBe(1n);
    expect((await spend(foldOff, 'step3', [1n, 1n, 8n])).a).toBe(2n);
    expect((await spend(foldOff, 'step3', [2n, 1n, 8n])).a).toBe(3n);
    await expect(spend(foldOff, 'step3', [1n, 1n, 1n])).rejects.toThrow();
  });

  it('step4: a rebind inside a middle else-if arm survives', async () => {
    expect((await spend(foldOff, 'step4', [0n, 1n, 1n])).a).toBe(1n);
    expect((await spend(foldOff, 'step4', [1n, 1n, 8n])).a).toBe(2n);
    expect((await spend(foldOff, 'step4', [2n, 1n, 1n])).a).toBe(3n);
    await expect(spend(foldOff, 'step4', [1n, 1n, 1n])).rejects.toThrow();
    await expect(spend(foldOff, 'step4', [2n, 1n, 8n])).rejects.toThrow();
  });

  it('step6: a reassigned PARAMETER survives, and the assert(false) else still aborts', async () => {
    expect((await spend(foldOff, 'step6', [0n, 1n, 6n])).a).toBe(1n);
    expect((await spend(foldOff, 'step6', [1n, 1n, 1n])).a).toBe(2n);
    await expect(spend(foldOff, 'step6', [0n, 1n, 1n])).rejects.toThrow();
    await expect(spend(foldOff, 'step6', [2n, 1n, 1n])).rejects.toThrow();
  });

  // Control: a local reassigned in the arm and DEAD afterwards (the N-024
  // shape). It was correct while lifted and is no longer lifted; a = 9 at deploy.
  it('step7: a reassigned local that is dead after the chain still computes the write', async () => {
    expect((await spend(foldOff, 'step7', [1n, 4n])).a).toBe(14n);
    expect((await spend(foldOff, 'step7', [0n, 4n])).a).toBe(8n);
  });

  // Control: the refusal is by binding NAME, so a chain whose arms DECLARE
  // their own local is no longer lifted either. It was correct before and must
  // stay correct on the declared-results path, including the `assert(false)`
  // catch-all that rejects an unmatched selector.
  it('step5: an arm-declared const in a dispatch chain still writes and still aborts', async () => {
    expect((await spend(foldOff, 'step5', [0n, 1n])).a).toBe(6n);
    expect((await spend(foldOff, 'step5', [1n, 1n])).a).toBe(8n);
    await expect(spend(foldOff, 'step5', [2n, 1n])).rejects.toThrow();
  });
});
