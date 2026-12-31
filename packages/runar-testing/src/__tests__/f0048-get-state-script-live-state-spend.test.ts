/**
 * F-0048 (CL-BUG-037, AG-BUG-037 part 1): a user call to `this.getStateScript()`
 * must serialize the LIVE state and must leave the live state readable after
 * it.
 *
 * Two defects, both in stack lowering, both byte-identical in all seven tiers
 * (so the parity gate could not see them):
 *
 * 1. `lowerGetStateScript` ROLLed (consumed) every mutable-property slot it
 *    serialized. That is right for the auto-injected continuation, which is
 *    the last reader, and wrong for a user call: every later `this.<field>`
 *    read fell back to the deploy-time constructor placeholder, and the
 *    auto-injected continuation's own `get_state_script` fell back to a
 *    literal 0. A counter deployed at 5 and bumped once worked (the
 *    placeholder happens to equal the live value on the first spend); the
 *    second bump required count = 6 where the source says 7, so the SDK's
 *    honest transaction was refused and the UTXO could only be spent with a
 *    continuation that rewinds the counter.
 * 2. `methodReadsVarLenState` (the `_codePart` predicate) did not count a
 *    `get_state_script` as a state read. In a terminal method of a contract
 *    with variable-length state the method then skipped deserialization and
 *    `getStateScript()` serialized literal zeros / empty bytes.
 *
 * Oracle: the real `@bsv/sdk` Spend engine behind `MockProvider` broadcast
 * validation. Every expected state below is derived BY HAND from the source,
 * never from compiler output. Each shape is checked in both directions: the
 * honest continuation the source computes is ACCEPTED, and the continuation
 * the miscompiled script demanded is REJECTED.
 *
 * What this proves: for the TS tier, fold ON (the default), a manual
 * `getStateScript()` called unconditionally, inside an if-arm (taken and not
 * taken), inside a loop, with its result unused, or through a private helper
 * leaves every later read of the state (including the auto-continuation)
 * reading the live value; those shapes check only the serialized LENGTH of the
 * call's result. The terminal cases check its BYTES (by hash): over
 * variable-length state, and — the measured byte move for programs that were
 * already correct — through a private helper and in a loop body, where the
 * call now copies the slots instead of consuming them.
 * What it does NOT prove: the other six tiers execute correctly (that is
 * `conformance/negatives/f0048-get-state-script-parity.test.ts`, which holds
 * them to these TS bytes); `addOutput`-based continuations; contracts with
 * more than one mutable field of each kind; the `--ir` front door.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';
import { createHash } from 'node:crypto';
import type { RunarArtifact } from 'runar-ir-schema';

const PRIV = PrivateKey.fromString('c3'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

function compileOrThrow(source: string, fileName: string): RunarArtifact {
  const r = compile(source, { fileName });
  if (!r.success || !r.artifact) {
    throw new Error(`compile failed: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  }
  return r.artifact as unknown as RunarArtifact;
}

async function deploy(source: string, fileName: string, ctorArgs: unknown[]): Promise<RunarContract> {
  const artifact = compileOrThrow(source, fileName);
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ef'.repeat(32),
    outputIndex: 0,
    satoshis: 5_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const contract = new RunarContract(artifact, ctorArgs);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 1000 });
  return contract;
}

/** Returns null when the spend was accepted, the error text otherwise. */
async function tryCall(
  contract: RunarContract,
  method: string,
  args: unknown[],
  newState?: Record<string, unknown>,
): Promise<string | null> {
  try {
    // `check` is terminal: it has no continuation, so the SDK refuses an amount.
    const amount = method === 'check' ? {} : { satoshis: 1000 };
    await contract.call(method, args, { ...amount, ...(newState ? { newState } : {}) });
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

const counter = (name: string, body: string, extra = '') => `import { StatefulSmartContract, assert, len, sha256 } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${extra}
  public bump(c: boolean) {
${body}
  }
}
`;

interface Shape { name: string; src: string }

/** The real interpreter refused the contract input (not an SDK-side error). */
const SCRIPT_REJECTED = /refusing to broadcast invalid transaction.*input 0: Script evaluation error/;

/**
 * Every shape bumps `count` by one AFTER the manual call, so the second spend
 * from a counter deployed at 5 must produce 7. The miscompiled script read
 * the deploy-time placeholder (5) at `this.count + 1n` and demanded 6.
 */
const SHAPES: Shape[] = [
  {
    name: 'unconditional call',
    src: counter('GssTop', `    assert(len(this.getStateScript()) == 40n);
    this.count = this.count + 1n;`),
  },
  {
    name: 'call inside an if-arm',
    src: counter('GssArm', `    if (c) { assert(len(this.getStateScript()) == 40n); }
    this.count = this.count + 1n;`),
  },
  {
    name: 'call inside a loop body',
    src: counter('GssLoop', `    for (let i = 0n; i < 2n; i++) { assert(len(this.getStateScript()) == 40n); }
    this.count = this.count + 1n;`),
  },
  {
    name: 'call whose result is unused',
    src: counter('GssUnused', `    const s: ByteString = this.getStateScript();
    this.count = this.count + 1n;`),
  },
  {
    name: 'call through a private helper',
    src: counter('GssHelper', `    assert(len(this.st()) == 40n);
    this.count = this.count + 1n;`, `  private st(): ByteString { return this.getStateScript(); }`),
  },
];

describe('F-0048: a manual getStateScript() does not consume the live state (TS, real Spend engine)', () => {
  for (const s of SHAPES) {
    for (const c of [true, false]) {
      it(`${s.name} (c=${c}): the second bump from 5 needs 7, not 6`, async () => {
        const contract = await deploy(s.src, `${s.name}.runar.ts`, [5n]);
        expect(await tryCall(contract, 'bump', [c]), 'first bump (5 -> 6) refused').toBeNull();
        expect((contract.state as Record<string, unknown>).count).toBe(6n);

        // The continuation the miscompiled script demanded: the deploy-time
        // value plus one. It must be refused.
        const stale = await tryCall(contract, 'bump', [c], { count: 6n });
        expect(stale, 'second bump with the stale continuation (count = 6) was ACCEPTED').not.toBeNull();
        expect(stale).toMatch(SCRIPT_REJECTED);

        // The honest continuation the source computes.
        const honest = await tryCall(contract, 'bump', [c]);
        expect(honest, `second bump (6 -> 7) refused: ${honest}`).toBeNull();
        expect((contract.state as Record<string, unknown>).count).toBe(7n);
      }, 120_000);
    }
  }

  /**
   * The auto-continuation after a manual call in a method that writes nothing
   * after it: the miscompiled script serialized a literal 0 for `count`
   * (`lowerGetStateScript`'s no-slot fallback), so the honest continuation
   * keeping count = 9 was refused and one resetting it to 0 accepted.
   */
  it('a manual call before a write of ANOTHER field keeps count, not 0', async () => {
    const src = `import { StatefulSmartContract, assert, len } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class GssKeep extends StatefulSmartContract {
  count: bigint;
  flag: boolean;
  constructor(count: bigint, flag: boolean) { super(count, flag); this.count = count; this.flag = flag; }
  public flip() {
    assert(len(this.getStateScript()) == 41n);
    this.flag = !this.flag;
  }
}
`;
    const contract = await deploy(src, 'GssKeep.runar.ts', [9n, false]);
    const zeroed = await tryCall(contract, 'flip', [], { count: 0n, flag: true });
    expect(zeroed, 'a continuation resetting count to 0 was ACCEPTED').not.toBeNull();
    expect(zeroed).toMatch(SCRIPT_REJECTED);
    // A fresh deployment: the refused call above must not be able to leave
    // its overridden state behind and mask the honest one.
    const fresh = await deploy(src, 'GssKeep.runar.ts', [9n, false]);
    const honest = await tryCall(fresh, 'flip', []);
    expect(honest, `honest flip (count stays 9) refused: ${honest}`).toBeNull();
    expect(fresh.state as Record<string, unknown>).toEqual({ count: 9n, flag: true, _spentOutpointHash: expect.any(String) });
  }, 120_000);
});

/**
 * Terminal method (no state write, no output) over variable-length state.
 * Serialized state, by hand: `tag` is push-data framed (`01 aa` for one byte
 * 0xaa), `count` is 8-byte little-endian sign-magnitude (5 -> 0500000000000000).
 * The miscompiled script skipped deserialization and hashed the no-slot
 * fallback instead: an empty `tag` (`00`) and count 0.
 */
describe('F-0048: getStateScript() in a terminal method over variable-length state', () => {
  const src = `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class GssTerminal extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  constructor(tag: ByteString, count: bigint) { super(tag, count); this.tag = tag; this.count = count; }
  public check(h: Sha256) {
    assert(sha256(this.getStateScript()) == h);
  }
}
`;
  const sha = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
  const LIVE = sha('01aa' + '0500000000000000');
  const FALLBACK = sha('00' + '0000000000000000');

  it('the ABI carries _codePart for the terminal method', () => {
    const artifact = compileOrThrow(src, 'GssTerminal.runar.ts');
    const check = artifact.abi.methods.find((m) => m.name === 'check');
    expect(check?.usesCodePart).toBe(true);
  });

  it('accepts the hash of the live state', async () => {
    const contract = await deploy(src, 'GssTerminal.runar.ts', ['aa', 5n]);
    const r = await tryCall(contract, 'check', [LIVE]);
    expect(r, `live-state hash refused: ${r}`).toBeNull();
  }, 120_000);

  it('rejects the hash of the skipped-deserialization fallback', async () => {
    const contract = await deploy(src, 'GssTerminal.runar.ts', ['aa', 5n]);
    const r = await tryCall(contract, 'check', [FALLBACK]);
    expect(r, 'fallback-state hash was ACCEPTED').not.toBeNull();
    expect(r).toMatch(SCRIPT_REJECTED);
  }, 120_000);
});

/**
 * Programs that were correct before the fix and whose bytes it moves: a call
 * in a private helper or a loop body never consumes (copies, then the final
 * cleanup drops the slots). Live state, by hand: count 5 -> 0500000000000000.
 */
describe('F-0048: moved bytes of already-correct terminal shapes still execute correctly', () => {
  const sha = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
  const LIVE = sha('0500000000000000');
  const WRONG = sha('0600000000000000');
  const SHAPES: Shape[] = [
    {
      name: 'HelperTerminal',
      src: `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class HelperTerminal extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private st(): ByteString { return this.getStateScript(); }
  public check(h: Sha256) {
    assert(sha256(this.st()) == h);
  }
}
`,
    },
    {
      name: 'LoopTerminal',
      src: `import { StatefulSmartContract, assert, len, sha256 } from 'runar-lang';
import type { Sha256 } from 'runar-lang';

class LoopTerminal extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public check(h: Sha256) {
    for (let i = 0n; i < 1n; i++) { assert(sha256(this.getStateScript()) == h); }
    assert(len(h) == 32n);
  }
}
`,
    },
  ];
  for (const s of SHAPES) {
    it(`${s.name}: the live-state hash is accepted, another is rejected`, async () => {
      const ok = await tryCall(await deploy(s.src, `${s.name}.runar.ts`, [5n]), 'check', [LIVE]);
      expect(ok, `live-state hash refused: ${ok}`).toBeNull();
      const bad = await tryCall(await deploy(s.src, `${s.name}.runar.ts`, [5n]), 'check', [WRONG]);
      expect(bad).toMatch(SCRIPT_REJECTED);
    }, 120_000);
  }
});

/**
 * Revision: a read 65 private-helper hops after the manual call. The Zig tier
 * stopped its read search at a 64-hop recursion cap and consumed the slot, so
 * h64 read the deploy-time placeholder there; the parity gate holds Zig to
 * these TS bytes. Deploy at 5 and bump once so the live value (6) differs from
 * the placeholder (5). Live state, by hand: count 6 -> 0600000000000000, then
 * the 32-byte `_spentOutpointHash`.
 * Keep the source in step with DEEP_CHAIN_SRC in the parity test.
 */
describe('F-0048: a read 65 helper hops after getStateScript() sees the live state', () => {
  const src = `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { Sha256 } from 'runar-lang';

class GssDeepChain extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${Array.from({ length: 65 }, (_, i) =>
  i < 64 ? `  private h${i}(): bigint { return this.h${i + 1}(); }` : `  private h${i}(): bigint { return this.count; }`,
).join('\n')}
  public bump() { this.count = this.count + 1n; }
  public check(h: Sha256, n: bigint) {
    assert(sha256(this.getStateScript()) == h);
    assert(this.h0() == n);
  }
}
`;
  /** The hash of the live state: count 6 and the outpoint the bump spent. */
  const live = (c: RunarContract): string =>
    createHash('sha256').update(Buffer.from('0600000000000000' + String(c.state._spentOutpointHash), 'hex')).digest('hex');

  async function bumped(): Promise<RunarContract> {
    const contract = await deploy(src, 'GssDeepChain.runar.ts', [5n]);
    expect(await tryCall(contract, 'bump', []), 'bump (5 -> 6) refused').toBeNull();
    expect((contract.state as Record<string, unknown>).count).toBe(6n);
    return contract;
  }

  it('check(live hash, 6) is accepted', async () => {
    const contract = await bumped();
    const r = await tryCall(contract, 'check', [live(contract), 6n]);
    expect(r, `live read refused: ${r}`).toBeNull();
  }, 120_000);

  it('check(live hash, 5) — the deploy-time placeholder — is rejected', async () => {
    const contract = await bumped();
    const r = await tryCall(contract, 'check', [live(contract), 5n]);
    expect(r, 'the placeholder read was ACCEPTED').not.toBeNull();
    expect(r).toMatch(SCRIPT_REJECTED);
  }, 120_000);
});

/**
 * Round-2 revision: the terminal var-length shape with getStateScript() behind
 * a chain of private helpers (65, and 128 = MAX_CALL_DEPTH). The `_codePart`
 * predicate has to find the call through the helpers; the Zig tier stopped
 * that walk at a 64-hop cap, skipped deserialization and hashed the no-slot
 * fallback. TS was never wrong here, so these cases pin the semantics of the
 * bytes; the RED test for the Zig defect is the parity gate
 * (conformance/negatives/f0048-get-state-script-parity.test.ts), which holds
 * Zig to these TS bytes. Live state, by hand: `01aa` + `0500000000000000`.
 * Keep the source in step with `terminalChain` in the parity test.
 */
describe('F-0048: terminal var-length method with getStateScript() behind a deep helper chain', () => {
  const chain = (name: string, n: number) => `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  constructor(tag: ByteString, count: bigint) { super(tag, count); this.tag = tag; this.count = count; }
${Array.from({ length: n }, (_, i) =>
  i < n - 1 ? `  private h${i}(): ByteString { return this.h${i + 1}(); }` : `  private h${i}(): ByteString { return this.getStateScript(); }`,
).join('\n')}
  public check(h: Sha256) {
    assert(sha256(this.h0()) == h);
  }
}
`;
  const sha = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
  const LIVE = sha('01aa' + '0500000000000000');
  const FALLBACK = sha('00' + '0000000000000000');

  for (const n of [65, 128]) {
    const name = `GssTerminalDeep${n}`;
    const src = chain(name, n);

    it(`${n} helpers: the ABI carries _codePart for the terminal method`, () => {
      const artifact = compileOrThrow(src, `${name}.runar.ts`);
      expect(artifact.abi.methods.find((m) => m.name === 'check')?.usesCodePart).toBe(true);
    });

    it(`${n} helpers: the live-state hash is accepted, the fallback hash is rejected`, async () => {
      const ok = await tryCall(await deploy(src, `${name}.runar.ts`, ['aa', 5n]), 'check', [LIVE]);
      expect(ok, `live-state hash refused: ${ok}`).toBeNull();
      const bad = await tryCall(await deploy(src, `${name}.runar.ts`, ['aa', 5n]), 'check', [FALLBACK]);
      expect(bad, 'fallback-state hash was ACCEPTED').not.toBeNull();
      expect(bad).toMatch(SCRIPT_REJECTED);
    }, 240_000);
  }
});
