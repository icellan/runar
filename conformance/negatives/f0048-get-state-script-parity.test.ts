import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0048 (CL-BUG-037, AG-BUG-037 part 1) — a user `this.getStateScript()` must
 * not consume the live mutable-state slots, and in a terminal method over
 * variable-length state it must force `_codePart` (so the state is
 * deserialized at all). Seven tiers.
 *
 * Before the fix all seven tiers emitted the SAME wrong bytes (the parity gate
 * could not see it): `lowerGetStateScript` ROLLed every state slot, so later
 * `this.<field>` reads fell back to the deploy-time placeholder and the
 * auto-continuation to a literal 0; and the `_codePart` predicate ignored
 * `get_state_script`.
 *
 * The execution half lives in
 * `packages/runar-testing/src/__tests__/f0048-get-state-script-live-state-spend.test.ts`,
 * which deploys and spends the same shapes (TS bytes) on the real `@bsv/sdk`
 * Spend engine and checks both directions (honest continuation accepted, the
 * miscompiled one rejected). This file holds every other tier to those bytes.
 *
 * What this proves: for each trigger shape, fold OFF and ON, every available
 * tier emits exactly the TS bytes, and the TS bytes are not the pinned
 * pre-fix (miscompiled) bytes. For each control (programs that compiled
 * correctly before), every tier still emits the pinned pre-fix TS bytes — the
 * fix is byte-neutral there. The MOVED probes pin the measured cost: correct
 * programs whose bytes the fix changes (a helper or loop-body call that is the
 * last state reader now copies instead of consuming). `pre` digests were taken
 * from the TS tier at the commit before the fix (the Rust and Python tiers
 * gave the same digests).
 * What it does NOT prove: execution in the non-TS tiers beyond byte equality
 * with the executed TS bytes; any shape not listed; the `--ir` front door.
 */

const sha16 = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex').slice(0, 16);
const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');
const MODES: { label: string; key: 'off' | 'on'; tier: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', key: 'off', tier: foldOff },
  { label: 'fold ON', key: 'on', tier: (t) => t },
];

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

/**
 * 65 private helpers h0 -> h1 -> ... -> h64, the last returns this.count, read
 * after a manual getStateScript() in a method with no state write after it.
 * Shared with the execution test in runar-testing (keep the two in step).
 */
const deepChain = (name: string, n: number) => `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { Sha256 } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${Array.from({ length: n }, (_, i) =>
  i < n - 1 ? `  private h${i}(): bigint { return this.h${i + 1}(); }` : `  private h${i}(): bigint { return this.count; }`,
).join('\n')}
  public bump() { this.count = this.count + 1n; }
  public check(h: Sha256, n: bigint) {
    assert(sha256(this.getStateScript()) == h);
    assert(this.h0() == n);
  }
}
`;
const DEEP_CHAIN_SRC = deepChain('GssDeepChain', 65);

/**
 * Round-2 revision. A terminal method (no state write, no output) over
 * variable-length state whose only state read sits behind `n` private helpers
 * h0 -> ... -> h(n-1). `last` is the body of the last helper. The `_codePart`
 * predicate (`methodReadsVarLenState`) has to find that read through the
 * helpers, or the method skips deserialization. The Zig tier stopped that walk
 * at a 64-hop recursion cap and answered "no read", so from 65 helpers up Zig
 * alone emitted the pre-fix bytes. 128 is the deepest chain any tier compiles
 * (MAX_CALL_DEPTH); 129 and up, and any call cycle, are refused by all seven
 * (pinned in the last describe of this file).
 */
const terminalChain = (name: string, n: number, last: string, check: string) => `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  constructor(tag: ByteString, count: bigint) { super(tag, count); this.tag = tag; this.count = count; }
${Array.from({ length: n }, (_, i) =>
  i < n - 1 ? `  private h${i}(): ByteString { return this.h${i + 1}(); }` : `  private h${i}(): ByteString { ${last} }`,
).join('\n')}
  public check(h: Sha256) {
    ${check}
  }
}
`;
const GSS_LAST = 'return this.getStateScript();';
const GSS_CHECK = 'assert(sha256(this.h0()) == h);';

/** Two private helpers that call each other; `check` enters the cycle. */
const CYCLE_SRC = `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class GssCycle extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  constructor(tag: ByteString, count: bigint) { super(tag, count); this.tag = tag; this.count = count; }
  private h0(): ByteString { return this.h1(); }
  private h1(): ByteString { return this.h0(); }
  public check(h: Sha256) {
    assert(sha256(this.getStateScript()) == h);
    assert(sha256(this.h0()) == h);
  }
}
`;

interface Probe { name: string; src: string; pre: { off: string; on: string } }

/**
 * Shapes the fix changes: `pre` is the TS sha16 at the commit before it. The hidden
 * `_spentOutpointHash` field has since changed the bytes of every shape with a default
 * continuation too, so for those the execution test above, not `pre`, shows the live read.
 */
const TRIGGERS: Probe[] = [
  {
    name: 'GssTop: unconditional call, then a read',
    src: counter('GssTop', `    assert(len(this.getStateScript()) == 40n);
    this.count = this.count + 1n;`),
    pre: { off: 'f7cfabfead97c90e', on: 'f7cfabfead97c90e' },
  },
  {
    name: 'GssArm: call inside an if-arm, then a read',
    src: counter('GssArm', `    if (c) { assert(len(this.getStateScript()) == 40n); }
    this.count = this.count + 1n;`),
    pre: { off: 'c5d0209ac4dab326', on: 'c5d0209ac4dab326' },
  },
  {
    name: 'GssLoop: call inside a loop body, then a read',
    src: counter('GssLoop', `    for (let i = 0n; i < 2n; i++) { assert(len(this.getStateScript()) == 40n); }
    this.count = this.count + 1n;`),
    pre: { off: '34b67b6c4ca47f09', on: '34b67b6c4ca47f09' },
  },
  {
    name: 'GssUnused: unused result, then a read',
    src: counter('GssUnused', `    const s: ByteString = this.getStateScript();
    this.count = this.count + 1n;`),
    pre: { off: '528e373956e7da3e', on: '528e373956e7da3e' },
  },
  {
    name: 'GssHelper: call through a private helper, then a read',
    src: counter('GssHelper', `    assert(len(this.st()) == 40n);
    this.count = this.count + 1n;`, `  private st(): ByteString { return this.getStateScript(); }`),
    pre: { off: 'f7cfabfead97c90e', on: 'f7cfabfead97c90e' },
  },
  {
    // Revision: the Zig read search stopped at its 64-hop recursion cap and
    // reported "no read after" for a deeper chain, so Zig alone consumed the
    // slot and h64 read the deploy-time placeholder. 65 helpers h0..h64.
    name: 'GssDeepChain: call, then a read 65 helper hops away',
    src: DEEP_CHAIN_SRC,
    pre: { off: '3494c298ca0ed86a', on: '3494c298ca0ed86a' },
  },
  {
    // The same shape at the deepest chain any tier compiles (MAX_CALL_DEPTH).
    // `pre` measured on the pre-fix Go and Zig binaries (commit dbcc4269f).
    name: 'GssDeepChain128: call, then a read 128 helper hops away',
    src: deepChain('GssDeepChain128', 128),
    pre: { off: '3494c298ca0ed86a', on: '3494c298ca0ed86a' },
  },
  {
    name: 'GssKeep: call, then a write of another field (continuation reads count)',
    src: `import { StatefulSmartContract, assert, len } from 'runar-lang';

class GssKeep extends StatefulSmartContract {
  count: bigint;
  flag: boolean;
  constructor(count: bigint, flag: boolean) { super(count, flag); this.count = count; this.flag = flag; }
  public flip() {
    assert(len(this.getStateScript()) == 41n);
    this.flag = !this.flag;
  }
}
`,
    pre: { off: '838eb28622d12f56', on: '838eb28622d12f56' },
  },
  {
    name: 'GssTerminal: terminal method over variable-length state',
    src: `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class GssTerminal extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  constructor(tag: ByteString, count: bigint) { super(tag, count); this.tag = tag; this.count = count; }
  public check(h: Sha256) {
    assert(sha256(this.getStateScript()) == h);
  }
}
`,
    pre: { off: '66cb4ddc3278f696', on: '66cb4ddc3278f696' },
  },
  {
    // Round-2 revision: `pre` is what the pre-revision Zig binary emitted (and
    // pre-fix Go from the main checkout): the GssTerminal pre-fix bytes.
    name: 'GssTerminalDeep65: terminal var-length method, getStateScript() 65 helper hops away',
    src: terminalChain('GssTerminalDeep65', 65, GSS_LAST, GSS_CHECK),
    pre: { off: '66cb4ddc3278f696', on: '66cb4ddc3278f696' },
  },
  {
    name: 'GssTerminalDeep128: terminal var-length method, getStateScript() 128 helper hops away',
    src: terminalChain('GssTerminalDeep128', 128, GSS_LAST, GSS_CHECK),
    pre: { off: '66cb4ddc3278f696', on: '66cb4ddc3278f696' },
  },
];

/** Programs that compiled correctly before the fix; their bytes must not move. */
const CONTROLS: Probe[] = [
  {
    // The N-105 accept case: the manual call is the last state reader.
    name: 'addRawOutput(getStateScript()) after addOutput',
    src: `import { StatefulSmartContract, assert } from 'runar-lang';

class RawState extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public m(n: bigint) {
    assert(n > 0n);
    this.count = this.count + n;
    this.addOutput(1000n, this.count);
    this.addRawOutput(500n, this.getStateScript());
  }
}
`,
    pre: { off: 'ae6b6e3e8233392b', on: 'ae6b6e3e8233392b' },
  },
  {
    // A call inside an if-arm with no later state reader: still consumed.
    name: 'addRawOutput(getStateScript()) inside an if-arm, last reader',
    src: `import { StatefulSmartContract, assert } from 'runar-lang';

class ArmLast extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public m(n: bigint, c: boolean) {
    assert(n > 0n);
    this.count = this.count + n;
    this.addOutput(1000n, this.count);
    if (c) { this.addRawOutput(500n, this.getStateScript()); }
  }
}
`,
    pre: { off: 'b286cfaf794abee1', on: 'b286cfaf794abee1' },
  },
  {
    // Terminal method over fixed-width state: deserialized without _codePart.
    name: 'terminal getStateScript over fixed-width state',
    src: `import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { Sha256 } from 'runar-lang';

class FixedTerminal extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public check(h: Sha256) {
    assert(sha256(this.getStateScript()) == h);
  }
}
`,
    pre: { off: '2dd546ff50f4fff6', on: '2dd546ff50f4fff6' },
  },
  {
    // Round-2 revision, no getStateScript() at all: a plain `this.tag` read 65
    // helper hops deep in a terminal var-length method. Six tiers were always
    // right here (`pre` measured on the pre-fix Go binary, commit dbcc4269f);
    // the Zig 64-hop cap made Zig alone skip `_codePart` (6da1f66ca2434e30).
    name: 'TagDeep65: terminal var-length method, plain state read 65 helper hops away',
    src: terminalChain('TagDeep65', 65, 'return this.tag;', GSS_CHECK),
    pre: { off: 'f5de244ed0f41ff1', on: 'f5de244ed0f41ff1' },
  },
  {
    name: 'TagDeep128: terminal var-length method, plain state read 128 helper hops away',
    src: terminalChain('TagDeep128', 128, 'return this.tag;', GSS_CHECK),
    pre: { off: 'f5de244ed0f41ff1', on: 'f5de244ed0f41ff1' },
  },
];

/**
 * KNOWN byte moves in programs that were already correct: a call in a private
 * helper or a loop body is never allowed to consume (a helper can be inlined
 * at several sites, a loop body runs again), so it now copies the state slots
 * even when it is the last reader, and the final cleanup drops them. `pre` is
 * the TS sha16 before the fix. The new bytes are executed (live-state hash
 * accepted, a wrong hash rejected) by the runar-testing file named above.
 */
const MOVED: Probe[] = [
  {
    name: 'terminal getStateScript through a private helper (last reader)',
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
    pre: { off: '2dd546ff50f4fff6', on: '2dd546ff50f4fff6' },
  },
  {
    name: 'terminal getStateScript in a one-iteration loop (last reader)',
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
    pre: { off: '600eb56b884fb44a', on: '600eb56b884fb44a' },
  },
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0048-gss-'));
});
function write(name: string, src: string): string {
  const p = join(dir, `${name}.runar.ts`);
  writeFileSync(p, src);
  return p;
}
const fileName = (p: Probe) => p.src.match(/class (\w+)/)![1]!;

describe('F-0048: a manual getStateScript() lowers the same, correct bytes in every tier', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [kind, probes] of [['trigger', TRIGGERS], ['moved', MOVED], ['control', CONTROLS]] as const) {
    for (const p of probes) {
      for (const mode of MODES) {
        describe(`${kind}: ${p.name} (${mode.label})`, () => {
          let tsHex = '';
          beforeAll(() => {
            tsHex = compileHex(mode.tier(TS_TIER!), write(fileName(p), p.src));
          }, 240_000);

          if (kind !== 'control') {
            it('the TS reference no longer emits the pre-fix bytes', () => {
              expect(sha16(tsHex)).not.toBe(p.pre[mode.key]);
            });
          } else {
            it('the TS reference still emits its pre-fix bytes', () => {
              expect(sha16(tsHex)).toBe(p.pre[mode.key]);
            });
          }

          for (const tier of TIERS.filter((t) => t.id !== 'ts')) {
            it(`${tier.id} emits the TS reference bytes`, () => {
              const hex = compileHex(mode.tier(tier), write(fileName(p), p.src));
              expect(sha16(hex)).toBe(sha16(tsHex));
            }, 240_000);
          }
        });
      }
    }
  }
});

/**
 * Round-2 revision: the helper chains no tier compiles. The walks above carry
 * no depth cap of their own (a cap answered "no read" and was the defect), so
 * what bounds them is the front door: every tier refuses a private-call chain
 * past MAX_CALL_DEPTH (128) and any call cycle before stack lowering runs.
 * What this proves: all available tiers refuse these four sources, in both
 * fold modes, with a real compile diagnostic (`judge` rejects crashes,
 * timeouts and usage errors), so no tier hangs, overflows or silently lowers
 * them, and that the reason given names the call-depth limit (or recursion,
 * for the cycle). What it does NOT prove: the `--ir` front door.
 */
const REFUSED: { name: string; src: string }[] = [
  { name: 'GssTerminalDeep130', src: terminalChain('GssTerminalDeep130', 130, GSS_LAST, GSS_CHECK) },
  { name: 'TagDeep130', src: terminalChain('TagDeep130', 130, 'return this.tag;', GSS_CHECK) },
  { name: 'GssDeepChain130', src: deepChain('GssDeepChain130', 130) },
  { name: 'GssCycle', src: CYCLE_SRC },
];

describe('F-0048: helper chains past MAX_CALL_DEPTH and call cycles are refused by every tier', () => {
  for (const r of REFUSED) {
    for (const mode of MODES) {
      for (const tier of TIERS) {
        it(`${r.name} (${mode.label}): ${tier.id} refuses`, () => {
          const { verdict, diag } = judge(mode.tier(tier), write(r.name, r.src));
          expect(verdict, diag.slice(0, 400)).toBe('rejected');
          expect(diag).toMatch(r.name === 'GssCycle' ? /recurs/i : /MAX_CALL_DEPTH/);
        }, 240_000);
      }
    }
  }
});
