import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  LockingScript,
  Script,
  Spend,
  Transaction,
  TransactionSignature,
  UnlockingScript,
} from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import {
  testKey,
  validateContractInput,
} from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { encodeScriptNumber, bytesToHex } from '../../packages/runar-testing/src/vm/utils.js';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0167 — a private helper that emits an output is inlined into its caller
 * at ANF level, and the caller used the helper's LAST BINDING as the call's
 * value. When the helper ends on a named local (`const r = a * 2n; return r;`
 * with nothing after the declaration), that last binding is the local itself,
 * so the call's value was the NAME `r`. The helper's scope ends with the call,
 * so a second inline in the same expression declared `r` again, and both
 * operands of `this.h(a, d) + this.h(b, d)` resolved to the second binding:
 * the script computed 2*h(b). Every tier emitted the same IR
 * (`r = @ref:t15`, `r = @ref:t21`, `t22 = r + r`) and the same bytes.
 *
 * The fix (ANF lowering, all seven tiers): a helper local declared while a
 * FINISHED inlined helper body has already bound the same name in this method
 * is alpha-renamed (`r@<n>`), exactly as a collision with a caller name
 * already was. A body's names join that set only when the body is left, so
 * sibling scopes inside one inlined body (an if/else that both declare `r`,
 * two loops that both use `i`) keep their names: a helper inlined once keeps
 * its IR and bytes (`Hb`, `Hl` below are pinned to HEAD's).
 *
 * Oracle: `@bsv/sdk` Spend under consensus rules. The TS reference (fold ON
 * and fold OFF) is deployed and called through `RunarContract` with a real
 * signer; the call transaction carries the real data outputs and BIP-143
 * preimage. The SDK only builds a call its own ANF interpreter accepts, so
 * the call is built with whichever `want` the compiled contract takes, and
 * the verdict for each candidate `want` is then read from the SCRIPT: the
 * `want` push in the input's unlocking script is replaced (the sighash does
 * not cover unlocking scripts) and the input is re-validated on Spend.
 *
 * What this proves, per shape: the script accepts exactly the `want` the
 * source computes and rejects the value the pre-fix bytes computed (2*h(b)
 * for the doubled call), fold ON and fold OFF; every other available tier
 * emits the TS reference's bytes in both fold modes. Controls (a helper whose
 * returned local is not its last binding, separate statements, a stack-inlined
 * pure helper) execute as the source as well.
 *
 * The `requireOutputP2PKH` shapes (a helper that only calls the intrinsic is
 * inlined at ANF level too) are executed directly on `Spend` with a real
 * BIP-143 preimage and the `_serialisedOutputs` witness, no SDK in the loop:
 * the doubled call in both arms of a caller `if` and in a caller loop body.
 *
 * What it does NOT prove: execution of the six other tiers' bytes beyond
 * their byte equality with the executed TS bytes; formats other than
 * `.runar.ts` (the defect and the fix are in ANF lowering, after every parser
 * has produced the same AST); the six other SDK ANF interpreters.
 */

const stateful = (name: string, members: string) =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${members}
}
`;

/** h(x) = 2x, its local declared after the output: it ends on that local. */
const H = `  private h(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    const r = a * 2n;
    return r;
  }`;

/** Sibling scopes declaring the same name inside ONE inlined body. */
const HB = `  private hb(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    if (a > 3000n) { const r = a * 2n; return r; }
    else { const r = a * 3n; return r; }
  }`;
const HL = `  private hl(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    let r = a;
    for (let i = 0n; i < 3n; i++) { r = r + i * a; }
    for (let i = 0n; i < 2n; i++) { const t = r + i; r = t + 1n; }
    return r;
  }`;

interface Shape {
  name: string;
  src: string;
  /** What the source computes for `want` (a = 7, b = 100). */
  right: bigint;
  /** What the pre-fix bytes computed (or another wrong value, for controls). */
  wrong: bigint;
}

const SHAPES: Shape[] = [
  {
    name: 'Twice',
    src: stateful('Twice', `${H}
  public m(d: ByteString, want: bigint) {
    const s = this.h(7n, d) + this.h(100n, d);
    assert(s === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    name: 'InAssert',
    src: stateful('InAssert', `${H}
  public m(d: ByteString, want: bigint) {
    assert(this.h(7n, d) + this.h(100n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    // Two DIFFERENT helpers whose locals share a name.
    name: 'TwoHelpers',
    src: stateful('TwoHelpers', `${H}
  private k(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    const r = a * 3n;
    return r;
  }
  public m(d: ByteString, want: bigint) {
    const s = this.h(7n, d) + this.k(100n, d);
    assert(s === want);
    this.count = this.count + 1n;
  }`),
    right: 314n,
    wrong: 600n,
  },
  {
    // A reassigned parameter (bound as a helper local, N-362) is returned.
    name: 'ReassignedParam',
    src: stateful('ReassignedParam', `  private h(n: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    n = n * 2n;
    return n;
  }
  public m(d: ByteString, want: bigint) {
    const s = this.h(7n, d) + this.h(100n, d);
    assert(s === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    // The doubled call inside another inlined helper.
    name: 'Nested',
    src: stateful('Nested', `${H}
  private g(a: bigint, d: ByteString): bigint {
    const q = this.h(a, d) + this.h(a + 93n, d);
    return q;
  }
  public m(d: ByteString, want: bigint) {
    assert(this.g(7n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    // The doubled call in an if condition.
    name: 'InCondition',
    src: stateful('InCondition', `${H}
  public m(d: ByteString, want: bigint) {
    let ok = false;
    if (this.h(7n, d) + this.h(100n, d) === want) { ok = true; }
    assert(ok);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    // The result of one call passed as the argument of a second one: h(h(7)) = 28.
    name: 'AsArgument',
    src: stateful('AsArgument', `${H}
  public m(d: ByteString, want: bigint) {
    assert(this.h(this.h(7n, d), d) + this.h(100n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 228n,
    wrong: 400n,
  },
  {
    // Three calls: h(7) + h(100) + h(1000); the pre-fix bytes computed (2*h(100)) + h(1000).
    name: 'Thrice',
    src: stateful('Thrice', `${H}
  public m(d: ByteString, want: bigint) {
    assert(this.h(7n, d) + this.h(100n, d) + this.h(1000n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 2214n,
    wrong: 2400n,
  },
  {
    // Everything at once: a caller local named like the helper's, the doubled
    // call nested in another helper, a returned reassigned parameter named
    // like the property (bound as `count@local`), and a call as an argument.
    // 214 + 3 + 6 + 28 + (1 + 6) = 258; `wrong` is any other value.
    name: 'Mixed',
    src: stateful('Mixed', `${H}
  private k(count: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    count = count * 3n;
    return count;
  }
  private g(a: bigint, d: ByteString): bigint {
    const q = this.h(a, d) + this.h(a + 93n, d);
    return q;
  }
  public m(d: ByteString, want: bigint) {
    let r = 1n;
    const z = this.h(3n, d);
    r = r + z;
    assert(this.g(7n, d) + this.k(1n, d) + this.k(2n, d) + this.h(this.h(7n, d), d) + r === want);
    this.count = this.count + 1n;
  }`),
    right: 258n,
    wrong: 259n,
  },
  {
    // Inlined ONCE; its if/else arms both declare `r`. Both keep the name `r`
    // (HEAD's IR, pinned below). hb(70) = 210.
    name: 'Hb',
    src: stateful('Hb', `${HB}
  public m(d: ByteString, want: bigint) {
    assert(this.hb(70n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 210n,
    wrong: 140n,
  },
  {
    // Inlined ONCE; two sibling loops both use iterator `i`. hl(70) = 283.
    name: 'Hl',
    src: stateful('Hl', `${HL}
  public m(d: ByteString, want: bigint) {
    assert(this.hl(70n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 283n,
    wrong: 282n,
  },
  {
    // Control: an ANF-inlined helper's local `r` live across a stack-inlined
    // pure helper that binds its own `r` (X-0004 hides the caller slot).
    name: 'CtlMixedHP',
    src: stateful('CtlMixedHP', `${H}
  private p(a: bigint): bigint {
    const r = a * 3n;
    return r;
  }
  public m(d: ByteString, want: bigint) {
    assert(this.h(7n, d) - this.p(100n) === want);
    this.count = this.count + 1n;
  }`),
    right: -286n,
    wrong: -300n,
  },
  {
    // Control: the same with the pure helper first, then a second ANF inline
    // (its bytes change with the fix; HEAD's were also correct here).
    name: 'CtlMixedPHH',
    src: stateful('CtlMixedPHH', `${H}
  private p(a: bigint): bigint {
    const r = a * 3n;
    return r;
  }
  public m(d: ByteString, want: bigint) {
    assert(this.p(100n) - this.h(7n, d) + this.h(5n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 296n,
    wrong: 300n,
  },
  {
    // Control: separate statements copy each result before the next call.
    name: 'CtlSeparate',
    src: stateful('CtlSeparate', `${H}
  public m(d: ByteString, want: bigint) {
    const x = this.h(7n, d);
    const y = this.h(100n, d);
    assert(x + y === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    // Control: the local is declared before the output, so the return copies
    // it through a fresh temporary.
    name: 'CtlLocalFirst',
    src: stateful('CtlLocalFirst', `  private h(a: bigint, d: ByteString): bigint {
    const r = a * 2n;
    this.addDataOutput(0n, d);
    return r;
  }
  public m(d: ByteString, want: bigint) {
    assert(this.h(7n, d) + this.h(100n, d) === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
  {
    // Control: a pure helper is inlined in stack lowering, not here.
    name: 'CtlPure',
    src: stateful('CtlPure', `  private p(a: bigint): bigint {
    const r = a * 2n;
    return r;
  }
  public m(d: ByteString, want: bigint) {
    this.addDataOutput(0n, d);
    assert(this.p(7n) + this.p(100n) === want);
    this.count = this.count + 1n;
  }`),
    right: 214n,
    wrong: 400n,
  },
];

const DATA = '6a0101';

/**
 * Replace the one `want` push in `unlocking`; fail unless exactly one CHUNK
 * pushes it (a substring of the code-part push is not a match).
 */
function rewriteWant(unlocking: UnlockingScript, from: bigint, to: bigint): UnlockingScript {
  const fromHex = bytesToHex(encodeScriptNumber(from));
  const hits = unlocking.chunks
    .map((c, i) => (c.data !== undefined && bytesToHex(Uint8Array.from(c.data)) === fromHex ? i : -1))
    .filter((i) => i >= 0);
  if (hits.length !== 1) throw new Error(`want push ${fromHex} is pushed by ${hits.length} chunks`);
  const toBytes = Array.from(encodeScriptNumber(to));
  // Every value used here encodes to 2..75 bytes: a plain length-prefixed push.
  if (toBytes.length < 2 || toBytes.length > 75) throw new Error(`rewriteWant: ${to} is out of range`);
  const chunks = unlocking.chunks.map((c, i) => (i === hits[0] ? { op: toBytes.length, data: toBytes } : c));
  return new UnlockingScript(chunks);
}

interface Verdict {
  accepted: boolean;
  /** The Spend error for a rejected spend. */
  error?: string;
}

/**
 * Deploy `src` (TS reference), build the call with whichever of `wants` the
 * SDK will build, then return the SCRIPT's verdict for each of `wants`. The
 * value the call was built with is rewritten to itself, so its acceptance is
 * the control that the rewrite alone does not make a spend fail.
 */
async function verdicts(name: string, src: string, wants: bigint[], disableConstantFolding: boolean): Promise<Verdict[]> {
  const compiled = compile(src, { fileName: `${name}.runar.ts`, disableConstantFolding });
  if (!compiled.artifact) {
    throw new Error(`compile failed: ${(compiled.diagnostics || []).map((d) => d.message).join('; ')}`);
  }
  const key = testKey('alice');
  const signer = new LocalSigner(key.privKey);
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: key.privKey.slice(0, 64),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(key.pubKey),
  });
  const contract = new RunarContract(compiled.artifact, [0n]);
  await contract.deploy(provider, signer, {});
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);

  let built: bigint | undefined;
  const errors: string[] = [];
  for (const w of wants) {
    try {
      await contract.call('m', [DATA, w], provider, signer, {});
      built = w;
      break;
    } catch (e) {
      errors.push(`want=${w}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (built === undefined) throw new Error(`no call could be built:\n${errors.join('\n')}`);
  const callHex = provider.getBroadcastedTxs()[1]!;

  return wants.map((w) => {
    const tx = Transaction.fromHex(callHex);
    tx.inputs[0]!.unlockingScript = rewriteWant(tx.inputs[0]!.unlockingScript!, built!, w);
    try {
      return { accepted: validateContractInput(tx, 0, deployTx, 0) };
    } catch (e) {
      // A thrown validation error is a failed spend; the caller checks why.
      return { accepted: false, error: e instanceof Error ? e.message : String(e) };
    }
  });
}

// ---------------------------------------------------------------------------
// requireOutputP2PKH helpers, executed directly on Spend
// ---------------------------------------------------------------------------

const PAYEE = 'aa'.repeat(20);
const BOND = 1000;

const intent = (name: string, body: string) =>
  `import { StatefulSmartContract, assert, requireOutputP2PKH } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  readonly payee: ByteString = '${PAYEE}';
  readonly bond: bigint = ${BOND}n;
  constructor() { super(); }
  private hq(a: bigint): bigint {
    requireOutputP2PKH(0n, this.payee, this.bond);
    const r = a * 2n;
    return r;
  }
  public m(a: bigint, b: bigint, flag: bigint, want: bigint) {
${body}
  }
}
`;

interface IntentShape {
  name: string;
  src: string;
  /** What the source computes for `want`, with hq(x) = 2x. */
  right: (a: bigint, b: bigint, flag: bigint) => bigint;
  /** What the pre-fix bytes computed. */
  wrong: (a: bigint, b: bigint, flag: bigint) => bigint;
}

const INTENT_SHAPES: IntentShape[] = [
  {
    // The doubled call in both arms of a caller if.
    name: 'Q03ArmsTwice',
    src: intent('Q03ArmsTwice', `    let s = 0n;
    if (flag > 0n) { s = this.hq(a) - this.hq(b) * 3n; } else { s = this.hq(b) - this.hq(a) * 5n; }
    assert(s === want);`),
    right: (a, b, f) => (f > 0n ? 2n * a - 6n * b : 2n * b - 10n * a),
    wrong: (a, b, f) => (f > 0n ? -4n * b : -8n * a),
  },
  {
    // The doubled call in a caller loop body.
    name: 'QLoopTwice',
    src: intent('QLoopTwice', `    let s = 0n;
    for (let i = 0n; i < 2n; i++) { s = s + (this.hq(a + i) - this.hq(b)); }
    assert(s === want);`),
    right: (a, b) => 4n * a + 2n - 4n * b,
    wrong: () => 0n,
  },
];

const INTENT_GRID: [bigint, bigint, bigint][] = [
  [7n, 100n, 1n],
  [7n, 100n, 0n],
  [3n, 5n, 1n],
];

/** Minimal push of `bytes` (MINIMALDATA). */
function minimalPush(bytes: Uint8Array): string {
  const n = bytes.length;
  if (n === 0) return '00';
  if (n === 1 && bytes[0]! >= 1 && bytes[0]! <= 16) return (0x50 + bytes[0]!).toString(16);
  if (n === 1 && bytes[0] === 0x81) return '4f';
  if (n < 0x4c) return n.toString(16).padStart(2, '0') + bytesToHex(bytes);
  if (n <= 0xff) return '4c' + n.toString(16).padStart(2, '0') + bytesToHex(bytes);
  return '4d' + (n & 0xff).toString(16).padStart(2, '0') + ((n >> 8) & 0xff).toString(16).padStart(2, '0') + bytesToHex(bytes);
}

/**
 * Spend the compiled covenant with an honest transaction (one output paying
 * the bond to the payee, the matching `_serialisedOutputs` witness, the real
 * BIP-143 preimage under SIGHASH_ALL|FORKID) and the given method arguments.
 */
function intentSpend(
  artifact: { script: string; codeSeparatorIndex?: number; abi: { methods: { name: string; params: { name: string }[] }[] } },
  args: Record<string, bigint>,
): Verdict {
  const lockingHex = artifact.script;
  const cs = artifact.codeSeparatorIndex;
  const subscript = cs === undefined ? lockingHex : lockingHex.slice((cs + 1) * 2);
  const outScript = '76a914' + PAYEE + '88ac';
  const outputs = [{ satoshis: BOND, lockingScript: LockingScript.fromHex(outScript) }];
  const ctx = {
    sourceTXID: '11'.repeat(32),
    sourceOutputIndex: 0,
    sourceSatoshis: 5000,
    transactionVersion: 2,
    otherInputs: [] as never[],
    inputIndex: 0,
    inputSequence: 0xffffffff,
    lockTime: 0,
  };
  const value = Buffer.alloc(8);
  value.writeBigUInt64LE(BigInt(BOND));
  const witness = value.toString('hex') + (outScript.length / 2).toString(16).padStart(2, '0') + outScript;
  const preimage = Buffer.from(
    TransactionSignature.formatBytes({
      ...ctx,
      outputs: outputs as never,
      subscript: Script.fromHex(subscript) as never,
      scope: 0x41,
    }) as unknown as number[],
  ).toString('hex');
  let unlocking = '';
  for (const p of artifact.abi.methods.find((m) => m.name === 'm')!.params) {
    if (p.name in args) unlocking += minimalPush(encodeScriptNumber(args[p.name]!));
    else if (p.name === 'txPreimage') unlocking += minimalPush(Uint8Array.from(Buffer.from(preimage, 'hex')));
    else if (p.name === '_serialisedOutputs') unlocking += minimalPush(Uint8Array.from(Buffer.from(witness, 'hex')));
    else throw new Error(`intentSpend: unexpected param ${p.name}`);
  }
  try {
    const ok = new Spend({
      ...ctx,
      lockingScript: LockingScript.fromHex(lockingHex),
      outputs: outputs as never,
      unlockingScript: UnlockingScript.fromHex(unlocking),
    }).validate();
    return { accepted: ok };
  } catch (e) {
    return { accepted: false, error: e instanceof Error ? e.message : String(e) };
  }
}

// ---------------------------------------------------------------------------
// ANF, per tier
// ---------------------------------------------------------------------------

/** Canonical ANF text: sorted keys, no `sourceLoc`, bigints as numbers. */
function canonicalAnf(anf: unknown): string {
  const norm = (v: unknown): unknown => {
    if (typeof v === 'bigint') return Number(v);
    if (Array.isArray(v)) return v.map(norm);
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(
        Object.keys(v as object)
          .filter((k) => k !== 'sourceLoc')
          .sort()
          .map((k) => [k, norm((v as Record<string, unknown>)[k])]),
      );
    }
    return v;
  };
  return JSON.stringify(norm(anf));
}

function tsAnf(src: string, fileName: string, disableConstantFolding: boolean): string {
  const r = compile(src, { fileName, disableConstantFolding });
  if (!r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return canonicalAnf(r.anf);
}

function nativeAnf(tier: Tier, path: string, disableConstantFolding: boolean): string {
  const fold = disableConstantFolding ? ['--disable-constant-folding'] : [];
  const argv = [...tier.prefix, ...(tier.id === 'zig' ? ['compile', path] : ['--source', path]), '--emit-ir', ...fold];
  const res = spawnSync(tier.cmd!, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  if (res.error || res.status !== 0) {
    throw new Error(`${tier.id} --emit-ir exited ${res.status}: ${`${res.stderr ?? ''}${res.stdout ?? ''}`.slice(0, 400)}`);
  }
  return canonicalAnf(JSON.parse(res.stdout));
}

const sha16 = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 16);

/**
 * HEAD (ebf5e1908, before this fix) for the helpers inlined once: every tier's
 * script hex (sha256 of the hex text) and the canonical ANF, fold ON / OFF.
 */
const HEAD_PINS: Record<string, { hex: { on: string; off: string }; anf: { on: string; off: string } }> = {
  Hb: { hex: { on: 'f71a2e0d0ed6653f', off: '4bc7073ad0c1e36a' }, anf: { on: '49ca682e44a09a6c', off: '2a4ef176d071335e' } },
  Hl: { hex: { on: '5df91fbfd735c91a', off: '5df91fbfd735c91a' }, anf: { on: 'abd2bb7e9bb8bcae', off: 'abd2bb7e9bb8bcae' } },
};

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0167-inl-result-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('F-0167: an inlined helper ending on its own local, called twice in one expression — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const s of SHAPES) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (fold ${fold}): the script accepts want = ${s.right} and rejects want = ${s.wrong}`, async () => {
        const [right, wrong] = await verdicts(s.name, s.src, [s.right, s.wrong], fold === 'off');
        expect({ acceptsRight: right!.accepted, acceptsWrong: wrong!.accepted }).toEqual({
          acceptsRight: true,
          acceptsWrong: false,
        });
        // The rejection is the source's own check failing in the locking
        // script (its final OP_NUMEQUALVERIFY / OP_VERIFY), not a malformed spend.
        expect(wrong!.error ?? '').toMatch(/OP_(NUMEQUAL)?VERIFY requires the top stack (item|value) to be truthy[\s\S]*Context: LockingScript/);
      }, 120_000);
    }

    it(`${s.name}: every tier emits the TS reference's bytes, fold ON and OFF`, () => {
      const p = join(dir, `${s.name}.runar.ts`);
      writeFileSync(p, s.src);
      for (const mode of [(t: Tier) => t, foldOff]) {
        const ref = compileHex(mode(TS_TIER!), p);
        for (const t of TIERS) {
          if (t.id === 'ts') continue;
          expect(compileHex(mode(t), p), `${t.id}`).toBe(ref);
        }
      }
    }, 600_000);
  }

  for (const [name, pin] of Object.entries(HEAD_PINS)) {
    it(`${name} (inlined once): every tier emits HEAD's ANF and bytes, fold ON and OFF`, () => {
      const s = SHAPES.find((x) => x.name === name)!;
      const p = join(dir, `${name}-pin.runar.ts`);
      writeFileSync(p, s.src);
      for (const fold of ['on', 'off'] as const) {
        const off = fold === 'off';
        expect(sha16(tsAnf(s.src, `${name}.runar.ts`, off)), `ts anf fold ${fold}`).toBe(pin.anf[fold]);
        for (const t of TIERS) {
          expect(sha16(compileHex(off ? foldOff(t) : t, p)), `${t.id} hex fold ${fold}`).toBe(pin.hex[fold]);
          if (t.id !== 'ts') expect(sha16(nativeAnf(t, p, off)), `${t.id} anf fold ${fold}`).toBe(pin.anf[fold]);
        }
      }
    }, 600_000);
  }

  for (const q of INTENT_SHAPES) {
    for (const fold of ['on', 'off'] as const) {
      it(`${q.name} (fold ${fold}): requireOutputP2PKH helper — the script accepts exactly the source's want`, () => {
        const c = compile(q.src, { fileName: `${q.name}.runar.ts`, disableConstantFolding: fold === 'off' });
        expect(c.artifact, c.diagnostics.map((d) => d.message).join('; ')).toBeDefined();
        for (const [a, b, flag] of INTENT_GRID) {
          const right = intentSpend(c.artifact!, { a, b, flag, want: q.right(a, b, flag) });
          const wrong = intentSpend(c.artifact!, { a, b, flag, want: q.wrong(a, b, flag) });
          const at = `(${a}, ${b}, ${flag})`;
          expect(right, `${at} right`).toEqual({ accepted: true });
          expect(wrong.accepted, `${at} wrong`).toBe(false);
          // The final `assert` leaves its result as the script's last value.
          expect(wrong.error ?? '', `${at} wrong`).toMatch(/top stack element must be truthy/);
        }
      }, 120_000);
    }

    it(`${q.name}: every tier emits the TS reference's bytes and ANF, fold ON and OFF`, () => {
      const p = join(dir, `${q.name}.runar.ts`);
      writeFileSync(p, q.src);
      for (const off of [false, true]) {
        const ref = compileHex(off ? foldOff(TS_TIER!) : TS_TIER!, p);
        const refAnf = tsAnf(q.src, `${q.name}.runar.ts`, off);
        for (const t of TIERS) {
          if (t.id === 'ts') continue;
          expect(compileHex(off ? foldOff(t) : t, p), `${t.id} hex`).toBe(ref);
          expect(nativeAnf(t, p, off), `${t.id} anf`).toBe(refAnf);
        }
      }
    }, 600_000);
  }
});
