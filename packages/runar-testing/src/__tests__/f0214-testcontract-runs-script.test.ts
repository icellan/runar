/**
 * F-0214: `TestContract.call` also spends the compiled locking script on
 * `@bsv/sdk` Spend, and throws when the script disagrees with the interpreter
 * or cannot be run.
 *
 * The disagreements below are real ones: constructs the interpreter models
 * differently from the compiled script. If one is fixed in the interpreter, use
 * another; do not delete the row.
 */
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { compile } from 'runar-compiler';
import { TestContract, ScriptDisagreementError } from '../test-contract.js';
import { ScriptNotExecutedError } from '../oracle/contract-call-execution.js';
import { ALICE, BOB } from '../test-keys.js';
import { signTestMessage } from '../crypto/ecdsa.js';

const IMPORTS = `import {
  SmartContract, StatefulSmartContract, assert, checkSig, checkMultiSig, sha256, hash160, hash256, len, pow, currentBlockHeight,
  extractScriptCode, extractHashPrevouts, extractLocktime, extractOutputHash, extractOutpoint,
} from 'runar-lang';
import type { ByteString, PubKey, Sig } from 'runar-lang';
`;
const stateless = (body: string) => `${IMPORTS}
class P extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  ${body}
}`;
const stateful = (body: string) => `${IMPORTS}
class P extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  ${body}
}`;
const SIG = signTestMessage(ALICE.privKey);
const hash256 = (b: Uint8Array) =>
  new Uint8Array(createHash('sha256').update(createHash('sha256').update(b).digest()).digest());

function thrown(fn: () => unknown): Error {
  try {
    fn();
  } catch (e) {
    return e as Error;
  }
  throw new Error('expected a throw');
}

describe('F-0214: a disagreement fails the call', () => {
  it('interpreter accepts, script rejects: a hashtype byte no node accepts', () => {
    const c = TestContract.fromSource(stateless('public f(s: Sig, p: PubKey) { assert(checkSig(s, p)); }'), { k: 0n });
    const e = thrown(() => c.call('f', { s: `${SIG}00`, p: ALICE.pubKey }));
    expect(e).toBeInstanceOf(ScriptDisagreementError);
    expect((e as ScriptDisagreementError).interpreter.success).toBe(true);
    expect((e as ScriptDisagreementError).script.accepted).toBe(false);
  });

  it('interpreter rejects, script ACCEPTS: a negative test cannot pass on it', () => {
    const c = TestContract.fromSource(
      stateless('public f(a: ByteString, b: ByteString) { assert((a & b) === b); }'), { k: 0n });
    const e = thrown(() => c.call('f', { a: 'ff', b: '0f' }));
    expect(e).toBeInstanceOf(ScriptDisagreementError);
    expect(e.message).toMatch(/interpreter rejects.*ACCEPTS the spend/s);
  });

  it.each([
    ['getStateScript() is empty in the interpreter', 'len(this.getStateScript()) > 3n'],
    ['extractScriptCode() is empty in the interpreter', 'len(extractScriptCode(this.txPreimage)) > 3n'],
  ])('stateful, interpreter rejects, script ACCEPTS: %s', (_name, cond) => {
    // The write follows the assert: the script accepts only if it is offered
    // the outputs the body builds past the assert the interpreter stopped at.
    const c = TestContract.fromSource(
      stateful(`public f() { assert(${cond}); this.count = this.count + 1n; assert(true); }`), { count: 0n });
    expect(thrown(() => c.call('f'))).toBeInstanceOf(ScriptDisagreementError);
  });

  it('leaves the state as it was before the call', () => {
    const c = TestContract.fromSource(
      stateful('public f() { this.count = this.count + 1n; assert(len(this.txPreimage) === 181n); }'), { count: 7n });
    expect(thrown(() => c.call('f'))).toBeInstanceOf(ScriptDisagreementError);
    expect(c.state.count).toBe(7n);
  });
});

/**
 * The interpreter runs `source`, the script leg runs a compile of the same
 * contract with `guard` removed: the shape of a miscompile that loses a guard.
 */
function withScriptGuardLost(source: string, guard: string, props: Record<string, unknown>, replacement = ''): TestContract {
  expect(source.split(guard)).toHaveLength(2);
  const c = TestContract.fromSource(source, props);
  const result = compile(source.replace(guard, replacement));
  if (!result.artifact) throw new Error(result.diagnostics.map((d) => d.message).join('; '));
  (c as unknown as { artifact: unknown }).artifact = result.artifact;
  return c;
}

describe('F-0214: a rejected call is not judged on outputs its body did not finish', () => {
  // Each body writes state AFTER the point where the interpreter stops, so the
  // continuation it can offer the script is the wrong one. Before the fix all
  // four returned `success: false` with no caveat.

  it('an interpreter gap before the write (`&` on ByteStrings)', () => {
    const c = TestContract.fromSource(stateful(`public f(a: ByteString, b: ByteString) {
      assert((a & b) === b); this.count = this.count + 1n; assert(true); }`), { count: 0n });
    const e = thrown(() => c.call('f', { a: 'ff', b: '0f' }));
    expect(e).toBeInstanceOf(ScriptNotExecutedError);
    expect(e.message).toMatch(/refused the outputs.*Unsupported binary operation/s);
    expect(c.state.count).toBe(0n);
  });

  it('an honest checkMultiSig before the write', () => {
    const c = TestContract.fromSource(stateful(`public f(s1: Sig, s2: Sig, a: PubKey, b: PubKey) {
      assert(checkMultiSig([s1, s2], [a, b])); this.count = this.count + 1n; assert(true); }`), { count: 0n });
    const e = thrown(() => c.call('f', { s1: SIG, s2: BOB.testSig, a: ALICE.pubKey, b: BOB.pubKey }));
    expect(e).toBeInstanceOf(ScriptNotExecutedError);
    expect(e.message).toMatch(/refused the outputs/);
  });

  it('a script that lost the currentBlockHeight() guard', () => {
    const src = stateful(`public f() {
      const h = currentBlockHeight(); assert(h >= 0n); this.count = this.count + 1n; assert(true); }`);
    const lost = withScriptGuardLost(src, 'currentBlockHeight();', { count: 0n }, 'extractLocktime(this.txPreimage);');
    lost.setMockPreimage({ locktime: 500000001n });
    expect(thrown(() => lost.call('f')).message).toMatch(/ACCEPTS the spend/);
    const honest = TestContract.fromSource(src, { count: 0n });
    honest.setMockPreimage({ locktime: 500000001n });
    expect(honest.call('f')).toMatchObject({ success: false, script: { accepted: false } });
  });

  it('a script that lost a guard on a checkSig branch', () => {
    const guard = 'assert(len(s) > 0n);';
    const src = stateful(`public f(s: Sig, p: PubKey) {
      if (checkSig(s, p)) { this.count = this.count + 1n; } else { this.count = this.count + 2n; }
      ${guard} assert(true); }`);
    const lost = withScriptGuardLost(src, guard, { count: 0n });
    expect(thrown(() => lost.call('f', { s: '', p: ALICE.pubKey })).message).toMatch(/ACCEPTS the spend/);
  });

  it('a script that lost a domain guard the interpreter cannot continue past', () => {
    const src = stateful('public f(e: bigint) { this.count = pow(1n, e); assert(true); }');
    expect(TestContract.fromSource(src, { count: 0n }).call('f', { e: 40n }).script!.accepted).toBe(false);
    const lost = withScriptGuardLost(src, 'pow(1n, e)', { count: 0n }, '1n');
    expect(thrown(() => lost.call('f', { e: 40n }))).toBeInstanceOf(ScriptNotExecutedError);
  });

  it('a script guard that itself reads the outputs the body did not finish', () => {
    // The script refuses at `extractOutputHash(...) === h`, before its own
    // output check, but only because the offered outputs are not the body's.
    const c = TestContract.fromSource(stateful(`public f(a: ByteString, b: ByteString, h: ByteString) {
      assert((a & b) === b); assert(extractOutputHash(this.txPreimage) === h);
      this.count = this.count + 1n; assert(true); }`), { count: 0n });
    const e = thrown(() => c.call('f', { a: 'ff', b: '0f', h: '11'.repeat(32) }));
    expect(e).toBeInstanceOf(ScriptNotExecutedError);
  });

  it.each([
    ['default continuation', 'this.count = 1n;'],
    ['addOutput', 'this.addOutput(1000n, 1n);'],
    ['addRawOutput', "this.addOutput(1000n, 1n); this.addRawOutput(1000n, '51');"],
    ['addDataOutput', "this.addDataOutput(0n, '006a'); this.count = 1n;"],
    ['an output in a branch', 'if (this.count === 0n) { this.count = 1n; } else { this.count = 2n; }'],
  ])('the output check is what refuses the spend: %s', (_name, write) => {
    // Pins the rule the harness relies on: a script that enforces no guard of
    // its own runs to its end and is refused by the output check there.
    for (const other of ['', 'public g() { this.count = 9n; assert(true); }']) {
      const c = TestContract.fromSource(stateful(`public f(a: ByteString, b: ByteString) {
        assert((a & b) === b); ${write} assert(true); } ${other}`), { count: 0n });
      const e = thrown(() => c.call('f', { a: 'ff', b: '0f' }));
      expect(e).toBeInstanceOf(ScriptNotExecutedError);
      expect(e.message).toMatch(/refused the outputs/);
    }
  });
});

describe('F-0214: the public-parameter width gate', () => {
  const src = (body: string) => stateless(body).replace('PubKey, Sig', 'Addr, P256Point, P384Point, Point, PubKey, Ripemd160, Sha256, Sig');
  it.each([
    ['PubKey', 33], ['Sha256', 32], ['Addr', 20], ['Ripemd160', 20], ['Point', 64], ['P256Point', 64], ['P384Point', 96],
  ])('both engines refuse a public %s param of the wrong width', (type, width) => {
    const c = TestContract.fromSource(src(`public f(p: ${type}) { assert(len(p) > 0n); }`), { k: 0n });
    expect(c.call('f', { p: '02'.repeat(width) }).success).toBe(true);
    for (const w of [width - 1, width + 1]) {
      const r = c.call('f', { p: '02'.repeat(w) });
      expect(r).toMatchObject({ success: false, script: { accepted: false } });
      expect(r.error).toMatch(/width/);
    }
  });

  it('a PubKey that only reaches checkSig / hash160 has no gate, in either engine', () => {
    const c = TestContract.fromSource(src(`private h(q: PubKey): Ripemd160 { return hash160(q); }
      public f(p: PubKey, d: ByteString) { const k = p; assert(this.h(k) === d); }`), { k: 0n });
    const p = '02'.repeat(20);
    const d = createHash('ripemd160').update(createHash('sha256').update(Buffer.from(p, 'hex')).digest()).digest('hex');
    expect(c.call('f', { p, d }).script!.accepted).toBe(true);
  });

  it('a script that lost the gate is reported', () => {
    const good = src('public f(p: Point) { assert(len(p) > 0n); }');
    const lost = withScriptGuardLost(good, 'p: Point', { k: 0n }, 'p: ByteString');
    expect(thrown(() => lost.call('f', { p: '02'.repeat(63) }))).toBeInstanceOf(ScriptDisagreementError);
  });
});

describe('F-0214: a script that cannot be run fails the call', () => {
  const expectNotRun = (fn: () => unknown, why: RegExp) => {
    const e = thrown(fn);
    expect(e).toBeInstanceOf(ScriptNotExecutedError);
    expect(e.message).toMatch(why);
  };
  const counter = stateful('public set(v: bigint) { this.count = v; assert(v !== 3n); }');

  it('an unknown method or a missing argument', () => {
    const c = TestContract.fromSource(counter, { count: 0n });
    expectNotRun(() => c.call('nope'), /no public method 'nope'/);
    expectNotRun(() => c.call('set'), /no value for parameter 'v'/);
  });

  it('a state the 8-byte state word cannot hold is a verdict: both engines reject (F-1683)', () => {
    const c = TestContract.fromSource(counter, { count: 0n });
    const r = c.call('set', { v: 1n << 70n });
    expect(r).toMatchObject({ success: false, script: { accepted: false } });
    expect(r.error).toMatch(/does not fit/);
    expect(r.script!.error).toMatch(/OP_NUM2BIN/);
    expect(c.state.count).toBe(0n);
  });

  it('a constructor value the test left out', () => {
    expectNotRun(() => TestContract.fromSource(counter).call('set', { v: 1n }), /constructor parameter 'count'/);
  });

  it('a transaction version the strict rules do not cover', () => {
    const c = TestContract.fromSource(counter, { count: 0n });
    c.setMockPreimage({ version: 2n });
    expectNotRun(() => c.call('set', { v: 1n }), /version 2/);
  });

  it('a mock scriptCode that is not the contract, for either verdict', () => {
    const c = TestContract.fromSource(counter, { count: 0n });
    c.setMockPreimageBytes({ scriptCode: new Uint8Array(40) });
    expectNotRun(() => c.call('set', { v: 1n }), /scriptCode is not this contract/);
    expectNotRun(() => c.call('set', { v: 3n }), /scriptCode is not this contract/);
  });

  it('a signature whose bytes the contract also hashes, for either verdict', () => {
    const src = stateless('public f(s: Sig, p: PubKey, h: ByteString) { assert(checkSig(s, p)); assert(sha256(s) === h); }');
    const h = createHash('sha256').update(Buffer.from(SIG, 'hex')).digest('hex');
    const c = TestContract.fromSource(src, { k: 0n });
    expectNotRun(() => c.call('f', { s: SIG, p: ALICE.pubKey, h }), /'s' has to be replaced/);
    expectNotRun(() => c.call('f', { s: SIG, p: ALICE.pubKey, h: '00'.repeat(32) }), /'s' has to be replaced/);
  });
});

describe('F-0214: agreement', () => {
  it('stateless: accept and reject, with the script verdict in the result', () => {
    const c = TestContract.fromSource(stateless('public f(a: bigint) { assert(a > this.k); }'), { k: 5n });
    expect(c.call('f', { a: 6n })).toMatchObject({ success: true, script: { accepted: true, caveats: [] } });
    expect(c.call('f', { a: 5n })).toMatchObject({ success: false, script: { accepted: false } });
  });

  it('a signature is remade over the spend by the key that signed the test message', () => {
    const src = stateless(`private owner(s: Sig, p: PubKey) { assert(checkSig(s, p)); }
      public f(s: Sig, p: PubKey) { this.owner(s, p); assert(true); }`);
    const c = TestContract.fromSource(src, { k: 0n });
    expect(c.call('f', { s: SIG, p: ALICE.pubKey }).script!.accepted).toBe(true);
    expect(c.call('f', { s: BOB.testSig, p: ALICE.pubKey }).script).toMatchObject({ accepted: false, caveats: [] });
    // Not a test signature: pushed as given, and said so.
    expect(c.call('f', { s: '30'.repeat(70), p: ALICE.pubKey }).script!.caveats).toHaveLength(1);
  });

  it('stateful: state carries over from call to call', () => {
    const c = TestContract.fromSource(stateful('public inc() { this.count++; assert(this.count < 3n); }'), { count: 0n });
    expect(c.call('inc').script!.accepted).toBe(true);
    expect(c.call('inc').script!.accepted).toBe(true);
    expect(c.state.count).toBe(2n);
    expect(c.call('inc').success).toBe(false);
    expect(c.state.count).toBe(2n);
  });

  it('stateful: addOutput, addRawOutput and addDataOutput in one call', () => {
    const c = TestContract.fromSource(stateful(`public f(v: bigint) {
      this.addDataOutput(0n, '006a');
      this.addOutput(1000n, v);
      this.addRawOutput(500n, '51');
    }`), { count: 0n });
    expect(c.call('f', { v: 9n }).script!.accepted).toBe(true);
  });

  it('the mock preimage fields are the fields of the spend', () => {
    const outputs = new Uint8Array([1, 2, 3]);
    const prevouts = new Uint8Array(72).fill(7);
    // A view into a larger Buffer, as Buffer.from(hex, 'hex') returns.
    const outpoint = Buffer.from('aa'.repeat(32) + '01000000', 'hex');
    const src = `${IMPORTS}
class P extends StatefulSmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public f(o: ByteString, p: ByteString, t: bigint, at: ByteString) {
    assert(hash256(o) === extractOutputHash(this.txPreimage));
    assert(hash256(p) === extractHashPrevouts(this.txPreimage));
    assert(extractOutpoint(this.txPreimage) === at);
    assert(extractLocktime(this.txPreimage) === t);
  }
}`;
    const c = TestContract.fromSource(src, { k: 0n });
    c.setMockPreimage({ locktime: 77n });
    c.setMockPreimageBytes({ outputHash: hash256(outputs), hashPrevouts: hash256(prevouts), outpoint });
    const args = { o: outputs, p: prevouts, t: 77n, at: 'aa'.repeat(32) + '01000000' };
    expect(c.call('f', args).script!.accepted).toBe(true);
    expect(c.call('f', args).script!.accepted).toBe(true);
    expect(c.call('f', { ...args, t: 78n }).success).toBe(false);
  });
});

describe('F-0214: interpreterOnly', () => {
  const src = stateless('public f(a: ByteString, b: ByteString) { assert((a & b) === b); }');
  it('skips the script for one call, and the result says so', () => {
    const c = TestContract.fromSource(src, { k: 0n });
    const r = c.call('f', { a: 'ff', b: '0f' }, { interpreterOnly: 'this row is about the opt-out' });
    expect(r.success).toBe(false);
    expect(r.script).toBeUndefined();
    expect(() => c.call('f', { a: 'ff', b: '0f' })).toThrow(ScriptDisagreementError);
  });
  it('needs a reason', () => {
    const c = TestContract.fromSource(src, { k: 0n });
    expect(() => c.call('f', { a: 'ff', b: '0f' }, { interpreterOnly: ' ' })).toThrow(/reason/);
  });
});
