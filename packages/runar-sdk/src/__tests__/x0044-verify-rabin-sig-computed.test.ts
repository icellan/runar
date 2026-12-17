/**
 * X-0044: the SDK ANF interpreter computes `verifyRabinSig` for real.
 *
 * Before this change `evalCall` had no `verifyRabinSig` arm, so the builtin
 * reached the A-3 refusal ("does not model the builtin 'verifyRabinSig'") and
 * every stateful call of a contract that verifies an oracle signature had to
 * pass an explicit `newState`. The rule it now follows is the compiled
 * script's (`rabin-codegen.ts`): `(sig^2 + padding) mod n == SHA256(msg) mod n`,
 * with sig, padding and n read as UNSIGNED little-endian integers of their
 * STACK BYTES (F-144: the script appends 0x00 to each operand and applies
 * OP_BIN2NUM). A bigint operand is therefore read from its minimal
 * Script-number encoding, not from its signed value, and a ByteString padding
 * is read as bytes even when it is all decimal digits.
 *
 * Proves: a real signature from `rabinSign` over `RABIN_TEST_KEY` is accepted
 * and the result lands in state; the same signature over another message, a
 * tampered signature and an out-of-range padding are rejected; the result
 * flows through `if`, `!` and an `@ref:` alias; strict mode passes the assert
 * with the real signature and fails it with the wrong message.
 * Does not prove: that the compiled script agrees (the cross-tier vector
 * `conformance/anf-interpreter/inputs/rabin-verdict-probe.json` carries a
 * `scriptOracle` block that spends the compiled contract on the real @bsv/sdk
 * Spend and compares both verdicts). It also does not model the script's
 * ABORT for padding >= 65536, sig >= n or n = 0: like the runar-testing
 * reference interpreter it answers false there, where the script aborts.
 */
import { describe, it, expect } from 'vitest';
import type { ANFProgram } from 'runar-ir-schema';
import { rabinSign, RABIN_TEST_KEY } from 'runar-testing';
import { computeNewStateAndDataOutputs, executeStrict, AssertionFailureError } from '../anf-interpreter.js';

const MSG = Buffer.from('X-0044 rabin verdict probe', 'utf8');
const BAD_MSG = Buffer.from('X-0044 rabin probe', 'utf8');
const { sig: SIG, padding: PAD } = rabinSign(new Uint8Array(MSG), RABIN_TEST_KEY);

/** Unsigned little-endian bytes of a non-negative bigint, as hex. */
function leHex(v: bigint): string {
  const out: string[] = [];
  while (v > 0n) {
    out.push((v & 0xffn).toString(16).padStart(2, '0'));
    v >>= 8n;
  }
  return out.join('');
}

const LOADS = [
  { name: 'm', value: { kind: 'load_param', name: 'msg' } },
  { name: 's', value: { kind: 'load_param', name: 'sig' } },
  { name: 'p', value: { kind: 'load_param', name: 'padding' } },
  { name: 'k', value: { kind: 'load_prop', name: 'pubKey' } },
  { name: 'v', value: { kind: 'call', func: 'verifyRabinSig', args: ['m', 's', 'p', 'k'] } },
];

function program(tail: unknown[]): ANFProgram {
  return {
    contractName: 'RabinProbe',
    properties: [
      { name: 'pubKey', type: 'RabinPubKey', readonly: true },
      { name: 'ok', type: 'boolean', readonly: false },
      { name: 'count', type: 'bigint', readonly: false },
    ],
    methods: [
      {
        name: 'm',
        isPublic: true,
        params: [
          { name: 'msg', type: 'ByteString' },
          { name: 'sig', type: 'RabinSig' },
          { name: 'padding', type: 'ByteString' },
        ],
        body: [...LOADS, ...tail],
      },
    ],
  } as unknown as ANFProgram;
}

const TO_STATE = [{ name: 'u', value: { kind: 'update_prop', name: 'ok', value: 'v' } }];

function run(tail: unknown[], args: { msg: string; sig: bigint; padding: string }) {
  return computeNewStateAndDataOutputs(
    program(tail),
    'm',
    { ok: false, count: 0n },
    args,
    [RABIN_TEST_KEY.n, false, 0n],
  ).state;
}

const GOOD = { msg: MSG.toString('hex'), sig: SIG, padding: leHex(PAD) };

describe('X-0044: SDK ANF interpreter computes verifyRabinSig', () => {
  it('the vector is in range (a wrong answer here is not an abort)', () => {
    expect(SIG < RABIN_TEST_KEY.n).toBe(true);
    expect(PAD < 65536n).toBe(true);
  });

  it('a real signature is accepted and its result reaches state', () => {
    expect(run(TO_STATE, GOOD).ok).toBe(true);
  });

  it('the same signature over another message is rejected', () => {
    expect(run(TO_STATE, { ...GOOD, msg: BAD_MSG.toString('hex') }).ok).toBe(false);
  });

  it('a tampered signature and an out-of-range padding are rejected', () => {
    expect(run(TO_STATE, { ...GOOD, sig: SIG + 1n }).ok).toBe(false);
    expect(run(TO_STATE, { ...GOOD, padding: leHex(PAD + 65536n) }).ok).toBe(false);
  });

  it('a negative sig is read as its Script-number bytes, not as its magnitude', () => {
    // -SIG pushes the bytes of SIG with the sign bit set; read unsigned that
    // is a different number, so the honest root no longer verifies.
    expect(run(TO_STATE, { ...GOOD, sig: -SIG }).ok).toBe(false);
  });

  it('the result flows through if, ! and an @ref alias', () => {
    const viaIf = [
      {
        name: 'c',
        value: {
          kind: 'if',
          cond: 'v',
          then: [
            { name: 'o', value: { kind: 'load_const', value: 1n } },
            { name: 'u1', value: { kind: 'update_prop', name: 'count', value: 'o' } },
          ],
          else: [
            { name: 't', value: { kind: 'load_const', value: 2n } },
            { name: 'u2', value: { kind: 'update_prop', name: 'count', value: 't' } },
          ],
        },
      },
    ];
    expect(run(viaIf, GOOD).count).toBe(1n);
    expect(run(viaIf, { ...GOOD, msg: BAD_MSG.toString('hex') }).count).toBe(2n);
    const viaNot = [
      { name: 'n', value: { kind: 'unary_op', op: '!', operand: 'v' } },
      { name: 'u', value: { kind: 'update_prop', name: 'ok', value: 'n' } },
    ];
    expect(run(viaNot, GOOD).ok).toBe(false);
    const viaAlias = [
      { name: 'w', value: { kind: 'load_const', value: '@ref:v' } },
      { name: 'u', value: { kind: 'update_prop', name: 'ok', value: 'w' } },
    ];
    expect(run(viaAlias, GOOD).ok).toBe(true);
  });

  it('strict mode: the assert passes with the real signature and fails with the wrong message', () => {
    const tail = [
      { name: 'a', value: { kind: 'assert', value: 'v' } },
      { name: 'one', value: { kind: 'load_const', value: 1n } },
      { name: 'u', value: { kind: 'update_prop', name: 'count', value: 'one' } },
    ];
    const ok = executeStrict(program(tail), 'm', { ok: false, count: 0n }, GOOD, [RABIN_TEST_KEY.n, false, 0n]);
    expect(ok.state.count).toBe(1n);
    expect(() =>
      executeStrict(program(tail), 'm', { ok: false, count: 0n }, { ...GOOD, msg: BAD_MSG.toString('hex') }, [
        RABIN_TEST_KEY.n,
        false,
        0n,
      ]),
    ).toThrow(AssertionFailureError);
  });
});
