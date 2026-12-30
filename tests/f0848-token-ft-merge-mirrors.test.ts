/**
 * F-0848: an honest FungibleToken merge succeeds in every mirror that had no
 * passing merge case of its own (Go, Java, Ruby, Move, Rust, Solidity), and a
 * companion balance that is off by one is refused by the balance guard.
 *
 * Each mirror's shipped source runs through the TypeScript frontend and the
 * reference interpreter with one shared fixture: two independent token UTXOs,
 * A (30 + 0) and B (50 + 20), each carried as output 0 of its own parent
 * transaction. The TypeScript, Python and Zig suites already have this case.
 *
 * Proves: from either input, the merge emits one continuation with the owner,
 * the first input's total and the second input's total in that order; changing
 * otherBalance by one in either direction is refused; and only the balance
 * guard refuses it, because a copy of the source without that line accepts it.
 * Does not prove: anything about the Go and Rust code run as native Go or Rust.
 * Their preimage mocks return fixed values (a zero outpoint and an empty script
 * code), so no input can carry a native merge past the companion checks. Nor
 * does it prove spendability; the compiled merge is executed in
 * packages/runar-testing/src/__tests__/w8-token-ft-solo-merge-known-broken.test.ts.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { TestContract, ALICE, signTestMessage } from '../packages/runar-testing/src/index.js';

/** Why the script leg of `TestContract` cannot run these calls, and where the script does run. */
const MOCK_SCRIPT_CODE =
  'these rows mock a scriptCode that is not the compiled contract; the merge script is spent in tests/f0229-token-merge-post-genesis.test.ts';

const JAVA_DIR = 'examples/java/src/main/java/runar/examples/token-ft';
const MIRRORS = [
  { ext: 'go', dir: 'examples/go/token-ft', guard: 'runar.Assert(otherPrimary+otherMerge == otherBalance)' },
  { ext: 'java', dir: JAVA_DIR, guard: 'assertThat(otherPrimary.plus(otherMerge).eq(otherBalance));' },
  { ext: 'rb', dir: 'examples/ruby/token-ft', guard: 'assert other_primary + other_merge == other_balance' },
  { ext: 'move', dir: 'examples/move/token-ft', guard: 'assert!(other_primary + other_merge == other_balance, 0);' },
  { ext: 'rs', dir: 'examples/rust/token-ft', guard: 'assert!(other_primary + other_merge == other_balance);' },
  { ext: 'sol', dir: 'examples/sol/token-ft', guard: 'require(otherPrimary + otherMerge == otherBalance);' },
];

const hash256 = (hex: string) => {
  const sha = (b: Buffer) => createHash('sha256').update(b).digest();
  return sha(sha(Buffer.from(hex, 'hex')));
};
const u64le = (n: bigint) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(n);
  return b.toString('hex');
};
const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));

interface Side {
  primary: bigint;
  merge: bigint;
}
const A: Side = { primary: 30n, merge: 0n };
const B: Side = { primary: 50n, merge: 20n };
const total = (s: Side) => s.primary + s.merge;

/** Script after the OP_CODESEPARATOR: 251 code bytes, then the 49-byte state tail. 300 bytes. */
const body = (s: Side) => '51'.repeat(251) + ALICE.pubKey + u64le(s.primary) + u64le(s.merge);
/** One empty-script input, and the token script (OP_NOP OP_CODESEPARATOR body, 302 bytes) as output 0. */
const parent = (s: Side) =>
  `0100000001${'00'.repeat(36)}00ffffffff01${u64le(1n)}fd2e0161ab${body(s)}00000000`;
const outpoint = (s: Side) => `${hash256(parent(s)).toString('hex')}00000000`;

function merge(source: string, ext: string, me: Side, other: Side, meFirst: boolean, delta = 0n) {
  const allPrevouts = meFirst ? outpoint(me) + outpoint(other) : outpoint(other) + outpoint(me);
  const token = TestContract.fromSource(
    source,
    { owner: ALICE.pubKey, balance: me.primary, mergeBalance: me.merge, tokenId: 'deadbeef' },
    `FungibleTokenExample.runar.${ext}`,
  );
  token.setMockPreimageBytes({
    hashPrevouts: new Uint8Array(hash256(allPrevouts)),
    outpoint: bytes(outpoint(me)),
    scriptCode: bytes(`fd2c01${body(me)}`),
  });
  return token.call('merge', {
    sig: signTestMessage(ALICE.privKey),
    otherBalance: total(other) + delta,
    allPrevouts,
    otherParentTx: parent(other),
    outputSatoshis: 1000n,
  }, { interpreterOnly: MOCK_SCRIPT_CODE });
}

describe.each(MIRRORS)('F-0848: FungibleToken.merge in .runar.$ext', ({ ext, dir, guard }) => {
  const source = readFileSync(resolve(__dirname, '..', dir, `FungibleTokenExample.runar.${ext}`), 'utf8');
  const slots = (r: ReturnType<typeof merge>) =>
    r.outputs.map((o) => [o.satoshis, o.owner, o.balance, o.mergeBalance]);

  it('emits one continuation with both totals in input order, from either input', () => {
    for (const [first, second] of [[A, B], [B, A]] as const) {
      const want = [[1000n, ALICE.pubKey, total(first), total(second)]];
      const fromFirst = merge(source, ext, first, second, true);
      const fromSecond = merge(source, ext, second, first, false);
      expect(fromFirst.success, fromFirst.error).toBe(true);
      expect(fromSecond.success, fromSecond.error).toBe(true);
      expect(slots(fromFirst)).toEqual(want);
      expect(slots(fromSecond)).toEqual(want);
    }
  });

  it('refuses a companion balance off by one, and only the balance guard does it', () => {
    expect(source.split(guard), 'the guard occurs once').toHaveLength(2);
    const unguarded = source.replace(guard, '');
    for (const delta of [-1n, 1n]) {
      for (const meFirst of [true, false]) {
        const [me, other] = meFirst ? [A, B] : [B, A];
        expect(merge(source, ext, me, other, meFirst, delta).success).toBe(false);
        const r = merge(unguarded, ext, me, other, meFirst, delta);
        expect(r.success, r.error).toBe(true);
      }
    }
  });
});
