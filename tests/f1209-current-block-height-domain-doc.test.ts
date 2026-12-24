/**
 * F-1209 (CX-DOC-045): the Java, Move, Python, Rust and Solidity-like
 * IntentCurrentBlockHeight sources described `currentBlockHeight` as "pure
 * source-level sugar" for `extractLocktime(this.txPreimage)`. The Go and
 * TypeScript sources said, correctly, that it is the extraction plus an asserted
 * `< 500000000` height-domain pin (04-anf-lower.ts emits load_const 500000000,
 * bin_op <, assert after the extractLocktime call). The pin changes which values
 * can reach the deadline comparison: a timestamp-domain locktime is refused even
 * when it is below the deadline.
 *
 * Proves: (1) executed on the interpreter against the real TypeScript source,
 * with a deadline of 2_000_000_000, locktime 499_999_999 is accepted and
 * locktimes 500_000_000 and 1_600_000_000 are refused although both are below
 * the deadline, so the pin, not the `<=` comparison, refuses them; (2) all seven
 * sources that explain the shorthand (go, ts, java, move, python, rust, sol)
 * now name the 500000000 height-domain assertion and none says "pure
 * source-level sugar".
 * Does not prove: the Ruby and Zig ports (they carry no explanation of the
 * shorthand), the on-chain result, or that no emitted byte moved (comment edits
 * keep every code line where it was; IR, hex and source map are compared before
 * and after outside this test).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const f = (dir: string, ext: string) => `examples/${dir}/intent-current-block-height/IntentCurrentBlockHeight.runar.${ext}`;
const TS = f('ts', 'ts');
const FILES = [
  TS, f('go', 'go'), f('move', 'move'), f('python', 'py'), f('rust', 'rs'), f('sol', 'sol'),
  'examples/java/src/main/java/runar/examples/intent-current-block-height/IntentCurrentBlockHeight.runar.java',
];

describe('F-1209: the height-domain pin decides which locktimes reach the deadline comparison (executed)', () => {
  const spendAt = (locktime: bigint) => {
    const c = TestContract.fromSource(read(TS), { deadline: 2_000_000_000n, count: 0n }, 'IntentCurrentBlockHeight.runar.ts');
    c.setMockPreimage({ locktime });
    return c.call('spend', {}).success;
  };

  it('a height-domain locktime below the deadline spends', () => {
    expect(spendAt(499_999_999n)).toBe(true);
  });

  it('a timestamp-domain locktime is refused although it is below the deadline', () => {
    expect(spendAt(500_000_000n)).toBe(false);
    expect(spendAt(1_600_000_000n)).toBe(false);
  });
});

describe('F-1209: every explanation of the shorthand names the height-domain assertion', () => {
  for (const file of FILES) {
    describe(file, () => {
      const text = normalize(read(file));

      it('does not call the shorthand pure sugar for extractLocktime', () => {
        expect(text).not.toMatch(/pure source-level sugar/);
      });

      it('names the asserted < 500000000 height-domain pin', () => {
        expect(text).toMatch(/asserted (\{@code |`)?< 500000000[`}]? height-domain pin/);
      });
    });
  }
});
