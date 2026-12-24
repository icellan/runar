import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

/**
 * X-0014 — `None` used as a value in .runar.py is refused.
 *
 * This parser mapped the token `None` to the bigint literal 0, so
 * `fee = None; assert_(paid >= fee)` compiled as `paid >= 0` (hex 00a2,
 * identical to `fee = 0`) and `paid == None` as `paid == 0`. The other six
 * tiers did the same.
 *
 * Proves: every value-position shape below gets the shared text at the line of
 * the `None`; the `-> None` return annotation (the one exemption), True/False,
 * and `None` inside comments, docstrings, a bytes literal and an identifier
 * still parse cleanly.
 * Does not prove: the other tiers or the emitted bytes
 * (conformance/negatives/x0014-py-none-value-parity.test.ts drives all seven
 * tiers to hex in both fold modes).
 */

const WANT = 'None is not supported: Rúnar has no null value; initialise with an explicit value';

const py = (body: string, helper = '', props = '', annot = '') => `from runar import SmartContract, Bigint, ByteString, public, assert_

class U(SmartContract):
    t: Bigint
${props}
    def __init__(self, t: Bigint):
        super().__init__(t)
        self.t = t
${helper}
    @public
    def verify(self, paid: Bigint, b: ByteString)${annot}:
${body}
`;

/** The line of the source's only `None` (each refused shape has exactly one). */
const noneLine = (src: string) => src.split('\n').findIndex((l) => /\bNone\b/.test(l)) + 1;

function refused(src: string): void {
  const line = noneLine(src);
  const errs = parse(src, 'U.runar.py').errors;
  const hit = errs.find((e) => e.message === WANT);
  expect(hit, JSON.stringify(errs.map((e) => e.message))).toBeDefined();
  expect(hit!.loc?.line).toBe(line);
}

const ok = (src: string) => expect(parse(src, 'U.runar.py').errors.map((e) => e.message)).toEqual([]);

describe('X-0014: None as a value in .runar.py', () => {
  it('`fee = None` is refused', () => refused(py('        fee = None\n        assert_(paid >= fee)')));
  it('`fee: Bigint = None` is refused', () => refused(py('        fee: Bigint = None\n        assert_(paid >= fee)')));
  it('a None argument is refused', () =>
    refused(py('        assert_(paid >= self.f(None))', '\n    def f(self, x: Bigint) -> Bigint:\n        return x\n')));
  it('`return None` is refused', () =>
    refused(py('        assert_(paid >= self.f())', '\n    def f(self) -> Bigint:\n        return None\n')));
  it('`paid == None` is refused', () => refused(py('        assert_(paid == None)')));
  it('a class-level `fee: Bigint = None` is refused', () =>
    refused(py('        assert_(paid >= self.fee)', '', '    fee: Bigint = None\n')));

  it('controls parse cleanly', () => {
    ok(py('        assert_(paid >= 0)', '', '', ' -> None'));
    ok(py('        self.g(paid)\n        assert_(paid >= 0)', '\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n'));
    ok(py('        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)'));
    ok(py('        """None again"""\n        none_fee = 0  # None\n        assert_(b != b"None")\n        assert_(paid >= none_fee)'));
  });
});
