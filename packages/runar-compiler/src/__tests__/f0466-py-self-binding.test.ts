import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { typecheck } from '../passes/03-typecheck.js';

// F-0466: on .runar.py `self` is the receiver, never a local or a loop
// variable. This tier took it as a loop variable.
//
// What this proves, for this tier: each binding of `self` is refused by the
// parser or the type checker, and the same method with another name is accepted.
// What it does not prove: the other tiers and the emitted script
// (conformance/negatives/f0466-self-not-receiver-parity.test.ts).

const src = (body: string) => `from runar import StatefulSmartContract, Bigint, public

class P(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self, x: Bigint):
        ${body}
`;

function accepted(body: string): boolean {
  const r = parse(src(body), 'P.runar.py');
  return r.errors.length === 0 && typecheck(r.contract!).errors.length === 0;
}

describe('F-0466: self is not a local on .runar.py', () => {
  it.each([
    ['self = x\n        self.count = self + 1', 'q = x\n        self.count = q + 1'],
    ['self: Bigint = x\n        self.count = self', 'q: Bigint = x\n        self.count = q'],
    ['for self in range(3):\n            self.count = x', 'for q in range(3):\n            self.count = x'],
  ])('refuses %j and accepts %j', (refused, twin) => {
    expect(accepted(refused)).toBe(false);
    expect(accepted(twin)).toBe(true);
  });
});
