import { describe, it, expect } from 'vitest';
import { parseGoSource, goSecondBaseMessage } from '../passes/01-parse-go.js';

// F-0742 (CX-BUG-041): a `.runar.go` struct that embeds a second Rúnar base
// is refused at that embedding.
//
// Pre-fix each tier picked a parent for a struct embedding two bases, and
// they did not agree: for `runar.StatefulSmartContract` then
// `runar.SmartContract` this tier and Ruby built a stateful contract while
// the other five built a stateless one, so one source compiled to two
// different spending conditions. Native Go accepts two different embedded
// types and rejects only a duplicate, so it settles nothing; refusing every
// second base is the fail-closed rule all seven tiers now share.
//
// What this proves: every two-base order (including the same base twice) is
// refused with the shared sentence at the second embedding (1-based line,
// 0-based column); a single base parses clean.
// What it does not prove: the other tiers
// (conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
// anything about pointer embeddings (`*runar.SmartContract`) or named base
// fields, which this change leaves alone (F-0273).

const src = (bases: string[]) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
${bases.map((b) => `\trunar.${b}\n`).join('')}\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == c.K)
}
`;

const errorsOf = (bases: string[]) =>
  parseGoSource(src(bases), 'A.runar.go').errors.filter((e) => e.severity === 'error').map((e) => [e.message, e.loc?.line, e.loc?.column]);

describe('F-0742: a second Rúnar base embedding is refused', () => {
  it('uses the shared sentence every tier emits verbatim', () => {
    expect(goSecondBaseMessage('StatefulSmartContract', 'SmartContract')).toBe(
      "a second Rúnar base embedding 'runar.SmartContract' (after 'runar.StatefulSmartContract'); " +
        'a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract',
    );
  });

  for (const [a, b] of [
    ['SmartContract', 'StatefulSmartContract'],
    ['StatefulSmartContract', 'SmartContract'],
    ['SmartContract', 'UnsafeSmartContract'],
    ['UnsafeSmartContract', 'StatefulSmartContract'],
    ['SmartContract', 'SmartContract'],
  ] as const) {
    it(`refuses runar.${a} then runar.${b} at the second`, () => {
      expect(errorsOf([a, b])).toEqual([[goSecondBaseMessage(a, b), 7, 1]]);
    });
  }

  it('accepts a single base (control)', () => {
    expect(errorsOf(['StatefulSmartContract'])).toEqual([]);
  });
});
