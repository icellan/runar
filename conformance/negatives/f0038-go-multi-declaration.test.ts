import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0038 — a `.runar.go` statement that declares more than one name, carries
 * more than one value, or holds more than one spec is refused by every tier.
 *
 * The Go tier parses `.runar.go` with go/parser, which accepts all of Go. Its
 * statement converter kept the first name and the first value of the first
 * value-carrying spec of a `var` / `const` statement and dropped the rest with
 * no diagnostic. It did the same with the second result of `return a, b`.
 *
 * Measured at d669552c5, before this change, Go tier only (the other six
 * refused every trigger below, as they do now):
 *   - `var x runar.Int = a, runar.Assert(b == 9)` compiled; the assert was
 *     the dropped value, so the script did not carry it;
 *   - `var x, b runar.Int = a, 7` and `var ( x = a; b = 7 )` compiled to the
 *     script of `var x = a` alone, so `x + b` read the caller's b, not 7;
 *   - `var x, y = y, x` in a nested block compiled with half the swap;
 *   - `return a, a + 1` compiled as `return a`.
 * A second name that is new and later read was refused already, but by the
 * type checker ("Undefined variable 'y'"), not by the parser.
 *
 * The fix is in the Go tier's parser only and refuses the forms. It does not
 * lower them: the other six tiers refuse them on `.runar.go`, so lowering in
 * the Go tier alone would open the opposite split.
 *
 * What this proves, per trigger: the Go tier's CLI exits non-zero with the
 * F-0038 sentence at the statement's line, and the other six tiers refuse.
 * Controls: the one-name, one-value forms keep the script they had before the
 * change on every tier that accepted them before.
 *
 * KNOWN OVER-REFUSAL, recorded on purpose: `var x, _ = a, b` with a pure
 * second value loses nothing when the blank name is dropped. It is refused
 * with the rest. Only the Go tier ever accepted it.
 *
 * What it does NOT prove:
 *   - that the six other tiers refuse for the same reason: their diagnostics
 *     are generic syntax errors and only the verdict is asserted;
 *   - seven-tier agreement on the one-name forms. `var x = a` (untyped) is
 *     refused by the TS and Ruby tiers, `const k = 3` by TS, Zig and Ruby, and
 *     `var ( x T = a )` with one spec is accepted by the Go tier alone.
 *     `GO_ONLY_CONTROLS` pins the Go tier's bytes for these and asserts
 *     nothing about the other tiers. Open, not changed here;
 *   - `var x runar.Int` with no value: the Python and Java tiers compile it,
 *     the other five refuse. Open, not changed here;
 *   - a `for` init or post statement that is not a single declaration or
 *     step: the Go tier's parser still drops it, and the validator then
 *     refuses the loop. Not changed here;
 *   - multi-declaration forms on the other eight surfaces. They were probed
 *     by hand for this item (see the F-0038 report) and none drops a name.
 */

const DECL = /\.runar\.go:(\d+):\d+ — a `(var|const)` statement must declare exactly one name with exactly one value/;
const RET = /unsupported multi-value return at \S+\.runar\.go:(\d+):\d+ — a Rúnar method returns at most one value/;

function go(body: string, helper = ''): string {
  return `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.SmartContract
	T runar.Int \`runar:"readonly"\`
}

func (c *P) Unlock(a runar.Int, b runar.Int) {
${body}
}
${helper}`;
}

interface Trigger {
  name: string;
  text: string;
  /** 1-based line of the offending statement. */
  line: number;
  kind: 'var' | 'const' | 'return';
}

const TWO_HELPER = 'func (c *P) two(a runar.Int) runar.Int {\n\treturn a, a + 1\n}\n';

const TRIGGERS: Trigger[] = [
  // Compiled on the Go tier before the change.
  { name: 'second value is an assert', kind: 'var', line: 11,
    text: go('\tvar x runar.Int = a, runar.Assert(b == 9)\n\trunar.Assert(x == c.T)') },
  { name: 'second name shadows a parameter', kind: 'var', line: 11,
    text: go('\tvar x, b runar.Int = a, 7\n\trunar.Assert(x + b == c.T)') },
  { name: 'second name never read', kind: 'var', line: 11,
    text: go('\tvar x, y runar.Int = a, b + 1\n\trunar.Assert(x == c.T)') },
  { name: 'blank second name bound to an assert', kind: 'var', line: 11,
    text: go('\tvar x, _ = a, runar.Assert(b == 9)\n\trunar.Assert(x == c.T)') },
  { name: 'blank second name, pure value (known over-refusal)', kind: 'var', line: 11,
    text: go('\tvar x, _ = a, b\n\trunar.Assert(x == c.T)') },
  { name: 'two names, one value', kind: 'var', line: 11,
    text: go('\tvar x, y = a\n\trunar.Assert(x + b == c.T)') },
  { name: 'second spec shadows a parameter', kind: 'var', line: 11,
    text: go('\tvar (\n\t\tx runar.Int = a\n\t\tb runar.Int = 7\n\t)\n\trunar.Assert(x + b == c.T)') },
  { name: 'first spec has no value', kind: 'var', line: 11,
    text: go('\tvar (\n\t\tx runar.Int\n\t\ty runar.Int = b + 1\n\t)\n\trunar.Assert(y == c.T)') },
  { name: 'const block, second spec shadows a parameter', kind: 'const', line: 11,
    text: go('\tconst (\n\t\tk = 3\n\t\tb = 4\n\t)\n\trunar.Assert(a + b + k == c.T)') },
  { name: 'swap in a nested block', kind: 'var', line: 14,
    text: go('\tx := a\n\ty := b\n\tif a > 0 {\n\t\tvar x, y = y, x\n\t\trunar.Assert(x > y)\n\t}\n\trunar.Assert(x + y == c.T)') },
  { name: 'two results returned from a helper', kind: 'return', line: 15,
    text: go('\tx := c.two(a)\n\trunar.Assert(x + b == c.T)', TWO_HELPER) },
  // Refused on the Go tier before the change, but only by the type checker.
  { name: 'two typed names, both read', kind: 'var', line: 11,
    text: go('\tvar x, y runar.Int = a, b + 1\n\trunar.Assert(x + y == c.T)') },
  { name: 'two specs, both read', kind: 'var', line: 11,
    text: go('\tvar (\n\t\tx runar.Int = a\n\t\ty runar.Int = b + 1\n\t)\n\trunar.Assert(x + y == c.T)') },
  { name: 'two const names', kind: 'const', line: 11,
    text: go('\tconst k, m = 3, 4\n\trunar.Assert(a + b + k + m == c.T)') },
];

interface Control {
  name: string;
  text: string;
  /** SHA-256 of the script hex, measured at d669552c5. */
  preFixSha256: string;
}

/** Accepted by all seven tiers before the change, with one script. */
const CONTROLS: Control[] = [
  { name: 'two typed var statements',
    text: go('\tvar x runar.Int = a\n\tvar y runar.Int = b + 1\n\truntime := x + y\n\trunar.Assert(runtime == c.T)'),
    preFixSha256: '126c7585b131a537f7b7a925a0983bfba1afd49ddcb3cba91e97a054052e7ff1' },
];

/** Accepted by the Go tier before the change; the other tiers are split and not asserted. */
const GO_ONLY_CONTROLS: Control[] = [
  { name: 'untyped var', text: go('\tvar x = a\n\trunar.Assert(x + b == c.T)'),
    preFixSha256: 'c1d1a5ea30a47739723181de3f6f5c815dd522a3c72c3d7c21b983d8f248c0d0' },
  { name: 'one spec in parentheses', text: go('\tvar (\n\t\tx runar.Int = a\n\t)\n\trunar.Assert(x + b == c.T)'),
    preFixSha256: 'c1d1a5ea30a47739723181de3f6f5c815dd522a3c72c3d7c21b983d8f248c0d0' },
  { name: 'single const', text: go('\tconst k = 3\n\trunar.Assert(a + b + k == c.T)'),
    preFixSha256: '50e0c8f9166e1139b2b99515243e583c6642a9a4e177d522456ef5b00282265b' },
];

const TIERS = buildSourceTiers();

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0038-go-multi-decl-'));
});
function put(text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, 'P.runar.go');
  writeFileSync(p, text);
  return p;
}

const lastLine = (s: string) => s.trim().split('\n').pop()!.trim();
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

/** 'refused' for a refusal; the Go tier must also give the F-0038 sentence at the statement's line. */
function refusal(tierId: string, path: string, t: Trigger): string {
  const r = judge(TIERS.find((x) => x.id === tierId)!, path);
  if (r.verdict !== 'rejected') return `ACCEPTED: sha256 ${sha256(lastLine(r.diag)).slice(0, 8)}`;
  if (tierId !== 'go') return 'refused';
  const flat = r.diag.replace(/\s+/g, ' ');
  const m = (t.kind === 'return' ? RET : DECL).exec(flat);
  if (!m) return `refused with another diagnostic: ${flat.slice(-200)}`;
  if (Number(m[1]) !== t.line) return `refused, but located at line ${m[1]}, not ${t.line}`;
  if (t.kind !== 'return' && m[2] !== t.kind) return `refused, but names \`${m[2]}\`, not \`${t.kind}\``;
  return 'refused';
}

describe('F-0038: .runar.go multi-name / multi-value / multi-spec declarations — seven tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const t of TRIGGERS) {
    it(`refused by every tier, by the Go tier with the F-0038 sentence: ${t.name}`, () => {
      const path = put(t.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) got[tier.id] = refusal(tier.id, path, t);
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, 'refused'])));
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control keeps its pre-fix script on every tier: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'accepted' ? sha256(lastLine(r.diag)) : `REFUSED: ${r.diag.slice(-200)}`;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, c.preFixSha256])));
    }, 900_000);
  }

  for (const c of GO_ONLY_CONTROLS) {
    it(`Go-tier control keeps its pre-fix script: ${c.name}`, () => {
      const r = judge(TIERS.find((x) => x.id === 'go')!, put(c.text));
      expect(r.verdict === 'accepted' ? sha256(lastLine(r.diag)) : `REFUSED: ${r.diag.slice(-200)}`).toBe(c.preFixSha256);
    }, 900_000);
  }
});
