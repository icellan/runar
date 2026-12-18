import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0724 (CL-BUG-307) — a token that cannot start an expression is reported,
// not turned into an identifier named after it.
//
// The Python and Ruby .runar.zig parsers, the Java tier's ZigParser, and the
// Ruby .runar.go and .runar.move parsers ended their primary-expression
// switch with a fallback that consumed the token and returned an Identifier
// named after it. Measured at HEAD 7528822c0:
//   Z1 .runar.zig `if (a > 0) { _ = ; }`: Python, Ruby and Java compiled
//      `00a0636800ac` (the `_ = <identifier>` discard dropped the fabricated
//      name); TS, Go, Rust and Zig refused it;
//   Z2 the same with `_ = }`: the brace closing the `if` arm was swallowed
//      and Python, Ruby and Java still compiled `00a0636800ac`; the other
//      four refused it;
//   G1 .runar.go `b := )` and M1 .runar.move `let y = );`: Ruby refused them
//      only at typecheck, as "Undefined variable ')'"; the other six refused
//      them at parse.
//
// The rule (the TS reference's): `Unexpected token in expression: '<token>'`
// at the token. Pinned for TS, Python, Ruby and Java on Z1/Z2 and for TS and
// Ruby on G1/M1; the other tiers refuse at parse with their own words, so
// their rows are verdict-only.
//
// What this proves, per tier, fold ON and fold OFF: Z1, Z2, G1 and M1 are
// refused by all seven; the control (Z1 with `_ = a;`) compiles to one hex in
// all seven. What it does NOT prove: CL-BUG-307's testable assertion
// (GoDefer.runar.go reporting "unsupported statement 'defer'"): `defer`
// reaches the identifier path, not this fallback, and the TS reference and
// five other tiers report "Undefined variable 'defer'" at 9:1, so Ruby is
// left agreeing with them; a missing `;` after a .runar.zig discard
// (`_ = a` then `}`), which six tiers accept and only Zig refuses (open).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0724-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(name: string, text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, name);
  writeFileSync(path, text);
  return path;
}

const zig = (discard: string) => `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.SmartContract;

    pk: runar.PubKey,

    pub fn init(pk: runar.PubKey) Probe {
        return .{ .pk = pk };
    }

    pub fn unlock(self: *const Probe, sig: runar.Sig, a: i64) void {
        if (a > 0) {
            _ = ${discard}
        }
        runar.assert(runar.checkSig(sig, self.pk));
    }
};
`;

const GO = `package contract
import runar "github.com/icellan/runar/packages/runar-go"
type GoStray struct {
	runar.SmartContract
	Pk runar.PubKey \`runar:"readonly"\`
}
func (c *GoStray) Unlock(sig runar.Sig, a runar.Bigint) {
	b := )
	runar.Assert(runar.CheckSig(sig, c.Pk))
}
`;

const MOVE = `module MvStray {
    use runar::SmartContract;
    use runar::types::{Int};

    struct MvStray {
        t: Int,
    }

    public fun unlock(contract: &MvStray, x: Int) {
        let y = );
        assert!(x == contract.t, 0);
    }
}
`;

const BAD: { name: string; file: string; text: string; token: string; pinned: string[] }[] = [
  { name: 'Z1: .runar.zig `_ = ;`', file: 'Probe.runar.zig', text: zig(';'), token: ';', pinned: ['ts', 'python', 'ruby', 'java'] },
  { name: 'Z2: .runar.zig `_ = }`', file: 'Probe.runar.zig', text: zig('}'), token: '}', pinned: ['ts', 'python', 'ruby', 'java'] },
  { name: 'G1: .runar.go `b := )`', file: 'GoStray.runar.go', text: GO, token: ')', pinned: ['ts', 'ruby'] },
  { name: 'M1: .runar.move `let y = );`', file: 'MvStray.runar.move', text: MOVE, token: ')', pinned: ['ts', 'ruby'] },
];

describe('F-0724: a token that cannot start an expression is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.file, c.text);
      const msg = `Unexpected token in expression: '${c.token}'`;
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? !c.pinned.includes(tier.id) || r.diag.includes(msg)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: Z1 with `_ = a;`', () => {
    const path = write('Probe.runar.zig', zig('a;'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
