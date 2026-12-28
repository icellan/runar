import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';

// F-0093 / F-0042: in `.runar.go`, `init()` sets property defaults and the
// parser consumes it. `Init` lowers to the same Rúnar name, so an exported
// `func (c *C) Init()` was consumed too: a method that reads as a spending
// entry point left the ABI without a diagnostic, and its writes became
// initializers.
//
// What this proves, for every tier:
//   - an exported `Init()` without parameters is refused with one sentence,
//     with assignments, with an empty body, and as a package-level func;
//   - `init()` still sets defaults, an exported `Init(a)` with a parameter is
//     still a method, and Rust `pub fn init(&mut self)` is still the hook
//     (user decision 2026-12-28); the tiers agree on the script of each.
// What it does NOT prove: the position of the diagnostic.

const TIERS = buildSourceTiers();
const MSG =
  'exported Init() is not the property-initializer hook: name it init() (unexported) to set ' +
  'property defaults, or give it parameters to make it a public method';

const go = (init: string): string => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

${init}

func (c *P) Unlock(a runar.Bigint) {
\trunar.Assert(c.K == a)
}
`;

const RUST = `use runar::prelude::*;

#[runar::contract]
pub struct P {
    #[readonly]
    pub k: Bigint,
}

impl P {
    pub fn init(&mut self) {
        self.k = 7;
    }

    pub fn unlock(&self, a: Bigint) {
        assert!(self.k == a);
    }
}
`;

const REFUSED: Record<string, string> = {
  'assignments only': go('func (c *P) Init() {\n\tc.K = 7\n}'),
  'value receiver': go('func (c P) Init() {\n\tc.K = 7\n}'),
  'empty body': go('func (c *P) Init() {\n}'),
  'an assert': go('func (c *P) Init() {\n\trunar.Assert(c.K == 1)\n}'),
  'package-level func': go('func Init() {\n}'),
};

const ACCEPTED: Record<string, { file: string; text: string }> = {
  'unexported init()': { file: 'P.runar.go', text: go('func (c *P) init() {\n\tc.K = 7\n}') },
  'exported Init with a parameter': {
    file: 'P.runar.go',
    text: go('func (c *P) Init(b runar.Bigint) {\n\trunar.Assert(c.K == b)\n}'),
  },
  'Rust pub fn init(&mut self)': { file: 'P.runar.rs', text: RUST },
};

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0093-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(file: string, text: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), file);
  writeFileSync(path, text);
  return path;
}

describe('F-0093: an exported Go Init() is not consumed as the init() hook', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, text] of Object.entries(REFUSED)) {
    it(`refuses ${name}`, () => {
      const path = write('P.runar.go', text);
      const got = Object.fromEntries(
        TIERS.map((t) => {
          const r = judge(t, path);
          const ok = r.verdict === 'rejected' && r.diag.includes(MSG);
          return [t.id, ok ? 'refused' : `${r.verdict}: ${r.diag.trim().slice(0, 300)}`];
        }),
      );
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 900_000);
  }

  for (const [name, { file, text }] of Object.entries(ACCEPTED)) {
    it(`accepts ${name} with one script in every tier`, () => {
      const path = write(file, text);
      const scripts = TIERS.map((t) => compileHex(t, path));
      expect([...new Set(scripts)]).toEqual([scripts[0]]);
    }, 900_000);
  }
});
