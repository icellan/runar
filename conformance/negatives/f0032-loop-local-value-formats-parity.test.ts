import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runDifferentialExecution } from '../../packages/runar-testing/src/oracle/index.js';
import {
  INPUT_FORMATS,
  runConformanceTestForFormat,
  shutdownJavaDaemon,
} from '../runner/runner.js';
import { isCiEnv } from '../env.js';
import { buildIrTiers, compileHex } from './tier-harness.js';

/**
 * F-0032 -- one contract with the loop shape, in all nine source formats.
 *
 * A loop body assigns x before it reads it, and the method reads x again after
 * the loop. All seven compilers used to give that read the value x had before
 * the loop, so the script accepted ex = 0 for step = 1. flatLoop has one loop.
 * In nestedLoop the value also has to survive the end of the outer lap.
 *
 * The sources and bytes live here and not in conformance/tests because the Lean
 * job runs every fixture there, and the lowering in runar-verification does not
 * have the F-0032 fix yet.
 *
 * What this proves, per available tier CLI:
 *  - from each of the nine formats, fold OFF and ON, it emits the pinned script
 *    and the pinned ANF, through the conformance runner;
 *  - it emits the same script from that ANF on `--ir`;
 *  - the interpreter and the script on the BSV engine both accept the two right
 *    spends and refuse the four wrong ones.
 *
 * What it does NOT prove: anything about other loop shapes. Those are in
 * f0032-loop-local-value-execution-parity.test.ts, in `.runar.ts` only.
 */

const SCRIPT_HEX =
  '76009c637500000055797c937b757c789351557a7c937b757c7893537a7b7c9d7c9c67519d0000000056797c93537a757b78935156797c937b757c78937b75510056797c93537a757b789351567a7c937b757c78937b75537a7b7c9d7c9c68';
/** sha256 of the canonical ANF, which is the same in both fold modes. */
const ANF_SHA256 = '9b82a2f656335e3ef79b4df94b071930108f6c7bdaf4800248e9c35e115bfe8e';

const SOURCES: Record<(typeof INPUT_FORMATS)[number]['ext'], string> = {
  '.runar.ts': `import { SmartContract, assert } from 'runar-lang';

class LoopLocalRebind extends SmartContract {
  constructor() {
    super();
  }

  public flatLoop(step: bigint, ex: bigint, ey: bigint) {
    let x: bigint = 0n;
    let y: bigint = 0n;
    for (let i: bigint = 0n; i < 2n; i++) {
      x = step + i;
      y = y + x;
    }
    assert(x === ex);
    assert(y === ey);
  }

  public nestedLoop(step: bigint, ex: bigint, ey: bigint) {
    let x: bigint = 0n;
    let y: bigint = 0n;
    for (let i: bigint = 0n; i < 2n; i++) {
      for (let j: bigint = 0n; j < 2n; j++) {
        x = step + j;
        y = y + x;
      }
    }
    assert(x === ex);
    assert(y === ey);
  }
}
`,
  '.runar.sol': `pragma runar ^0.1.0;

contract LoopLocalRebind is SmartContract {
    constructor() {}

    function flatLoop(bigint step, bigint ex, bigint ey) public {
        bigint x = 0;
        bigint y = 0;
        for (bigint i = 0; i < 2; i++) {
            x = step + i;
            y = y + x;
        }
        require(x == ex);
        require(y == ey);
    }

    function nestedLoop(bigint step, bigint ex, bigint ey) public {
        bigint x = 0;
        bigint y = 0;
        for (bigint i = 0; i < 2; i++) {
            for (bigint j = 0; j < 2; j++) {
                x = step + j;
                y = y + x;
            }
        }
        require(x == ex);
        require(y == ey);
    }
}
`,
  '.runar.move': `module LoopLocalRebind {
    use runar::types::{Int};

    struct LoopLocalRebind {
    }

    public fun flat_loop(contract: &LoopLocalRebind, step: Int, ex: Int, ey: Int) {
        let mut x: bigint = 0;
        let mut y: bigint = 0;
        let i: bigint = 0;
        while (i < 2) {
            x = step + i;
            y = y + x;
            i = i + 1;
        };
        assert!(x == ex, 0);
        assert!(y == ey, 0);
    }

    public fun nested_loop(contract: &LoopLocalRebind, step: Int, ex: Int, ey: Int) {
        let mut x: bigint = 0;
        let mut y: bigint = 0;
        let i: bigint = 0;
        while (i < 2) {
            let j: bigint = 0;
            while (j < 2) {
                x = step + j;
                y = y + x;
                j = j + 1;
            };
            i = i + 1;
        };
        assert!(x == ex, 0);
        assert!(y == ey, 0);
    }
}
`,
  '.runar.go': `//go:build ignore

package x

import runar "github.com/icellan/runar/packages/runar-go"

type LoopLocalRebind struct {
	runar.SmartContract
}

func (c *LoopLocalRebind) FlatLoop(step runar.Bigint, ex runar.Bigint, ey runar.Bigint) {
	x := runar.Bigint(0)
	y := runar.Bigint(0)
	for i := runar.Bigint(0); i < 2; i++ {
		x = step + i
		y = y + x
	}
	runar.Assert(x == ex)
	runar.Assert(y == ey)
}

func (c *LoopLocalRebind) NestedLoop(step runar.Bigint, ex runar.Bigint, ey runar.Bigint) {
	x := runar.Bigint(0)
	y := runar.Bigint(0)
	for i := runar.Bigint(0); i < 2; i++ {
		for j := runar.Bigint(0); j < 2; j++ {
			x = step + j
			y = y + x
		}
	}
	runar.Assert(x == ex)
	runar.Assert(y == ey)
}
`,
  '.runar.rs': `use runar::prelude::*;

#[runar::contract]
pub struct LoopLocalRebind {}

impl LoopLocalRebind {
    pub fn flat_loop(&self, step: Bigint, ex: Bigint, ey: Bigint) {
        let mut x: Bigint = 0;
        let mut y: Bigint = 0;
        for i in 0..2 {
            x = step + i;
            y = y + x;
        }
        assert!(x == ex);
        assert!(y == ey);
    }

    pub fn nested_loop(&self, step: Bigint, ex: Bigint, ey: Bigint) {
        let mut x: Bigint = 0;
        let mut y: Bigint = 0;
        for i in 0..2 {
            for j in 0..2 {
                x = step + j;
                y = y + x;
            }
        }
        assert!(x == ex);
        assert!(y == ey);
    }
}
`,
  '.runar.py': `from runar import SmartContract, Bigint, public, assert_


class LoopLocalRebind(SmartContract):
    def __init__(self):
        super().__init__()

    @public
    def flat_loop(self, step: Bigint, ex: Bigint, ey: Bigint):
        x: Bigint = 0
        y: Bigint = 0
        for i in range(2):
            x = step + i
            y = y + x
        assert_(x == ex)
        assert_(y == ey)

    @public
    def nested_loop(self, step: Bigint, ex: Bigint, ey: Bigint):
        x: Bigint = 0
        y: Bigint = 0
        for i in range(2):
            for j in range(2):
                x = step + j
                y = y + x
        assert_(x == ex)
        assert_(y == ey)
`,
  '.runar.zig': `const runar = @import("runar");

pub const LoopLocalRebind = struct {
    pub const Contract = runar.SmartContract;

    pub fn init() LoopLocalRebind {
        return .{};
    }

    pub fn flatLoop(self: *const LoopLocalRebind, step: i64, ex: i64, ey: i64) void {
        _ = self;
        var x: i64 = 0;
        var y: i64 = 0;
        var i: i64 = 0;
        while (i < 2) : (i += 1) {
            x = step + i;
            y = y + x;
        }
        runar.assert(x == ex);
        runar.assert(y == ey);
    }

    pub fn nestedLoop(self: *const LoopLocalRebind, step: i64, ex: i64, ey: i64) void {
        _ = self;
        var x: i64 = 0;
        var y: i64 = 0;
        var i: i64 = 0;
        while (i < 2) : (i += 1) {
            var j: i64 = 0;
            while (j < 2) : (j += 1) {
                x = step + j;
                y = y + x;
            }
        }
        runar.assert(x == ex);
        runar.assert(y == ey);
    }
};
`,
  '.runar.rb': `require 'runar'

class LoopLocalRebind < Runar::SmartContract
  def initialize
    super()
  end

  runar_public step: Bigint, ex: Bigint, ey: Bigint
  def flat_loop(step, ex, ey)
    x = 0
    y = 0
    for i in 0...2
      x = step + i
      y = y + x
    end
    assert x == ex
    assert y == ey
  end

  runar_public step: Bigint, ex: Bigint, ey: Bigint
  def nested_loop(step, ex, ey)
    x = 0
    y = 0
    for i in 0...2
      for j in 0...2
        x = step + j
        y = y + x
      end
    end
    assert x == ex
    assert y == ey
  end
end
`,
  '.runar.java': `package runar.conformance.looplocalrebind;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class LoopLocalRebind extends SmartContract {

    LoopLocalRebind() {
        super();
    }

    @Public
    void flatLoop(Bigint step, Bigint ex, Bigint ey) {
        Bigint x = Bigint.ZERO;
        Bigint y = Bigint.ZERO;
        for (Bigint i = Bigint.ZERO; i.lt(Bigint.TWO); i = i.plus(Bigint.ONE)) {
            x = step.plus(i);
            y = y.plus(x);
        }
        assertThat(x.eq(ex));
        assertThat(y.eq(ey));
    }

    @Public
    void nestedLoop(Bigint step, Bigint ex, Bigint ey) {
        Bigint x = Bigint.ZERO;
        Bigint y = Bigint.ZERO;
        for (Bigint i = Bigint.ZERO; i.lt(Bigint.TWO); i = i.plus(Bigint.ONE)) {
            for (Bigint j = Bigint.ZERO; j.lt(Bigint.TWO); j = j.plus(Bigint.ONE)) {
                x = step.plus(j);
                y = y.plus(x);
            }
        }
        assertThat(x.eq(ex));
        assertThat(y.eq(ey));
    }
}
`,
};

const SPENDS: { method: string; args: bigint[]; accept: boolean; note: string }[] = [
  { method: 'flatLoop', args: [1n, 2n, 3n], accept: true, note: 'x = 1 + 1, y = 1 + 2' },
  { method: 'flatLoop', args: [1n, 0n, 3n], accept: false, note: 'the pre-loop x, accepted before the fix' },
  { method: 'flatLoop', args: [1n, 2n, 2n], accept: false, note: 'y is 3' },
  { method: 'nestedLoop', args: [1n, 2n, 6n], accept: true, note: 'x = 1 + 1, y = (1 + 2) * 2' },
  { method: 'nestedLoop', args: [1n, 0n, 6n], accept: false, note: 'the pre-loop x, accepted before the fix' },
  { method: 'nestedLoop', args: [1n, 2n, 5n], accept: false, note: 'y is 6' },
];

let root = '';
let fixture = '';
const savedFold = process.env.RUNAR_DISABLE_CONSTANT_FOLDING;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'f0032-formats-'));
  fixture = join(root, 'loop-local-rebind');
  mkdirSync(fixture);
  for (const [ext, source] of Object.entries(SOURCES)) {
    writeFileSync(join(fixture, `LoopLocalRebind${ext}`), source);
  }
});
afterAll(async () => {
  if (savedFold === undefined) delete process.env.RUNAR_DISABLE_CONSTANT_FOLDING;
  else process.env.RUNAR_DISABLE_CONSTANT_FOLDING = savedFold;
  await shutdownJavaDaemon();
  if (root) rmSync(root, { recursive: true, force: true });
});

describe('F-0032 the loop shape in nine formats — seven tiers', () => {
  /** Compile one format in every available tier, as the conformance suite does. */
  const compileFormat = (ext: string, foldOff: '0' | '1') => {
    process.env.RUNAR_DISABLE_CONSTANT_FOLDING = foldOff;
    return runConformanceTestForFormat(fixture, { ext, sourceFile: join(fixture, `LoopLocalRebind${ext}`) });
  };

  it('covers every source format', () => {
    expect(Object.keys(SOURCES).sort()).toEqual(INPUT_FORMATS.map((f) => f.ext).sort());
  });

  for (const ext of Object.keys(SOURCES)) {
    for (const [label, foldOff] of [['fold OFF', '1'], ['fold ON', '0']] as const) {
      it(`${ext} compiles to the pinned script and ANF in every tier (${label})`, async () => {
        const r = await compileFormat(ext, foldOff);
        expect(r.errors).toEqual([]);
        const tiers = [
          r.tsCompiler, r.goCompiler, r.rustCompiler, r.pythonCompiler, r.zigCompiler, r.rubyCompiler, r.javaCompiler,
        ].filter((c) => c !== undefined);
        expect(tiers.length).toBeGreaterThanOrEqual(isCiEnv(process.env) ? 7 : 2);
        for (const c of tiers) {
          expect(c.scriptHex).toBe(SCRIPT_HEX);
          expect(createHash('sha256').update(c.irJson).digest('hex')).toBe(ANF_SHA256);
        }
      }, 900_000);
    }
  }

  it('every tier emits the pinned script from the ANF on --ir', async () => {
    const ir = join(root, 'LoopLocalRebind.ir.json');
    writeFileSync(ir, (await compileFormat('.runar.ts', '1')).tsCompiler.irJson);
    for (const tier of buildIrTiers().filter((t) => t.cmd !== null)) {
      expect(compileHex(tier, ir), tier.id).toBe(SCRIPT_HEX);
    }
  }, 900_000);

  for (const s of SPENDS) {
    it(`${s.method}(${s.args.join(', ')}) is ${s.accept ? 'accepted' : 'refused'}: ${s.note}`, () => {
      for (const disableConstantFolding of [true, false]) {
        const r = runDifferentialExecution({
          source: SOURCES['.runar.ts'],
          fileName: 'LoopLocalRebind.runar.ts',
          method: s.method,
          args: s.args,
          disableConstantFolding,
        });
        expect(r.lockingHex).toBe(SCRIPT_HEX);
        expect([r.interpreterAccepted, r.vmAccepted]).toEqual([s.accept, s.accept]);
      }
    });
  }
});
