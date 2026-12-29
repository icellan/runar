import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0210 -- FixedArray properties nested three or more levels, seven tiers.
 *
 * Zig recorded two levels. A three-level property with a two-level initializer
 * compiled there, with the element write dropped, to a terminal method that
 * anyone could spend; six tiers refused it. Valid three-level contracts
 * compiled in six tiers and were refused in Zig, by an unrelated check.
 *
 * WHAT THIS PROVES: every tier compiles the valid programs below to one hex,
 * with a state continuation (`61ab`), on seven surfaces; every tier refuses the
 * invalid ones, with the pattern given.
 *
 * WHAT IT DOES NOT PROVE: the Ruby and Java surfaces beyond this: Java has no
 * working FixedArray spelling, see docs/formats/java.md. Nor anything about a
 * `runar-zig` not built from this source.
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TMP = mkdtempSync(join(tmpdir(), 'f0210-'));
afterAll(() => rmSync(TMP, { recursive: true, force: true }));

const THREE = 'FixedArray<FixedArray<FixedArray<bigint, 2>, 2>, 2>';
const THREE_INIT = '[[[1n, 2n], [3n, 4n]], [[5n, 6n], [7n, 8n]]]';

const cube = (stmt: string, type = THREE, init = THREE_INIT, readonly = '') => `import { StatefulSmartContract, assert, toByteString } from 'runar-lang';
import type { FixedArray, ByteString, SigHashPreimage } from 'runar-lang';

export class Cube extends StatefulSmartContract {
  ${readonly}cube: ${type} = ${init};
  n: bigint = 0n;

  constructor() {
    super();
  }

  public set(v: bigint, i: bigint, b: ByteString) {
    ${stmt}
    assert(v > 0n);
  }
}
`;

const hexBytes = (s: string) => s.replace(/'(..)'/g, "toByteString('$1')");
const BYTES = THREE.replace('bigint', 'ByteString');
const BYTES_INIT = hexBytes("[[['aa', 'bb'], ['cc', 'dd']], [['ee', 'ff'], ['00', '11']]]");

const COMPILED: [string, string][] = [
  ['an element write', cube('this.cube[0][1][1] = v;')],
  ['an element read', cube('this.n = this.cube[1][0][1] + v;')],
  ['a readonly element read', cube('this.n = this.cube[0][1][1] + v;', THREE, THREE_INIT, 'readonly ')],
  ['a write in each arm of an if', cube('if (i > 0n) { this.cube[0][1][1] = v; } else { this.cube[0][0][1] = i; }')],
  ['addOutput with every leaf', cube('this.addOutput(1000n, 1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, v);')],
  ['ByteString leaves', cube('this.cube[0][1][0] = this.cube[0][1][1] + b;', BYTES, BYTES_INIT)],
  ['uneven lengths', cube('this.cube[1][2][0] = v;', 'FixedArray<FixedArray<FixedArray<bigint, 1>, 3>, 2>', '[[[1n], [2n], [3n]], [[4n], [5n], [6n]]]')],
  ['four levels', cube('this.cube[1][0][1][2] = v;', 'FixedArray<FixedArray<FixedArray<FixedArray<bigint, 3>, 2>, 1>, 2>', '[[[[1n, 2n, 3n], [4n, 5n, 6n]]], [[[7n, 8n, 9n], [10n, 11n, 12n]]]]')],
];

// Rust refuses a runtime last index later, in ANF or stack lowering, with its
// own text.
const NESTED = /on a nested FixedArray is not supported|cannot assign to this target|property 'cube__0' .* no deploy/;
const REFUSED: [string, string, RegExp][] = [
  ['a two-level initializer', cube('this.cube[0][1][1] = v;', THREE, '[[5n, 6n], [7n, 8n]]'), /Nested FixedArray element must be an array literal/],
  ['a leaf of the wrong length', cube('this.cube[0][1][1] = v;', THREE, '[[[1n, 2n], [3n]], [[5n, 6n], [7n, 8n]]]'), /initializer length 1 does not match expected length 2/],
  ['a wrongly typed write', cube('this.cube[0][1][0] = b;'), /[Tt]ype 'ByteString' is not assignable to type 'bigint'/],
  ['a wrongly typed addOutput value', cube('this.addOutput(1000n, 1n, 2n, 3n, 4n, b, 6n, 7n, 8n, v);'), /argument 6 \(cube__1__0__0\) must be 'bigint', got 'ByteString'/],
  ['a runtime last index', cube('this.cube[0][1][i] = v;'), NESTED],
  ['a runtime middle index', cube('this.cube[0][i][1] = v;'), NESTED],
  ['a runtime read', cube('this.n = this.cube[0][1][i];'), NESTED],
  ['an index past the last level', cube('this.cube[0][1][2] = v;'), /Index 2 is out of range for FixedArray of length 2/],
  ['a write to a whole sub-array', cube('this.cube[0][1] = v;'), /not assignable|as a whole/],
  ['one index too many', cube('this.cube[0][1][1][0] = v;'), /Invalid assignment target/],
  ['a SigHashPreimage leaf', cube('this.n = v;', THREE.replace('bigint', 'SigHashPreimage')), /cannot hold a SigHashPreimage/],
  ['an unknown leaf type', cube('this.n = v;', THREE.replace('bigint', 'Foo')), /[Uu]nsupported type 'Foo'|cannot be expanded/],
];

/** `cube: [2][3][1]` with `cube[1][2][0] = v`, per surface. */
const SURFACES: [string, string][] = [
  ['Cube.runar.sol', `pragma runar ^0.1.0;
contract Cube is StatefulSmartContract {
    bigint[1][3][2] cube = [[[1], [2], [3]], [[4], [5], [6]]];
    constructor() {}
    function set(bigint v) public {
        this.cube[1][2][0] = v;
        require(v > 0);
    }
}
`],
  ['Cube.runar.move', `module Cube {
    use runar::StatefulSmartContract;
    resource struct Cube {
        cube: &mut FixedArray<FixedArray<FixedArray<bigint, 1>, 3>, 2> = [[[1], [2], [3]], [[4], [5], [6]]],
    }
    public fun set(contract: &mut Cube, v: bigint) {
        contract.cube[1][2][0] = v;
        assert!(v > 0, 0);
    }
}
`],
  ['Cube.runar.go', `package contracts

import runar "github.com/icellan/runar/packages/runar-go"

type Cube struct {
	runar.StatefulSmartContract
	Cube [2][3][1]runar.Bigint
}

func (c *Cube) init() { c.Cube = [2][3][1]runar.Bigint{{{1}, {2}, {3}}, {{4}, {5}, {6}}} }

func (c *Cube) Set(v runar.Bigint) {
	c.Cube[1][2][0] = v
	runar.Assert(v > 0)
}
`],
  ['Cube.runar.rs', `use runar::prelude::*;

#[runar::stateful_contract]
struct Cube {
    cube: [[[Bigint; 1]; 3]; 2],
}

impl Cube {
    fn init(&mut self) { self.cube = [[[1], [2], [3]], [[4], [5], [6]]]; }

    pub fn set(&mut self, v: Bigint) {
        self.cube[1][2][0] = v;
        assert!(v > 0);
    }
}
`],
  ['Cube.runar.py', `from runar import StatefulSmartContract, Bigint, FixedArray, public, assert_

class Cube(StatefulSmartContract):
    cube: FixedArray[FixedArray[FixedArray[Bigint, 1], 3], 2] = [[[1], [2], [3]], [[4], [5], [6]]]

    def __init__(self):
        super().__init__()

    @public
    def set(self, v: Bigint):
        self.cube[1][2][0] = v
        assert_(v > 0)
`],
  ['Cube.runar.zig', `const runar = @import("runar");

pub const Cube = struct {
    pub const Contract = runar.StatefulSmartContract;

    cube: [2][3][1]i64 = .{ .{ .{1}, .{2}, .{3} }, .{ .{4}, .{5}, .{6} } },

    pub fn init() Cube {
        return .{};
    }

    pub fn set(self: *Cube, v: i64) void {
        self.cube[1][2][0] = v;
        runar.assert(v > 0);
    }
};
`],
  ['Cube.runar.rb', `require 'runar'

class Cube < Runar::StatefulSmartContract
  prop :cube, FixedArray[FixedArray[FixedArray[Bigint, 1], 3], 2], default: [[[1], [2], [3]], [[4], [5], [6]]]

  def initialize
    super()
  end

  runar_public v: Bigint
  def set(v)
    @cube[1][2][0] = v
    assert v > 0
  end
end
`],
];

let count = 0;
function write(fileName: string, text: string): string {
  const path = join(mkdtempSync(join(TMP, `${count++}-`)), fileName);
  writeFileSync(path, text);
  return path;
}

function expectOneContinuation(path: string): void {
  const hexes = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, path)]));
  const reference = hexes[TIERS[0]!.id]!;
  expect(reference.slice(0, 4)).toBe('61ab');
  for (const [id, hex] of Object.entries(hexes)) expect(hex === reference, `${id} differs from ${TIERS[0]!.id}`).toBe(true);
}

describe('F-0210: FixedArray properties nested three or more levels', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS).toHaveLength(7);
  });

  for (const [name, source] of COMPILED) {
    it(`compiles to one hex: ${name}`, () => expectOneContinuation(write('Cube.runar.ts', source)), 200_000);
  }

  for (const [fileName, source] of SURFACES) {
    it(`compiles to one hex: ${fileName}`, () => expectOneContinuation(write(fileName, source)), 200_000);
  }

  for (const [name, source, diagnostic] of REFUSED) {
    it(`is refused: ${name}`, () => {
      const path = write('Cube.runar.ts', source);
      for (const tier of TIERS) {
        const { verdict, diag } = judge(tier, path);
        expect(`${tier.id}: ${verdict}`).toBe(`${tier.id}: rejected`);
        expect(diagnostic.test(diag) ? diagnostic.source : diag, tier.id).toBe(diagnostic.source);
      }
    }, 200_000);
  }
});
