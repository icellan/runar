import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runStatelessSigned } from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { buildSourceTiers, compileHex, judge, missingTierIds, type Tier } from './tier-harness.js';

/**
 * F-1420: `b[i]` on a ByteString is the unsigned value (0 to 255) of the byte
 * at index `i`, a `bigint`; the script fails when `i` is not a position in `b`;
 * it cannot be written.
 *
 * Before this, TypeScript, Go, Rust and Python compiled the read but typed it
 * `<unknown>` (so `b[0n] === 1n` was refused and `const s: ByteString = b[0n]`
 * was accepted); Ruby, Zig and Java had no code generation for it.
 *
 * Proves: the nine formats compile to one script in every tier, folding on and
 * off; the TypeScript tier's script, executed on the `@bsv/sdk` Spend, and
 * TestContract give the defined result for the boundary bytes and indexes; every
 * shape in REFUSED is refused by every tier for the stated reason.
 * Does not prove: execution of the other tiers' bytes beyond their equality with
 * the executed bytes.
 *
 * A tier with no built compiler fails here. The Zig rows need a runar-zig built
 * from this tree with Zig 0.16.0.
 */

const TIERS = buildSourceTiers();
const ts = TIERS.find((t) => t.id === 'ts')!;
const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f1420-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(text: string, file = 'ByteIdx.runar.ts'): string {
  const path = join(mkdtempSync(join(dir, 'c-')), file);
  writeFileSync(path, text);
  return path;
}

/** The same contract in the nine formats. */
const FORMATS: Record<string, string> = {
  'ByteIdx.runar.ts': `import { SmartContract, assert, ByteString } from 'runar-lang';
class ByteIdx extends SmartContract {
  readonly d: ByteString;
  constructor(d: ByteString) { super(d); this.d = d; }
  public check(data: ByteString, i: bigint, want: bigint) {
    const v = data[i];
    assert(v === want);
    assert(this.d[0n] === data[i + 1n]);
  }
}
`,
  'ByteIdx.runar.sol': `pragma runar ^0.1.0;
contract ByteIdx is SmartContract {
    bytes immutable d;
    constructor(bytes _d) { d = _d; }
    function check(bytes data, int256 i, int256 want) public {
        int256 v = data[i];
        require(v == want);
        require(this.d[0] == data[i + 1]);
    }
}
`,
  'ByteIdx.runar.move': `module ByteIdx {
    struct ByteIdx {
        d: ByteString,
    }
    public fun check(contract: &ByteIdx, data: ByteString, i: bigint, want: bigint) {
        let v = data[i];
        assert!(v == want, 0);
        assert!(contract.d[0] == data[i + 1], 0);
    }
}
`,
  'ByteIdx.runar.go': `package contract

import "github.com/icellan/runar/packages/runar-go"

type ByteIdx struct {
	runar.SmartContract
	D runar.ByteString \`runar:"readonly"\`
}

func (c *ByteIdx) Check(data runar.ByteString, i runar.Bigint, want runar.Bigint) {
	v := data[i]
	runar.Assert(v == want)
	runar.Assert(c.D[0] == data[i+1])
}
`,
  'ByteIdx.runar.rs': `use runar::prelude::*;

#[runar::contract]
pub struct ByteIdx {
    #[readonly]
    pub d: ByteString,
}

impl ByteIdx {
    pub fn check(&self, data: ByteString, i: Bigint, want: Bigint) {
        let v = data[i];
        assert!(v == want);
        assert!(self.d[0] == data[i + 1]);
    }
}
`,
  'ByteIdx.runar.py': `from runar import SmartContract, ByteString, Bigint, public, assert_

class ByteIdx(SmartContract):
    d: ByteString

    def __init__(self, d: ByteString):
        super().__init__(d)
        self.d = d

    @public
    def check(self, data: ByteString, i: Bigint, want: Bigint):
        v = data[i]
        assert_(v == want)
        assert_(self.d[0] == data[i + 1])
`,
  'ByteIdx.runar.zig': `const runar = @import("runar");

pub const ByteIdx = struct {
    pub const Contract = runar.SmartContract;

    d: runar.ByteString,

    pub fn init(d: runar.ByteString) ByteIdx {
        return .{ .d = d };
    }

    pub fn check(self: *const ByteIdx, data: runar.ByteString, i: i64, want: i64) void {
        const v = data[i];
        runar.assert(v == want);
        runar.assert(self.d[0] == data[i + 1]);
    }
};
`,
  'ByteIdx.runar.rb': `require 'runar'

class ByteIdx < Runar::SmartContract
  prop :d, ByteString, readonly: true

  def initialize(d)
    super(d)
    @d = d
  end

  runar_public data: ByteString, i: Bigint, want: Bigint
  def check(data, i, want)
    v = data[i]
    assert v == want
    assert @d[0] == data[i + 1]
  end
end
`,
  'ByteIdx.runar.java': `package runar.examples.byteidx;

import java.math.BigInteger;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.ByteString;
import static runar.lang.Builtins.assertThat;

class ByteIdx extends SmartContract {
    @Readonly ByteString d;

    ByteIdx(ByteString d) {
        super(d);
        this.d = d;
    }

    @Public
    void check(ByteString data, BigInteger i, BigInteger want) {
        BigInteger v = data[i];
        assertThat(v == want);
        assertThat(this.d[0] == data[i + 1]);
    }
}
`,
};

const stateless = (body: string, helper = '') => `import { SmartContract, assert, len, sha256, ByteString, PubKey } from 'runar-lang';
class ByteIdx extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  ${helper}
  public check(data: ByteString, i: bigint, want: bigint) { ${body} }
}
`;
const stateful = (type: string, init: string, body: string) => `import { StatefulSmartContract, assert, ByteString } from 'runar-lang';
class ByteIdx extends StatefulSmartContract {
  ${type.includes('mut ') ? '' : 'readonly '}arr: ${type.replace('mut ', '')} = ${init};
  n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public check(x: bigint, i: bigint) { ${body} this.n = x; }
}
`;
const BYTES = ['FixedArray<ByteString, 2>', "['00ff80', '017f02']"] as const;
const NUMS = ['FixedArray<bigint, 2>', '[5n, 6n]'] as const;
const GRID = ['FixedArray<FixedArray<ByteString, 2>, 2>', "[['00ff80', '017f02'], ['0a0b0c', '0d0e0f']]"] as const;

const EQ = 'const v: bigint = data[i]; assert(v === want);';

const ACCEPTED: Record<string, string> = {
  'as an operand': stateless('assert(data[i] === want);'),
  'in arithmetic': stateless('assert(data[i] * 256n + data[i + 1n] === want);'),
  'in a condition': stateless('assert(len(data) > i && data[i] >= want);'),
  'in a ternary': stateless('assert((data[0n] > i ? data[1n] : data[2n]) === want);'),
  'in an if': stateless('let v: bigint = 0n; if (data[0n] === i) { v = data[1n]; } else { v = data[2n]; } assert(v === want);'),
  'in a loop': stateless('let s: bigint = 0n; for (let j: bigint = 0n; j < 3n; j++) { s = s + data[j]; } assert(s === want);'),
  'returned by a helper': stateless('assert(this.at(data, i) === want);', 'private at(b: ByteString, j: bigint): bigint { return b[j]; }'),
  'of a hash': stateless('assert(sha256(data)[31n] === want);'),
  'of a literal': stateless("const b: ByteString = '80ff'; assert(b[i] === want);"),
  'read twice': stateless('assert(data[i] + data[i] === want);'),
  'with one operand name': stateless('assert(data[data[i]] === want);'),
  'unread, so only the range check is left': stateless('const v = data[i]; assert(want === 1n);'),
  'past the end of a literal': stateless("const b: ByteString = '80ff'; assert(b[2n] === want);"),
  'of a FixedArray element': stateful(...BYTES, 'assert(this.arr[1n][2n] > 1n);'),
  'of a FixedArray element at a runtime index': stateful(...BYTES, 'const v: bigint = this.arr[i][2n]; assert(v > 1n);'),
  'at a runtime index of a FixedArray element': stateful(...BYTES, 'const v: bigint = this.arr[1n][i]; assert(v > 1n);'),
  'of a nested FixedArray element': stateful(...GRID, 'const v = this.arr[1n][0n][i]; assert(v > 1n);'),
  'of a mutable state field': stateful('mut ByteString', "'00ff80'", 'const v = this.arr[i]; assert(v > 1n);'),
};

const TARGET = /Invalid assignment target/;
const INDEX_WRITE = /index assignment is only supported on FixedArray contract properties/;
const REFUSED: Record<string, [string, RegExp]> = {
  'a byte is not a ByteString': [stateless('const b: ByteString = data[0n]; assert(len(b) === want);'), /ype 'bigint' is not assignable to type 'ByteString'/],
  'a byte is not a boolean': [stateless('assert(data[0n]);'), /assert\(\) condition must be boolean, got 'bigint'/],
  'a byte has no index': [stateless('assert(data[0n][0n] === want);'), /Cannot index a value of type 'bigint'/],
  'a bigint has no index': [stateless('assert(want[0n] === i);'), /Cannot index a value of type 'bigint'/],
  'a boolean has no index': [stateless('const f: boolean = want > i; assert(f[0n] === i);'), /Cannot index a value of type 'boolean'/],
  'a FixedArray<bigint> element has no index': [stateful(...NUMS, 'assert(this.arr[1n][0n] > 1n);'), /Cannot index a value of type 'bigint'/],
  'the index is a number': [stateless('assert(data[data] === want);'), /rray index must be bigint, got 'ByteString'/],
  'assignment': [stateless('let b: ByteString = data; b[0n] = 5n; assert(b === data);'), INDEX_WRITE],
  'compound assignment': [stateless('let b: ByteString = data; b[0n] += 5n; assert(b === data);'), INDEX_WRITE],
  '++ on a local': [stateless('let b: ByteString = data; b[0n]++; assert(b === data);'), TARGET],
  '-- on a parameter': [stateless('data[0n]--; assert(want === 1n);'), TARGET],
  '++ in an expression': [stateless('const y = data[0n]++; assert(y === want);'), TARGET],
  '++ on a state field': [stateful('mut ByteString', "'00ff80'", 'this.arr[i]++;'), TARGET],
  '++ on a FixedArray<ByteString> element': [stateful(...BYTES, 'this.arr[1n][0n]++;').replace('readonly ', ''), TARGET],
};

describe('F-1420: ByteString indexing in the seven compilers', () => {
  it('has all seven tiers', () => {
    expect(missingTierIds(TIERS)).toEqual([]);
  });

  for (const mode of ['on', 'off'] as const) {
    const m = mode === 'on' ? (t: Tier) => t : foldOff;
    it(`the nine formats give one script in every tier (folding ${mode})`, () => {
      const want = compileHex(m(ts), write(FORMATS['ByteIdx.runar.ts']!));
      for (const [file, text] of Object.entries(FORMATS)) {
        const path = write(text, file);
        expect(each((t) => compileHex(m(t), path)), file).toEqual(each(() => want));
      }
    }, 900_000);
  }

  for (const [name, text] of Object.entries(ACCEPTED)) {
    it(`one script in every tier: ${name}`, () => {
      const path = write(text);
      for (const m of [(t: Tier) => t, foldOff]) {
        const want = compileHex(m(ts), path);
        expect(each((t) => compileHex(m(t), path))).toEqual(each(() => want));
      }
    }, 900_000);
  }

  for (const [name, [text, reason]] of Object.entries(REFUSED)) {
    it(`refused by every tier: ${name}`, () => {
      const path = write(text);
      const got = each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return reason.test(j.diag) ? 'refused' : `wrong reason: ${j.diag.slice(0, 300)}`;
      });
      expect(got).toEqual(each(() => 'refused'));
    }, 900_000);
  }
});

describe('F-1420: the value and the range check, executed', () => {
  // [data, index, claimed value, accepted]
  const rows: Array<[string, bigint, bigint, boolean]> = [
    ['00', 0n, 0n, true],
    ['7f', 0n, 127n, true],
    ['80', 0n, 128n, true],
    ['ff', 0n, 255n, true],
    ['80', 0n, 0n, false],
    ['ff', 0n, -127n, false],
    ['007f80ff', 0n, 0n, true],
    ['007f80ff', 1n, 127n, true],
    ['007f80ff', 2n, 128n, true],
    ['007f80ff', 3n, 255n, true],
    ['007f80ff', 3n, 254n, false],
    ['11'.repeat(300) + 'ee', 300n, 238n, true],
    // Out of range: no claimed value is accepted.
    ['', 0n, 0n, false],
    ['00', 1n, 0n, false],
    ['0000', 2n, 0n, false],
    ['0000', 3n, 0n, false],
    ['0000', -1n, 0n, false],
    ['0000', 4294967296n, 0n, false],
  ];
  for (const fold of ['on', 'off'] as const) {
    for (const [hex, index, want, accepted] of rows) {
      it(`folding ${fold}: ${hex.length > 8 ? `${hex.length / 2} bytes` : `'${hex}'`}[${index}] === ${want} is ${accepted ? 'accepted' : 'rejected'}`, () => {
        const r = runStatelessSigned({
          source: stateless(EQ),
          fileName: 'ByteIdx.runar.ts',
          method: 'check',
          args: [Uint8Array.from(Buffer.from(hex, 'hex')), index, want],
          constructorArgs: { k: 1n },
          disableConstantFolding: fold === 'off',
        });
        expect(r.reachedEngine, r.vmError ?? '').toBe(true);
        expect(r.vmAccepted, r.vmError ?? '').toBe(accepted);
        expect(r.interpreterAccepted, r.interpreterError ?? '').toBe(accepted);
      });
    }
    it(`folding ${fold}: a read whose value is not used still fails out of range`, () => {
      const run = (index: bigint) => runStatelessSigned({
        source: stateless('const v = data[i]; assert(want === 1n);'),
        fileName: 'ByteIdx.runar.ts',
        method: 'check',
        args: [Uint8Array.of(1, 2), index, 1n],
        constructorArgs: { k: 1n },
        disableConstantFolding: fold === 'off',
      });
      expect([run(1n).vmAccepted, run(1n).interpreterAccepted]).toEqual([true, true]);
      expect([run(2n).vmAccepted, run(2n).interpreterAccepted]).toEqual([false, false]);
    });
  }
});
