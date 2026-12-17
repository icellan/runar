import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0252 (CL-BUG-098) — a member read on any value other than the contract
// (`p.pk` for a spender parameter `p`) cannot be read as the contract property
// of the same name.
//
// The defect, Zig-only: every Zig surface parser builds `p.pk` as a property
// access whose object is `p`; compilers/zig/src/passes/typecheck.zig typed any
// object other than the receiver as unknown and let it pass, and ANF lowering
// keeps only the member name, so the read became `this.pk`. The audit probe
// NonThis, `assert(hash160(p.pk) == this.pkh)`, compiled in Zig to
// `00a9008777` (hash160(<pk slot>) == <pkh slot>: two deploy-time constants;
// anyone can spend when the deployer set pkh = hash160(pk)) on all nine
// surfaces. The other six tiers refuse every row (most with "method_call 'pk'
// does not name a private method of this contract"; Python with "stack
// lowering: 'NoneType' object is not iterable", a refusal for the wrong reason
// reported separately).
//
// What this proves, per tier, fold ON and fold OFF: the probe, spelled on all
// nine surfaces, is refused by all seven tiers, Zig with its type-check
// sentence; the control (the check on `p` itself) compiles to one hex in all
// seven tiers.
// Round 2: a `self` parameter on .ts/.sol/.go/.java, `self.pk` on .rb,
// `SigHash.limit` on .ts and `p.this.pk` on .zig are refused by all seven too.
// Round 3: `SigHash.ALL` (and `SigHash.ALL | SigHash.FORKID`) compiles to the
// flag constant in all seven tiers, also beside a property or parameter named
// `ALL` and a parameter named `SigHash`.
// What it does NOT prove: writes through a foreign object (`p.count = v`),
// which every tier, Zig included, already refused in the parser (F-0034); a
// method call on a foreign object (`p.helper()`), already refused by Zig's
// type checker as an unknown function; spend behaviour.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0252-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

const ZIG_MSG = "member access '.pk' on a value other than the contract is not supported";

/** The audit probe NonThis on every surface. */
const BAD: { file: string; text: string }[] = [
  { file: 'NonThis.runar.ts', text: "import { SmartContract, assert, hash160 } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass NonThis extends SmartContract {\n  readonly pk: PubKey;\n  readonly pkh: Ripemd160;\n  constructor(pk: PubKey, pkh: Ripemd160) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }\n\n  public unlock(p: PubKey) {\n    assert(hash160(p.pk) == this.pkh);\n  }\n}\n" },
  { file: 'NonThis.runar.sol', text: "pragma runar ^0.1.0;\ncontract NonThis is SmartContract {\n    PubKey immutable pk;\n    Ripemd160 immutable pkh;\n    constructor(PubKey _pk, Ripemd160 _pkh) { pk = _pk; pkh = _pkh; }\n    function unlock(PubKey p) public {\n        require(hash160(p.pk) == pkh);\n    }\n}\n" },
  { file: 'NonThis.runar.move', text: "module NonThis {\n    use runar::types::{PubKey, Ripemd160};\n    use runar::crypto::{hash160};\n\n    struct NonThis {\n        pk: PubKey,\n        pkh: Ripemd160,\n    }\n\n    public fun unlock(contract: &NonThis, p: PubKey) {\n        assert!(hash160(p.pk) == contract.pkh, 0);\n    }\n}\n" },
  { file: 'NonThis.runar.go', text: "package contracts\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype NonThis struct {\n\trunar.SmartContract\n\tPk  runar.PubKey    `runar:\"readonly\"`\n\tPkh runar.Ripemd160 `runar:\"readonly\"`\n}\n\nfunc (c *NonThis) Unlock(p runar.PubKey) {\n\trunar.Assert(runar.Hash160(p.Pk) == c.Pkh)\n}\n" },
  { file: 'NonThis.runar.rs', text: "use runar::prelude::*;\n\n#[runar::contract]\npub struct NonThis {\n    #[readonly]\n    pub pk: PubKey,\n    #[readonly]\n    pub pkh: Ripemd160,\n}\n\nimpl NonThis {\n    pub fn unlock(&self, p: PubKey) {\n        assert!(hash160(p.pk) == self.pkh);\n    }\n}\n" },
  { file: 'NonThis.runar.py', text: "from runar import SmartContract, PubKey, Ripemd160, public, assert_, hash160\n\n\nclass NonThis(SmartContract):\n    pk: PubKey\n    pkh: Ripemd160\n\n    def __init__(self, pk: PubKey, pkh: Ripemd160):\n        super().__init__(pk, pkh)\n        self.pk = pk\n        self.pkh = pkh\n\n    @public\n    def unlock(self, p: PubKey):\n        assert_(hash160(p.pk) == self.pkh)\n" },
  { file: 'NonThis.runar.zig', text: "const runar = @import(\"runar\");\n\npub const NonThis = struct {\n    pub const Contract = runar.SmartContract;\n\n    pk: runar.PubKey,\n    pkh: runar.Ripemd160,\n\n    pub fn init(pk: runar.PubKey, pkh: runar.Ripemd160) NonThis {\n        return .{ .pk = pk, .pkh = pkh };\n    }\n\n    pub fn unlock(self: *const NonThis, p: runar.PubKey) void {\n        runar.assert(runar.hash160(p.pk) == self.pkh);\n    }\n};\n" },
  { file: 'NonThis.runar.rb', text: "require 'runar'\n\nclass NonThis < Runar::SmartContract\n  prop :pk, PubKey\n  prop :pkh, Ripemd160\n\n  def initialize(pk, pkh)\n    super(pk, pkh)\n    @pk = pk\n    @pkh = pkh\n  end\n\n  runar_public p: PubKey\n  def unlock(p)\n    assert hash160(p.pk) == @pkh\n  end\nend\n" },
  { file: 'NonThis.runar.java', text: "import runar.lang.SmartContract;\nimport runar.lang.annotations.Public;\nimport runar.lang.annotations.Readonly;\nimport runar.lang.types.PubKey;\nimport runar.lang.types.Ripemd160;\nimport static runar.lang.Builtins.assertThat;\nimport static runar.lang.Builtins.hash160;\n\nclass NonThis extends SmartContract {\n    @Readonly PubKey pk;\n    @Readonly Ripemd160 pkh;\n    NonThis(PubKey pk, Ripemd160 pkh) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }\n    @Public\n    void unlock(PubKey p) {\n        assertThat(hash160(p.pk).equals(this.pkh));\n    }\n}\n" },
];


/**
 * Round 2 (review): a parameter named `self` on a surface whose receiver is
 * `this` (and `self.pk` on .rb), `SigHash.limit`, and `p.this.pk` on .zig.
 * Stale Zig compiled each (`00a9008777`, `SigHash.limit` as `76009d009f`);
 * the six other tiers refuse every one.
 */
const BAD2: { file: string; zig: string; text: string }[] = [
  { file: "SelfParam.runar.ts", zig: "member access '.pk' on a value other than the contract is not supported", text: "import { SmartContract, assert, hash160 } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SelfParam extends SmartContract {\n  readonly pk: PubKey;\n  readonly pkh: Ripemd160;\n  constructor(pk: PubKey, pkh: Ripemd160) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }\n\n  public unlock(self: PubKey) {\n    assert(hash160(self.pk) === this.pkh);\n  }\n}\n" },
  { file: "SelfParam.runar.sol", zig: "member access '.pk' on a value other than the contract is not supported", text: "pragma runar ^0.1.0;\ncontract SelfParam is SmartContract {\n    PubKey immutable pk;\n    Ripemd160 immutable pkh;\n    constructor(PubKey _pk, Ripemd160 _pkh) { pk = _pk; pkh = _pkh; }\n    function unlock(PubKey self) public {\n        require(hash160(self.pk) == pkh);\n    }\n}\n" },
  { file: "SelfParam.runar.go", zig: "member access '.pk' on a value other than the contract is not supported", text: "package contracts\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype SelfParam struct {\n\trunar.SmartContract\n\tPk  runar.PubKey    `runar:\"readonly\"`\n\tPkh runar.Ripemd160 `runar:\"readonly\"`\n}\n\nfunc (c *SelfParam) Unlock(self runar.PubKey) {\n\trunar.Assert(runar.Hash160(self.Pk) == c.Pkh)\n}\n" },
  { file: "SelfParam.runar.java", zig: "member access '.pk' on a value other than the contract is not supported", text: "import runar.lang.SmartContract;\nimport runar.lang.annotations.Public;\nimport runar.lang.annotations.Readonly;\nimport runar.lang.types.PubKey;\nimport runar.lang.types.Ripemd160;\nimport static runar.lang.Builtins.assertThat;\nimport static runar.lang.Builtins.hash160;\n\nclass SelfParam extends SmartContract {\n    @Readonly PubKey pk;\n    @Readonly Ripemd160 pkh;\n    SelfParam(PubKey pk, Ripemd160 pkh) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }\n    @Public\n    void unlock(PubKey self) {\n        assertThat(hash160(self.pk).equals(this.pkh));\n    }\n}\n" },
  { file: "ThisChain.runar.zig", zig: "member access '.pk' on a value other than the contract is not supported", text: "const runar = @import(\"runar\");\n\npub const ThisChain = struct {\n    pub const Contract = runar.SmartContract;\n\n    pk: runar.PubKey,\n    pkh: runar.Ripemd160,\n\n    pub fn init(pk: runar.PubKey, pkh: runar.Ripemd160) ThisChain {\n        return .{ .pk = pk, .pkh = pkh };\n    }\n\n    pub fn unlock(self: *const ThisChain, p: runar.PubKey) void {\n        runar.assert(runar.hash160(p.this.pk) == self.pkh);\n    }\n};\n" },
  { file: "SigLimit.runar.ts", zig: "SigHash has no member 'limit'", text: "import { SmartContract, assert, SigHash } from 'runar-lang';\nclass SigLimit extends SmartContract {\n  readonly limit: bigint;\n  constructor(limit: bigint) { super(limit); this.limit = limit; }\n  public unlock(a: bigint) { assert(a === SigHash.limit); assert(a < this.limit); }\n}\n" },
  { file: "RbSelf.runar.rb", zig: "member access '.pk' on a value other than the contract is not supported", text: "require 'runar'\n\nclass RbSelf < Runar::SmartContract\n  prop :pk, PubKey\n  prop :pkh, Ripemd160\n\n  def initialize(pk, pkh)\n    super(pk, pkh)\n    @pk = pk\n    @pkh = pkh\n  end\n\n  runar_public p: PubKey\n  def unlock(p)\n    assert hash160(self.pk) == @pkh\n  end\nend\n" },
];

/**
 * Round 3 (review): `SigHash.<flag>` is the flag constant in every tier, even
 * with a property or parameter named `ALL` or a parameter named `SigHash`.
 * Stale Zig read the property (`009da90087`) or the parameter (`9da90087`),
 * or refused (`LoadPropNoConstructorSlot`); the six tiers compile `hex`.
 */
const SIGHASH_SAME: { file: string; hex: string; text: string }[] = [
  { file: "SigAllProp.runar.ts", hex: "519da90087", text: "import { SmartContract, assert, hash160, SigHash } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SigAllProp extends SmartContract {\n  readonly pkh: Ripemd160;\n  readonly ALL: bigint;\n  constructor(pkh: Ripemd160, ALL: bigint) { super(pkh, ALL); this.pkh = pkh; this.ALL = ALL; }\n  public unlock(p: PubKey, a: bigint) {\n    assert(a === SigHash.ALL);\n    assert(hash160(p) === this.pkh);\n  }\n}\n" },
  { file: "SigAllParam.runar.ts", hex: "7c519d7ca9008777", text: "import { SmartContract, assert, hash160, SigHash } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SigAllParam extends SmartContract {\n  readonly pkh: Ripemd160;\n  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }\n  public unlock(p: PubKey, a: bigint, ALL: bigint) {\n    assert(a === SigHash.ALL);\n    assert(hash160(p) === this.pkh);\n  }\n}\n" },
  { file: "SigAllPlain.runar.ts", hex: "519da90087", text: "import { SmartContract, assert, hash160, SigHash } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SigAllPlain extends SmartContract {\n  readonly pkh: Ripemd160;\n  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }\n  public unlock(p: PubKey, a: bigint) {\n    assert(a === SigHash.ALL);\n    assert(hash160(p) === this.pkh);\n  }\n}\n" },
  { file: "SigParamName.runar.ts", hex: "7c519d7ca9008777", text: "import { SmartContract, assert, hash160, SigHash } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SigParamName extends SmartContract {\n  readonly pkh: Ripemd160;\n  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }\n  public unlock(p: PubKey, a: bigint, SigHash: bigint) {\n    assert(a === SigHash.ALL);\n    assert(hash160(p) === this.pkh);\n  }\n}\n" },
  { file: "SigCombo.runar.ts", hex: "510140859da90087", text: "import { SmartContract, assert, hash160, SigHash } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SigCombo extends SmartContract {\n  readonly pkh: Ripemd160;\n  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }\n  public unlock(p: PubKey, a: bigint) {\n    assert(a === (SigHash.ALL | SigHash.FORKID));\n    assert(hash160(p) === this.pkh);\n  }\n}\n" },
  { file: "SigAllPropBoth.runar.ts", hex: "76519c63009c916700776869a90087", text: "import { SmartContract, assert, hash160, SigHash } from 'runar-lang';\nimport type { PubKey, Ripemd160 } from 'runar-lang';\n\nclass SigAllPropBoth extends SmartContract {\n  readonly pkh: Ripemd160;\n  readonly ALL: bigint;\n  constructor(pkh: Ripemd160, ALL: bigint) { super(pkh, ALL); this.pkh = pkh; this.ALL = ALL; }\n  public unlock(p: PubKey, a: bigint) {\n    assert(a === SigHash.ALL && a !== this.ALL);\n    assert(hash160(p) === this.pkh);\n  }\n}\n" },
];

const CONTROL = `import { SmartContract, assert, hash160 } from 'runar-lang';
import type { PubKey, Ripemd160 } from 'runar-lang';

class NonThisCtl extends SmartContract {
  readonly pk: PubKey;
  readonly pkh: Ripemd160;
  constructor(pk: PubKey, pkh: Ripemd160) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }

  public unlock(p: PubKey) {
    assert(hash160(p) === this.pkh);
  }
}
`;

describe('F-0252: a member read on a value other than the contract is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.file}`, () => {
      const path = write(c.text, c.file);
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
              ? tier.id !== 'zig' || r.diag.includes(ZIG_MSG)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of BAD2) {
    it(`refused (round 2): ${c.file}`, () => {
      const path = write(c.text, c.file);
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
              ? tier.id !== 'zig' || r.diag.includes(c.zig)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of SIGHASH_SAME) {
    it(`compiles to the flag constant in all seven tiers (round 3): ${c.file}`, () => {
      const path = write(c.text, c.file);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[tier.id] = r.verdict === 'rejected' ? `REFUSED: ${r.diag.slice(-200)}` : compileHex(t, path);
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, c.hex])));
      }
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: hash160(p) === this.pkh', () => {
    const path = write(CONTROL, 'NonThisCtl.runar.ts');
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(want, `fold ${off ? 'off' : 'on'}`).not.toBe('00a9008777');
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
