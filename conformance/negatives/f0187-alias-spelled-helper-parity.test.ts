import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0187 (CL-BUG-170) — a private helper spelled like an ALIAS of a built-in
// cannot be silently replaced by that built-in.
//
// The defect. Several surface parsers resolve a call through a builtin alias
// table (`reverse_byte_string` -> `reverseBytes`, `bool_cast` -> `bool`,
// `int_to_str` -> `int2str`, ...) but declare a user helper of the same
// spelling under the generic snake->camel name (`reverseByteString`). F-0033
// already refuses a helper spelled like a built-in ignoring case and
// underscores, which covers `safe_div`, `bin_2_num`, `verify_wots` and the
// rest: the audit's RC6.runar.rb and MvB2N.runar.move rows below are refused
// by all seven tiers at HEAD 512d7d061 and are pinned here as regressions.
// The alias spellings that F-0033's loose compare does NOT fold onto their
// built-in were still live. Measured at HEAD 512d7d061:
//
//   MvRev.runar.move (audit probe, verbatim): `fun reverse_byte_string(b)`
//     asserting `len(b) == 4`, called bare. TS and Ruby compiled the builtin
//     reverse loop (the helper and its assert gone); Go, Rust, Python, Zig
//     and Java compiled the helper (`76768277549d7c8800ac`). Executed in the
//     audit: the TS/Ruby bytes accept a 3-byte palindrome the Go bytes
//     reject, and reject the 4-byte data the Go bytes accept.
//   .runar.rs helper `reverse_byte_string` called bare: the same split.
//   .runar.rs helper `bool_cast` called bare: TS compiled the helper
//     (`7c549d5177`), the other tiers the builtin (`7c9277`).
//   .runar.move helper `bool_cast` called bare: Rust refused, the other
//     tiers compiled the helper.
//   .runar.py helper `int_to_str` called bare: TS and Rust compiled the
//     builtin, the other tiers refused.
//
// The rule, the same in all seven tiers. F-0033's call-site rule
// (`.runar.py` / `.runar.rs` / `.runar.go` / `.runar.move`: a bare call is
// refused when a private method is spelled like the same built-in) now
// compares names after folding that surface's alias spellings onto their
// built-in:
//   .runar.py    int_to_str -> int2str
//   .runar.rs    reverse_byte_string -> reverseBytes, bool_cast -> bool,
//                bin2num_big -> bin2num, num2bin_big -> num2bin
//   .runar.move  reverse_byte_string -> reverseBytes, bool_cast -> bool
// with F-0033's sentence. Nothing changes for a helper called only through
// its receiver (`self.reverse_byte_string(...)`), nor on the declaration-rule
// surfaces (`.runar.rb` / `.zig` / `.sol` / `.java`), where these spellings
// are not aliases and every tier already compiles the helper.
//
// Three more shapes of the same defect, found by the independent review
// (A1-A3), also measured at HEAD 512d7d061:
//
//   A1 `.runar.sol` private `keccak256` called bare: the Zig parser alone
//     renamed `keccak256` to `sha256` before own-method lookup, so Zig
//     compiled `OP_SHA256` (`76a87c87`) and dropped the helper; the other six
//     compiled the helper (`76768277549d7c87`). Fixed by removing the rename
//     from the Zig parser (no other tier has it, and keccak256 is not
//     SHA-256). A bare `keccak256(data)` with no helper is now refused in
//     every tier, as it already was in six.
//   A2 `.runar.go` helper named like a Go-tier-only alias and called
//     `runar.`-qualified (`func Bn254FieldNegP` + `runar.Bn254FieldNegP(a)`):
//     Go compiled the builtin, the other six the helper.
//   A3 `.runar.go` helper named like a type conversion and called
//     `runar.`-qualified (`func PubKey` + `runar.PubKey(a)`): TS and Ruby
//     compiled the cast (`009c`, helper gone), the other five the helper.
//   One cause behind A2 and A3: every `.go` parser dropped the `runar.`
//   qualifier before own-function lookup, so `runar.Counter(a)` next to
//   `func Counter` bound the helper in all seven tiers. In Go `runar.X` can
//   only be the runar package's `X`. The rule, in every tier's `.go` parser:
//   a `runar.`-qualified reference next to a contract function or method
//   spelled the same way (ignoring case and underscores) is refused with
//   "Contract function '<f>' is spelled like 'runar.<X>' (ignoring case and
//   underscores); ...". Names spelled like a built-in are left to F-0033,
//   which already refuses them with its own sentence.
//
// What this proves, per tier, fold ON and fold OFF:
//   - every REFUSE row is refused with its sentence (F-0033's, or the
//     `runar.`-qualified one; the function name in it differs by tier, so it
//     is matched name-agnostically); the REFUSE_ANY row is refused (the
//     diagnostic differs by tier);
//   - every KEEP row compiles, to one hex across all seven tiers, equal to
//     the hex measured at HEAD 512d7d061 before the change.
// Known over-refusals, pinned as REFUSE rows: a `.runar.rs` helper
// `bin2num_big` / `num2bin_big` next to a bare call of that alias compiled
// the builtin in all seven tiers (correct for native Rust, where the bare
// name is the prelude function); a `.runar.move` `bool_cast` helper called
// bare compiled the helper in six. Both are the ambiguity F-0033 already
// refuses for the loose-equal spellings. And a `.runar.go` helper `ToBool`
// next to `runar.ToBool(a)` compiled the builtin in all seven; it is refused
// by the `runar.`-qualified rule like any other same-spelled pair.
// What it does NOT prove:
//   - execution: this is a compile-time gate (the MvRev predicate divergence
//     was executed in the audit, spotchecks/auditS.md E-SLICE-04 #6);
//   - locals and parameters spelled like an alias (E-SLICE-08 #6). That
//     residual is NOT fail-closed and is NOT fixed here (tracked as a
//     separate item). A lone such local fails closed, but with two names in
//     scope the alias-resolving tiers accept and bind the wrong variable:
//     `.rb` params `safe_div, safediv` (TS/Rust/Python/Ruby/Java assert
//     `safediv` twice); `.move` / `.rs` params `reverse_byte_string,
//     reverse_bytes` (TS, Ruby); `.rs` params `bool_cast, bool` (six tiers)
//     and `bin2num_big, bin2num` (all seven);
//   - the Zig rows: the host cannot build the Zig tier (Zig 0.17 vs the
//     pinned 0.16), so its rows were not run against the changed source;
//   - that every `runar.X` spelling is covered: the qualified rule is checked
//     on the listed names and a neutral one, not swept over the runar
//     package; an alias added to a parser table later is not caught here;
//   - that the documented `.runar.move` builtin spelling `reverse_byte_string`
//     (docs/formats/move.md) compiles in every tier: only TS and Ruby carry
//     it; the other five tiers refuse it as an unknown function;
//   - `.runar.go` alias spellings (`runar.ToBool`, `runar.AbsBig`, ...): all
//     seven tiers already agree there, and they are pinned as KEEP rows only.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const SENTENCE = /Private method '[A-Za-z0-9_]+' is named like a built-in function \(ignoring case and underscores\)/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0187-'));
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

const rs = (name: string, helper: string, body: string) => `use runar::prelude::*;

#[runar::contract]
pub struct ${name} {
    #[readonly]
    pub k: Bigint,
}

impl ${name} {
${helper}

    pub fn unlock(&self, a: Bigint, data: ByteString) {
        ${body}
    }
}
`;

const RS_REV = `    fn reverse_byte_string(&self, b: ByteString) -> ByteString {
        assert!(len(&b) == 4);
        b
    }`;
const RS_BOOL = `    fn bool_cast(&self, x: Bigint) -> bool {
        assert!(x == 4);
        true
    }`;
const RS_B2N = `    fn bin2num_big(&self, b: ByteString) -> Bigint {
        assert!(len(&b) == 4);
        5
    }`;
const RS_N2B = `    fn num2bin_big(&self, x: Bigint, n: Bigint) -> ByteString {
        assert!(x == 4);
        num2bin(x, n)
    }`;

const py = (name: string, call: string) => `from runar import SmartContract, Bigint, ByteString, public, assert_, num2bin, int_to_str

class ${name}(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    def int_to_str(self, a: Bigint, n: Bigint) -> ByteString:
        assert_(a == 4)
        return num2bin(a, n)

    @public
    def unlock(self, a: Bigint, data: ByteString):
        assert_(${call} == data)
`;

/** Verbatim audit probe MvRev.runar.move (E-SLICE-07 prior/, spotcheck S). */
const MVREV = `module MvRev {
    struct MvRev {
        pk: PubKey,
    }

    fun reverse_byte_string(b: ByteString): ByteString {
        assert!(len(b) == 4, 0);
        b
    }

    public fun unlock(contract: &MvRev, sig: Sig, data: ByteString) {
        assert!(reverse_byte_string(data) == data, 0);
        assert!(check_sig(sig, contract.pk), 0);
    }
}
`;

/** Audit control MvRevCtl.runar.move: the same helper under a neutral name. */
const MVREV_CTL = MVREV.replace(/MvRev/g, 'MvRevCtl').replace(/reverse_byte_string/g, 'rev_guard');

/** Verbatim audit probe MvB2N.runar.move (E-SLICE-07 mv/). */
const MVB2N = `module MvB2N {
    struct MvB2N {
        pk: PubKey,
    }

    fun bin_2_num(b: ByteString): u64 {
        assert!(len(b) == 4, 0);
        5
    }

    public fun unlock(contract: &MvB2N, sig: Sig, data: ByteString) {
        assert!(bin_2_num(data) == 5, 0);
        assert!(check_sig(sig, contract.pk), 0);
    }
}
`;
const MVB2N_CTL = MVB2N.replace(/MvB2N/g, 'MvB2NCtl').replace(/bin_2_num/g, 'b2n_guard');

const MVBOOL = `module MvBoolCast {
    struct MvBoolCast {
        k: u64,
    }

    fun bool_cast(x: u64): bool {
        assert!(x == 4, 0);
        true
    }

    public fun unlock(contract: &MvBoolCast, a: u64) {
        assert!(bool_cast(a), 0);
    }
}
`;

/** The item's reproducer RC6.runar.rb (DYN-28). */
const RC6 = `require 'runar'

class RC6 < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Bigint, b: Bigint
  def unlock(a, b)
    assert safe_div(a, b) == @k
  end

  private

  def safe_div(a, b)
    assert b == 4
    a / b
  end
end
`;

const RBREV = `require 'runar'

class RbRev < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public data: ByteString
  def unlock(data)
    assert reverse_byte_string(data) == data
  end

  private

  params b: ByteString
  def reverse_byte_string(b)
    assert len(b) == 4
    b
  end
end
`;

const go = (name: string, helper: string, body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type ${name} struct {
	runar.SmartContract
	K runar.Bigint \`runar:"readonly"\`
}
${helper}
func (c *${name}) Unlock(a runar.Bigint) {
	${body}
}
`;

interface Row {
  name: string;
  file: string;
  text: string;
  /** The refusal sentence this row must carry; F-0033's when omitted. */
  sentence?: RegExp;
}

/** A2 / A3: a `runar.`-qualified call never binds a contract function. */
const QUALIFIED = /Contract function '[A-Za-z0-9_]+' is spelled like 'runar\.[A-Za-z0-9_]+' \(ignoring case and underscores\)/;

/** `.runar.go` free function `name(x Bigint) Bigint` asserting `x == 4`. */
const goFn = (name: string) => `\nfunc ${name}(x runar.Bigint) runar.Bigint {\n\trunar.Assert(x == 4)\n\treturn x\n}\n`;

/** A free function `helper` and a `runar.<member>(a)` call next to it. */
const goQualified = (contract: string, helper: string, member: string): Row => ({
  name: `.go helper ${helper} next to runar.${member}(a)`,
  file: `${contract}.runar.go`,
  text: go(contract, goFn(helper), `runar.Assert(runar.${member}(a) == c.K)`),
  sentence: QUALIFIED,
});

const GO_ONCURVE = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type GoOnCurve struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func Bn254G1OnCurveP(p runar.Point) bool {
\trunar.Assert(runar.Len(p) == 4)
\treturn true
}

func (c *GoOnCurve) Unlock(p runar.Point) {
\trunar.Assert(runar.Bn254G1OnCurveP(p))
}
`;

const GO_NEG_METHOD = go(
  'GoNegM',
  '\nfunc (c *GoNegM) bn254FieldNegP(x runar.Bigint) runar.Bigint {\n\trunar.Assert(x == 4)\n\treturn x\n}\n',
  'runar.Assert(runar.Bn254FieldNegP(a) == c.K)',
);

/** A1: `.sol` private `keccak256`. Only the Zig parser renamed it to sha256. */
const sol = (name: string, helper: string) => `pragma runar ^0.1.0;
contract ${name} is SmartContract {
    bigint immutable k;
    constructor(bigint _k) { k = _k; }
${helper}
    function unlock(ByteString data) public {
        require(keccak256(data) == data);
    }
}
`;
const SOL_KECCAK = `    function keccak256(ByteString b) private returns (ByteString) {
        require(len(b) == 4);
        return b;
    }`;

const REFUSE: Row[] = [
  { name: '.move MvRev: reverse_byte_string helper called bare (audit probe)', file: 'MvRev.runar.move', text: MVREV },
  { name: '.move bool_cast helper called bare', file: 'MvBoolCast.runar.move', text: MVBOOL },
  { name: '.rs reverse_byte_string helper next to a bare call', file: 'RsRev.runar.rs', text: rs('RsRev', RS_REV, 'assert!(reverse_byte_string(data) == data);') },
  { name: '.rs bool_cast helper next to a bare call', file: 'RsBool.runar.rs', text: rs('RsBool', RS_BOOL, 'assert!(bool_cast(a));') },
  { name: '.rs bin2num_big helper next to a bare call', file: 'RsB2N.runar.rs', text: rs('RsB2N', RS_B2N, 'assert!(bin2num_big(data) == 5);') },
  { name: '.rs num2bin_big helper next to a bare call', file: 'RsN2B.runar.rs', text: rs('RsN2B', RS_N2B, 'assert!(num2bin_big(a, 1) == data);') },
  { name: '.py int_to_str helper next to a bare call', file: 'PyI2S.runar.py', text: py('PyI2S', 'int_to_str(a, 1)') },
  // A2: a helper named like a Go-tier-only alias. Go compiled the builtin,
  // the other six the helper.
  goQualified('GoNeg', 'Bn254FieldNegP', 'Bn254FieldNegP'),
  goQualified('GoNegBig', 'Bn254FieldNegBigP', 'Bn254FieldNegBigP'),
  goQualified('GoMrk', 'MerkleRootPoseidon2KBv', 'MerkleRootPoseidon2KBv'),
  { name: '.go method bn254FieldNegP next to runar.Bn254FieldNegP(a)', file: 'GoNegM.runar.go', text: GO_NEG_METHOD, sentence: QUALIFIED },
  { name: '.go helper Bn254G1OnCurveP(p Point) next to runar.Bn254G1OnCurveP(p)', file: 'GoOnCurve.runar.go', text: GO_ONCURVE, sentence: QUALIFIED },
  // A3: a helper named like a type conversion. TS and Ruby compiled the
  // cast (helper gone), the other five the helper.
  ...['PubKey', 'Sig', 'Addr', 'Point', 'RabinSig', 'RabinPubKey', 'SigHashPreimage', 'P256Point', 'P384Point'].map((t) =>
    goQualified(`Go${t}`, t, t),
  ),
  goQualified('GoPubKeyLc', 'pubKey', 'PubKey'),
  // The shared cause, on a neutral name: all seven bound the helper.
  goQualified('GoCounter', 'Counter', 'Counter'),
  // Known over-refusal: all seven compiled the builtin (`92`) here.
  {
    name: '.go helper ToBool next to runar.ToBool(a)',
    file: 'GoToBoolQ.runar.go',
    text: go('GoToBoolQ', '\nfunc ToBool(x runar.Bigint) bool {\n\trunar.Assert(x == 4)\n\treturn true\n}\n', 'runar.Assert(runar.ToBool(a))'),
    sentence: QUALIFIED,
  },
  // Regression pins: refused by F-0033 already.
  { name: '.rb RC6: safe_div helper (item reproducer, F-0033)', file: 'RC6.runar.rb', text: RC6 },
  { name: '.move MvB2N: bin_2_num helper (audit probe, F-0033)', file: 'MvB2N.runar.move', text: MVB2N },
];

/** Refused by every tier; the diagnostic differs by tier, so any refusal counts. */
const REFUSE_ANY: Row[] = [
  // A1 control: with no helper, `keccak256` is not a Rúnar builtin. Zig alone
  // compiled it as sha256 (`76a87c87`).
  { name: '.sol keccak256(data) with no helper', file: 'SolKN.runar.sol', text: sol('SolKN', '') },
];

interface Keep extends Row {
  hex: string;
}

const KEEP: Keep[] = [
  { name: '.move MvRevCtl: the same helper under a neutral name', file: 'MvRevCtl.runar.move', text: MVREV_CTL, hex: '76768277549d7c8800ac' },
  { name: '.move MvB2NCtl: the same helper under a neutral name', file: 'MvB2NCtl.runar.move', text: MVB2N_CTL, hex: '8277549d55559d00ac' },
  { name: '.rs reverse_byte_string helper called through self', file: 'RsRevSelf.runar.rs', text: rs('RsRevSelf', RS_REV, 'assert!(self.reverse_byte_string(data) == data);'), hex: '76768277549d7c8777' },
  { name: '.rs bool_cast helper called through self', file: 'RsBoolSelf.runar.rs', text: rs('RsBoolSelf', RS_BOOL, 'assert!(self.bool_cast(a));'), hex: '7c549d5177' },
  { name: '.rs bin2num_big helper called through self', file: 'RsB2NSelf.runar.rs', text: rs('RsB2NSelf', RS_B2N, 'assert!(self.bin2num_big(data) == 5);'), hex: '8277549d55559c77' },
  { name: '.py int_to_str helper called through self', file: 'PyI2SSelf.runar.py', text: py('PyI2SSelf', 'self.int_to_str(a, 1)'), hex: '7c5178549d807c87' },
  { name: '.rb reverse_byte_string helper (not an alias on .rb)', file: 'RbRev.runar.rb', text: RBREV, hex: '76768277549d7c87' },
  {
    name: '.go free function ToBool called bare',
    file: 'GoToBool.runar.go',
    text: go('GoToBool', '\nfunc ToBool(x runar.Bigint) bool {\n\trunar.Assert(x == 4)\n\treturn true\n}\n', 'runar.Assert(ToBool(a))'),
    hex: '549d51',
  },
  {
    name: '.go free function AbsBig called bare',
    file: 'GoAbsBig.runar.go',
    text: go('GoAbsBig', '\nfunc AbsBig(x runar.Bigint) runar.Bigint {\n\trunar.Assert(x == 4)\n\treturn x\n}\n', 'runar.Assert(AbsBig(a) == c.K)'),
    hex: '76549d009c',
  },
  // A1: Zig compiled the builtin sha256 (`76a87c87`), the other six the helper.
  { name: '.sol private keccak256 helper called bare', file: 'SolK.runar.sol', text: sol('SolK', SOL_KECCAK), hex: '76768277549d7c87' },
  // A2 / A3 controls: a bare or receiver call of a helper, and a qualified
  // call with no same-spelled helper, keep compiling.
  { name: '.go free function Counter called bare', file: 'GoCounterBare.runar.go', text: go('GoCounterBare', goFn('Counter'), 'runar.Assert(Counter(a) == c.K)'), hex: '76549d009c' },
  {
    name: '.go method counter called through the receiver',
    file: 'GoCtrM.runar.go',
    text: go('GoCtrM', '\nfunc (c *GoCtrM) counter(x runar.Bigint) runar.Bigint {\n\trunar.Assert(x == 4)\n\treturn x\n}\n', 'runar.Assert(c.counter(a) == c.K)'),
    hex: '76549d009c',
  },
  { name: '.go runar.Abs next to a neutral helper', file: 'GoAbsQ.runar.go', text: go('GoAbsQ', goFn('kguard'), 'runar.Assert(runar.Abs(kguard(a)) == c.K)'), hex: '76549d90009c' },
];

describe('F-0187: a helper spelled like a built-in alias is never replaced by the built-in', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of REFUSE) {
    it(`refused in every tier: ${c.name}`, () => {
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
              ? (c.sentence ?? SENTENCE).test(r.diag)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of REFUSE_ANY) {
    it(`refused in every tier: ${c.name}`, () => {
      const path = write(c.text, c.file);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const t = off ? foldOff(tier) : tier;
          got[`${tier.id} fold ${off ? 'off' : 'on'}`] =
            judge(t, path).verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(Object.fromEntries(Object.keys(got).map((k) => [k, 'rejected'])));
    }, 900_000);
  }

  for (const c of KEEP) {
    it(`compiles to its pinned hex in every tier: ${c.name}`, () => {
      const path = write(c.text, c.file);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[tier.id] = r.verdict === 'accepted' ? compileHex(t, path) : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, c.hex])));
      }
    }, 900_000);
  }
});
