import { describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, REPO } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0033 — a private helper cannot capture a call the source spells as a
 * built-in, on the eight surfaces other than `.runar.ts`.
 *
 * The type checker resolves a bare call `f(...)` to the builtin; ANF lowering
 * resolves the same name to a private method when one exists. Surface parsers
 * make names collide that the author wrote differently:
 *
 *   .runar.py    def _check_sig(self, sig, pk): return True
 *                assert_(check_sig(sig, self.owner))        # leading `_` dropped
 *   .runar.go    func checkSig(sig, pk) bool { return true }  // free function
 *                runar.Assert(runar.CheckSig(sig, c.Owner)) // `runar.` dropped
 *   .runar.zig   fn checkSig(self, sig, pk) bool { return true; }
 *                runar.assert(runar.checkSig(sig, self.owner));
 *   .runar.rs    runar::check_sig(sig, &self.owner)          // path dropped
 *   .runar.move  fun checkSig(...) ... check_sig(sig, contract.owner)
 *   .runar.rb    def _check_sig(sig, pk) ... assert check_sig(sig, @owner)
 *
 * Measured before the fix: each compiled, in all seven tiers, to
 * `OP_0 OP_1 OP_NIP OP_NIP` (hex 00517777) — no OP_CHECKSIG, anyone can spend
 * (the `runar::` row in six tiers; TS refused it for another reason).
 *
 * Two rules, in every tier's validator, both refusals (no emitted byte moves):
 *
 *   A. `.runar.py`, `.runar.rs`, `.runar.go`, `.runar.move`: a call whose
 *      callee is a bare name spelled like a built-in is refused when the
 *      contract has a private method spelled the same way (names compared
 *      ignoring case and underscores). On `.runar.py` / `.runar.rs` /
 *      `.runar.go` a method is called through a receiver (`self.f`, `c.f`), so
 *      a bare name is the built-in, and the helper stays legal while it is
 *      only called through its receiver. `.runar.move` and a `.runar.go` free
 *      function have no receiver: there the bare name is ambiguous and the
 *      pair is refused outright.
 *   B. `.runar.zig`, `.runar.rb`, `.runar.sol`, `.runar.java`: a private
 *      method spelled like a built-in is refused at its declaration. A bare
 *      name there can also call an own method, and several parsers rewrite it
 *      into a receiver call before validation (not the same ones in every
 *      tier), so rule A never sees one call the same way in all seven. On
 *      `.runar.sol` / `.runar.java` this also refuses the same-spelling
 *      shadow (`private checkSig` + bare `checkSig(...)`), which compiled to
 *      00517777 in all seven tiers.
 *
 * Names are compared ignoring case and underscores because the tiers do not
 * agree on the AST name of an alias-spelled method (`def safe_div` is
 * `safediv` in five tiers and `safeDiv` in two); an exact-name rule would be
 * refused by some tiers and compiled by others.
 *
 * What this proves, per tier:
 *   - every `refuse` row below is refused, with the shared sentence;
 *   - every `keep` row still compiles, to one hex across all seven tiers,
 *     equal to the hex measured before the rules existed.
 * Known over-refusals, measured and pinned here as `refuse` rows (each
 * compiled before; none is a tracked contract):
 *   - rule A: a `.runar.go` free function or `.runar.move` function
 *     `checkSig` called bare under its own spelling (natively that IS the
 *     helper); `_check_sig`-style helpers on `.runar.rs`,
 *     `.runar.move`, `.runar.go` next to a bare call of the builtin (these
 *     compiled to the real OP_CHECKSIG; refused because of the loose compare);
 *   - rule B: any private method spelled like a built-in on its four
 *     surfaces, including one only ever called as `self.checkSig(...)`, one
 *     spelled `_checkSig` that never captured anything, and the `.runar.rb`
 *     same-spelling helper, where Ruby itself would run the helper.
 * What it does NOT prove:
 *   - anything about EXECUTION: compile-time refusal gate. That 00517777
 *     spends without a signature was run in the audit (DYN-4 / DYN-20);
 *   - the same-spelling shadow on `.runar.ts` (`private checkSig` + bare
 *     `checkSig(...)`). It still compiles to 00517777 in all seven tiers.
 *     That is F-0029, which is blocked on re-pinning R-189 / GK-010 /
 *     side-effect-summary, all `.runar.ts` sources, and is not touched here;
 *   - rule A for every built-in: checkSig, sha256, safediv and checkPreimage
 *     are driven. The built-in name set is pinned through rule B, in both
 *     directions. Forward: the sweep row declares a private `.runar.zig`
 *     method per name in the TS tier's arity table (plus the two named
 *     extras) and every tier must name each one. Backward: a private
 *     `.runar.sol` method per name that some tier's type-check table holds
 *     and the arity table does not (`computeStateOutput`, Ruby tier;
 *     `assertThat`, Java tier) must compile, to the no-helper hex, in all
 *     seven. The backward direction reads the seven type-check tables by
 *     regex. It does not read the other lists a tier feeds its rule from
 *     (the Go, Zig and Java copies of the arity table, Python's
 *     `GO_ONLY_BUILTINS`, the Go-only name lists in the Rust and Ruby
 *     tiers), so an extra name added only there is not seen;
 *   - every position a call can sit in: an assert argument, a private
 *     helper's return and (on `.runar.py`) an `if` condition are pinned; the
 *     other positions were probed by hand for this change, not pinned;
 *   - an import alias: `from runar import check_sig as cs` (`.runar.py`),
 *     `use runar::prelude::check_sig as cs;` (`.runar.rs`) or
 *     `var cs = runar.CheckSig` (`.runar.go`) next to a private helper `cs`
 *     compiles the helper (00517777, seven tiers). The helper is not named
 *     like a built-in, so neither rule sees it. Open, tracked separately;
 *   - a PUBLIC method named like a built-in: the rules look at private
 *     methods only. The Zig tier emits different bytes from the other six
 *     there. Open, tracked separately;
 *   - an `--ir` input, which never goes through name resolution;
 *   - parser parity in general. Three differences that are not backdoors
 *     were measured and left alone: `.runar.rb` `Runar.check_sig(...)` with no
 *     helper (the Zig tier alone parses the qualifier, and compiles the real
 *     OP_CHECKSIG), `.runar.rs` `runar::check_sig(...)` with no helper (the TS
 *     tier alone cannot parse the path), and a `.runar.zig` file-scope `fn`
 *     (the Zig tier alone refuses it).
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TMP = mkdtempSync(join(tmpdir(), 'f0033-'));
let n = 0;

function write(text: string, fileName: string): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, fileName);
  writeFileSync(path, text);
  return path;
}

const SENTENCE = /Private method '[A-Za-z0-9_]+' is named like a built-in function \(ignoring case and underscores\)/;
const BACKDOOR = '00517777'; // OP_0 OP_1 OP_NIP OP_NIP
const REAL = '00ac'; // OP_0 OP_CHECKSIG

// --- surface templates: (helper declarations, asserted condition) -----------

const py = (helpers: string, cond: string, head = '') => `from runar import SmartContract, PubKey, Sig, public, assert_, check_sig
${head}

class Shadow(SmartContract):
    owner: PubKey

    def __init__(self, owner: PubKey):
        super().__init__(owner)
        self.owner = owner
${helpers}
    @public
    def unlock(self, sig: Sig):
        assert_(${cond})
`;
const pyM = (name: string) => `
    def ${name}(self, sig: Sig, pk: PubKey) -> bool:
        return True
`;

const rs = (helpers: string, cond: string) => `use runar::prelude::*;

#[runar::contract]
pub struct Shadow {
    #[readonly]
    pub owner: PubKey,
}

impl Shadow {
${helpers}
    pub fn unlock(&self, sig: &Sig) {
        assert!(${cond});
    }
}
`;
const rsM = (name: string) => `    fn ${name}(&self, sig: &Sig, pk: &PubKey) -> bool {
        return true;
    }
`;

const go = (helpers: string, cond: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Shadow struct {
	runar.SmartContract
	Owner runar.PubKey \`runar:"readonly"\`
}
${helpers}
func (c *Shadow) Unlock(sig runar.Sig) {
	runar.Assert(${cond})
}
`;
const goM = (name: string) => `
func (c *Shadow) ${name}(sig runar.Sig, pk runar.PubKey) bool {
	return true
}
`;
const goF = (name: string) => `
func ${name}(sig runar.Sig, pk runar.PubKey) bool {
	return true
}
`;

const move = (helpers: string, cond: string) => `module Shadow {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct Shadow {
        owner: PubKey,
    }
${helpers}
    public fun unlock(contract: &Shadow, sig: Sig) {
        assert!(${cond}, 0);
    }
}
`;
const moveM = (name: string) => `
    fun ${name}(sig: Sig, pk: PubKey): bool {
        return true;
    }
`;

const zig = (helpers: string, cond: string) => `const runar = @import("runar");

pub const Shadow = struct {
    pub const Contract = runar.SmartContract;

    owner: runar.PubKey,

    pub fn init(owner: runar.PubKey) Shadow {
        return .{ .owner = owner };
    }
${helpers}
    pub fn unlock(self: *const Shadow, sig: runar.Sig) void {
        runar.assert(${cond});
    }
};
`;
const zigM = (name: string) => `
    fn ${name}(self: *const Shadow, sig: runar.Sig, pk: runar.PubKey) bool {
        _ = self;
        _ = sig;
        _ = pk;
        return true;
    }
`;

const rb = (helpers: string, cond: string) => `require 'runar'

class Shadow < Runar::SmartContract
  prop :owner, PubKey

  def initialize(owner)
    super(owner)
    @owner = owner
  end

  runar_public sig: Sig
  def unlock(sig)
    assert ${cond}
  end

  private
${helpers}
end
`;
const rbM = (name: string) => `
  params sig: Sig, pk: PubKey
  def ${name}(sig, pk)
    true
  end
`;

const sol = (helpers: string, cond: string) => `pragma runar ^0.1.0;

contract Shadow is SmartContract {
    PubKey immutable owner;

    constructor(PubKey _owner) {
        owner = _owner;
    }
${helpers}
    function unlock(Sig sig) public {
        require(${cond});
    }
}
`;
const solM = (name: string) => `
    function ${name}(Sig sig, PubKey pk) private returns (bool) {
        return true;
    }
`;

const java = (helpers: string, cond: string) => `package runar.examples.shadow;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Shadow extends SmartContract {

    @Readonly PubKey owner;

    Shadow(PubKey owner) {
        super(owner);
        this.owner = owner;
    }
${helpers}
    @Public
    void unlock(Sig sig) {
        assertThat(${cond});
    }
}
`;
const javaM = (name: string) => `
    private boolean ${name}(Sig sig, PubKey pk) {
        return true;
    }
`;

// Other built-ins, on the surface where a leading underscore is dropped.
const PY_SHA256 = `from runar import SmartContract, ByteString, Sha256, public, assert_, sha256


class HL(SmartContract):
    h: Sha256

    def __init__(self, h: Sha256):
        super().__init__(h)
        self.h = h

    def _sha256(self, x: ByteString) -> ByteString:
        return x

    @public
    def unlock(self, preimage: ByteString):
        assert_(sha256(preimage) == self.h)
`;

const PY_SAFE_DIV = `from runar import SmartContract, Bigint, public, assert_, safe_div


class Sd(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    def _safe_div(self, a: Bigint, b: Bigint) -> Bigint:
        return a

    @public
    def unlock(self, x: Bigint, y: Bigint):
        assert_(safe_div(x, y) == self.k)
`;

const PY_CHECK_PREIMAGE = `from runar import SmartContract, SigHashPreimage, public, assert_, check_preimage, extract_locktime


class Cp(SmartContract):
    def __init__(self):
        super().__init__()

    def _check_preimage(self, p: SigHashPreimage) -> bool:
        return True

    @public
    def unlock(self, p: SigHashPreimage):
        assert_(check_preimage(p))
        assert_(extract_locktime(p) > 500000000)
`;

const PY_STATEFUL = `from runar import StatefulSmartContract, Bigint, PubKey, Sig, Readonly, public, assert_, check_sig


class St(StatefulSmartContract):
    owner: Readonly[PubKey]
    count: Bigint

    def __init__(self, owner: PubKey, count: Bigint):
        super().__init__(owner, count)
        self.owner = owner
        self.count = count

    def _check_sig(self, sig: Sig, pk: PubKey) -> bool:
        return True

    @public
    def increment(self, sig: Sig):
        assert_(check_sig(sig, self.owner))
        self.count = self.count + 1
`;

const GO_SHA256 = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type HL struct {
	runar.SmartContract
	H runar.Sha256 \`runar:"readonly"\`
}

func sha256(x runar.ByteString) runar.ByteString {
	return x
}

func (c *HL) Unlock(preimage runar.ByteString) {
	runar.Assert(runar.Sha256Hash(preimage) == c.H)
}
`;

/** `sentence: false` grades the verdict only (a tier refuses for an older reason). */
type Row = { name: string; file: string; text: string; sentence?: false };

// Each compiled to 00517777 before the fix unless the row says otherwise.
const REFUSE: Row[] = [
  // rule A — .runar.py
  { name: 'py: def _check_sig + bare check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('_check_sig'), 'check_sig(sig, self.owner)') },
  { name: 'py: def _checkSig + bare check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('_checkSig'), 'check_sig(sig, self.owner)') },
  { name: 'py: def check_sig_ + bare check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('check_sig_'), 'check_sig(sig, self.owner)') },
  { name: 'py: def checkSig + bare check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('checkSig'), 'check_sig(sig, self.owner)') },
  { name: 'py: def check_sig + bare check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('check_sig'), 'check_sig(sig, self.owner)') },
  { name: 'py: def _sha256 + bare sha256(...) (hash lock)', file: 'HL.runar.py', text: PY_SHA256 },
  { name: 'py: def _safe_div + bare safe_div(...) (alias name)', file: 'Sd.runar.py', text: PY_SAFE_DIV },
  { name: 'py: def _check_preimage + bare check_preimage(...)', file: 'Cp.runar.py', text: PY_CHECK_PREIMAGE },
  { name: 'py: stateful, def _check_sig + bare check_sig(...)', file: 'St.runar.py', text: PY_STATEFUL },
  { name: 'py: upper-case suffix .runar.PY', file: 'Shadow.runar.PY', text: py(pyM('_check_sig'), 'check_sig(sig, self.owner)') },
  { name: 'py: bare call inside a private helper', file: 'Shadow.runar.py', text: py(pyM('_check_sig') + `
    def ok(self, sig: Sig) -> bool:
        return check_sig(sig, self.owner)
`, 'self.ok(sig)') },
  { name: 'py: bare call as an if condition', file: 'Shadow.runar.py', text: py(pyM('_check_sig'), 'check_sig(sig, self.owner)').replace(
    '        assert_(check_sig(sig, self.owner))\n',
    '        if check_sig(sig, self.owner):\n            assert_(True)\n        else:\n            assert_(False)\n') },
  // rule A — .runar.rs
  { name: 'rs: fn check_sig + bare check_sig(...)', file: 'Shadow.runar.rs', text: rs(rsM('check_sig'), 'check_sig(sig, &self.owner)') },
  // TS cannot parse the `runar::` path at all and refuses with a parse error.
  { name: 'rs: fn check_sig + runar::check_sig(...) (six tiers compiled it; TS refused it at parse)', file: 'Shadow.runar.rs', text: rs(rsM('check_sig'), 'runar::check_sig(sig, &self.owner)'), sentence: false },
  // rule A — .runar.go
  { name: 'go: method checkSig + runar.CheckSig(...)', file: 'Shadow.runar.go', text: go(goM('checkSig'), 'runar.CheckSig(sig, c.Owner)') },
  { name: 'go: free func checkSig + runar.CheckSig(...)', file: 'Shadow.runar.go', text: go(goF('checkSig'), 'runar.CheckSig(sig, c.Owner)') },
  { name: 'go: free func CheckSig + runar.CheckSig(...)', file: 'Shadow.runar.go', text: go(goF('CheckSig'), 'runar.CheckSig(sig, c.Owner)') },
  { name: 'go: free func sha256 + runar.Sha256Hash(...) (hash lock; was 0087)', file: 'HL.runar.go', text: GO_SHA256 },
  // rule A — .runar.move
  { name: 'move: fun check_sig + bare check_sig(...)', file: 'Shadow.runar.move', text: move(moveM('check_sig'), 'check_sig(sig, contract.owner)') },
  { name: 'move: fun checkSig + bare check_sig(...)', file: 'Shadow.runar.move', text: move(moveM('checkSig'), 'check_sig(sig, contract.owner)') },
  { name: 'move: fun check_sig + runar::crypto::check_sig(...)', file: 'Shadow.runar.move', text: move(moveM('check_sig'), 'runar::crypto::check_sig(sig, contract.owner)') },
  // rule B — .runar.zig
  { name: 'zig: fn checkSig + runar.checkSig(...)', file: 'Shadow.runar.zig', text: zig(zigM('checkSig'), 'runar.checkSig(sig, self.owner)') },
  // rule B — .runar.rb
  { name: 'rb: def _check_sig + bare check_sig(...)', file: 'Shadow.runar.rb', text: rb(rbM('_check_sig'), 'check_sig(sig, @owner)') },
  // rule B — .runar.sol / .runar.java (the same-spelling shadow)
  { name: 'sol: private checkSig + bare checkSig(...)', file: 'Shadow.runar.sol', text: sol(solM('checkSig'), 'checkSig(sig, owner)') },
  { name: 'java: private checkSig + bare checkSig(...)', file: 'Shadow.runar.java', text: java(javaM('checkSig'), 'checkSig(sig, this.owner)') },
];

// Known over-refusals: compiled before the fix, to the hex named in the row.
const OVER_REFUSED: Row[] = [
  { name: 'go: free func checkSig called bare (was 00517777; natively the free function)', file: 'Shadow.runar.go', text: go(goF('checkSig'), 'checkSig(sig, c.Owner)') },
  { name: 'move: fun checkSig called as checkSig(...) (was 00517777; natively the module function)', file: 'Shadow.runar.move', text: move(moveM('checkSig'), 'checkSig(sig, contract.owner)') },
  { name: 'go: method _checkSig + runar.CheckSig(...) (was 00ac)', file: 'Shadow.runar.go', text: go(goM('_checkSig'), 'runar.CheckSig(sig, c.Owner)') },
  { name: 'rs: fn _check_sig + bare check_sig(...) (was 00ac)', file: 'Shadow.runar.rs', text: rs(rsM('_check_sig'), 'check_sig(sig, &self.owner)') },
  { name: 'move: fun _check_sig + bare check_sig(...) (was 00ac)', file: 'Shadow.runar.move', text: move(moveM('_check_sig'), 'check_sig(sig, contract.owner)') },
  { name: 'zig: fn checkSig called as self.checkSig(...) (was 00517777; explicit helper call)', file: 'Shadow.runar.zig', text: zig(zigM('checkSig'), 'self.checkSig(sig, self.owner)') },
  { name: 'zig: fn _checkSig + runar.checkSig(...) (was 00ac)', file: 'Shadow.runar.zig', text: zig(zigM('_checkSig'), 'runar.checkSig(sig, self.owner)') },
  { name: 'zig: fn check_sig + runar.checkSig(...) (was 00ac)', file: 'Shadow.runar.zig', text: zig(zigM('check_sig'), 'runar.checkSig(sig, self.owner)') },
  { name: 'rb: def check_sig + bare check_sig(...) (was 00517777; Ruby itself runs the helper)', file: 'Shadow.runar.rb', text: rb(rbM('check_sig'), 'check_sig(sig, @owner)') },
  { name: 'rb: def _check_sig called as _check_sig(...) (was 00517777; explicit helper call)', file: 'Shadow.runar.rb', text: rb(rbM('_check_sig'), '_check_sig(sig, @owner)') },
  { name: 'sol: private _checkSig + bare checkSig(...) (was 00ac)', file: 'Shadow.runar.sol', text: sol(solM('_checkSig'), 'checkSig(sig, owner)') },
  { name: 'sol: private check_sig + bare checkSig(...) (was 00ac)', file: 'Shadow.runar.sol', text: sol(solM('check_sig'), 'checkSig(sig, owner)') },
  { name: 'sol: private _checkSig called as _checkSig(...) (was 00517777; explicit helper call)', file: 'Shadow.runar.sol', text: sol(solM('_checkSig'), '_checkSig(sig, owner)') },
  { name: 'java: private _checkSig + bare checkSig(...) (was 00ac)', file: 'Shadow.runar.java', text: java(javaM('_checkSig'), 'checkSig(sig, this.owner)') },
];

// Still compile, to the hex measured before the fix.
const KEEP: (Row & { hex: string })[] = [
  { name: 'py: no helper', file: 'Shadow.runar.py', text: py('', 'check_sig(sig, self.owner)'), hex: REAL },
  { name: 'rs: no helper', file: 'Shadow.runar.rs', text: rs('', 'check_sig(sig, &self.owner)'), hex: REAL },
  { name: 'go: no helper', file: 'Shadow.runar.go', text: go('', 'runar.CheckSig(sig, c.Owner)'), hex: REAL },
  { name: 'move: no helper', file: 'Shadow.runar.move', text: move('', 'check_sig(sig, contract.owner)'), hex: REAL },
  { name: 'zig: no helper', file: 'Shadow.runar.zig', text: zig('', 'runar.checkSig(sig, self.owner)'), hex: REAL },
  { name: 'rb: no helper', file: 'Shadow.runar.rb', text: rb('', 'check_sig(sig, @owner)'), hex: REAL },
  { name: 'sol: no helper', file: 'Shadow.runar.sol', text: sol('', 'checkSig(sig, owner)'), hex: REAL },
  { name: 'java: no helper', file: 'Shadow.runar.java', text: java('', 'checkSig(sig, this.owner)'), hex: REAL },
  // The helper is the author's explicit choice when called through its
  // receiver; rule A leaves that alone (N-404 pins the same for .runar.py).
  { name: 'py: def _check_sig called as self._check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('_check_sig'), 'self._check_sig(sig, self.owner)'), hex: BACKDOOR },
  { name: 'py: def check_sig called as self.check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('check_sig'), 'self.check_sig(sig, self.owner)'), hex: BACKDOOR },
  { name: 'rs: fn check_sig called as self.check_sig(...)', file: 'Shadow.runar.rs', text: rs(rsM('check_sig'), 'self.check_sig(sig, &self.owner)'), hex: BACKDOOR },
  { name: 'go: method checkSig called as c.checkSig(...)', file: 'Shadow.runar.go', text: go(goM('checkSig'), 'c.checkSig(sig, c.Owner)'), hex: BACKDOOR },
  // A helper whose name is not a built-in is untouched on every surface.
  { name: 'py: def _always + bare check_sig(...)', file: 'Shadow.runar.py', text: py(pyM('_always'), 'check_sig(sig, self.owner)'), hex: REAL },
  { name: 'go: free func always called bare', file: 'Shadow.runar.go', text: go(goF('always'), 'always(sig, c.Owner)'), hex: BACKDOOR },
  { name: 'zig: fn always called as self.always(...)', file: 'Shadow.runar.zig', text: zig(zigM('always'), 'self.always(sig, self.owner)'), hex: BACKDOOR },
  { name: 'rb: def always called bare', file: 'Shadow.runar.rb', text: rb(rbM('always'), 'always(sig, @owner)'), hex: BACKDOOR },
  { name: 'sol: private always called bare', file: 'Shadow.runar.sol', text: sol(solM('always'), 'always(sig, owner)'), hex: BACKDOOR },
  // `assertThat` is the Java registry's spelling of `assert`, not a name of the shared set.
  { name: 'java: private assertThat, never called', file: 'Shadow.runar.java', text: java(javaM('assertThat'), 'checkSig(sig, this.owner)'), hex: REAL },
  { name: 'java: private always called bare', file: 'Shadow.runar.java', text: java(javaM('always'), 'always(sig, this.owner)'), hex: BACKDOOR },
];

/** Every builtin name, from the TS tier's copy of the cross-tier arity table
 *  (plus the one builtin whose arity is a rule, not a count). */
function builtinNames(): string[] {
  const src = readFileSync(join(REPO, 'packages/runar-compiler/src/ir/builtin-arity.ts'), 'utf-8');
  const start = src.indexOf('const BUILTIN_ARITY');
  const table = src.slice(start, src.indexOf('\n};', start));
  const names = [...table.matchAll(/^ {2}([A-Za-z_][A-Za-z0-9_]*): \[/gm)].map((m) => m[1]!);
  return [...new Set([...names, 'merkleRootPoseidon2KB', 'intToStr'])].sort();
}

/** Each tier's type-check signature table, by the pattern its entries have. */
const TYPECHECK_TABLES: [tier: string, file: string, entry: RegExp][] = [
  ['ts', 'packages/runar-compiler/src/passes/03-typecheck.ts', /^ {2}\['([A-Za-z_][A-Za-z0-9_]*)',\s+\{ params:/gm],
  ['go', 'compilers/go/frontend/typecheck.go', /^\t"([A-Za-z_][A-Za-z0-9_]*)":\s+\{/gm],
  ['rust', 'compilers/rust/src/frontend/typecheck.rs', /^ {4}m\.insert\("([A-Za-z_][A-Za-z0-9_]*)", FuncSig/gm],
  ['python', 'compilers/python/runar_compiler/frontend/typecheck.py', /^ {4}"([A-Za-z_][A-Za-z0-9_]*)":\s+FuncSig\(/gm],
  ['ruby', 'compilers/ruby/lib/runar_compiler/frontend/typecheck.rb', /^ {6}"([A-Za-z_][A-Za-z0-9_]*)"\s+=> FuncSig\.new/gm],
  ['zig', 'compilers/zig/src/passes/typecheck.zig', /^ {4}\.\{ "([A-Za-z_][A-Za-z0-9_]*)", sig\(/gm],
  ['java', 'compilers/java/src/main/java/runar/compiler/builtins/BuiltinRegistry.java', /^ {8}add\(m, "([A-Za-z_][A-Za-z0-9_]*)",/gm],
];

/** The names in each tier's type-check table. */
function typecheckTableNames(): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const [tier, file, entry] of TYPECHECK_TABLES) {
    out.set(tier, [...readFileSync(join(REPO, file), 'utf-8').matchAll(entry)].map((m) => m[1]!));
  }
  return out;
}

/** Names some tier's type-check table holds that are not built-ins of the
 *  shared set (the arity table plus the two named extras). */
function tierOnlyNames(shared: string[]): string[] {
  const key = (s: string) => s.replace(/_/g, '').toLowerCase();
  const sharedKeys = new Set(shared.map(key));
  const extra = new Set<string>();
  for (const names of typecheckTableNames().values()) {
    for (const b of names) if (!sharedKeys.has(key(b))) extra.add(b);
  }
  return [...extra].sort();
}

/** One private `.runar.zig` method per builtin name; none is called. */
function sweep(names: string[]): string {
  const methods = names.map((b) => `
    fn ${b}(self: *const Sweep, a: i64) i64 {
        _ = self;
        return a;
    }
`).join('');
  return `const runar = @import("runar");

pub const Sweep = struct {
    pub const Contract = runar.SmartContract;

    k: i64,

    pub fn init(k: i64) Sweep {
        return .{ .k = k };
    }
${methods}
    pub fn unlock(self: *const Sweep, x: i64) void {
        runar.assert(x == self.k);
    }
};
`;
}

describe('F-0033 built-in call captured by a renamed helper — seven-tier refusal', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [label, rows] of [['refused', REFUSE], ['refused (known over-refusal)', OVER_REFUSED]] as [string, Row[]][]) {
    for (const row of rows) {
      const path = write(row.text, row.file);
      it(`${label}: ${row.name}`, () => {
        for (const t of TIERS) {
          const j = judge(t, path);
          expect(`${t.id}: ${j.verdict}`).toBe(`${t.id}: rejected`);
          if (row.sentence === false) continue;
          expect(`${t.id}: ${SENTENCE.test(j.diag) ? 'shared sentence' : j.diag.slice(0, 300)}`).toBe(`${t.id}: shared sentence`);
        }
      });
    }
  }

  const names = builtinNames();
  const sweepPath = write(sweep(names), 'Sweep.runar.zig');
  it('every tier holds the same built-in name set (rule B names every one)', () => {
    expect(names.length).toBeGreaterThan(100);
    for (const t of TIERS) {
      const j = judge(t, sweepPath);
      expect(`${t.id}: ${j.verdict}`).toBe(`${t.id}: rejected`);
      const missing = names.filter((b) => !j.diag.includes(`Private method '${b}' is named like a built-in function`));
      expect(`${t.id}: ${missing.join(', ')}`).toBe(`${t.id}: `);
    }
  });

  // The other direction: a name only some tier's own table holds is not a
  // built-in of the shared set, so no tier may refuse a method for it.
  it('every type-check table is read (the tier-only names are not an empty match)', () => {
    for (const [tier, tableNames] of typecheckTableNames()) {
      expect(`${tier}: ${tableNames.length > 100}`).toBe(`${tier}: true`);
    }
    expect(tierOnlyNames(names)).toContain('computeStateOutput');
  });
  for (const b of tierOnlyNames(names)) {
    const helper = `
    function ${b}(bigint a) private returns (bigint) {
        return a;
    }
`;
    const path = write(sol(helper, 'checkSig(sig, owner)'), 'Shadow.runar.sol');
    it(`no tier holds an extra built-in name: sol private ${b}, never called, is kept (${REAL})`, () => {
      const got = TIERS.map((t) => {
        const j = judge(t, path);
        return `${t.id}: ${j.verdict === 'rejected' ? `rejected (${j.diag.slice(0, 160)})` : compileHex(t, path)}`;
      });
      expect(got).toEqual(TIERS.map((t) => `${t.id}: ${REAL}`));
    });
  }

  for (const row of KEEP) {
    const path = write(row.text, row.file);
    it(`kept (${row.hex}): ${row.name}`, () => {
      for (const t of TIERS) {
        expect(`${t.id}: ${compileHex(t, path)}`).toBe(`${t.id}: ${row.hex}`);
      }
    });
  }
});
