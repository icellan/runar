//! F-0252 (CL-BUG-098): a member read on any value other than the contract
//! (`p.pk` for a parameter `p`) is refused by the type checker instead of
//! being lowered as the contract property of the same name.
//!
//! The defect: every Zig surface parser builds `p.pk` as
//! `property_access{ object = "p", property = "pk" }`. The type checker
//! typed any object other than the receiver as unknown and let it pass, and
//! ANF lowering keeps only the member name, so the read became `this.pk`. The
//! audit probe NonThis, `assert(hash160(p.pk) == this.pkh)` with a spender
//! parameter `p`, compiled in Zig to `00a9008777`, hash160(<pk slot>) ==
//! <pkh slot>: two deploy-time constants, the spender's key ignored, so the
//! output is spendable by anyone when the deployer set pkh = hash160(pk). The
//! other six tiers refuse it on every surface.
//!
//! What this proves: the probe is refused with this tier's sentence on all
//! nine surfaces, and the control (the same check on the parameter itself)
//! type-checks with no error.
//! What it does NOT prove: anything past the type checker (see
//! conformance/negatives/f0252-non-receiver-member-read-parity.test.ts).
//! Writes through a foreign object (`p.count = v`) were already refused by
//! the parsers (F-0034) and are not re-pinned here.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const typecheck = @import("../passes/typecheck.zig");

const MSG = "member access '.pk' on a value other than the contract is not supported";

const Case = struct { file: []const u8, src: []const u8 };

const CASES = [_]Case{
    .{ .file = "NonThis.runar.ts", .src =
    \\import { SmartContract, assert, hash160 } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class NonThis extends SmartContract {
    \\  readonly pk: PubKey;
    \\  readonly pkh: Ripemd160;
    \\  constructor(pk: PubKey, pkh: Ripemd160) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }
    \\
    \\  public unlock(p: PubKey) {
    \\    assert(hash160(p.pk) == this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "NonThis.runar.sol", .src =
    \\pragma runar ^0.1.0;
    \\contract NonThis is SmartContract {
    \\    PubKey immutable pk;
    \\    Ripemd160 immutable pkh;
    \\    constructor(PubKey _pk, Ripemd160 _pkh) { pk = _pk; pkh = _pkh; }
    \\    function unlock(PubKey p) public {
    \\        require(hash160(p.pk) == pkh);
    \\    }
    \\}
    \\
    },
    .{ .file = "NonThis.runar.move", .src =
    \\module NonThis {
    \\    use runar::types::{PubKey, Ripemd160};
    \\    use runar::crypto::{hash160};
    \\
    \\    struct NonThis {
    \\        pk: PubKey,
    \\        pkh: Ripemd160,
    \\    }
    \\
    \\    public fun unlock(contract: &NonThis, p: PubKey) {
    \\        assert!(hash160(p.pk) == contract.pkh, 0);
    \\    }
    \\}
    \\
    },
    .{ .file = "NonThis.runar.go", .src =
    \\package contracts
    \\
    \\import runar "github.com/icellan/runar/packages/runar-go"
    \\
    \\type NonThis struct {
    \\    runar.SmartContract
    \\    Pk  runar.PubKey    `runar:"readonly"`
    \\    Pkh runar.Ripemd160 `runar:"readonly"`
    \\}
    \\
    \\func (c *NonThis) Unlock(p runar.PubKey) {
    \\    runar.Assert(runar.Hash160(p.Pk) == c.Pkh)
    \\}
    \\
    },
    .{ .file = "NonThis.runar.rs", .src =
    \\use runar::prelude::*;
    \\
    \\#[runar::contract]
    \\pub struct NonThis {
    \\    #[readonly]
    \\    pub pk: PubKey,
    \\    #[readonly]
    \\    pub pkh: Ripemd160,
    \\}
    \\
    \\impl NonThis {
    \\    pub fn unlock(&self, p: PubKey) {
    \\        assert!(hash160(p.pk) == self.pkh);
    \\    }
    \\}
    \\
    },
    .{ .file = "NonThis.runar.py", .src =
    \\from runar import SmartContract, PubKey, Ripemd160, public, assert_, hash160
    \\
    \\
    \\class NonThis(SmartContract):
    \\    pk: PubKey
    \\    pkh: Ripemd160
    \\
    \\    def __init__(self, pk: PubKey, pkh: Ripemd160):
    \\        super().__init__(pk, pkh)
    \\        self.pk = pk
    \\        self.pkh = pkh
    \\
    \\    @public
    \\    def unlock(self, p: PubKey):
    \\        assert_(hash160(p.pk) == self.pkh)
    \\
    },
    .{ .file = "NonThis.runar.zig", .src =
    \\const runar = @import("runar");
    \\
    \\pub const NonThis = struct {
    \\    pub const Contract = runar.SmartContract;
    \\
    \\    pk: runar.PubKey,
    \\    pkh: runar.Ripemd160,
    \\
    \\    pub fn init(pk: runar.PubKey, pkh: runar.Ripemd160) NonThis {
    \\        return .{ .pk = pk, .pkh = pkh };
    \\    }
    \\
    \\    pub fn unlock(self: *const NonThis, p: runar.PubKey) void {
    \\        runar.assert(runar.hash160(p.pk) == self.pkh);
    \\    }
    \\};
    \\
    },
    .{ .file = "NonThis.runar.rb", .src =
    \\require 'runar'
    \\
    \\class NonThis < Runar::SmartContract
    \\  prop :pk, PubKey
    \\  prop :pkh, Ripemd160
    \\
    \\  def initialize(pk, pkh)
    \\    super(pk, pkh)
    \\    @pk = pk
    \\    @pkh = pkh
    \\  end
    \\
    \\  runar_public p: PubKey
    \\  def unlock(p)
    \\    assert hash160(p.pk) == @pkh
    \\  end
    \\end
    \\
    },
    .{ .file = "NonThis.runar.java", .src =
    \\import runar.lang.SmartContract;
    \\import runar.lang.annotations.Public;
    \\import runar.lang.annotations.Readonly;
    \\import runar.lang.types.PubKey;
    \\import runar.lang.types.Ripemd160;
    \\import static runar.lang.Builtins.assertThat;
    \\import static runar.lang.Builtins.hash160;
    \\
    \\class NonThis extends SmartContract {
    \\    @Readonly PubKey pk;
    \\    @Readonly Ripemd160 pkh;
    \\    NonThis(PubKey pk, Ripemd160 pkh) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }
    \\    @Public
    \\    void unlock(PubKey p) {
    \\        assertThat(hash160(p.pk).equals(this.pkh));
    \\    }
    \\}
    \\
    },
};

fn typeErrors(work: std.mem.Allocator, file: []const u8, src: []const u8) ![]const []const u8 {
    const p = compiler_api.parseSource(work, src, file);
    if (p.errors.len != 0 or p.contract == null) {
        std.debug.print("F-0252: {s} did not parse\n", .{file});
        for (p.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const r = try typecheck.typeCheck(work, p.contract.?);
    return r.errors;
}

test "F-0252: p.pk on a spender parameter is refused on all nine surfaces" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for (CASES) |c| {
        const errs = try typeErrors(work, c.file, c.src);
        for (errs) |e| {
            if (std.mem.indexOf(u8, e, MSG) != null) break;
        } else {
            std.debug.print("F-0252: {s} not refused with `{s}`; {d} errors\n", .{ c.file, MSG, errs.len });
            for (errs) |e| std.debug.print("  {s}\n", .{e});
            return error.TestUnexpectedResult;
        }
    }
}

test "F-0252 control: the same check on the parameter itself type-checks" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const ctl =
        \\import { SmartContract, assert, hash160 } from 'runar-lang';
        \\import type { PubKey, Ripemd160 } from 'runar-lang';
        \\
        \\class NonThisCtl extends SmartContract {
        \\  readonly pk: PubKey;
        \\  readonly pkh: Ripemd160;
        \\  constructor(pk: PubKey, pkh: Ripemd160) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }
        \\
        \\  public unlock(p: PubKey) {
        \\    assert(hash160(p) === this.pkh);
        \\  }
        \\}
        \\
    ;
    const errs = try typeErrors(work, "NonThisCtl.runar.ts", ctl);
    for (errs) |e| std.debug.print("F-0252 control: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), errs.len);
}

// Round 2 (review): three ways past the round-1 rule, each lowering a
// non-receiver member read as the contract property (stale Zig `00a9008777`
// for the `pk` probes, `76009d009f` for `SigHash.limit`); the six other tiers
// refuse every one.
//   - a parameter named `self` on a surface whose receiver is `this`
//     (.ts/.sol/.go/.java; and `self.pk` on .rb): the type checker treated an
//     object named "self" as the receiver, though every parser already spells
//     the real receiver `this`;
//   - `SigHash.<any name>` typed as bigint: only the five flags are members
//     now, refused otherwise with the Rust tier's sentence;
//   - `p.this.pk` on .zig: parse_zig named a chained read's object after the
//     previous member, "this"; it is "unknown" now, as in the other parsers.
const Case2 = struct { file: []const u8, msg: []const u8, src: []const u8 };

const CASES2 = [_]Case2{
    .{ .file = "SelfParam.runar.ts", .msg = "member access '.pk' on a value other than the contract is not supported", .src =
    \\import { SmartContract, assert, hash160 } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SelfParam extends SmartContract {
    \\  readonly pk: PubKey;
    \\  readonly pkh: Ripemd160;
    \\  constructor(pk: PubKey, pkh: Ripemd160) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }
    \\
    \\  public unlock(self: PubKey) {
    \\    assert(hash160(self.pk) === this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "SelfParam.runar.sol", .msg = "member access '.pk' on a value other than the contract is not supported", .src =
    \\pragma runar ^0.1.0;
    \\contract SelfParam is SmartContract {
    \\    PubKey immutable pk;
    \\    Ripemd160 immutable pkh;
    \\    constructor(PubKey _pk, Ripemd160 _pkh) { pk = _pk; pkh = _pkh; }
    \\    function unlock(PubKey self) public {
    \\        require(hash160(self.pk) == pkh);
    \\    }
    \\}
    \\
    },
    .{ .file = "SelfParam.runar.go", .msg = "member access '.pk' on a value other than the contract is not supported", .src =
    \\package contracts
    \\
    \\import runar "github.com/icellan/runar/packages/runar-go"
    \\
    \\type SelfParam struct {
    \\    runar.SmartContract
    \\    Pk  runar.PubKey    `runar:"readonly"`
    \\    Pkh runar.Ripemd160 `runar:"readonly"`
    \\}
    \\
    \\func (c *SelfParam) Unlock(self runar.PubKey) {
    \\    runar.Assert(runar.Hash160(self.Pk) == c.Pkh)
    \\}
    \\
    },
    .{ .file = "SelfParam.runar.java", .msg = "member access '.pk' on a value other than the contract is not supported", .src =
    \\import runar.lang.SmartContract;
    \\import runar.lang.annotations.Public;
    \\import runar.lang.annotations.Readonly;
    \\import runar.lang.types.PubKey;
    \\import runar.lang.types.Ripemd160;
    \\import static runar.lang.Builtins.assertThat;
    \\import static runar.lang.Builtins.hash160;
    \\
    \\class SelfParam extends SmartContract {
    \\    @Readonly PubKey pk;
    \\    @Readonly Ripemd160 pkh;
    \\    SelfParam(PubKey pk, Ripemd160 pkh) { super(pk, pkh); this.pk = pk; this.pkh = pkh; }
    \\    @Public
    \\    void unlock(PubKey self) {
    \\        assertThat(hash160(self.pk).equals(this.pkh));
    \\    }
    \\}
    \\
    },
    .{ .file = "ThisChain.runar.zig", .msg = "member access '.pk' on a value other than the contract is not supported", .src =
    \\const runar = @import("runar");
    \\
    \\pub const ThisChain = struct {
    \\    pub const Contract = runar.SmartContract;
    \\
    \\    pk: runar.PubKey,
    \\    pkh: runar.Ripemd160,
    \\
    \\    pub fn init(pk: runar.PubKey, pkh: runar.Ripemd160) ThisChain {
    \\        return .{ .pk = pk, .pkh = pkh };
    \\    }
    \\
    \\    pub fn unlock(self: *const ThisChain, p: runar.PubKey) void {
    \\        runar.assert(runar.hash160(p.this.pk) == self.pkh);
    \\    }
    \\};
    \\
    },
    .{ .file = "SigLimit.runar.ts", .msg = "SigHash has no member 'limit'", .src =
    \\import { SmartContract, assert, SigHash } from 'runar-lang';
    \\class SigLimit extends SmartContract {
    \\  readonly limit: bigint;
    \\  constructor(limit: bigint) { super(limit); this.limit = limit; }
    \\  public unlock(a: bigint) { assert(a === SigHash.limit); assert(a < this.limit); }
    \\}
    \\
    },
    .{ .file = "RbSelf.runar.rb", .msg = "member access '.pk' on a value other than the contract is not supported", .src =
    \\require 'runar'
    \\
    \\class RbSelf < Runar::SmartContract
    \\  prop :pk, PubKey
    \\  prop :pkh, Ripemd160
    \\
    \\  def initialize(pk, pkh)
    \\    super(pk, pkh)
    \\    @pk = pk
    \\    @pkh = pkh
    \\  end
    \\
    \\  runar_public p: PubKey
    \\  def unlock(p)
    \\    assert hash160(self.pk) == @pkh
    \\  end
    \\end
    \\
    },
};

test "F-0252 round 2: a self parameter, SigHash.<non-flag> and p.this.pk are refused" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for (CASES2) |c| {
        const errs = try typeErrors(work, c.file, c.src);
        for (errs) |e| {
            if (std.mem.indexOf(u8, e, c.msg) != null) break;
        } else {
            std.debug.print("F-0252 r2: {s} not refused with `{s}`; {d} errors\n", .{ c.file, c.msg, errs.len });
            for (errs) |e| std.debug.print("  {s}\n", .{e});
            return error.TestUnexpectedResult;
        }
    }
}

// Round 3 (review): `SigHash.ALL` is the flag constant. The round-2 rule typed
// `SigHash.<flag>` as bigint, but ANF lowering kept only the member name, so
// with a contract property named `ALL` the read compiled to that property
// (stale Zig `009da90087`; six tiers `519da90087`), with a parameter named
// `ALL` to that spender-chosen parameter, and with neither it was refused in
// stack lowering. A parameter named `SigHash` does not shadow the flags in the
// six tiers either. Each source below must compile to the six tiers' hex,
// folding on and off.
const Case3 = struct { file: []const u8, hex: []const u8, src: []const u8 };

const CASES3 = [_]Case3{
    .{ .file = "SigAllProp.runar.ts", .hex = "519da90087", .src =
    \\import { SmartContract, assert, hash160, SigHash } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SigAllProp extends SmartContract {
    \\  readonly pkh: Ripemd160;
    \\  readonly ALL: bigint;
    \\  constructor(pkh: Ripemd160, ALL: bigint) { super(pkh, ALL); this.pkh = pkh; this.ALL = ALL; }
    \\  public unlock(p: PubKey, a: bigint) {
    \\    assert(a === SigHash.ALL);
    \\    assert(hash160(p) === this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "SigAllParam.runar.ts", .hex = "7c519d7ca9008777", .src =
    \\import { SmartContract, assert, hash160, SigHash } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SigAllParam extends SmartContract {
    \\  readonly pkh: Ripemd160;
    \\  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }
    \\  public unlock(p: PubKey, a: bigint, ALL: bigint) {
    \\    assert(a === SigHash.ALL);
    \\    assert(hash160(p) === this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "SigAllPlain.runar.ts", .hex = "519da90087", .src =
    \\import { SmartContract, assert, hash160, SigHash } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SigAllPlain extends SmartContract {
    \\  readonly pkh: Ripemd160;
    \\  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }
    \\  public unlock(p: PubKey, a: bigint) {
    \\    assert(a === SigHash.ALL);
    \\    assert(hash160(p) === this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "SigParamName.runar.ts", .hex = "7c519d7ca9008777", .src =
    \\import { SmartContract, assert, hash160, SigHash } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SigParamName extends SmartContract {
    \\  readonly pkh: Ripemd160;
    \\  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }
    \\  public unlock(p: PubKey, a: bigint, SigHash: bigint) {
    \\    assert(a === SigHash.ALL);
    \\    assert(hash160(p) === this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "SigCombo.runar.ts", .hex = "510140859da90087", .src =
    \\import { SmartContract, assert, hash160, SigHash } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SigCombo extends SmartContract {
    \\  readonly pkh: Ripemd160;
    \\  constructor(pkh: Ripemd160) { super(pkh); this.pkh = pkh; }
    \\  public unlock(p: PubKey, a: bigint) {
    \\    assert(a === (SigHash.ALL | SigHash.FORKID));
    \\    assert(hash160(p) === this.pkh);
    \\  }
    \\}
    \\
    },
    .{ .file = "SigAllPropBoth.runar.ts", .hex = "76519c63009c916700776869a90087", .src =
    \\import { SmartContract, assert, hash160, SigHash } from 'runar-lang';
    \\import type { PubKey, Ripemd160 } from 'runar-lang';
    \\
    \\class SigAllPropBoth extends SmartContract {
    \\  readonly pkh: Ripemd160;
    \\  readonly ALL: bigint;
    \\  constructor(pkh: Ripemd160, ALL: bigint) { super(pkh, ALL); this.pkh = pkh; this.ALL = ALL; }
    \\  public unlock(p: PubKey, a: bigint) {
    \\    assert(a === SigHash.ALL && a !== this.ALL);
    \\    assert(hash160(p) === this.pkh);
    \\  }
    \\}
    \\
    },
};

test "F-0252 round 3: SigHash.<flag> compiles to the flag constant, not a same-named property or parameter" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    const a = std.testing.allocator;
    for (CASES3) |c| {
        for ([_]bool{ false, true }) |fold_off| {
            const r = compiler_api.compileSourceWithOptions(a, c.src, c.file, fold_off) catch |err| {
                std.debug.print("F-0252 r3: {s} (fold off: {}) did not compile: {s}\n", .{ c.file, fold_off, @errorName(err) });
                return err;
            };
            defer a.free(r.script_hex);
            defer if (r.artifact_json) |j| a.free(j);
            defer {
                for (r.warnings) |line| a.free(line);
                a.free(r.warnings);
            }
            if (!std.mem.eql(u8, r.script_hex, c.hex)) {
                std.debug.print("F-0252 r3: {s} (fold off: {}) is {s}, want {s}\n", .{ c.file, fold_off, r.script_hex, c.hex });
                return error.TestUnexpectedResult;
            }
        }
    }
}
