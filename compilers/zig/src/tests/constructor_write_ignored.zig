//! A constructor write that no compiled contract would carry is refused, and so is
//! any statement in a .runar.go / .runar.rs init() other than `property = value`. The
//! constructor body is not compiled into the locking script, so `c: bigint = 0n` with
//! `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
//!
//! What this proves, for this tier: a literal, a conditional write, a parameter write and
//! a write in a called method are each refused once, on their own line; a parameter
//! assigned over an initializer and a write to a shadowing local are accepted.
//! An output intrinsic, an assert or a built-in call reached from the constructor, and a second constructor are refused; a
//! .runar.sol local that hides a property is accepted.
//! What it does not prove: the other tiers, the other surfaces and the compiled bytes
//! (conformance/negatives/constructor-write-ignored-parity.test.ts).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const parse_zig = @import("../passes/parse_zig.zig");
const parse_go = @import("../passes/parse_go.zig");
const parse_rust = @import("../passes/parse_rust.zig");
const parse_python = @import("../passes/parse_python.zig");
const parse_ruby = @import("../passes/parse_ruby.zig");
const parse_move = @import("../passes/parse_move.zig");
const validate = @import("../passes/validate.zig");

const PRE =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\class P extends StatefulSmartContract {
    \\  k: bigint;
    \\  c: bigint = 0n;
    \\  constructor(k: bigint, c: bigint) {
    \\    super(k, c);
    \\    this.k = k;
    \\    this.c = c;
    \\
;
const REFUSED =
    \\    this.c = 5n;
    \\    if (k > 3n) { this.c = c; }
    \\    k++;
    \\    this.reset();
    \\
;
const ACCEPTED =
    \\    if (k > 3n) {
    \\      let c: bigint = 1n;
    \\      c = 2n;
    \\    }
    \\
;
const POST =
    \\  }
    \\  private reset(): void { this.c = 5n; }
    \\  public u(x: bigint) {
    \\    assert(x > 0n);
    \\    this.c = x;
    \\    this.k = x;
    \\  }
    \\}
    \\
;

const GO =
    \\package contract
    \\
    \\import "github.com/icellan/runar/packages/runar-go"
    \\
    \\type P struct {
    \\  runar.StatefulSmartContract
    \\  C runar.Int
    \\  K runar.Int
    \\}
    \\
    \\func (c *P) init() {
    \\  c.C = 0
    \\  if true { c.K = 5 }
    \\  c.Cc = 5
    \\}
    \\
    \\func (c *P) U(x runar.Int) {
    \\  c.C = x
    \\  c.K = x
    \\}
    \\
;

const RS =
    \\use runar::prelude::*;
    \\
    \\#[runar::stateful_contract]
    \\pub struct P {
    \\    pub c: Bigint,
    \\    pub k: Bigint,
    \\}
    \\
    \\impl P {
    \\    fn init(&mut self) {
    \\        self.c = 0;
    \\        if true { self.k = 5; }
    \\        self.cc = 5;
    \\    }
    \\
    \\    pub fn u(&mut self, x: Bigint) {
    \\        self.c = x;
    \\        self.k = x;
    \\    }
    \\}
    \\
;

const INIT = "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored";

fn sentence(comptime name: []const u8) []const u8 {
    return "The constructor's write to '" ++ name ++ "' would be ignored: the constructor body is not compiled into the locking script, and only a top-level assignment of a constructor parameter to a property sets a value. Give the property a literal initializer, or pass the value as a constructor argument.";
}

fn expectValidation(comptime body: []const u8, want: []const struct { u32, []const u8 }) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = parse_ts.parseTs(arena.allocator(), PRE ++ body ++ POST, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try validate.validate(arena.allocator(), parsed.contract.?);
    try std.testing.expectEqual(want.len, result.errors.len);
    for (want) |w| {
        var hits: usize = 0;
        for (result.errors) |e| {
            if (e.location.?.line == w[0] and std.mem.eql(u8, e.message, w[1])) hits += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), hits);
    }
}

test "an ignored constructor write is refused" {
    try expectValidation(REFUSED, &.{
        .{ 9, sentence("c") },
        .{ 10, sentence("c") },
        .{ 11, sentence("k") },
        .{ 12, sentence("c") },
    });
}

test "a parameter over an initializer and a shadowing local are accepted" {
    try expectValidation(ACCEPTED, &.{});
}

fn expectInit(errors: []const []const u8, prefixes: []const []const u8) !void {
    try std.testing.expectEqual(prefixes.len, errors.len);
    for (prefixes, errors) |prefix, e| {
        try std.testing.expect(std.mem.startsWith(u8, e, prefix));
        try std.testing.expect(std.mem.endsWith(u8, e, INIT));
    }
}

test "another statement in init() is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try expectInit(parse_go.parseGo(arena.allocator(), GO, "P.runar.go").errors, &.{ "P.runar.go:13:", "P.runar.go:14:" });
    try expectInit(parse_rust.parseRust(arena.allocator(), RS, "P.runar.rs").errors, &.{ "P.runar.rs:12:", "P.runar.rs:13:" });
}

/// `init` is the constructor with or without `pub`: without it, everything the
/// body assigned used to be dropped.
fn zigInit(comptime kw: []const u8, comptime body: []const u8) []const u8 {
    return "const runar = @import(\"runar\");\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n" ++
        "    c: i64 = 7,\n    k: i64,\n    " ++ kw ++ " init(c: i64, k: i64) P { " ++ body ++ " }\n" ++
        "    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.c + self.k); }\n};\n";
}

fn countSentence(work: std.mem.Allocator, contract: anytype, name_sentence: []const u8) !usize {
    const result = try validate.validateZig(work, contract);
    var hits: usize = 0;
    for (result.errors) |e| {
        if (std.mem.eql(u8, e.message, name_sentence)) hits += 1;
    }
    return hits;
}

test "a non-pub init is the constructor on .runar.zig" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    inline for (.{ "pub fn", "fn" }) |kw| {
        const ok = parse_zig.parseZig(work, zigInit(kw, "return .{ .c = c, .k = k };"), "P.runar.zig");
        try std.testing.expectEqual(@as(usize, 0), ok.errors.len);
        try std.testing.expectEqual(@as(usize, 2), ok.contract.?.constructor.params.len);
        try std.testing.expectEqual(@as(usize, 1), ok.contract.?.methods.len);
        try std.testing.expectEqual(@as(usize, 0), (try validate.validateZig(work, ok.contract.?)).errors.len);

        inline for (.{
            .{ "return .{ .c = 5, .k = k };", "c" },
            .{ "k = 5; return .{ .c = c, .k = k };", "k" },
            .{ "if (k > 5) { k = 5; } return .{ .c = c, .k = k };", "k" },
        }) |case| {
            const bad = parse_zig.parseZig(work, zigInit(kw, case[0]), "P.runar.zig");
            try std.testing.expectEqual(@as(usize, 0), bad.errors.len);
            try std.testing.expectEqual(@as(usize, 1), try countSentence(work, bad.contract.?, sentence(case[1])));
        }
    }
}

test "an underscore parameter write in a .runar.sol constructor is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    inline for (.{ .{ "", 0 }, .{ "_k = 5;", 1 }, .{ "if (_k > 5) { _k = 5; }", 1 } }) |case| {
        const parsed = parse_sol.parseSol(work, "pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n" ++
            "    constructor(int _k) { " ++ case[0] ++ " k = _k; }\n    function m(int x) public { require(x == k); }\n}\n", "P.runar.sol");
        try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
        const result = try validate.validate(work, parsed.contract.?);
        try std.testing.expectEqual(@as(usize, case[1]), result.errors.len);
        if (case[1] == 1) try std.testing.expectEqualStrings(sentence("k"), result.errors[0].message);
    }
}

test "an output intrinsic in a constructor is refused, also in a called method" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const source = try std.mem.replaceOwned(
        u8,
        work,
        PRE ++ "this.addOutput(1000n, k, c);\n    this.reset();" ++ POST,
        "private reset(): void { this.c = 5n; }",
        "private reset(): void { this.addDataOutput(0n, '6a'); }",
    );
    const parsed = parse_ts.parseTs(work, source, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try validate.validate(work, parsed.contract.?);
    try std.testing.expectEqual(@as(usize, 2), result.errors.len);
    try std.testing.expectEqualStrings("The constructor's call to 'addOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method.", result.errors[0].message);
    try std.testing.expectEqual(@as(u32, 9), result.errors[0].location.?.line);
    try std.testing.expectEqualStrings("The constructor's call to 'addDataOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method.", result.errors[1].message);
    try std.testing.expectEqual(@as(u32, 10), result.errors[1].location.?.line);
}

test "an assert in a constructor is refused, also in a called method" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const source = try std.mem.replaceOwned(
        u8,
        work,
        PRE ++ "    assert(k > 0n);\n    this.reset();" ++ POST,
        "this.c = 5n; }",
        "assert(this.c > 0n); }",
    );
    const parsed = parse_ts.parseTs(work, source, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try validate.validate(work, parsed.contract.?);
    try std.testing.expectEqual(@as(usize, 2), result.errors.len);
    for (result.errors, 9..) |e, line| {
        try std.testing.expectEqualStrings("The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it does not check the deployment arguments. Check them before deploying, or assert the condition in a public method.", e.message);
        try std.testing.expectEqual(line, e.location.?.line);
    }
}

test "a built-in call in a constructor is refused, also in a called method" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const source = try std.mem.replaceOwned(u8, work, PRE ++ "safediv(1n, k);\n    this.reset();" ++ POST, "this.c = 5n; }", "safediv(1n, this.c); }");
    const parsed = parse_ts.parseTs(work, source, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try validate.validate(work, parsed.contract.?);
    try std.testing.expectEqual(@as(usize, 2), result.errors.len);
    for (result.errors, 9..) |e, line| {
        try std.testing.expectEqualStrings("The constructor's call to 'safediv' would be ignored: the constructor body is not compiled into the locking script, so the call has no effect. Compute or check the value before deploying, or make the call in a public method.", e.message);
        try std.testing.expectEqual(line, e.location.?.line);
    }
    try expectValidation("    let half = safediv(k, 2n);\n", &.{.{ 9, "The constructor's call to 'safediv' would be ignored: the constructor body is not compiled into the locking script, so the call has no effect. Compute or check the value before deploying, or make the call in a public method." }});
}

test "a second constructor is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    inline for (.{
        .{ parse_sol.parseSol, "pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n    int immutable c = 7;\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    function m(int x) public { require(x == k + c); }\n}\n", "    constructor(int _k) { k = _k; int c = 1; c = 2; }\n", "P.runar.sol" },
        .{ parse_python.parsePython, "from runar import SmartContract, Bigint, public, assert_\n\nclass P(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def m(self, x: Bigint):\n        assert_(x == self.k)\n", "    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n", "P.runar.py" },
        .{ parse_ruby.parseRuby, "require 'runar'\n\nclass P < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public x: Bigint\n  def m(x)\n    assert x == @k\n  end\nend\n", "  def initialize(k)\n    super(k)\n    @k = k\n  end\n", "P.runar.rb" },
        .{ parse_zig.parseZig, "const runar = @import(\"runar\");\n\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: i64,\n\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.k); }\n};\n", "    pub fn init(k: i64) P { return .{ .k = k }; }\n", "P.runar.zig" },
    }) |case| {
        // The .runar.sol source also writes a local that hides a property.
        const once = case[0](work, case[1], case[3]);
        try std.testing.expectEqual(@as(usize, 0), once.errors.len);
        try std.testing.expectEqual(@as(usize, 0), (try validate.validate(work, once.contract.?)).errors.len);
        const source = try std.mem.replaceOwned(u8, work, case[1], case[2], case[2] ++ case[2]);
        const twice = case[0](work, source, case[3]);
        try std.testing.expectEqual(@as(usize, 1), twice.errors.len);
        try std.testing.expect(std.mem.endsWith(u8, twice.errors[0], "duplicate constructor"));
    }
}

test "a constructor loop header that writes is refused" {
    // `ForStmt` keeps its start and bound as integers, so the header is what is named.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    inline for (.{
        .{ "let i = 0n; i < k--; i++", "For loop bound must be a compile-time constant (literal or const variable)" },
        .{ "let i = this.c++; i < 2n; i++", validate.loop_start_diagnostic },
    }) |case| {
        const parsed = parse_ts.parseTs(work, PRE ++ "    for (" ++ case[0] ++ ") { let t = i; }\n" ++ POST, "P.runar.ts");
        try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
        const result = try validate.validate(work, parsed.contract.?);
        try std.testing.expectEqual(@as(usize, 1), result.errors.len);
        try std.testing.expectEqualStrings(case[1], result.errors[0].message);
    }
}

test "init is an ordinary function on .runar.move" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    inline for (.{ .{ "public fun", true }, .{ "fun", false } }) |case| {
        const parsed = parse_move.parseMove(work, "module P {\n    struct P { k: bigint }\n" ++
            "    public fun m(contract: &P, x: bigint) { assert!(x == contract.k, 0); }\n    " ++ case[0] ++
            " init(contract: &P, x: bigint) { assert!(x == 5, 0); }\n}\n", "P.runar.move");
        try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
        try std.testing.expectEqual(@as(usize, 1), parsed.contract.?.constructor.params.len);
        try std.testing.expectEqual(@as(usize, 2), parsed.contract.?.methods.len);
        try std.testing.expectEqualStrings("init", parsed.contract.?.methods[1].name);
        try std.testing.expectEqual(case[1], parsed.contract.?.methods[1].is_public);
    }
}

test "init() sets the property defaults on .runar.go, and an exported Init() is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    inline for (.{ "init", "Init" }) |name| {
        const parsed = parse_go.parseGo(work, "package contract\n\nimport \"github.com/icellan/runar/packages/runar-go\"\n\n" ++
            "type P struct {\n  runar.StatefulSmartContract\n  C runar.Int\n}\n\n" ++
            "func (c *P) " ++ name ++ "() {\n  c.C = 7\n}\n\nfunc (c *P) U(x runar.Int) {\n  c.C = x\n}\n", "P.runar.go");
        if (name[0] == 'I') {
            try std.testing.expectEqual(@as(usize, 1), parsed.errors.len);
            try std.testing.expect(std.mem.indexOf(u8, parsed.errors[0], "exported Init()") != null);
            continue;
        }
        try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
        try std.testing.expectEqual(@as(usize, 1), parsed.contract.?.methods.len);
        try std.testing.expect(parsed.contract.?.properties[0].initializer != null);
    }
}
