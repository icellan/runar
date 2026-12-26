//! A constructor write that no compiled contract would carry is refused, and so is
//! any statement in a .runar.go / .runar.rs init() other than `property = value`. The
//! constructor body is not compiled into the locking script, so `c: bigint = 0n` with
//! `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
//!
//! What this proves, for this tier: a literal, a conditional write, a parameter write and
//! a write in a called method are each refused once, on their own line; a parameter
//! assigned over an initializer and a write to a shadowing local are accepted.
//! What it does not prove: the other tiers, the other surfaces and the compiled bytes
//! (conformance/negatives/constructor-write-ignored-parity.test.ts).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_go = @import("../passes/parse_go.zig");
const parse_rust = @import("../passes/parse_rust.zig");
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
