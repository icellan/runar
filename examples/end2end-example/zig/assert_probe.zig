// Out-of-process probe for the assertion-failure cases of price_bet_test.zig.
//
// `runar.assert` is `@panic` (assertion failure IS script-failure semantics), so
// a rejection cannot be caught in-process. The test (price_bet_test.zig) runs
// this binary once per case and checks how it died. Mirrors the harness of
// examples/zig/assert_probe.zig, reduced to the PriceBet cases.
const std = @import("std");
const runar = @import("runar");
const PriceBet = @import("PriceBet.runar.zig").PriceBet;

pub const assert_panic_tag = "RUNAR_ASSERT_PANIC";

pub fn panic(msg: []const u8, st: ?*std.builtin.StackTrace, addr: ?usize) noreturn {
    _ = st;
    if (std.mem.eql(u8, msg, runar.assertFailureMessage)) {
        std.debug.print("{s}:{s}\n", .{ assert_panic_tag, msg });
    }
    std.debug.defaultPanic(msg, addr);
}

pub fn main(init: std.process.Init) !void {
    var args_iter = std.process.Args.Iterator.init(init.minimal.args);
    _ = args_iter.next();
    const probe_case = args_iter.next() orelse return error.MissingProbeCase;
    try runCase(probe_case);
}

fn runCase(probe_case: []const u8) !void {
    if (std.mem.eql(u8, probe_case, "price-bet-settle-control")) return probeSettle(60_000, 60_000);
    if (std.mem.eql(u8, probe_case, "price-bet-settle-proof-for-other-price")) return probeSettle(60_000, 30_000);
    return error.UnknownProbeCase;
}

const strike: i64 = 50_000;

/// settle(price) with a Rabin proof the oracle issued for `proof_price`, the
/// winning party's (alice's, since price > strike) signature VALID, and the
/// price positive. With proof_price == price it is the accepted control; with
/// a different proof_price the oracle assertion is the only thing wrong.
fn probeSettle(price: i64, proof_price: i64) !void {
    const bet = PriceBet.init(
        runar.ALICE.pubKey,
        runar.BOB.pubKey,
        &runar.testing.rabin_test_key_n,
        strike,
    );
    const proof = runar.testing.oraclePriceProof(proof_price).?;
    bet.settle(
        price,
        proof.sig,
        proof.padding,
        runar.signTestMessage(runar.ALICE),
        runar.signTestMessage(runar.ALICE),
    );
}
