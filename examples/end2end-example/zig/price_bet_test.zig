const std = @import("std");
const runar = @import("runar");
const PriceBet = @import("PriceBet.runar.zig").PriceBet;
const build_options = @import("build_options");

const contract_source = @embedFile("PriceBet.runar.zig");

test "PriceBet compiles through the Rúnar frontend" {
    const allocator = std.testing.allocator;
    const result = try runar.compileCheckSource(
        allocator,
        contract_source,
        "PriceBet.runar.zig",
    );
    defer result.deinit(allocator);
    if (!result.ok()) {
        for (result.messages) |m| std.debug.print("{s}\n", .{m});
    }
    try std.testing.expect(result.ok());
}

test "PriceBet.init stores all four constructor args" {
    const alice_pk = runar.ALICE.pubKey;
    const bob_pk = runar.BOB.pubKey;
    const oracle_pk: runar.RabinPubKey = &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    const c = PriceBet.init(alice_pk, bob_pk, oracle_pk, 50_000);
    try std.testing.expectEqualSlices(u8, alice_pk, c.alicePubKey);
    try std.testing.expectEqualSlices(u8, bob_pk, c.bobPubKey);
    try std.testing.expectEqualSlices(u8, oracle_pk, c.oraclePubKey);
    try std.testing.expectEqual(@as(i64, 50_000), c.strikePrice);
}

// R-215: the title of this case used to say "check_sig mock always succeeds".
// It does not — `runar.checkSig` parses the DER signature and runs a real
// secp256k1 verification against a fixed test message, so a signature made by
// the wrong key is rejected. That is what lets the settle cases below tell the
// two branches apart.
test "PriceBet.cancel requires a valid signature from each party" {
    const c = PriceBet.init(
        runar.ALICE.pubKey,
        runar.BOB.pubKey,
        &[_]u8{0},
        0,
    );
    c.cancel(runar.signTestMessage(runar.ALICE), runar.signTestMessage(runar.BOB));
}

// ---------------------------------------------------------------------------
// settle() — R-215
// ---------------------------------------------------------------------------
//
// R-215 (CL-GAP-057): this file had ZERO coverage of `settle()`, the contract's
// primary Rabin-oracle-gated method, while the other tiers test it.
//
// The proofs are real Rabin signatures over `num2bin(price, 8)` under
// `runar.testing.rabin_test_key_n`, already shipped by the SDK for exactly this
// purpose — `oraclePriceProof` returns one for 60_000, 50_000 and 30_000 and
// null otherwise, so `.?` is itself an assertion that the price being settled is
// one the oracle actually signed.
//
// EACH CASE PASSES ONLY ITS OWN BRANCH'S SIGNATURE. The other party's slot is
// filled with a signature made by the WRONG key, which `checkSig` rejects — it
// is not a blanket-true mock, it does real secp256k1 verification against a
// fixed test message. So a case passes only if the branch it names is the one
// that ran.
//
// That is load-bearing. The first version of these tests handed BOTH parties a
// valid signature, and flipping the contract's `>` to `>=` still passed all
// three — with both signatures valid, the branch taken is unobservable and the
// tests asserted only "does not panic".
//
// Rejection cases (F-1165) run out of process: see the probe section at the end.

const strike: i64 = 50_000;

fn betAtStrike() PriceBet {
    return PriceBet.init(
        runar.ALICE.pubKey,
        runar.BOB.pubKey,
        &runar.testing.rabin_test_key_n,
        strike,
    );
}

test "PriceBet.settle above the strike takes the alice-wins branch" {
    const price: i64 = 60_000;
    try std.testing.expect(price > strike);
    const proof = runar.testing.oraclePriceProof(price).?;
    betAtStrike().settle(
        price,
        proof.sig,
        proof.padding,
        runar.signTestMessage(runar.ALICE),
        // Bob's slot carries ALICE's signature: valid bytes, wrong key. Only
        // the alice branch can accept this call.
        runar.signTestMessage(runar.ALICE),
    );
}

test "PriceBet.settle below the strike takes the bob-wins branch" {
    const price: i64 = 30_000;
    try std.testing.expect(price < strike);
    const proof = runar.testing.oraclePriceProof(price).?;
    betAtStrike().settle(
        price,
        proof.sig,
        proof.padding,
        // Alice's slot carries BOB's signature: valid bytes, wrong key.
        runar.signTestMessage(runar.BOB),
        runar.signTestMessage(runar.BOB),
    );
}

test "PriceBet.settle exactly at the strike takes the bob-wins branch" {
    // The boundary the contract's `>` decides: equal is NOT above, so this is
    // bob's. With `>=` the alice branch would run and reject the wrong-key
    // signature in alice's slot.
    const price: i64 = strike;
    const proof = runar.testing.oraclePriceProof(price).?;
    betAtStrike().settle(
        price,
        proof.sig,
        proof.padding,
        runar.signTestMessage(runar.BOB),
        runar.signTestMessage(runar.BOB),
    );
}

// ---------------------------------------------------------------------------
// settle() rejection — F-1165
// ---------------------------------------------------------------------------
//
// `runar.assert` is `@panic`, so a rejection cannot be caught in-process. These
// cases spawn the assert probe (assert_probe.zig, built by build.zig and passed
// in as `build_options.assert_probe_path`) and inspect how it ended. The probe
// prints RUNAR_ASSERT_PANIC only when the panic message is the Runar assertion
// message, so a crash for another reason (unknown case, bad proof lookup) does
// not count as a rejection.
//
// The case: price 60_000 (positive, above the strike, so alice's branch), alice's
// signature VALID, and a Rabin proof the oracle issued for 30_000. Nothing but
// the oracle proof's message binding is wrong. The control is the identical
// call with the proof for 60_000, which must run to completion.

const assert_panic_tag = "RUNAR_ASSERT_PANIC";

test "PriceBet.settle with the proof for the supplied price runs to completion (control)" {
    const allocator = std.testing.allocator;
    const result = try std.process.run(allocator, std.testing.io, .{
        .argv = &.{ build_options.assert_probe_path, "price-bet-settle-control" },
        .stdout_limit = .limited(64 * 1024),
        .stderr_limit = .limited(64 * 1024),
    });
    defer {
        allocator.free(result.stdout);
        allocator.free(result.stderr);
    }
    const ok = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!ok) {
        std.debug.print("control probe did not succeed\nstdout:\n{s}\nstderr:\n{s}\n", .{ result.stdout, result.stderr });
    }
    try std.testing.expect(ok);
}

test "PriceBet.settle rejects an oracle proof issued for a different price" {
    const allocator = std.testing.allocator;
    const result = try std.process.run(allocator, std.testing.io, .{
        .argv = &.{ build_options.assert_probe_path, "price-bet-settle-proof-for-other-price" },
        .stdout_limit = .limited(64 * 1024),
        .stderr_limit = .limited(64 * 1024),
    });
    defer {
        allocator.free(result.stdout);
        allocator.free(result.stderr);
    }
    switch (result.term) {
        .exited => |code| try std.testing.expect(code != 0),
        .signal => {},
        else => return error.TestUnexpectedResult,
    }
    const saw_assert_panic =
        std.mem.indexOf(u8, result.stdout, assert_panic_tag) != null or
        std.mem.indexOf(u8, result.stderr, assert_panic_tag) != null or
        std.mem.indexOf(u8, result.stdout, runar.assertFailureMessage) != null or
        std.mem.indexOf(u8, result.stderr, runar.assertFailureMessage) != null;
    if (!saw_assert_panic) {
        std.debug.print("probe exited without the Runar assertion marker\nstdout:\n{s}\nstderr:\n{s}\n", .{ result.stdout, result.stderr });
    }
    try std.testing.expect(saw_assert_panic);
}
