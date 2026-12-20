// F-1165: the oracle-proof rejection of examples/end2end-example/zig/PriceBet.runar.zig.
//
// That contract's own standalone project has no probe harness and no CI job, so the
// case runs here, against the same source (wired in build.zig as the
// `price_bet_example` module). `runar.assert` is `@panic`, so the rejection is an
// out-of-process probe. The control and the rejection are the same call except for
// the Rabin proof: price 60_000 (positive, above the strike, alice's branch), alice's
// signature valid, proof issued for 60_000 versus proof issued for 30_000.
const root = @import("../examples_test.zig");

test "end2end PriceBet.settle with the proof for the supplied price runs to completion" {
    try root.expectProbeSucceeds("price-bet-end2end-settle-control");
}

test "end2end PriceBet.settle rejects an oracle proof issued for a different price" {
    try root.expectAssertFailure("price-bet-end2end-settle-proof-for-other-price");
}
