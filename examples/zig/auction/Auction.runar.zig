const runar = @import("runar");

// On-chain English auction.
//
// Time enforcement — read this before copying the pattern. nLockTime is chosen
// by the SPENDER and enforced by consensus as a NOT-BEFORE: the transaction
// becomes mineable once the chain has reached it. Nothing about it bounds the
// chain from above. A script can therefore assert "not before T" and can NEVER
// assert "before T" — a bidder at height T+1 simply stamps a stale nLockTime of
// T-1 and the node mines it.
//
// So bid carries no deadline check at all: bidding is open until the auctioneer
// closes. close uses the direction that does work, nLockTime >= deadline,
// paired with extractSequence != 0xffffffff. That second assert is
// load-bearing, not decoration: consensus ignores nLockTime entirely when every
// input is final, so without it the auctioneer could stamp
// nLockTime = deadline on an all-final transaction and close at any height,
// before anyone had a chance to bid.
//
// A trustless "bids only before T" window needs a time source the contract can
// read as state — an oracle or a tick — not the spending transaction's own
// locktime. v1 does not ship one.

pub const Auction = struct {
    pub const Contract = runar.StatefulSmartContract;

    auctioneer: runar.PubKey,
    highestBidder: runar.PubKey = runar.hexToBytes("000000000000000000000000000000000000000000000000000000000000000000"),
    highestBid: i64 = 0,
    deadline: i64,

    pub fn init(
        auctioneer: runar.PubKey,
        highestBidder: runar.PubKey,
        highestBid: i64,
        deadline: i64,
    ) Auction {
        return .{
            .auctioneer = auctioneer,
            .highestBidder = highestBidder,
            .highestBid = highestBid,
            .deadline = deadline,
        };
    }

    pub fn bid(self: *Auction, ctx: runar.StatefulContext, sig: runar.Sig, bidder: runar.PubKey, bidAmount: i64) void {
        runar.assert(runar.checkSig(sig, bidder));
        runar.assert(bidAmount > self.highestBid);
        // The bid must be paid into the pot (N-027): the continuation carries at least the
        // prior pot plus the new bid. `>=` lets a bidder add more, so the pot is at least the
        // deposit plus every bid, not exactly that; no outbid bidder is refunded. close() only
        // authorizes the terminal spend (auctioneer sig + locktime) and commits no payout output:
        // the signed spend picks the outputs. The compiler's own `>= input` floor alone would let a bid pay nothing.
        runar.assert(runar.continuationAmount() >= runar.extractAmount(ctx.txPreimage) + bidAmount);
        self.highestBidder = bidder;
        self.highestBid = bidAmount;
    }

    pub fn close(self: *const Auction, ctx: runar.StatefulContext, sig: runar.Sig) void {
        runar.assert(runar.checkSig(sig, self.auctioneer));
        runar.assert(runar.extractLocktime(ctx.txPreimage) >= self.deadline);
        // ...and that the locktime is a block height: consensus reads an nLockTime of
        // 500000000 or more as a Unix timestamp, which passes the height gate above at once.
        runar.assert(runar.extractLocktime(ctx.txPreimage) < 500000000);
        // ...and that consensus actually enforces that nLockTime. A transaction
        // whose inputs are all final (nSequence 0xffffffff) is mineable at any height
        // with nLockTime ignored, so without this the assert above is script-only
        // theatre and the auctioneer can close immediately.
        runar.assert(runar.extractSequence(ctx.txPreimage) != 4294967295);
    }
};
