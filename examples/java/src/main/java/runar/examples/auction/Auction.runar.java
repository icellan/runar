package runar.examples.auction;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.continuationAmount;
import static runar.lang.Builtins.extractAmount;
import static runar.lang.Builtins.extractLocktime;
import static runar.lang.Builtins.extractSequence;

/**
 * Auction -- on-chain English auction.
 *
 * <p>Ports {@code examples/go/auction/Auction.runar.go} to Java.
 * Bidders compete by submitting progressively higher bids until the
 * auctioneer closes the auction, which is possible from block height
 * {@code deadline} on.
 *
 * <p><b>Time enforcement — read this before copying the pattern.</b>
 * {@code nLockTime} is chosen by the <i>spender</i> and enforced by
 * consensus as a NOT-BEFORE: the transaction becomes mineable once the
 * chain has reached it. Nothing about it bounds the chain from above. A
 * script can therefore assert "not before T" and can NEVER assert
 * "before T" — a bidder at height T+1 simply stamps a stale
 * {@code nLockTime} of T-1 and the node mines it.
 *
 * <p>So {@link #bid} carries no deadline check at all: bidding is open
 * until the auctioneer closes. {@link #close} uses the direction that
 * does work, {@code nLockTime >= deadline}, paired with
 * {@code extractSequence != 0xffffffff}. That second assert is
 * load-bearing, not decoration: consensus ignores {@code nLockTime}
 * entirely when every input is final, so without it the auctioneer could
 * stamp {@code nLockTime = deadline} on an all-final transaction and
 * close at any height, before anyone had a chance to bid.
 *
 * <p>A trustless "bids only before T" window needs a time source the
 * contract can read as state — an oracle or a tick — not the spending
 * transaction's own locktime. v1 does not ship one.
 *
 * <p>Inside the simulator, {@link runar.lang.Builtins#extractLocktime}
 * returns {@code 0}, so tests that exercise the deadline path must
 * construct a {@link runar.lang.runtime.Preimage} with an explicit
 * {@code locktime(...)} and call via
 * {@link runar.lang.runtime.ContractSimulator#callStateful}.
 */
class Auction extends StatefulSmartContract {

    @Readonly PubKey auctioneer;
    PubKey highestBidder;
    Bigint highestBid;
    @Readonly Bigint deadline;

    Auction(PubKey auctioneer, PubKey highestBidder, Bigint highestBid, Bigint deadline) {
        super(auctioneer, highestBidder, highestBid, deadline);
        this.auctioneer = auctioneer;
        this.highestBidder = highestBidder;
        this.highestBid = highestBid;
        this.deadline = deadline;
    }

    /**
     * Submit a new bid that outbids the current highest.
     *
     * <p>There is deliberately no deadline check here — see the class-level
     * Time enforcement note. A bid lands whenever the contract's UTXO is
     * still unspent.
     */
    @Public
    void bid(Sig sig, PubKey bidder, Bigint bidAmount) {
        assertThat(checkSig(sig, bidder));
        assertThat(bidAmount.gt(this.highestBid));
        // The bid must be paid into the pot (N-027): the continuation carries at least the
        // prior pot plus the new bid. `>=` lets a bidder add more, so the pot is at least the
        // deposit plus every bid, not exactly that; no outbid bidder is refunded. close() only
        // authorizes the terminal spend (auctioneer sig + locktime) and commits no payout output:
        // the signed spend picks the outputs. The compiler's own `>= input` floor alone would let a bid pay nothing.
        assertThat(Bigint.of(continuationAmount()).ge(Bigint.of(extractAmount(this.txPreimage)).plus(bidAmount)));
        this.highestBidder = bidder;
        this.highestBid = bidAmount;
    }

    /** Finalise the auction, from block height {@code deadline} on. */
    @Public
    void close(Sig sig) {
        assertThat(checkSig(sig, this.auctioneer));
        assertThat(Bigint.of(extractLocktime(this.txPreimage)).ge(this.deadline));
        // ...and that the locktime is a block height: consensus reads an nLockTime of
        // 500000000 or more as a Unix timestamp, which passes the height gate above at once.
        assertThat(Bigint.of(extractLocktime(this.txPreimage)).lt(Bigint.of(500000000L)));
        // ...and that consensus actually enforces that nLockTime. A transaction
        // whose inputs are all final (nSequence 0xffffffff) is mineable at any
        // height with nLockTime ignored, so without this the assert above is
        // script-only theatre and the auctioneer can close immediately.
        assertThat(Bigint.of(extractSequence(this.txPreimage)).neq(Bigint.of(4294967295L)));
    }
}
