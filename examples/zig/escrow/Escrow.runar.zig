const runar = @import("runar");

pub const Escrow = struct {
    pub const Contract = runar.SmartContract;

    buyer: runar.PubKey,
    seller: runar.PubKey,
    arbiter: runar.PubKey,

    pub fn init(buyer: runar.PubKey, seller: runar.PubKey, arbiter: runar.PubKey) Escrow {
        return .{
            .buyer = buyer,
            .seller = seller,
            .arbiter = arbiter,
        };
    }

    pub fn release(self: *const Escrow, sellerSig: runar.Sig, arbiterSig: runar.Sig) void {
        runar.assert(runar.checkSig(sellerSig, self.seller));
        runar.assert(runar.checkSig(arbiterSig, self.arbiter));
    }

    pub fn refund(self: *const Escrow, buyerSig: runar.Sig, arbiterSig: runar.Sig) void {
        runar.assert(runar.checkSig(buyerSig, self.buyer));
        runar.assert(runar.checkSig(arbiterSig, self.arbiter));
    }
};
// release authorizes a spend intended for the seller and refund one intended for the buyer; each only checks two signatures.
// There is no output, amount or recipient predicate: the contract does not enforce the seller as payee, and the contract does not enforce the buyer as payee; the signers build and verify the payout transaction.
// The arbiter is the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
// The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
// Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.
