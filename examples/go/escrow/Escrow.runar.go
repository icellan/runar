package contract

import runar "github.com/icellan/runar/packages/runar-go"

// Escrow is a three-party escrow contract for marketplace payment protection.
//
// Holds funds in a UTXO until two parties jointly authorize a spend. The buyer
// deposits funds by sending to this contract's locking script. Two spending
// paths allow funds to move depending on the transaction outcome:
//
//   - Release — seller + arbiter both sign to authorize a spend intended for the seller
//     (e.g., goods delivered successfully); the contract does not enforce the seller as payee.
//   - Refund  — buyer + arbiter both sign to authorize a spend intended for the buyer
//     (e.g., dispute resolved in buyer's favor); the contract does not enforce the buyer as payee.
//
// The arbiter serves as the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
// The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
// Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.
//
// Script layout:
//
//	Unlocking: <methodIndex> <sig1> <sig2>
//	Locking:   OP_IF <seller checkSig> <arbiter checkSig>
//	           OP_ELSE <buyer checkSig> <arbiter checkSig> OP_ENDIF
//
// This is a stateless contract (SmartContract). The three public keys are
// readonly constructor parameters baked into the locking script at deploy time.
type Escrow struct {
	runar.SmartContract
	// Buyer is the buyer's compressed public key (33 bytes).
	Buyer runar.PubKey `runar:"readonly"`
	// Seller is the seller's compressed public key (33 bytes).
	Seller runar.PubKey `runar:"readonly"`
	// Arbiter is the arbiter's compressed public key (33 bytes).
	Arbiter runar.PubKey `runar:"readonly"`
}

// Release authorizes a spend intended for the seller (payee not enforced by the contract).
// Requires both signatures; the signers build and verify the payout transaction.
func (c *Escrow) Release(sellerSig runar.Sig, arbiterSig runar.Sig) {
	runar.Assert(runar.CheckSig(sellerSig, c.Seller))
	runar.Assert(runar.CheckSig(arbiterSig, c.Arbiter))
}

// Refund authorizes a spend intended for the buyer (payee not enforced by the contract).
// Requires both signatures; the signers build and verify the payout transaction.
func (c *Escrow) Refund(buyerSig runar.Sig, arbiterSig runar.Sig) {
	runar.Assert(runar.CheckSig(buyerSig, c.Buyer))
	runar.Assert(runar.CheckSig(arbiterSig, c.Arbiter))
}
