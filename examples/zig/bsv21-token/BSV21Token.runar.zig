const runar = @import("runar");

// BSV21Token — Pay-to-Public-Key-Hash lock for a BSV-21 fungible token.
// BSV-21 uses ID-based tokens (deploy txid + vout) rather than ticker
// names; the locking script is standard P2PKH. See
// examples/ts/bsv21-token/BSV21Token.runar.ts for an overview of the
// protocol; the note at the end of this file says who validates what.
pub const BSV21Token = struct {
    pub const Contract = runar.SmartContract;

    pubKeyHash: runar.Addr,

    pub fn init(pubKeyHash: runar.Addr) BSV21Token {
        return .{ .pubKeyHash = pubKeyHash };
    }

    pub fn unlock(self: *const BSV21Token, sig: runar.Sig, pubKey: runar.PubKey) void {
        runar.assert(runar.bytesEq(runar.hash160(pubKey), self.pubKeyHash));
        runar.assert(runar.checkSig(sig, pubKey));
    }
};

// Who does what in a BSV-21 token:
//
// 1. Spend authorization (this contract). `unlock` receives only a signature
//    and a public key: no token ID, amount, inscription or output data. It
//    checks the key against `pubKeyHash` and verifies the signature, so it
//    cannot tell which token the output carries and enforces no balance.
// 2. Inscription building (SDK). `bsv21DeployMint` and `bsv21Transfer`
//    only serialize the inscription payloads. The inscription travels in a
//    never-executed OP_FALSE OP_IF ... OP_ENDIF envelope that the script does
//    not read.
// 3. Token validity and balances (BSV-21 indexer, off-chain). The indexer, not
//    the script, decides which inscriptions are valid token operations
//    (deploy+mint or transfer) and accounts for who holds how much of which
//    token ID. A spend this script accepts can still be a transfer the
//    indexer rejects.
//
// The header above is an overview, not the protocol specification.
