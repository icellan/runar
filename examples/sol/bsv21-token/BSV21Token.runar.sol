pragma runar ^0.1.0;

/// @title BSV21Token -- Pay-to-Public-Key-Hash lock for a BSV-21 fungible token.
/// @notice BSV-21 (v2) is an improvement over BSV-20 that uses ID-based tokens
/// instead of tick-based. The token ID is derived from the deploy transaction
/// (`<txid>_<vout>`), eliminating ticker squatting and enabling admin-controlled
/// distribution.
///
/// BSV-21 Token Lifecycle:
///   1. Deploy+Mint -- A single inscription deploys the token and mints the
///                     initial supply atomically. The token ID is the outpoint
///                     of the output containing this inscription.
///   2. Transfer    -- Inscribe a transfer JSON referencing the token ID and
///                     amount.
///
/// The SDK helpers `BSV21.deployMint()` and `BSV21.transfer()` only serialize the
/// inscription payloads; the indexer decides validity (note at end of file).
contract BSV21Token is SmartContract {
    Addr immutable pubKeyHash;

    constructor(Addr _pubKeyHash) {
        pubKeyHash = _pubKeyHash;
    }

    /// @notice Unlock by proving ownership of the private key corresponding to pubKeyHash.
    function unlock(Sig sig, PubKey pubKey) public {
        require(hash160(pubKey) == pubKeyHash);
        require(checkSig(sig, pubKey));
    }
}

// Who does what in a BSV-21 token:
//
// 1. Spend authorization (this contract). `unlock` receives only a signature
//    and a public key: no token ID, amount, inscription or output data. It
//    checks the key against `pubKeyHash` and verifies the signature, so it
//    cannot tell which token the output carries and enforces no balance.
// 2. Inscription building (SDK). `BSV21.deployMint()` and `BSV21.transfer()`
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
