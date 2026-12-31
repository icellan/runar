 pragma runar ^0.1.0;

/// @title FungibleToken
/// @notice A UTXO-based fungible token using Runar's multi-output (addOutput) facility.
/// Demonstrates how to model divisible token balances that can be split, transferred, and
/// merged -- similar to colored coins or SLP-style tokens but enforced entirely by Bitcoin Script.
/// @dev UTXO token model vs account model:
/// Unlike Ethereum ERC-20 where balances live in a global mapping, each token "balance" here
/// is a separate UTXO. The UTXO carries state: the current owner (PubKey), balance (bigint),
/// mergeBalance (bigint), and an immutable tokenId (ByteString). Transferring tokens means
/// spending one UTXO and creating new ones with updated state.
///
/// Operations:
///   transfer -- Split: 1 UTXO -> 2 UTXOs (recipient + change back to sender)
///   send     -- Simple send: 1 UTXO -> 1 UTXO (full balance to new owner)
///   merge    -- Merge: 2 UTXOs -> 1 UTXO. Companion-parent merge (W8).
///
/// Companion-parent merge (W8 / SoloMerge): authenticates the companion via
/// otherParentTx. Input count is not identity. Pin:
/// packages/runar-testing/src/__tests__/w8-token-ft-solo-merge-known-broken.test.ts.
///
/// The output stores both individual balances (balance and mergeBalance) so they can
/// be independently verified. Subsequent operations use the sum as the available balance.
///
/// Authorization: All operations require the current owner's ECDSA signature via checkSig.
contract FungibleToken is StatefulSmartContract {
    PubKey owner;                    /// @notice Current owner's public key. Mutable -- updated on ownership transfer.
    bigint balance;                  /// @notice Primary token balance. Mutable -- adjusted on transfer/split/merge.
    bigint mergeBalance;             /// @notice Secondary balance slot used during merge for cross-input verification. Normally 0.
    ByteString immutable tokenId;    /// @notice Unique token identifier. Readonly -- baked into the locking script, cannot change.

    constructor(PubKey _owner, bigint _balance, bigint _mergeBalance, ByteString _tokenId) {
        owner = _owner;
        balance = _balance;
        mergeBalance = _mergeBalance;
        tokenId = _tokenId;
    }

    /// @notice Transfer tokens to a recipient. If the full balance is sent, produces 1 output;
    /// otherwise produces 2 outputs (recipient + change back to sender).
    /// @dev Uses addOutput to create continuation UTXOs in the spending transaction.
    /// addOutput(satoshis, ...stateValues) takes positional state values matching mutable
    /// properties in declaration order: owner, balance, mergeBalance.
    /// @param sig Current owner's signature (authorization)
    /// @param to Recipient's public key
    /// @param amount Number of tokens to send (must be > 0 and <= total available balance)
    /// @param outputSatoshis Satoshis to fund each output UTXO
    function transfer(Sig sig, PubKey to, bigint amount, bigint outputSatoshis) public {
        require(checkSig(sig, this.owner));
        require(outputSatoshis >= 1);
        bigint totalBalance = this.balance + this.mergeBalance;
        require(amount > 0);
        require(amount <= totalBalance);

        // First output: recipient receives `amount` tokens
        this.addOutput(outputSatoshis, to, amount, 0);
        // Second output: sender keeps the remaining balance as change (skip if fully spent)
        if (amount < totalBalance) {
            this.addOutput(outputSatoshis, this.owner, totalBalance - amount, 0);
        }
    }

    /// @notice Simple send: 1 UTXO -> 1 UTXO. Transfers the entire balance to a new owner.
    /// @dev Creates a single continuation UTXO with the same balance but a new owner.
    /// @param sig Current owner's signature (authorization)
    /// @param to New owner's public key
    /// @param outputSatoshis Satoshis to fund the output UTXO
    function send(Sig sig, PubKey to, bigint outputSatoshis) public {
        require(checkSig(sig, this.owner));
        require(outputSatoshis >= 1);

        this.addOutput(outputSatoshis, to, this.balance + this.mergeBalance, 0);
    }

    /// @notice Merge: 2 UTXOs -> 1 UTXO. Companion-parent merge (W8).
    /// @dev Limits of the walk: a companion in output 1 needs an output 0 with a script of
    /// 253 to 65535 bytes, as every token script has. Behind a shorter one, such as P2PKH,
    /// the merge fails. Each merge puts the parent of the other input in its unlocking
    /// script, so the scripts grow with every merge of a merged token. After a few merges
    /// in a row the parent has an unlocking script longer than 65535 bytes and the next
    /// merge fails. In both cases send the token to yourself first: the new UTXO is output
    /// 0 of a short parent. transfer and send never walk a parent.
    /// @dev Not checked: where a token came from. Anyone can deploy this script with any
    /// token id and any balance, and merge accepts such a UTXO as a companion.
    /// @param otherParentTx Full serialized parent transaction of the companion input; supported profile: the companion is output 0 or 1, and the parent has 1 to 3 inputs, each with an unlocking script of at most 65535 bytes (any other parent fails the walk)
    function merge(Sig sig, bigint otherBalance, ByteString allPrevouts, ByteString otherParentTx, bigint outputSatoshis) public {
        require(checkSig(sig, this.owner));
        require(outputSatoshis >= 1);
        require(otherBalance >= 0);
        require(len(this.tokenId) > 0);

        ByteString pad00 = num2bin(0, 1);
        require(hash256(allPrevouts) == extractHashPrevouts(this.txPreimage));
        require(len(allPrevouts) >= 72);

        ByteString myOutpoint = extractOutpoint(this.txPreimage);
        ByteString firstOutpoint = substr(allPrevouts, 0, 36);
        ByteString secondOutpoint = substr(allPrevouts, 36, 36);
        ByteString companionOutpoint = firstOutpoint;
        if (myOutpoint == firstOutpoint) {
            companionOutpoint = secondOutpoint;
        } else {
            require(myOutpoint == secondOutpoint);
        }
        ByteString companionTxid = substr(companionOutpoint, 0, 32);
        bigint companionVout = bin2num(cat(substr(companionOutpoint, 32, 4), pad00));
        // transfer creates outputs 0 and 1; no method creates a token beyond them.
        require(companionVout <= 1);
        require(hash256(otherParentTx) == companionTxid);

        // An unlocking script length is 1 byte, or 0xfd + LE16 for 253 to 65535 bytes.
        // 0xfe and 0xff are refused: read as a length they would put the walk inside
        // bytes the parent's spender chose.
        bigint inCount = bin2num(cat(substr(otherParentTx, 4, 1), pad00));
        require(inCount >= 1);
        require(inCount <= 3);
        bigint off = 5;
        if (0 < inCount) {
            bigint sl = bin2num(cat(substr(otherParentTx, off + 36, 1), pad00));
            require(sl <= 253);
            if (sl == 253) {
                sl = bin2num(cat(substr(otherParentTx, off + 37, 2), pad00));
                require(sl >= 253);
                off = off + 2;
            }
            off = off + 36 + 1 + sl + 4;
        }
        if (1 < inCount) {
            bigint sl = bin2num(cat(substr(otherParentTx, off + 36, 1), pad00));
            require(sl <= 253);
            if (sl == 253) {
                sl = bin2num(cat(substr(otherParentTx, off + 37, 2), pad00));
                require(sl >= 253);
                off = off + 2;
            }
            off = off + 36 + 1 + sl + 4;
        }
        if (2 < inCount) {
            bigint sl = bin2num(cat(substr(otherParentTx, off + 36, 1), pad00));
            require(sl <= 253);
            if (sl == 253) {
                sl = bin2num(cat(substr(otherParentTx, off + 37, 2), pad00));
                require(sl >= 253);
                off = off + 2;
            }
            off = off + 36 + 1 + sl + 4;
        }
        bigint outCountMarker = bin2num(cat(substr(otherParentTx, off, 1), pad00));
        bigint outCount = outCountMarker;
        bigint outCountSize = 1;
        if (outCountMarker == 253) {
            outCount = bin2num(cat(substr(otherParentTx, off + 1, 2), pad00));
            require(outCount >= 253);
            outCountSize = 3;
        }
        if (outCountMarker == 254) {
            outCount = bin2num(cat(substr(otherParentTx, off + 1, 4), pad00));
            require(outCount > 65535);
            outCountSize = 5;
        }
        if (outCountMarker == 255) {
            outCount = bin2num(cat(substr(otherParentTx, off + 1, 8), pad00));
            require(outCount > 4294967295);
            outCountSize = 9;
        }
        require(outCount > companionVout);
        off = off + outCountSize;
        if (companionVout == 1) {
            // The companion is transfer's change output. Skip output 0, a token script.
            bigint recipientMarker = bin2num(cat(substr(otherParentTx, off + 8, 1), pad00));
            require(recipientMarker == 253);
            bigint recipientLen = bin2num(cat(substr(otherParentTx, off + 9, 2), pad00));
            off = off + 11 + recipientLen;
        }
        bigint marker = bin2num(cat(substr(otherParentTx, off + 8, 1), pad00));
        require(marker == 253);
        bigint scriptLen = bin2num(cat(substr(otherParentTx, off + 9, 2), pad00));
        bigint scriptStart = off + 11;
        require(len(otherParentTx) >= scriptStart + scriptLen);
        ByteString companionScript = substr(otherParentTx, scriptStart, scriptLen);
        require(scriptLen > 49);
        // scriptCode starts after the OP_NOP OP_CODESEPARATOR prologue, so the companion's
        // prologue is checked on its own: 0x61ab read as a little-endian number is 43873.
        // Other bytes there could make a script that anyone can spend.
        bigint prologue = bin2num(cat(substr(companionScript, 0, 2), pad00));
        require(prologue == 43873);

        ByteString sc = extractScriptCode(this.txPreimage);
        bigint scMarker = bin2num(cat(substr(sc, 0, 1), pad00));
        require(scMarker == 253);
        ByteString myBody = substr(sc, 3, len(sc) - 3);
        ByteString companionBody = substr(companionScript, 2, scriptLen - 2);
        require(len(myBody) == len(companionBody));
        require(len(myBody) > 49);
        require(substr(myBody, 0, len(myBody) - 49) == substr(companionBody, 0, len(companionBody) - 49));

        bigint otherPrimary = bin2num(cat(substr(companionScript, scriptLen - 16, 8), pad00));
        bigint otherMerge = bin2num(cat(substr(companionScript, scriptLen - 8, 8), pad00));
        require(otherPrimary + otherMerge == otherBalance);

        bigint myBalance = this.balance + this.mergeBalance;
        if (myOutpoint == firstOutpoint) {
            this.addOutput(outputSatoshis, this.owner, myBalance, otherBalance);
        } else {
            this.addOutput(outputSatoshis, this.owner, otherBalance, myBalance);
        }
    }
}
