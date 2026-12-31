const runar = @import("runar");

/// HashToMint — Proof-of-work mineable BSV21 token with linear difficulty.
///
/// Mining puzzle: hash256(outpoint_txid || nonce) must have enough leading zero bits.
/// Difficulty ramps linearly as supply depletes — each +1 is 2x harder (bits, not nibbles).
/// The reward inscription is stored as a readonly ByteString (pre-built at deploy time).
pub const HashToMint = struct {
    pub const Contract = runar.StatefulSmartContract;

    // Mutable state (carried across transactions)
    supply: i64 = 0,

    // Readonly (embedded in compiled script)
    total_supply: i64,
    reward: i64,
    starting_difficulty: i64,
    difficulty_range: i64,
    reward_inscription: runar.ByteString,

    pub fn init(
        supply: i64,
        total_supply: i64,
        reward: i64,
        starting_difficulty: i64,
        difficulty_range: i64,
        reward_inscription: runar.ByteString,
    ) HashToMint {
        return .{
            .supply = supply,
            .total_supply = total_supply,
            .reward = reward,
            .starting_difficulty = starting_difficulty,
            .difficulty_range = difficulty_range,
            .reward_inscription = reward_inscription,
        };
    }

    pub fn redeem(self: *HashToMint, nonce: runar.ByteString, reward_pkh: runar.Addr) void {
        // SHA256d(outpoint_txid || nonce) — the spent outpoint's txid (BIP-143
        // preimage offset 68), read through the extractor so off-chain SDKs
        // can derive the call (a raw substr of the preimage aborts there).
        const hash = runar.hash256(runar.cat(runar.substr(runar.extractOutpoint(self.txPreimage), 0, 32), nonce));

        // Linear difficulty ramp
        const mined = self.total_supply - self.supply;
        const diff = self.starting_difficulty + runar.mulDiv(mined, self.difficulty_range, self.total_supply);

        // Check leading zero bits byte-by-byte (unrolled). Each byte is read
        // unsigned: OP_BIN2NUM is sign-magnitude, so a bare 1-byte decode turns
        // 0x80..0xFF into a value <= 0 that passes every `< 2^k` gate. Appending
        // a 0x00 byte makes the decode 0..255 (F-0465).
        const b0 = runar.bin2num(runar.cat(runar.substr(hash, 0, 1), runar.hexToBytes("00")));
        if (diff >= 8) { runar.assert(b0 == 0); }
        else if (diff >= 7) { runar.assert(b0 < 2); }
        else if (diff >= 6) { runar.assert(b0 < 4); }
        else if (diff >= 5) { runar.assert(b0 < 8); }
        else if (diff >= 4) { runar.assert(b0 < 16); }
        else if (diff >= 3) { runar.assert(b0 < 32); }
        else if (diff >= 2) { runar.assert(b0 < 64); }
        else if (diff >= 1) { runar.assert(b0 < 128); }

        const b1 = runar.bin2num(runar.cat(runar.substr(hash, 1, 1), runar.hexToBytes("00")));
        if (diff >= 16) { runar.assert(b1 == 0); }
        else if (diff >= 15) { runar.assert(b1 < 2); }
        else if (diff >= 14) { runar.assert(b1 < 4); }
        else if (diff >= 13) { runar.assert(b1 < 8); }
        else if (diff >= 12) { runar.assert(b1 < 16); }
        else if (diff >= 11) { runar.assert(b1 < 32); }
        else if (diff >= 10) { runar.assert(b1 < 64); }
        else if (diff >= 9) { runar.assert(b1 < 128); }

        const b2 = runar.bin2num(runar.cat(runar.substr(hash, 2, 1), runar.hexToBytes("00")));
        if (diff >= 24) { runar.assert(b2 == 0); }
        else if (diff >= 23) { runar.assert(b2 < 2); }
        else if (diff >= 22) { runar.assert(b2 < 4); }
        else if (diff >= 21) { runar.assert(b2 < 8); }
        else if (diff >= 20) { runar.assert(b2 < 16); }
        else if (diff >= 19) { runar.assert(b2 < 32); }
        else if (diff >= 18) { runar.assert(b2 < 64); }
        else if (diff >= 17) { runar.assert(b2 < 128); }

        const b3 = runar.bin2num(runar.cat(runar.substr(hash, 3, 1), runar.hexToBytes("00")));
        if (diff >= 32) { runar.assert(b3 == 0); }
        else if (diff >= 31) { runar.assert(b3 < 2); }
        else if (diff >= 30) { runar.assert(b3 < 4); }
        else if (diff >= 29) { runar.assert(b3 < 8); }
        else if (diff >= 28) { runar.assert(b3 < 16); }
        else if (diff >= 27) { runar.assert(b3 < 32); }
        else if (diff >= 26) { runar.assert(b3 < 64); }
        else if (diff >= 25) { runar.assert(b3 < 128); }

        // Deduct reward
        runar.assert(self.supply >= self.reward);

        // Covenant continuation: the compiler re-creates the contract with the
        // remaining supply and at least its input value. The continuation also
        // carries the hash of the spent outpoint, so one reward output can never
        // serve two mints in one transaction. A raw reward output beside no
        // continuation, as on a final mint that ends the covenant, names no
        // input, and every compiler refuses it (F-0163). So the final mint
        // leaves a covenant with supply 0, which no further mint can spend and
        // sweep() releases.
        self.supply = self.supply - self.reward;

        // Reward inscription + P2PKH (covenant enforced via hashOutputs)
        const p2pkh = runar.cat(runar.cat(runar.hexToBytes("76a914"), reward_pkh), runar.hexToBytes("88ac"));
        self.addDataOutput(1, runar.cat(self.reward_inscription, p2pkh));
    }

    // Releases the satoshis the covenant holds once no mint is left. It checks no
    // signature and declares no outputs, so whoever spends it first takes them.
    // They are the deploy deposit, not tokens: keep the deposit small.
    pub fn sweep(self: *HashToMint) void {
        runar.assert(self.supply < self.reward);
    }
};
