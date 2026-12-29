const runar = @import("runar");

// Only the owner can spend: every method needs a signature by the owner key. Everything else the methods check
// is public data, so without the signature anyone could take the funds. An ALL|FORKID signature commits to every
// output, so a published witness cannot be reused in a transaction that pays someone else.
//
// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
// who sees the spend can change the parts of the transaction the flag leaves out.
pub const CrossCovenantRef = struct {
    pub const Contract = runar.SmartContract;

    sourceScriptHash: runar.Sha256,
    owner: runar.PubKey,

    pub fn init(sourceScriptHash: runar.Sha256, owner: runar.PubKey) CrossCovenantRef {
        return .{ .sourceScriptHash = sourceScriptHash, .owner = owner };
    }

    /// Verify a referenced output and extract a 32-byte state root from it.
    pub fn verifyAndExtract(
        self: *const CrossCovenantRef,
        sig: runar.Sig,
        referencedOutput: runar.ByteString,
        expectedStateRoot: runar.ByteString,
        stateRootOffset: i64,
    ) void {
        // Only the owner can spend.
        runar.assert(runar.checkSig(sig, self.owner));

        // Step 1: Hash the referenced output and verify it matches the committed hash256 digest. The digest is the hash256 of the whole argument, every byte of it.
        const outputHash = runar.hash256(referencedOutput);
        runar.assert(runar.bytesEq(outputHash, self.sourceScriptHash));

        // Step 2: Extract the state root from the referenced output. Offsets count from byte 0 of the hashed bytes (not script-relative); no output framing is parsed.
        const stateRoot = runar.substr(referencedOutput, stateRootOffset, 32);

        // Step 3: Verify the extracted state root matches the expected value.
        runar.assert(runar.bytesEq(stateRoot, expectedStateRoot));
    }

    /// Verify a referenced output and extract a numeric value from it.
    pub fn verifyAndExtractNumeric(
        self: *const CrossCovenantRef,
        sig: runar.Sig,
        referencedOutput: runar.ByteString,
        expectedValue: i64,
        valueOffset: i64,
        valueLen: i64,
    ) void {
        // Only the owner can spend.
        runar.assert(runar.checkSig(sig, self.owner));

        const outputHash = runar.hash256(referencedOutput);
        runar.assert(runar.bytesEq(outputHash, self.sourceScriptHash));

        const valueBytes = runar.substr(referencedOutput, valueOffset, valueLen);
        const value = runar.bin2num(valueBytes);
        runar.assert(value == expectedValue);
    }
};
// A hash match is byte authentication against a digest fixed at construction, nothing more: whether the bytes came from a particular output depends on how the digest was obtained and bound to that output, which this contract cannot check.
