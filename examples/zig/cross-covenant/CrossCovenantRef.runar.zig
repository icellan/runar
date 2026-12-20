const runar = @import("runar");

pub const CrossCovenantRef = struct {
    pub const Contract = runar.SmartContract;

    sourceScriptHash: runar.Sha256,

    pub fn init(sourceScriptHash: runar.Sha256) CrossCovenantRef {
        return .{ .sourceScriptHash = sourceScriptHash };
    }

    /// Verify a referenced output and extract a 32-byte state root from it.
    pub fn verifyAndExtract(
        self: *const CrossCovenantRef,
        referencedOutput: runar.ByteString,
        expectedStateRoot: runar.ByteString,
        stateRootOffset: i64,
    ) void {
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
        referencedOutput: runar.ByteString,
        expectedValue: i64,
        valueOffset: i64,
        valueLen: i64,
    ) void {
        const outputHash = runar.hash256(referencedOutput);
        runar.assert(runar.bytesEq(outputHash, self.sourceScriptHash));

        const valueBytes = runar.substr(referencedOutput, valueOffset, valueLen);
        const value = runar.bin2num(valueBytes);
        runar.assert(value == expectedValue);
    }
};
// A hash match is byte authentication against a digest fixed at construction, nothing more: whether the bytes came from a particular output depends on how the digest was obtained and bound to that output, which this contract cannot check.
