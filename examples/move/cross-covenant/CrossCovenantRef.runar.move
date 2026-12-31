// CrossCovenantRef — Demonstrates reading another covenant's output.
//
// This pattern allows one covenant to verify data from a DIFFERENT
// transaction's output, enabling cross-covenant communication on BSV.
//
// How it works:
// 1. The unlocking script passes the referenced output data as a parameter
// 2. The covenant hashes it and compares against a digest fixed at construction
// 3. A match is byte authentication against that digest only; it does not show where the bytes came from
//
// Use cases (each also needs the digest bound to a real output, which this contract cannot check):
// - Bridge covenant reading state covenant's state root
// - Side-chain anchor verifying main-chain commitments
// - Oracle covenant referencing price feed covenant's data
//
// Only the owner can spend: every method needs a signature by the owner key. Everything else the methods check
// is public data, so without the signature anyone could take the funds. An ALL|FORKID signature commits to every
// output, so a published witness cannot be reused in a transaction that pays someone else.
//
// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
// who sees the spend can change the parts of the transaction the flag leaves out.
module CrossCovenantRef {
    use runar::types::{ByteString, Sha256, PubKey, Sig};
    use runar::crypto::{hash256, check_sig};
    use runar::bytes::{substr, bin2num};

    struct CrossCovenantRef {
        // hash256 digest of the complete referenced-output bytes (not of the locking script alone).
        source_script_hash: Sha256,
        owner: PubKey,
    }

    // Verify a referenced output and extract a 32-byte state root from it.
    //
    // sig: The owner's signature over the spending transaction (ALL|FORKID)
    // referencedOutput: The exact bytes hashed against the digest. Opaque: no output framing is parsed or checked
    // expectedStateRoot: The state root we expect to find in the referenced output
    // stateRootOffset: Byte offset from byte 0 of the hashed bytes (not script-relative) where the state root starts
    public fun verify_and_extract(
        contract: &CrossCovenantRef,
        sig: Sig,
        referenced_output: ByteString,
        expected_state_root: ByteString,
        state_root_offset: bigint
    ) {
        // Only the owner can spend.
        assert!(check_sig(sig, contract.owner), 0);

        // Step 1: Hash the referenced output and verify it matches the committed hash256 digest.
        let output_hash: Sha256 = hash256(referenced_output);
        assert!(output_hash == contract.source_script_hash, 0);

        // Step 2: Extract the state root from the referenced output.
        let state_root: ByteString = substr(referenced_output, state_root_offset, 32);

        // Step 3: Verify the extracted state root matches the expected value.
        assert!(state_root == expected_state_root, 0);
    }

    // Verify a referenced output and extract a numeric value from it.
    //
    // sig: The owner's signature over the spending transaction (ALL|FORKID)
    // referencedOutput: The exact bytes hashed against the digest. Opaque: no output framing is parsed or checked
    // expectedValue: The numeric value we expect to find
    // valueOffset: Byte offset from byte 0 of the hashed bytes (not script-relative)
    // valueLen: Length in bytes of the numeric value
    public fun verify_and_extract_numeric(
        contract: &CrossCovenantRef,
        sig: Sig,
        referenced_output: ByteString,
        expected_value: bigint,
        value_offset: bigint,
        value_len: bigint
    ) {
        // Only the owner can spend.
        assert!(check_sig(sig, contract.owner), 0);

        let output_hash: Sha256 = hash256(referenced_output);
        assert!(output_hash == contract.source_script_hash, 0);

        let value_bytes: ByteString = substr(referenced_output, value_offset, value_len);
        let value: bigint = bin2num(value_bytes);
        assert!(value == expected_value, 0);
    }
}
