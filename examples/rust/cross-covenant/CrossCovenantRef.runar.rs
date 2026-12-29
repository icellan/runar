use runar::prelude::*;

/// CrossCovenantRef -- Demonstrates reading another covenant's output.
///
/// This pattern allows one covenant to verify data from a DIFFERENT
/// transaction's output, enabling cross-covenant communication on BSV.
///
/// How it works:
/// 1. The unlocking script passes the referenced output data as a parameter
/// 2. The covenant hashes it and compares against a digest fixed at construction
/// 3. A match is byte authentication against that digest only; it does not show where the bytes came from
///
/// Use cases (each also needs the digest bound to a real output, which this contract cannot check):
/// - Bridge covenant reading state covenant's state root
/// - Side-chain anchor verifying main-chain commitments
/// - Oracle covenant referencing price feed covenant's data
///
/// Only the owner can spend: every method needs a signature by the owner key. Everything else the methods check
/// is public data, so without the signature anyone could take the funds. An ALL|FORKID signature commits to every
/// output, so a published witness cannot be reused in a transaction that pays someone else.
///
/// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
/// who sees the spend can change the parts of the transaction the flag leaves out.
#[runar::contract]
pub struct CrossCovenantRef {
    /// hash256 digest of the complete referenced-output bytes (not of the locking script alone).
    #[readonly]
    pub source_script_hash: Sha256,
    #[readonly]
    pub owner: PubKey,
}

impl CrossCovenantRef {
    /// Verify a referenced output and extract a 32-byte state root from it.
    pub fn verify_and_extract(
        &self,
        sig: &Sig,
        referenced_output: ByteString,
        expected_state_root: ByteString,
        state_root_offset: Bigint,
    ) {
        // Only the owner can spend.
        assert!(check_sig(sig, &self.owner));

        // Step 1: Hash the referenced output and verify it matches the committed hash256 digest.
        let output_hash = hash256(&referenced_output);
        assert!(output_hash == self.source_script_hash);

        // Step 2: Extract the state root from the referenced output.
        let state_root = substr(&referenced_output, state_root_offset, 32);

        // Step 3: Verify the extracted state root matches the expected value.
        assert!(state_root == expected_state_root);
    }

    /// Verify a referenced output and extract a numeric value from it.
    pub fn verify_and_extract_numeric(
        &self,
        sig: &Sig,
        referenced_output: ByteString,
        expected_value: Bigint,
        value_offset: Bigint,
        value_len: Bigint,
    ) {
        // Only the owner can spend.
        assert!(check_sig(sig, &self.owner));

        let output_hash = hash256(&referenced_output);
        assert!(output_hash == self.source_script_hash);

        let value_bytes = substr(&referenced_output, value_offset, value_len);
        let value = bin2num(&value_bytes);
        assert!(value == expected_value);
    }
}
