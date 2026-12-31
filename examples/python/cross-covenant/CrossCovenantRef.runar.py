"""CrossCovenantRef -- Demonstrates reading another covenant's output.

This pattern allows one covenant to verify data from a DIFFERENT
transaction's output, enabling cross-covenant communication on BSV.

How it works:
  1. The unlocking script passes the referenced output data as a parameter
  2. The covenant hashes it and compares against a digest fixed at construction
  3. A match is byte authentication against that digest only; it does not show where the bytes came from

Use cases (each also needs the digest bound to a real output, which this contract cannot check):
  - Bridge covenant reading state covenant's state root
  - Side-chain anchor verifying main-chain commitments
  - Oracle covenant referencing price feed covenant's data

Only the owner can spend: every method needs a signature by the owner key. Everything else the methods check
is public data, so without the signature anyone could take the funds. An ALL|FORKID signature commits to every
output, so a published witness cannot be reused in a transaction that pays someone else.

THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
who sees the spend can change the parts of the transaction the flag leaves out.
"""

from runar import (
    SmartContract, PubKey, Sig, check_sig, ByteString, Sha256, Bigint, public, assert_,
    hash256, substr, bin2num,
)


class CrossCovenantRef(SmartContract):
    """Demonstrates cross-covenant output verification and data extraction."""

    source_script_hash: Sha256
    owner: PubKey

    def __init__(self, source_script_hash: Sha256, owner: PubKey):
        super().__init__(source_script_hash, owner)
        self.source_script_hash = source_script_hash
        self.owner = owner

    @public
    def verify_and_extract(
        self,
        sig: Sig,
        referenced_output: ByteString,
        expected_state_root: ByteString,
        state_root_offset: Bigint,
    ):
        """Verify a referenced output and extract a 32-byte state root."""
        # Only the owner can spend.
        assert_(check_sig(sig, self.owner))

        # Step 1: Hash the referenced output and verify it matches the committed hash256 digest. The digest is the hash256 of the whole argument, every byte of it.
        output_hash = hash256(referenced_output)
        assert_(output_hash == self.source_script_hash)

        # Step 2: Extract the state root from the referenced output. Offsets count from byte 0 of the hashed bytes (not script-relative); no output framing is parsed.
        state_root = substr(referenced_output, state_root_offset, 32)

        # Step 3: Verify the extracted state root matches the expected value.
        assert_(state_root == expected_state_root)

    @public
    def verify_and_extract_numeric(
        self,
        sig: Sig,
        referenced_output: ByteString,
        expected_value: Bigint,
        value_offset: Bigint,
        value_len: Bigint,
    ):
        """Verify a referenced output and extract a numeric value."""
        # Only the owner can spend.
        assert_(check_sig(sig, self.owner))

        output_hash = hash256(referenced_output)
        assert_(output_hash == self.source_script_hash)

        value_bytes = substr(referenced_output, value_offset, value_len)
        value = bin2num(value_bytes)
        assert_(value == expected_value)
