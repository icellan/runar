package contract

import runar "github.com/icellan/runar/packages/runar-go"

// CrossCovenantRef demonstrates reading another covenant's output.
//
// This pattern allows one covenant to verify data from a DIFFERENT
// transaction's output, enabling cross-covenant communication on BSV.
//
// How it works:
//  1. The unlocking script passes the referenced output data as a parameter
//  2. The covenant hashes it and compares against a digest fixed at construction
//  3. A match is byte authentication against that digest only; it does not show where the bytes came from
//
// Use cases (each also needs the digest bound to a real output, which this contract cannot check):
//   - Bridge covenant reading state covenant's state root
//   - Side-chain anchor verifying main-chain commitments
//   - Oracle covenant referencing price feed covenant's data
//
// Only the owner can spend: every method needs a signature by the owner key. Everything else the methods check
// is public data, so without the signature anyone could take the funds. An ALL|FORKID signature commits to every
// output, so a published witness cannot be reused in a transaction that pays someone else.
//
// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
// who sees the spend can change the parts of the transaction the flag leaves out.
type CrossCovenantRef struct {
	runar.SmartContract
	SourceScriptHash runar.Sha256Digest `runar:"readonly"`
	Owner            runar.PubKey       `runar:"readonly"` // must sign every spend
}

// VerifyAndExtract verifies a referenced output and extracts a 32-byte state root.
func (c *CrossCovenantRef) VerifyAndExtract(sig runar.Sig, referencedOutput, expectedStateRoot runar.ByteString, stateRootOffset runar.Bigint) {
	// Only the owner can spend.
	runar.Assert(runar.CheckSig(sig, c.Owner))

	// Step 1: Hash the referenced output and verify it matches the committed hash256 digest. The digest is the hash256 of the whole argument, every byte of it.
	outputHash := runar.Hash256(referencedOutput)
	runar.Assert(outputHash == c.SourceScriptHash)

	// Step 2: Extract the state root from the referenced output. Offsets count from byte 0 of the hashed bytes (not script-relative); no output framing is parsed.
	stateRoot := runar.Substr(referencedOutput, stateRootOffset, 32)

	// Step 3: Verify the extracted state root matches the expected value.
	runar.Assert(stateRoot == expectedStateRoot)
}

// VerifyAndExtractNumeric verifies a referenced output and extracts a numeric value.
func (c *CrossCovenantRef) VerifyAndExtractNumeric(sig runar.Sig, referencedOutput runar.ByteString, expectedValue, valueOffset, valueLen runar.Bigint) {
	// Only the owner can spend.
	runar.Assert(runar.CheckSig(sig, c.Owner))

	outputHash := runar.Hash256(referencedOutput)
	runar.Assert(outputHash == c.SourceScriptHash)

	valueBytes := runar.Substr(referencedOutput, valueOffset, valueLen)
	value := runar.Bin2Num(valueBytes)
	runar.Assert(value == expectedValue)
}
