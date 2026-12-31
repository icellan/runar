package runar

import (
	"encoding/hex"
	"fmt"
	"math"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	sdkscript "github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// BuildCallOptions provides optional parameters for BuildCallTransaction.
type BuildCallOptions struct {
	// Multiple contract outputs (replaces single newLockingScript).
	ContractOutputs []ContractOutput
	// Additional contract inputs with their own unlocking scripts (for merge).
	AdditionalContractInputs []AdditionalContractInput
	// Data outputs declared in the method body via this.addDataOutput(...).
	// Emitted between the contract (state) outputs and the change output, in
	// declaration order — matching the order the compiler's auto-injected
	// continuation-hash check expects.
	DataOutputs []ContractOutput
	// Locktime overrides the call tx's nLockTime. nil → defaults to 0 (legacy).
	// Non-nil writes the value into the locktime field. Required for contracts
	// that assert extractLocktime(preimage) >= deadline (e.g. auction
	// close/claim).
	Locktime *uint32

	// Sequence overrides the nSequence written onto every input (issue #131).
	// nil → 0xfffffffe when a non-zero locktime is set (so nLockTime is
	// consensus-enforced), else 0xffffffff (final, legacy).
	Sequence *uint32

	// Version is the call tx's nVersion, 2 for a method with BindingVariant
	// "all" (F-0901). 0 → 1.
	Version uint32
}

// callTxVersion returns the nVersion a call to methodName needs. A method with
// BindingVariant "all" derives a signature that nodes accept only above version
// 1 (F-0901); every other spend stays at version 1.
func callTxVersion(artifact *RunarArtifact, methodName string) uint32 {
	for _, m := range artifact.ABI.Methods {
		if m.IsPublic && m.Name == methodName && m.BindingVariant == "all" {
			return 2
		}
	}
	return 1
}

// resolveInputSequence resolves the nSequence for a call tx's inputs (issue
// #131).
//
// An all-0xffffffff input set makes nLockTime a consensus no-op, so a
// locktime-gated method would be script-enforced (via extractLocktime) yet NOT
// consensus-enforced. When a non-zero locktime is set we therefore default
// every input to 0xfffffffe (non-final, enforceable). An explicit sequence
// always wins; with no/zero locktime we keep the legacy 0xffffffff.
//
// Shared by BuildCallTransaction and the terminal-path tx builder so both sites
// stay byte-consistent.
func resolveInputSequence(locktime uint32, sequence *uint32) uint32 {
	if sequence != nil {
		return *sequence
	}
	if locktime != 0 {
		return 0xfffffffe
	}
	return 0xffffffff
}

// ContractOutput describes one contract continuation output.
type ContractOutput struct {
	Script   string
	Satoshis int64
}

// AdditionalContractInput describes an extra contract input with its unlocking script.
type AdditionalContractInput struct {
	Utxo            UTXO
	UnlockingScript string
}

// ---------------------------------------------------------------------------
// Transaction construction for method invocation
// ---------------------------------------------------------------------------

// BuildCallTransaction builds a Transaction that spends a contract UTXO.
//
// The transaction:
//   - Input 0: the current contract UTXO with the given unlocking script.
//   - Additional inputs: funding UTXOs if provided.
//   - Output 0 (optional): new contract UTXO with updated locking script
//     (for stateful contracts).
//   - Last output (optional): change.
//
// Returns the Transaction object (with unlocking script for input 0
// already placed) and the total input count.
func BuildCallTransaction(
	currentUtxo UTXO,
	unlockingScript string,
	newLockingScript string,
	newSatoshis int64,
	changeAddress string,
	changeScript string,
	additionalUtxos []UTXO,
	feeRate int64,
	opts ...*BuildCallOptions,
) (tx *transaction.Transaction, inputCount int, changeAmount int64, err error) {
	if err := checkFeeRate("buildCallTransaction", feeRate); err != nil {
		return nil, 0, 0, err
	}
	var extraContractInputs []AdditionalContractInput
	var contractOutputs []ContractOutput
	var dataOutputs []ContractOutput
	var locktime uint32
	var sequencePtr *uint32
	if len(opts) > 0 && opts[0] != nil {
		extraContractInputs = opts[0].AdditionalContractInputs
		contractOutputs = opts[0].ContractOutputs
		dataOutputs = opts[0].DataOutputs
		if opts[0].Locktime != nil {
			locktime = *opts[0].Locktime
		}
		sequencePtr = opts[0].Sequence
	}

	// Sequence (issue #131): an all-0xffffffff input set makes nLockTime a
	// consensus no-op. When a non-zero locktime is set, default every input to
	// 0xfffffffe (non-final) so the locktime is actually enforced. An explicit
	// options.Sequence always wins.
	inputSequence := resolveInputSequence(locktime, sequencePtr)

	// Build full input list: primary contract, extra contract inputs, P2PKH funding
	allUtxos := []UTXO{currentUtxo}
	for _, ci := range extraContractInputs {
		allUtxos = append(allUtxos, ci.Utxo)
	}
	allUtxos = append(allUtxos, additionalUtxos...)

	var totalInput int64
	for _, u := range allUtxos {
		totalInput += u.Satoshis
	}

	// Determine contract outputs: explicit multi-output takes priority over single
	if len(contractOutputs) == 0 && newLockingScript != "" {
		sats := newSatoshis
		if sats <= 0 {
			sats = currentUtxo.Satoshis
		}
		contractOutputs = []ContractOutput{{Script: newLockingScript, Satoshis: sats}}
	}

	contractOutputSats := int64(0)
	for _, co := range contractOutputs {
		contractOutputSats += co.Satoshis
	}
	for _, do := range dataOutputs {
		contractOutputSats += do.Satoshis
	}

	// Estimate fee using actual script sizes
	input0Size := 32 + 4 + varIntByteSize(len(unlockingScript)/2) +
		len(unlockingScript)/2 + 4
	extraContractInputsSize := 0
	for _, ci := range extraContractInputs {
		extraContractInputsSize += 32 + 4 +
			varIntByteSize(len(ci.UnlockingScript)/2) +
			len(ci.UnlockingScript)/2 + 4
	}
	p2pkhInputsSize := len(additionalUtxos) * 148
	inputsSize := input0Size + extraContractInputsSize + p2pkhInputsSize

	outputsSize := 0
	for _, co := range contractOutputs {
		outputsSize += 8 + varIntByteSize(len(co.Script)/2) + len(co.Script)/2
	}
	for _, do := range dataOutputs {
		outputsSize += 8 + varIntByteSize(len(do.Script)/2) + len(do.Script)/2
	}
	if changeAddress != "" || changeScript != "" {
		outputsSize += 34 // P2PKH change
	}
	estimatedSize := 10 + inputsSize + outputsSize
	fee := (int64(estimatedSize)*feeRate + 999) / 1000

	change := totalInput - contractOutputSats - fee

	// Fail closed only when the inputs cannot cover the (non-change) contract +
	// data outputs — the tx would spend more than it takes in and can never
	// confirm (finding C3). Do NOT reject merely because change < 0: an
	// exact-cover continuation (issue #116) keeps the full input value and adds
	// no funding, so change == -fee (negative) even though the zero-fee tx is
	// valid and the covenant accepts a no-change spend. contractOutputSats
	// already includes data outputs; the change output is still omitted below
	// whenever change is not positive.
	if totalInput < contractOutputSats {
		return nil, 0, 0, fmt.Errorf(
			"buildCallTransaction: insufficient funds. Need %d sats, have %d",
			contractOutputSats+fee, totalInput,
		)
	}

	// Build Transaction object
	tx = transaction.NewTransaction()
	if len(opts) > 0 && opts[0] != nil && opts[0].Version != 0 {
		tx.Version = opts[0].Version
	}

	// Locktime: default 0 (legacy); overridable via BuildCallOptions.Locktime
	// for contracts asserting extractLocktime(preimage) >= deadline.
	tx.LockTime = locktime

	// Input 0: primary contract UTXO with unlocking script
	unlockLS, _ := sdkscript.NewFromHex(unlockingScript)
	hash0, _ := chainhash.NewHashFromHex(currentUtxo.Txid)
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID:       hash0,
		SourceTxOutIndex: uint32(currentUtxo.OutputIndex),
		UnlockingScript:  unlockLS,
		SequenceNumber:   inputSequence,
	})

	// Additional contract inputs (with their own unlocking scripts)
	for _, ci := range extraContractInputs {
		ciUnlock, _ := sdkscript.NewFromHex(ci.UnlockingScript)
		ciHash, _ := chainhash.NewHashFromHex(ci.Utxo.Txid)
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:       ciHash,
			SourceTxOutIndex: uint32(ci.Utxo.OutputIndex),
			UnlockingScript:  ciUnlock,
			SequenceNumber:   inputSequence,
		})
	}

	// P2PKH funding inputs (unsigned — empty script)
	for _, utxo := range additionalUtxos {
		fundHash, _ := chainhash.NewHashFromHex(utxo.Txid)
		tx.AddInput(&transaction.TransactionInput{
			SourceTXID:       fundHash,
			SourceTxOutIndex: uint32(utxo.OutputIndex),
			UnlockingScript:  &sdkscript.Script{},
			SequenceNumber:   inputSequence,
		})
	}

	// Contract outputs
	for _, co := range contractOutputs {
		ls, _ := sdkscript.NewFromHex(co.Script)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      uint64(co.Satoshis),
			LockingScript: ls,
		})
	}

	// Data outputs (from this.addDataOutput in the method body). Emitted
	// after all state outputs and before the change output so the tx's
	// hashOutputs matches the compile-time continuation-hash check.
	for _, do := range dataOutputs {
		ls, _ := sdkscript.NewFromHex(do.Script)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      uint64(do.Satoshis),
			LockingScript: ls,
		})
	}

	// Change output
	if change > 0 && (changeAddress != "" || changeScript != "") {
		actualChangeScript := changeScript
		if actualChangeScript == "" {
			actualChangeScript = BuildP2PKHScript(changeAddress)
		}
		changeLS, _ := sdkscript.NewFromHex(actualChangeScript)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      uint64(change),
			LockingScript: changeLS,
		})
	}

	retChange := int64(0)
	if change > 0 {
		retChange = change
	}
	return tx, len(allUtxos), retChange, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// InsertUnlockingScript is kept for backward compatibility but should be
// avoided in new code — prefer setting tx.Inputs[i].UnlockingScript directly.
func InsertUnlockingScript(txHex string, inputIndex int, unlockScript string) string {
	pos := 0

	// Skip version (4 bytes = 8 hex chars)
	pos += 8

	// Read input count
	inputCount, icLen := readVarIntHex(txHex, pos)
	pos += icLen

	if inputIndex >= inputCount {
		panic(fmt.Sprintf(
			"insertUnlockingScript: input index %d out of range (%d inputs)",
			inputIndex, inputCount,
		))
	}

	for i := 0; i < inputCount; i++ {
		// Skip prevTxid (32 bytes = 64 hex chars)
		pos += 64
		// Skip prevOutputIndex (4 bytes = 8 hex chars)
		pos += 8

		// Read scriptSig length
		scriptLen, slLen := readVarIntHex(txHex, pos)

		if i == inputIndex {
			// Build the replacement: new varint length + new script data
			newScriptByteLen := len(unlockScript) / 2
			newVarInt := writeVarIntHex(newScriptByteLen)

			before := txHex[:pos]
			after := txHex[pos+slLen+scriptLen*2:]
			return before + newVarInt + unlockScript + after
		}

		// Skip this input's scriptSig + sequence (4 bytes = 8 hex chars)
		pos += slLen + scriptLen*2 + 8
	}

	panic(fmt.Sprintf(
		"insertUnlockingScript: input index %d out of range",
		inputIndex,
	))
}

// readVarIntHex reads a Bitcoin varint from a hex string at the given position.
// Returns the decoded value and the number of hex characters consumed. It is
// readVarintBytes over the decoded prefix, so the two readers cannot disagree
// (all 8 bytes of a 0xff varint are read; non-minimal encodings are accepted).
// A string too short for its varint prefix, or a value that does not fit an
// int, panics with a readVarIntHex message (there is no error return and the
// only caller, the deprecated InsertUnlockingScript, already panics on
// malformed input).
func readVarIntHex(h string, pos int) (int, int) {
	if pos < 0 || pos > len(h) {
		panic(fmt.Sprintf("readVarIntHex: position %d out of range (len %d)", pos, len(h)))
	}
	end := pos + 18 // a varint is at most 9 bytes
	if end > len(h) {
		end = len(h)
	}
	end -= (end - pos) % 2
	raw, err := hex.DecodeString(h[pos:end])
	if err != nil {
		panic(fmt.Sprintf("readVarIntHex: %v", err))
	}
	v, n, err := readVarintBytes(raw, 0)
	if err != nil {
		panic(fmt.Sprintf("readVarIntHex: %v", err))
	}
	if v > uint64(math.MaxInt) {
		panic(fmt.Sprintf("readVarIntHex: value %d does not fit an int", v))
	}
	return int(v), n * 2
}

// writeVarIntHex encodes a number as a Bitcoin varint in hex.
func writeVarIntHex(n int) string {
	if n < 0xfd {
		return fmt.Sprintf("%02x", n)
	}
	if n <= 0xffff {
		lo := n & 0xff
		hi := (n >> 8) & 0xff
		return fmt.Sprintf("fd%02x%02x", lo, hi)
	}
	if n <= 0xffffffff {
		return "fe" + toLittleEndian32(n)
	}
	panic("writeVarIntHex: value too large")
}
