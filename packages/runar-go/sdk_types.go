package runar

import (
	"bytes"
	"encoding/json"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// ---------------------------------------------------------------------------
// SDK types for deploying and interacting with compiled Runar contracts on BSV
// ---------------------------------------------------------------------------

// UTXO represents an unspent transaction output.
type UTXO struct {
	Txid        string `json:"txid"`
	OutputIndex int    `json:"outputIndex"`
	Satoshis    int64  `json:"satoshis"`
	Script      string `json:"script"` // hex-encoded locking script
}

// TransactionData represents a parsed Bitcoin transaction (data shape for getTransaction return).
type TransactionData struct {
	Txid     string     `json:"txid"`
	Version  int        `json:"version"`
	Inputs   []TxInput  `json:"inputs"`
	Outputs  []TxOutput `json:"outputs"`
	Locktime int        `json:"locktime"`
	Raw      string     `json:"raw,omitempty"`
}

// TxInput represents a transaction input.
type TxInput struct {
	Txid        string `json:"txid"`
	OutputIndex int    `json:"outputIndex"`
	Script      string `json:"script"` // hex-encoded scriptSig
	Sequence    uint32 `json:"sequence"`
}

// TxOutput represents a transaction output.
type TxOutput struct {
	Satoshis int64  `json:"satoshis"`
	Script   string `json:"script"` // hex-encoded locking script
}

// DeployOptions specifies options for deploying a contract.
type DeployOptions struct {
	Satoshis      int64  `json:"satoshis"`
	ChangeAddress string `json:"changeAddress,omitempty"`

	// FundingSigner is the signer whose coins fund the deploy (issue #134). The
	// SDK looks up the funding UTXOs at this signer's address and signs those
	// inputs with it. ChangeAddress is then required: the SDK does not guess who
	// gets the change (F-0072). nil → the connected signer.
	FundingSigner Signer `json:"-"`

	// AcknowledgeUnsound names the builtins the caller accepts despite the
	// compiler not claiming they are sound (R-062). Required — naming each one
	// — when the artifact declares UnsoundPrimitives; ignored otherwise.
	AcknowledgeUnsound []string `json:"acknowledgeUnsound,omitempty"`
}

// CallOptions specifies options for calling a contract method.
type CallOptions struct {
	Satoshis      int64                  `json:"satoshis,omitempty"`
	ChangeAddress string                 `json:"changeAddress,omitempty"`
	ChangePubKey  string                 `json:"changePubKey,omitempty"` // Override public key for change output (hex-encoded). Defaults to signer's pubkey.
	NewState      map[string]interface{} `json:"newState,omitempty"`

	// Multiple continuation outputs for multi-output methods (e.g., transfer).
	// Each entry specifies the satoshis and state for one output UTXO.
	// When provided, replaces the single continuation output from NewState.
	Outputs []OutputSpec `json:"outputs,omitempty"`

	// Additional contract UTXOs to include as inputs (e.g., for merge, swap,
	// or any multi-input spending pattern). Each UTXO's unlocking script uses
	// the same method and args as the primary call, with OP_PUSH_TX and Sig
	// auto-computed per input.
	AdditionalContractInputs []*UTXO `json:"additionalContractInputs,omitempty"`

	// Per-input args for additional contract inputs. When provided,
	// AdditionalContractInputArgs[i] overrides args for AdditionalContractInputs[i].
	// Sig params (nil) are still auto-computed per input.
	AdditionalContractInputArgs [][]interface{} `json:"additionalContractInputArgs,omitempty"`

	// Terminal outputs for methods that verify exact output structure via
	// extractOutputHash(). When set, the transaction is built with ONLY
	// the contract UTXO as input (no funding inputs, no change output).
	// The fee comes from the contract balance: all input value above these
	// outputs is fee, and a fee far above the estimate is refused unless
	// AllowHighFee is set (F-0071). The contract is considered
	// fully spent after this call (currentUtxo becomes nil).
	TerminalOutputs []TerminalOutput `json:"terminalOutputs,omitempty"`

	// Additional funding UTXOs to include as P2PKH inputs for terminal
	// method calls. Enables terminal methods to receive additional funds
	// when the contract's own balance is insufficient for outputs + fees.
	// There is no change output: the surplus is fee (see AllowHighFee).
	FundingUtxos []UTXO `json:"fundingUtxos,omitempty"`

	// Groth16WAWitness is the prover-supplied witness bundle for a Mode 3
	// stateful contract whose method begins with a call to
	// runar.AssertGroth16WitnessAssistedWithMSM. When set, the SDK splices the
	// witness's stack pushes into the unlocking script ON TOP of the
	// regular ABI argument pushes (i.e., immediately before the method
	// selector), so the verifier preamble in the locking script consumes
	// them before the method body sees its declared parameters.
	//
	// nil for normal Rúnar contract calls. The witness is generated
	// off-chain via bn254witness.BuildFromProofWithInputs from a real
	// Groth16 proof + the same VK that was baked into the contract at
	// compile time via CompileOptions.Groth16WAVKey.
	//
	// Not supported together with TerminalOutputs: PrepareCall returns an
	// error rather than silently dropping the witness.
	Groth16WAWitness *bn254witness.Witness `json:"-"`

	// DataOutputs is an optional explicit override for data outputs
	// emitted via this.addDataOutput(...) in the method body. When nil,
	// the SDK resolves data outputs automatically by running the ANF
	// interpreter on the method body (the common case). Pass a non-nil
	// slice to bypass the interpreter — useful when the caller already
	// knows the exact (satoshis, script) pairs and does not want the SDK
	// to re-derive them from method arguments.
	DataOutputs []ContractOutput `json:"dataOutputs,omitempty"`

	// Locktime overrides the call tx's nLockTime field. nil → SDK uses 0
	// (legacy behavior, preserves existing contracts). Set for contracts that
	// assert extractLocktime(preimage) >= deadline (e.g. auction close/claim).
	// Threaded through both the non-terminal and terminal call-tx build sites.
	Locktime *uint32 `json:"locktime,omitempty"`

	// Sequence overrides the nSequence written onto EVERY input of the call tx
	// (issue #131). Defaults are zero-config: when Locktime is set and non-zero,
	// sequence defaults to 0xfffffffe (non-final, so consensus actually enforces
	// nLockTime); otherwise it stays 0xffffffff (final, legacy). Set explicitly
	// only for RBF or custom relative-locktime scenarios. Threaded through the
	// non-terminal and terminal call-tx build sites.
	Sequence *uint32 `json:"sequence,omitempty"`

	// MaxFundingInputs caps the number of P2PKH funding inputs added to a
	// non-terminal call tx (issue #133). Funding is chosen by smallest-
	// sufficient, largest-first selection (the same SelectUtxos strategy deploy
	// uses). If covering the outputs + fee would need more than this many
	// inputs, the call fails loudly rather than silently sweeping the wallet.
	// nil → no cap.
	MaxFundingInputs *int `json:"maxFundingInputs,omitempty"`

	// FundingSigner is the signer whose coins fund the call (issue #134). The SDK
	// looks up the funding UTXOs at this signer's address and signs those inputs
	// (and FeeUtxo / FundingUtxos) with it. ChangeAddress is then required,
	// unless TerminalOutputs is set: that call has no change output (F-0072). The
	// covenant of a stateful method pays the change to that address too, so
	// ChangePubKey is not needed. The method's own Sig args are still signed by
	// the connected signer. nil → the connected signer.
	FundingSigner Signer `json:"-"`

	// FeeUtxo is a single plain P2PKH UTXO added to a terminal call tx purely to
	// pay the miner fee (issue #118). A true terminal method pays out the full
	// contract balance, so fee would be 0 and ARC rejects; the covenant asserts
	// its exact output set, so no change output can absorb a fee. The fee input
	// is added BEFORE the OP_PUSH_TX preimage is computed (so hashPrevouts covers
	// it) and is consumed entirely as fee — no change output is created. Signed
	// with FundingSigner ?? signer. The covenant's output assertions are
	// untouched. nil → no fee input.
	FeeUtxo *UTXO `json:"feeUtxo,omitempty"`

	// AllowHighFee (F-0071): a call with TerminalOutputs has no change output, so
	// all input value above the outputs is miner fee. The call is refused when
	// that fee is above max(50,000 sats, 10 * the fee estimate at the provider's
	// rate, or at 100 sat/KB if that is higher). Set this to pay such a fee on
	// purpose.
	AllowHighFee bool `json:"allowHighFee,omitempty"`
}

// TerminalOutput specifies an exact output for a terminal method call.
type TerminalOutput struct {
	ScriptHex string `json:"scriptHex"`
	Satoshis  int64  `json:"satoshis"`
}

// OutputSpec specifies a single continuation output for multi-output calls.
type OutputSpec struct {
	Satoshis int64                  `json:"satoshis"`
	State    map[string]interface{} `json:"state"`
}

// PreparedCall holds all data from a prepared (but not yet signed) method call.
// Public fields are for external signer coordination. Internal fields (lowercase)
// are consumed by FinalizeCall().
type PreparedCall struct {
	// Public: callers use these to coordinate external signing
	//
	// N-213: there is deliberately NO OpPushTxSig field. Post-BUG-100 the
	// OP_PUSH_TX signature is derived ON-CHAIN from Preimage — buildStatefulPrefix's
	// signature parameter is accepted for call-site compatibility but ignored
	// (see its "_ = opSigHex" discard), so there was nothing for an external
	// signer to produce or push here. Mirrors F-369's TS fix.
	// F-0083: with no covenant preimage Sighash is still the input-0
	// ALL|FORKID digest for the method's Sig(s), or "" when the method
	// executes an OP_CODESEPARATOR and the artifact does not record the script
	// part (subscript unknown; fail closed). It equals hash256(Preimage) only
	// when the preimage is ALL|FORKID and covers the same script part as the
	// Sig (F-0204, artifact ScriptCodeParams).
	Sighash    string `json:"sighash"`    // 64-char hex — the BIP-143 digest external signers ECDSA-sign directly
	Preimage   string `json:"preimage"`   // hex — full BIP-143 preimage
	TxHex      string `json:"txHex"`      // hex — built TX (for backward compat / JSON serialization)
	SigIndices []int  `json:"sigIndices"` // which user-visible arg positions need external Sig values

	// Internal — consumed by FinalizeCall()
	methodName        string
	resolvedArgs      []interface{}
	methodSelectorHex string
	isStateful        bool
	// parentStateful is true when the contract extends StatefulSmartContract
	// (from artifact ParentClass), independent of whether it has mutable
	// state fields. Gates the issue-#42/#44 terminal sighash subscript trim.
	parentStateful       bool
	isTerminal           bool
	needsOpPushTx        bool
	methodNeedsChange    bool
	methodUsesCodePart   bool
	changePKHHex         string
	changeAmount         int64
	methodNeedsNewAmount bool
	newAmount            int64
	preimageIndex        int
	contractUtxo         UTXO
	newLockingScript     string
	newSatoshis          int64
	hasMultiOutput       bool
	contractOutputs      []ContractOutput
	codeSepIdx           int // adjusted OP_CODESEPARATOR byte offset, -1 if none
	sigSepIdx            int // the same for the script part the user Sigs cover, -1 = whole script

	// The post-call state (D12 SDK-F1/F2): PrepareCall leaves the tracked
	// state untouched and FinalizeCall commits this on a successful broadcast
	// (also on a retried FinalizeCall of the same PreparedCall).
	stateAfter map[string]interface{}

	// Mode 3: pre-encoded witness-assisted Groth16 prover bundle hex,
	// spliced into the unlock script BEFORE the stateful prefix so the
	// witness items end up at the deepest stack positions (with q at
	// the bottom). FinalizeCall must replay the same splice when it
	// rebuilds the primary unlock from this PreparedCall, otherwise
	// the witness ends up missing and the verifier preamble fails.
	groth16WAWitnessHex string

	// Pre-resolved intent-intrinsic witness hex (PUSHDATA-encoded
	// `_prevOutScript_*` followed by `_serialisedOutputs`, ABI order).
	// Empty when the method has no auto-injected intent params.
	intentWitnessHex string
}

// ---------------------------------------------------------------------------
// Artifact types (compiled contract output)
// ---------------------------------------------------------------------------

// Groth16WAMeta records metadata about a witness-assisted Groth16 verifier
// artifact produced by the `runarc groth16-wa` compiler backend. Downstream
// consumers can sanity-check NumPubInputs and VKDigest to confirm which VK
// was baked into the script without having to re-derive anything from the
// raw script bytes.
type Groth16WAMeta struct {
	// NumPubInputs is the number of public inputs the Groth16 circuit
	// was parameterised with. Matches `vk.numPubInputs` from the input
	// VK JSON.
	NumPubInputs int `json:"numPubInputs"`

	// VKDigest is the SHA-256 hex of the RAW bytes of the source VK JSON
	// file (not a canonical form). It is a pure reproducibility marker:
	// if two artifacts share a VKDigest, they were compiled from
	// byte-identical VK files. It is NOT a cryptographic commitment to
	// the VK semantics and should not be used for anything load-bearing.
	VKDigest string `json:"vkDigest"`
}

// RunarArtifact is the compiled output of a Runar compiler.
type RunarArtifact struct {
	Version         string `json:"version"`
	CompilerVersion string `json:"compilerVersion"`
	ContractName    string `json:"contractName"`
	// ParentClass is the base class the source contract extends. It is the
	// authoritative stateful signal for the issue-#42/#44 terminal sighash
	// subscript trim: a StatefulSmartContract with zero mutable fields still
	// needs the trim even though StateFields is empty. Older artifacts that
	// predate this field leave it empty.
	ParentClass          string             `json:"parentClass,omitempty"`
	ABI                  ABI                `json:"abi"`
	Script               string             `json:"script"`
	ASM                  string             `json:"asm"`
	StateFields          []StateField       `json:"stateFields,omitempty"`
	ConstructorSlots     []ConstructorSlot  `json:"constructorSlots,omitempty"`
	CodeSepIndexSlots    []CodeSepIndexSlot `json:"codeSepIndexSlots,omitempty"`
	CodePartLenSlots     []CodePartLenSlot  `json:"codePartLenSlots,omitempty"`
	BuildTimestamp       string             `json:"buildTimestamp"`
	CodeSeparatorIndex   *int               `json:"codeSeparatorIndex,omitempty"`
	CodeSeparatorIndices []int              `json:"codeSeparatorIndices,omitempty"`
	ANF                  *ANFProgram        `json:"anf,omitempty"`

	// Groth16WA is populated only for artifacts produced by the
	// `runarc groth16-wa` backend. Nil for normal Rúnar contract
	// compilations.
	Groth16WA *Groth16WAMeta `json:"groth16WA,omitempty"`

	// UnsoundPrimitives names the builtins this script reaches that the
	// compiler does not claim are sound (R-062). Empty for every ordinary
	// contract; see sdk_unsound_primitives.go.
	UnsoundPrimitives []string `json:"unsoundPrimitives,omitempty"`

	// PqPubKeyParams (PQ-F1) lists the constructor params passed directly as
	// a post-quantum verifier's public key, with the exact byte length each
	// needs. NewRunarContract refuses a wrong-length value.
	PqPubKeyParams []PqPubKeyParam `json:"pqPubKeyParams,omitempty"`

	// ScriptCodeParams (F-0204) says which part of the locking script each Sig
	// and SigHashPreimage param is checked against. Absent in artifacts written
	// before the field existed; Call and PrepareCall then infer it as before.
	ScriptCodeParams []ScriptCodeParam `json:"scriptCodeParams,omitempty"`
	// ScriptCodePaths (F-0204) lists, for a method whose Sig params cover
	// different parts, the Sig params that one path checks together.
	ScriptCodePaths []ScriptCodePath `json:"scriptCodePaths,omitempty"`

	// LeanCertificate records the zero-compiler-axiom Lean 4 soundness theorem
	// that certified byte-for-byte script parity and semantics preservation.
	LeanCertificate *LeanCertificate `json:"leanCertificate,omitempty"`
}

// LeanCertificate records the Lean 4 proof certificate attached by `runarVerify`.
type LeanCertificate struct {
	Theorem           string `json:"theorem"`
	Deployment        string `json:"deployment"`
	Fold              string `json:"fold"`
	CompilerAxioms    int    `json:"compilerAxioms"`
	NativeDecideInTCB bool   `json:"nativeDecideInTCB"`
	ScriptSha256      string `json:"scriptSha256,omitempty"`
}

// PqPubKeyParam is one entry of RunarArtifact.PqPubKeyParams: Index is the
// param's position in abi.constructor.params, Scheme the verifier builtin.
type PqPubKeyParam struct {
	Index  int    `json:"index"`
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	Length int    `json:"length"`
}

// ScriptCodePath is one entry of RunarArtifact.ScriptCodePaths. Empty Params:
// which Sigs are checked together is not known.
type ScriptCodePath struct {
	Method string   `json:"method"`
	Params []string `json:"params"`
}

// ScriptCodeParam is one entry of RunarArtifact.ScriptCodeParams: Separator is
// the position in CodeSeparatorIndices of the last OP_CODESEPARATOR executed
// before the check of Param, -1 when none was (the whole script), -2 when the
// param is checked against more than one part (no single digest covers it).
type ScriptCodeParam struct {
	Method    string `json:"method"`
	Param     string `json:"param"`
	Separator int    `json:"separator"`
}

// ABI describes the contract's public interface.
type ABI struct {
	Constructor ABIConstructor `json:"constructor"`
	Methods     []ABIMethod    `json:"methods"`
}

// ABIConstructor describes the constructor parameters.
type ABIConstructor struct {
	Params []ABIParam `json:"params"`
}

// ABIMethod describes a contract method.
type ABIMethod struct {
	Name       string     `json:"name"`
	Params     []ABIParam `json:"params"`
	IsPublic   bool       `json:"isPublic"`
	IsTerminal *bool      `json:"isTerminal,omitempty"`
	// UsesCodePart: unlocking script is prefixed with _codePart (issue #100).
	UsesCodePart *bool `json:"usesCodePart,omitempty"`
	// SigHashType: the BIP-143 sighash type this method's preimage is built
	// under (from a @sighash directive, issue #123), e.g. 0x43 for
	// SINGLE|FORKID. Absent = default ALL|FORKID (0x41).
	SigHashType *int `json:"sigHashType,omitempty"`
}

// ABIFixedArray describes the fixed-array shape of a grouped ABI
// parameter or state field. `ElementType` is the immediate child type
// (possibly itself a nested `FixedArray<...>` string) and
// `SyntheticNames` is the flat leaf list in declaration order.
type ABIFixedArray struct {
	ElementType    string   `json:"elementType"`
	Length         int      `json:"length"`
	SyntheticNames []string `json:"syntheticNames"`
}

// ABIParam describes a single parameter.
type ABIParam struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	FixedArray *ABIFixedArray `json:"fixedArray,omitempty"`
}

// StateField describes a state field in a stateful contract.
type StateField struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Index is the declaration position among ALL (expanded) properties,
	// initialized ones included. Ordering only: it is not a
	// constructor-argument position (F-0182).
	Index int `json:"index"`
	// CtorParamIndex (F-0182) is the position in ABI.Constructor.Params of
	// the argument that seeds this field at deploy. The compiler sets it
	// exactly when InitialValue is absent.
	CtorParamIndex *int           `json:"ctorParamIndex,omitempty"`
	InitialValue   interface{}    `json:"initialValue,omitempty"`
	FixedArray     *ABIFixedArray `json:"fixedArray,omitempty"`
	// Invariant (#244): no public method can change this field, so every
	// continuation the contract builds carries the value over. False means
	// "may change, or not known". It says nothing about raw or data outputs.
	Invariant bool `json:"invariant,omitempty"`
}

// UnmarshalJSON keeps the numbers of a numeric (numericArgTypes) initialValue exact, as
// json.Number, whether the field is a scalar or a (nested) FixedArray. The Go
// compiler writes them as bare JSON numbers, and the default float64 rounds
// anything above 2^53 (F-0447). Other fields decode as usual.
func (f *StateField) UnmarshalJSON(data []byte) error {
	type plain StateField
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	if leaf := unwrapFixedArrayLeaf(p.Type); p.InitialValue != nil && numericArgTypes[leaf] {
		var raw struct {
			InitialValue json.RawMessage `json:"initialValue"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw.InitialValue))
		dec.UseNumber()
		var exact interface{}
		if err := dec.Decode(&exact); err != nil {
			return err
		}
		p.InitialValue = exact
	}
	*f = StateField(p)
	return nil
}

// ConstructorSlot describes where a constructor parameter placeholder
// resides in the compiled script (byte offset of the OP_0 placeholder).
type ConstructorSlot struct {
	ParamIndex int `json:"paramIndex"`
	ByteOffset int `json:"byteOffset"`
	// FixedValueByteLength, when set, is the exact number of bytes every
	// deployment pushes at this slot (MatchesArtifact checks it).
	FixedValueByteLength *int `json:"fixedValueByteLength,omitempty"`
}

// CodeSepIndexSlot describes where a codeSeparatorIndex placeholder (OP_0)
// resides in the template script. The SDK substitutes these at deployment
// time with the adjusted codeSeparatorIndex value that accounts for
// constructor arg expansion.
type CodeSepIndexSlot struct {
	ByteOffset   int `json:"byteOffset"`
	CodeSepIndex int `json:"codeSepIndex"`
}

// CodePartLenSlot (N-051) is a `verify_code_part_len` length field whose value
// is only known at deploy time. ByteOffset is the TEMPLATE offset of the first
// of the 4 little-endian length bytes (the byte after the `04` push opcode);
// the SDK writes the deployed code-part length there.
type CodePartLenSlot struct {
	ByteOffset int `json:"byteOffset"`
}
