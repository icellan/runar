package frontend

import (
	"fmt"
	"math/big"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/compilers/go/ir"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// TypeCheckResult holds the output of the type checking pass.
type TypeCheckResult struct {
	Contract *ContractNode // same AST, types verified
	Errors   []Diagnostic
}

// ErrorStrings returns error messages as strings (for backward compatibility).
func (r *TypeCheckResult) ErrorStrings() []string {
	result := make([]string, len(r.Errors))
	for i, d := range r.Errors {
		result[i] = d.FormatMessage()
	}
	return result
}

// TypeCheck type-checks a Rúnar AST. Returns the same AST plus any errors.
func TypeCheck(contract *ContractNode) *TypeCheckResult {
	return TypeCheckWithOptions(contract, TypeCheckOptions{})
}

// TypeCheckOptions carries facts from outside the source that a typecheck
// rule depends on. The zero value is the fail-closed default.
type TypeCheckOptions struct {
	// Groth16WAPinnedSlots holds the public-input slots that the vk.json the
	// contract will be compiled with (CompileOptions.Groth16WAVKey /
	// --groth16-wa-vk) pins with pinnedPublicInputs. A caller with no vk.json
	// in hand (runar.CompileCheck) leaves it empty, so a method that needs
	// those pins to bind its statement is refused there.
	Groth16WAPinnedSlots [5]bool
}

// TypeCheckWithOptions is TypeCheck with the caller's TypeCheckOptions.
func TypeCheckWithOptions(contract *ContractNode, opts TypeCheckOptions) *TypeCheckResult {
	// D12 FE-F1: every typed operator gets the slot the checker records its
	// operand family in (see operand_slots.go).
	allocateOperandSlots(contract)
	checker := newTypeChecker(contract)

	checker.checkPropertyInitializers()
	checker.checkConstructor()
	for _, method := range contract.Methods {
		checker.checkMethod(method)
	}
	checker.errors = append(checker.errors, checkPreimageCheckedOnEveryPath(contract)...)
	checker.errors = append(checker.errors, checkExtractorsReadCheckedPreimages(contract)...)
	checker.errors = append(checker.errors, checkGroth16WAStatementBound(contract, opts.Groth16WAPinnedSlots)...)

	return &TypeCheckResult{
		Contract: contract,
		Errors:   checker.errors,
	}
}

// ---------------------------------------------------------------------------
// Built-in function signatures
// ---------------------------------------------------------------------------

type funcSig struct {
	params     []string
	returnType string
}

var builtinFunctions = map[string]funcSig{
	"sha256":            {params: []string{"ByteString"}, returnType: "Sha256"},
	"ripemd160":         {params: []string{"ByteString"}, returnType: "Ripemd160"},
	"hash160":           {params: []string{"ByteString"}, returnType: "Ripemd160"},
	"hash256":           {params: []string{"ByteString"}, returnType: "Sha256"},
	"checkSig":          {params: []string{"Sig", "PubKey"}, returnType: "boolean"},
	"checkMultiSig":     {params: []string{"Sig[]", "PubKey[]"}, returnType: "boolean"},
	"assert":            {params: []string{"boolean"}, returnType: "void"},
	"len":               {params: []string{"ByteString"}, returnType: "bigint"},
	"cat":               {params: []string{"ByteString", "ByteString"}, returnType: "ByteString"},
	"substr":            {params: []string{"ByteString", "bigint", "bigint"}, returnType: "ByteString"},
	"num2bin":           {params: []string{"bigint", "bigint"}, returnType: "ByteString"},
	"bin2num":           {params: []string{"ByteString"}, returnType: "bigint"},
	"checkPreimage":     {params: []string{"SigHashPreimage"}, returnType: "boolean"},
	"verifyRabinSig":    {params: []string{"ByteString", "RabinSig", "ByteString", "RabinPubKey"}, returnType: "boolean"},
	"verifyWOTS":        {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifyWOTSPlus":    {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySLHDSA_SHA2_128s": {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySLHDSA_SHA2_128f": {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySLHDSA_SHA2_192s": {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySLHDSA_SHA2_192f": {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySLHDSA_SHA2_256s": {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySLHDSA_SHA2_256f": {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"verifySP1FRI":       {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"ecAdd":              {params: []string{"Point", "Point"}, returnType: "Point"},
	"ecMul":              {params: []string{"Point", "bigint"}, returnType: "Point"},
	"ecMulGen":           {params: []string{"bigint"}, returnType: "Point"},
	"ecNegate":           {params: []string{"Point"}, returnType: "Point"},
	"ecOnCurve":          {params: []string{"Point"}, returnType: "boolean"},
	"ecModReduce":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"ecEncodeCompressed": {params: []string{"Point"}, returnType: "ByteString"},
	"ecMakePoint":        {params: []string{"bigint", "bigint"}, returnType: "Point"},
	"ecPointX":           {params: []string{"Point"}, returnType: "bigint"},
	"ecPointY":           {params: []string{"Point"}, returnType: "bigint"},
	// Elliptic curve operations (P-256 / NIST P-256 / secp256r1)
	"p256Add":              {params: []string{"P256Point", "P256Point"}, returnType: "P256Point"},
	"p256Mul":              {params: []string{"P256Point", "bigint"}, returnType: "P256Point"},
	"p256MulGen":           {params: []string{"bigint"}, returnType: "P256Point"},
	"p256Negate":           {params: []string{"P256Point"}, returnType: "P256Point"},
	"p256OnCurve":          {params: []string{"P256Point"}, returnType: "boolean"},
	"p256EncodeCompressed": {params: []string{"P256Point"}, returnType: "ByteString"},
	"verifyECDSA_P256":     {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	// Elliptic curve operations (P-384 / NIST P-384 / secp384r1)
	"p384Add":              {params: []string{"P384Point", "P384Point"}, returnType: "P384Point"},
	"p384Mul":              {params: []string{"P384Point", "bigint"}, returnType: "P384Point"},
	"p384MulGen":           {params: []string{"bigint"}, returnType: "P384Point"},
	"p384Negate":           {params: []string{"P384Point"}, returnType: "P384Point"},
	"p384OnCurve":          {params: []string{"P384Point"}, returnType: "boolean"},
	"p384EncodeCompressed": {params: []string{"P384Point"}, returnType: "ByteString"},
	"verifyECDSA_P384":     {params: []string{"ByteString", "ByteString", "ByteString"}, returnType: "boolean"},
	"sha256Compress":    {params: []string{"ByteString", "ByteString"}, returnType: "ByteString"},
	"sha256Finalize":    {params: []string{"ByteString", "ByteString", "bigint"}, returnType: "ByteString"},
	"blake3Compress":    {params: []string{"ByteString", "ByteString"}, returnType: "ByteString"},
	"blake3Hash":        {params: []string{"ByteString"}, returnType: "ByteString"},
	"bbFieldAdd":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"bbFieldSub":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"bbFieldMul":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"bbFieldInv":        {params: []string{"bigint"}, returnType: "bigint"},
	"bbExt4Mul0":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Mul1":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Mul2":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Mul3":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Inv0":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Inv1":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Inv2":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bbExt4Inv3":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbFieldAdd":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"kbFieldSub":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"kbFieldMul":        {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"kbFieldInv":        {params: []string{"bigint"}, returnType: "bigint"},
	"kbExt4Mul0":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Mul1":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Mul2":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Mul3":        {params: []string{"bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Inv0":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Inv1":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Inv2":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"kbExt4Inv3":        {params: []string{"bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bn254FieldAdd":     {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"bn254FieldSub":     {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"bn254FieldMul":     {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"bn254FieldInv":     {params: []string{"bigint"}, returnType: "bigint"},
	"bn254FieldNeg":     {params: []string{"bigint"}, returnType: "bigint"},
	"bn254G1Add":        {params: []string{"Point", "Point"}, returnType: "Point"},
	"bn254G1ScalarMul":  {params: []string{"Point", "bigint"}, returnType: "Point"},
	"bn254G1Negate":     {params: []string{"Point"}, returnType: "Point"},
	"bn254G1OnCurve":    {params: []string{"Point"}, returnType: "boolean"},
	"bn254Pairing":        {params: []string{"Point", "bigint", "bigint", "bigint", "bigint"}, returnType: "bigint"},
	"bn254MultiPairing4": {params: []string{"Point", "bigint", "bigint", "bigint", "bigint", "Point", "bigint", "bigint", "bigint", "bigint", "Point", "bigint", "bigint", "bigint", "bigint", "Point", "bigint", "bigint", "bigint", "bigint"}, returnType: "boolean"},
	"bn254MultiPairing3": {params: []string{
		"Point", "bigint", "bigint", "bigint", "bigint",
		"Point", "bigint", "bigint", "bigint", "bigint",
		"Point", "bigint", "bigint", "bigint", "bigint",
		"bigint", "bigint", "bigint", "bigint", "bigint", "bigint",
		"bigint", "bigint", "bigint", "bigint", "bigint", "bigint",
	}, returnType: "boolean"},
	// groth16Verify is intentionally omitted — it cannot be lowered to stack ops
	// directly. Contracts must use bn254MultiPairing4 with explicit proof
	// preparation (see Groth16Verifier.runar.go for the correct pattern).
	//
	// assertGroth16WitnessAssisted (the raw witness-assisted verifier) is
	// kept in this table so the name stays known — ir.BuiltinArity mirrors
	// it (R-163) — but every call is REFUSED in inferExprType (GK-BUG-006):
	// that verifier never sees the public inputs, so it accepts an honest
	// proof of any statement the spender picks.
	"assertGroth16WitnessAssisted": {params: []string{}, returnType: "void"},
	// assertGroth16WitnessAssistedWithMSM is the Mode 3 entry: it takes no
	// Rúnar args and returns void. The codegen recognises a method body
	// containing this call as needing the witness-assisted Groth16 verifier
	// as a method-entry preamble that also recomputes the SP1 MSM on-chain
	// and binds the 5 public-input scalars (expose them with
	// groth16PublicInput, or pin them in the vk.json). The verifying key is
	// supplied at compile time via CompileOptions.Groth16WAVKey, and the
	// prover-side witness bundle is pushed onto the stack at spend time by
	// the SDK helper before the regular ABI argument pushes.
	"assertGroth16WitnessAssistedWithMSM": {params: []string{}, returnType: "void"},
	// groth16PublicInput reads one of the 5 SP1 public-input scalars left
	// on the stack by the MSM-binding preamble. Parameter must be a
	// constant in [0, 4]; the typechecker only enforces the type here.
	"groth16PublicInput": {params: []string{"bigint"}, returnType: "bigint"},
	"merkleRootSha256":      {params: []string{"ByteString", "ByteString", "bigint", "bigint"}, returnType: "ByteString"},
	"merkleRootHash256":     {params: []string{"ByteString", "ByteString", "bigint", "bigint"}, returnType: "ByteString"},
	// Variable arity: 8 leaf + depth*8 proof + index + depth; validated in
	// checkCallArgs. The Poseidon2 root is EIGHT KoalaBear elements; the single
	// declared `bigint` is the base-2^32 packing of all eight (root_7 most
	// significant), emitted by codegen EmitPoseidon2RootPack. The packing is
	// injective (each limb < p < 2^32), so comparing the result against an
	// expected value authenticates the WHOLE root. It used to be root_7 alone
	// — a ~31-bit check (CL-BUG-099).
	"merkleRootPoseidon2KB": {params: nil, returnType: "bigint"},
	"abs":               {params: []string{"bigint"}, returnType: "bigint"},
	"min":               {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"max":               {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"within":            {params: []string{"bigint", "bigint", "bigint"}, returnType: "boolean"},
	"safediv":           {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"safemod":           {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"clamp":             {params: []string{"bigint", "bigint", "bigint"}, returnType: "bigint"},
	"sign":              {params: []string{"bigint"}, returnType: "bigint"},
	"pow":               {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"mulDiv":            {params: []string{"bigint", "bigint", "bigint"}, returnType: "bigint"},
	"percentOf":         {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"sqrt":              {params: []string{"bigint"}, returnType: "bigint"},
	"gcd":               {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"divmod":            {params: []string{"bigint", "bigint"}, returnType: "bigint"},
	"log2":              {params: []string{"bigint"}, returnType: "bigint"},
	"bool":              {params: []string{"bigint"}, returnType: "boolean"},
	"reverseBytes":      {params: []string{"ByteString"}, returnType: "ByteString"},
	"split":             {params: []string{"ByteString", "bigint"}, returnType: "ByteString"},
	"left":              {params: []string{"ByteString", "bigint"}, returnType: "ByteString"},
	"right":             {params: []string{"ByteString", "bigint"}, returnType: "ByteString"},
	"int2str":           {params: []string{"bigint", "bigint"}, returnType: "ByteString"},
	"toByteString":      {params: []string{"ByteString"}, returnType: "ByteString"},
	"exit":              {params: []string{"boolean"}, returnType: "void"},
	"pack":              {params: []string{"bigint"}, returnType: "ByteString"},
	"unpack":            {params: []string{"ByteString"}, returnType: "bigint"},
	"extractVersion":       {params: []string{"SigHashPreimage"}, returnType: "bigint"},
	"extractHashPrevouts":  {params: []string{"SigHashPreimage"}, returnType: "Sha256"},
	"extractHashSequence":  {params: []string{"SigHashPreimage"}, returnType: "Sha256"},
	"extractOutpoint":      {params: []string{"SigHashPreimage"}, returnType: "ByteString"},
	"extractInputIndex":    {params: []string{"SigHashPreimage"}, returnType: "bigint"},
	"extractScriptCode":    {params: []string{"SigHashPreimage"}, returnType: "ByteString"},
	"extractAmount":        {params: []string{"SigHashPreimage"}, returnType: "bigint"},
	"extractSequence":      {params: []string{"SigHashPreimage"}, returnType: "bigint"},
	"extractOutputHash":    {params: []string{"SigHashPreimage"}, returnType: "Sha256"},
	"extractOutputs":       {params: []string{"SigHashPreimage"}, returnType: "Sha256"},
	"extractLocktime":      {params: []string{"SigHashPreimage"}, returnType: "bigint"},
	"extractSigHashType":   {params: []string{"SigHashPreimage"}, returnType: "bigint"},
	// P2PKH change-output serializer. The stateful continuation epilogue emits
	// this call itself (frontend/anf_lower.go), and codegen/stack.go has always
	// lowered it — this row is what makes it callable BY NAME, which the ts /
	// python / zig / ruby / java tiers have always allowed (N-055).
	"buildChangeOutput":    {params: []string{"ByteString", "bigint"}, returnType: "ByteString"},
	// Intent sub-covenant intrinsics (BSVM Phase 13). Witness-bridge wrappers
	// that compile down to standard primitives + auto-injected method params.
	// See docs/cross-covenant-pattern.md.
	//
	// First arg of extractPrevOutputScript / requireOutputP2PKH MUST be an
	// integer literal — enforced as a special case in checkCallArgs.
	"extractPrevOutputScript": {params: []string{"bigint", "ByteString"}, returnType: "ByteString"},
	"requireOutputP2PKH":      {params: []string{"bigint", "ByteString", "bigint"}, returnType: "void"},
	"currentBlockHeight":      {params: []string{}, returnType: "bigint"},
	// F-024 (R14): read-only view of the auto-injected `_newAmount` — the
	// satoshis of the default single-output state continuation.
	"continuationAmount": {params: []string{}, returnType: "bigint"},
}

// ContinuationAmountReadOnly is the one diagnostic every tier emits for a
// write to continuationAmount() (F-024 / R14).
const ContinuationAmountReadOnly = "continuationAmount() is read-only and cannot be assigned"

// refuseContinuationAmountWrite: continuationAmount() is a read-only view of
// the auto-injected `_newAmount`. Without this check an assignment to it would
// lower as a plain read and silently drop the write (F-024 / R14).
func (tc *typeChecker) refuseContinuationAmountWrite(target Expression) {
	if call, ok := target.(CallExpr); ok {
		if id, ok := call.Callee.(Identifier); ok && id.Name == "continuationAmount" {
			tc.addError(ContinuationAmountReadOnly)
		}
	}
}

// InvalidAssignmentTarget is the one diagnostic every tier emits for a write
// to a non-lvalue (F-0034).
const InvalidAssignmentTarget = "Invalid assignment target: only a local variable, a parameter, a contract property or an element of a FixedArray property can be assigned."

// refuseNonLvalueWrite (F-0034): a write (`=`, `op=`, `++`, `--`) whose target
// is not something that can be written. ANF lowering writes exactly three
// target kinds: a local or parameter (Identifier), a contract property
// (PropertyAccessExpr) and a FixedArray property element (IndexAccessExpr,
// whose root the validator checks). Every other target -- a ternary, an array
// pattern, a call, an arithmetic expression, a literal, a member chain -- was
// lowered as a READ of the target, so the write and, when it was the method's
// only one, the whole state continuation were dropped. A write to
// continuationAmount() keeps its own F-024 diagnostic.
//
// An index chain is an element only while it stays inside the root property's
// declared FixedArray nesting: `this.arr[i][0n] = v` on a 1-D `arr` indexes a
// bigint, which is not an lvalue, and was lowered as a read the same way.
// A byte `b[i]` of a ByteString is not an lvalue either (F-1420). For `=` and
// `op=` the validator refuses every root that is not a FixedArray property
// first (N-002); `++` and `--` are refused here.
func (tc *typeChecker) refuseNonLvalueWrite(target Expression) {
	switch t := target.(type) {
	case IndexAccessExpr:
		depth := 0
		var root Expression = t
		for {
			ia, ok := root.(IndexAccessExpr)
			if !ok {
				break
			}
			depth++
			root = ia.Object
		}
		typ := ""
		if pa, ok := root.(PropertyAccessExpr); ok {
			typ = tc.propTypes[pa.Property]
		}
		nesting := 0
		for strings.HasSuffix(typ, "[]") {
			nesting++
			typ = strings.TrimSuffix(typ, "[]")
		}
		if nesting == 0 || depth > nesting {
			tc.addError(InvalidAssignmentTarget)
		}
		return
	case Identifier, PropertyAccessExpr:
		return
	case CallExpr:
		if id, ok := t.Callee.(Identifier); ok && id.Name == "continuationAmount" {
			return
		}
	}
	tc.addError(InvalidAssignmentTarget)
}

// refuseBarePropertyWrite (F-0030): a write whose target is a bare identifier
// that names no local and no parameter but does name a contract property
// (`count = this.count + 1n`, a forgotten `this.`). Reading such a name resolves
// to the property, so the statement used to type as a property write, while ANF
// lowering bound a fresh local and emitted no update_prop: the write and, when
// it was the method's only one, the whole state continuation were dropped. A
// name that is not a property either is refused by the identifier arm
// ("Undefined variable"). `_` is the discard target.
func (tc *typeChecker) refuseBarePropertyWrite(target Expression, env *typeEnv) {
	id, ok := target.(Identifier)
	if !ok || id.Name == "_" {
		return
	}
	if _, declared := env.lookup(id.Name); declared {
		return
	}
	if _, isProp := tc.propTypes[id.Name]; !isProp {
		return
	}
	tc.addError(fmt.Sprintf("Assignment to undeclared variable '%s': it is a contract property, not a local variable or parameter. Write the property with its qualified name (this.%s).", id.Name, id.Name))
}

// ---------------------------------------------------------------------------
// Subtyping
// ---------------------------------------------------------------------------

// knownGlobals are names that resolve to neither a local, a builtin function
// nor a contract property, and are still legal: the `SigHash` namespace object
// and the three secp256k1 constants from runar-lang. They reach the typechecker
// as bare identifiers from every frontend. Before GK-BUG-009 the Identifier arm
// fell through to "<unknown>" for anything it did not recognise, so these were
// carried for free by the fall-through; once the fall-through raises an error
// they have to be listed, exactly as the TS reference tier lists them.
var knownGlobals = map[string]string{
	"SigHash": "<namespace>",
	"EC_P":    "bigint",
	"EC_N":    "bigint",
	"EC_G":    "Point",
}

var byteStringSubtypes = map[string]bool{
	"ByteString":     true,
	"PubKey":         true,
	"Sig":            true,
	"Sha256":         true,
	"Ripemd160":      true,
	"Addr":           true,
	"SigHashPreimage": true,
	"Point":          true,
	"P256Point":      true,
	"P384Point":      true,
}

var bigintSubtypes = map[string]bool{
	"bigint":      true,
	"RabinSig":    true,
	"RabinPubKey": true,
}

// isSubtype reports whether a value of type `actual` may be used where
// `expected` is required. It is the port of `isSubtype` in
// packages/runar-compiler/src/passes/03-typecheck.ts and must stay
// clause-for-clause identical to it.
//
// N-104: this tier used to carry only the `subtype -> base` direction of each
// family, so assignment inside a family worked one way and not the other:
// `const b: ByteString = pkh` compiled and `const h: Sha256 = pkh` did not,
// while the reference tier accepted both. Measured as a full bidirectional
// matrix over every ordered pair of family members in all seven tiers, 85 of
// 196 cells disagreed. The asymmetry was already known to be wrong at the
// callsites that tripped over it — this file used to carry a private
// `outputStateValueMatches` that re-added the missing clauses just for
// addOutput's state values — and four tiers had independently grown the same
// patch. The general predicate now carries them, and the patches are gone.
//
// Cross-family moves (a ByteString into a bigint slot or the reverse) are
// still refused here, in every tier; that is what conformance/negatives
// N02/N16/N17/N19/N21 pin.
func isSubtype(actual, expected string) bool {
	if actual == expected {
		return true
	}
	// <inferred> and <unknown> are compatible with anything
	if actual == "<inferred>" || actual == "<unknown>" {
		return true
	}
	if expected == "<inferred>" || expected == "<unknown>" {
		return true
	}
	// ByteString subtypes. BIDIRECTIONAL, and both-in-family — an Addr value
	// satisfies a Ripemd160 slot and vice versa. Mirrors isSubtype in
	// packages/runar-compiler/src/passes/03-typecheck.ts.
	if expected == "ByteString" && byteStringSubtypes[actual] {
		return true
	}
	if actual == "ByteString" && byteStringSubtypes[expected] {
		return true
	}
	if byteStringSubtypes[actual] && byteStringSubtypes[expected] {
		return true
	}
	// bigint subtypes — same shape.
	if expected == "bigint" && bigintSubtypes[actual] {
		return true
	}
	if actual == "bigint" && bigintSubtypes[expected] {
		return true
	}
	if bigintSubtypes[actual] && bigintSubtypes[expected] {
		return true
	}
	if strings.HasSuffix(expected, "[]") && strings.HasSuffix(actual, "[]") {
		return isSubtype(actual[:len(actual)-2], expected[:len(expected)-2])
	}
	return false
}

// stateSlot is one emitted state value: what the continuation actually carries.
type stateSlot struct {
	Name string
	Type TypeNode
}

// expandedStateSlots returns the mutable state as addOutput sees it — one entry
// per value the state continuation carries.
//
// N-107: ExpandFixedArrays (pass 3b) runs after the typechecker and splits a
// FixedArray property into one scalar sibling per element, so the DECLARED
// property list is not the emitted state. The flattening mirrors
// ExpandFixedArrays' own naming (`<root>__<i>`, recursing through nested
// arrays) so a diagnostic names the synthetic property the next pass creates.
//
// A non-positive length is already a parse/validate error; the property is kept
// whole in that case so this rule never fires on a contract that is going to be
// rejected for a better reason.
func expandedStateSlots(properties []PropertyNode) []stateSlot {
	var slots []stateSlot
	var push func(name string, t TypeNode)
	push = func(name string, t TypeNode) {
		if arr, ok := t.(FixedArrayType); ok && arr.Length > 0 {
			for i := 0; i < arr.Length; i++ {
				push(fmt.Sprintf("%s__%d", name, i), arr.Element)
			}
			return
		}
		slots = append(slots, stateSlot{Name: name, Type: t})
	}
	for _, p := range properties {
		if !p.Readonly {
			push(p.Name, p.Type)
		}
	}
	return slots
}

func isBigintFamily(t string) bool {
	return bigintSubtypes[t]
}

func isByteFamily(t string) bool {
	return byteStringSubtypes[t]
}

// IsBigintFamilyType / IsByteStringFamilyType expose the two family sets to
// the compiler package (constructorArgs value check, F-101) so it does not
// keep a second copy of either list.
func IsBigintFamilyType(t string) bool { return isBigintFamily(t) }

func IsByteStringFamilyType(t string) bool { return isByteFamily(t) }

// ---------------------------------------------------------------------------
// Type environment
// ---------------------------------------------------------------------------

// A pass types the locals assigned so far, so only a copy that comes before
// the assignment costs another. The cap keeps checking linear in source size.
const maxTypingPasses = 16

type typeEnv struct {
	scopes []map[string]string
	// ordinals: per scope, the empty-array declarations by their ordinal in the
	// body. learned maps an ordinal to the type a later assignment gave.
	ordinals    []map[string]int
	nextOrdinal int
	learned     map[int]string
}

func newTypeEnv() *typeEnv {
	return &typeEnv{
		scopes:   []map[string]string{make(map[string]string)},
		ordinals: []map[string]int{make(map[string]int)},
		learned:  make(map[int]string),
	}
}

func (e *typeEnv) pushScope() {
	e.scopes = append(e.scopes, make(map[string]string))
	e.ordinals = append(e.ordinals, make(map[string]int))
}

func (e *typeEnv) popScope() {
	if len(e.scopes) > 0 {
		e.scopes = e.scopes[:len(e.scopes)-1]
		e.ordinals = e.ordinals[:len(e.ordinals)-1]
	}
}

func (e *typeEnv) define(name, typ string) {
	e.scopes[len(e.scopes)-1][name] = typ
	delete(e.ordinals[len(e.ordinals)-1], name)
}

// declare binds a declaration with no annotation. An empty array takes the type
// an earlier pass saw assigned to it. Every declaration takes an ordinal, so
// that what one initializer types as does not renumber the others.
func (e *typeEnv) declare(name, initType string) {
	ordinal := e.nextOrdinal
	e.nextOrdinal++
	if initType != "<unknown>[]" {
		e.define(name, initType)
		return
	}
	typ, ok := e.learned[ordinal]
	if !ok {
		typ = initType
	}
	e.define(name, typ)
	e.ordinals[len(e.ordinals)-1][name] = ordinal
}

func (e *typeEnv) lookup(name string) (string, bool) {
	for i := len(e.scopes) - 1; i >= 0; i-- {
		if t, ok := e.scopes[i][name]; ok {
			return t, true
		}
	}
	return "", false
}

// update retypes name in the scope that binds it.
func (e *typeEnv) update(name, typ string) {
	if i := e.scopeIndexOf(name); i >= 0 {
		e.scopes[i][name] = typ
		if ordinal, ok := e.ordinals[i][name]; ok {
			e.learned[ordinal] = typ
		}
	}
}

// scopeIndexOf returns the index of the innermost scope binding name, or -1.
func (e *typeEnv) scopeIndexOf(name string) int {
	for i := len(e.scopes) - 1; i >= 0; i-- {
		if _, ok := e.scopes[i][name]; ok {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// Type checker
// ---------------------------------------------------------------------------

// affineTypes are types whose values can be consumed at most once.
var affineTypes = map[string]bool{
	"Sig":             true,
	"SigHashPreimage": true,
}

// consumingFunctions maps function names to the parameter indices that
// consume affine values.
var consumingFunctions = map[string][]int{
	"checkSig":      {0},
	"checkMultiSig": {0},
	"checkPreimage": {0},
}

type typeChecker struct {
	contract         *ContractNode
	errors           []Diagnostic
	propTypes        map[string]string
	methodSigs       map[string]funcSig
	// consumedValues records affine-value origins consumed within
	// the current method/constructor. Origin keys are: parameter
	// names, "prop:<name>" for contract properties, and aliased
	// origins resolved via affineAliases. 2026-04-30 audit finding
	// F6.
	consumedValues   map[string]bool
	// affineAliases maps a local variable name to the canonical
	// affine origins it aliases. Populated when a variable_decl of
	// affine type is initialized from another affine origin, and
	// (F-0129) when any local's initializer carries affine origins:
	// `const b: ByteString = sig`, `c ? sig : sig2`, `[sig, sig2]`.
	// A key may repeat (an array literal naming one Sig twice).
	affineAliases    map[string][]string
	// repeatingLoopScopes holds, for every enclosing loop that may run two or
	// more times, the env scope index its init/body bindings live at
	// (innermost last). A bounded loop is unrolled count times, so consuming
	// an affine value bound below the innermost index happens once per
	// iteration (F-110).
	repeatingLoopScopes []int
	currentMethodLoc    *SourceLocation
	currentStmtLoc   *SourceLocation
	// sideEffects is computed lazily by methodEffects (F-075).
	sideEffects SideEffectSummary
	// consumedParams maps every contract method to the indices of the
	// parameters it consumes, directly or through further helper calls
	// (N-109). Private helpers are inlined, so a call consumes the arguments
	// at those positions. N-288: also the "prop:<name>" origin keys it
	// consumes, which a call consumes in the caller. Computed lazily by
	// consumedParamSummary.
	consumedParams map[string]methodConsumption
	// D12 FE-F4: private methods by name; their call type is resolved
	// lazily by methodReturnType.
	privateMethods map[string]*MethodNode
	// inferredReturns memoizes the inferred return types of undeclared
	// private methods; shared with the scratch checkers that infer them.
	inferredReturns map[string]string
	// returnTypeSink collects the types of the `return` values seen while
	// checking (FE-F4 inference), when non-nil.
	returnTypeSink *[]string
	// currentReturnTypes are the types of the `return` values of the method
	// being checked, in order (D12 FE-F4).
	currentReturnTypes []string
	// currentMethod is the method being checked (nil in the constructor);
	// its declared return type is enforced on every `return` (FE-F4).
	currentMethod *MethodNode
}

// methodConsumption is what a contract method consumes when it is called
// (inlined): the indices of its affine parameters (N-109) and the
// "prop:<name>" origin keys of the affine properties it consumes (N-288).
type methodConsumption struct {
	params []int
	props  []string
}

// methodEffects returns the named method's effects, following private helpers.
func (tc *typeChecker) methodEffects(name string) MethodEffects {
	if tc.sideEffects == nil {
		tc.sideEffects = ComputeSideEffectSummary(tc.contract)
	}
	return tc.sideEffects[name]
}

func newTypeChecker(contract *ContractNode) *typeChecker {
	tc := &typeChecker{
		contract:       contract,
		propTypes:      make(map[string]string),
		methodSigs:     make(map[string]funcSig),
		consumedValues: make(map[string]bool),
		affineAliases:  make(map[string][]string),
		privateMethods: make(map[string]*MethodNode),
		inferredReturns: make(map[string]string),
	}

	for _, prop := range contract.Properties {
		tc.propTypes[prop.Name] = typeNodeToString(prop.Type)
	}

	// For StatefulSmartContract, add the implicit txPreimage property
	if contract.ParentClass == "StatefulSmartContract" {
		tc.propTypes["txPreimage"] = "SigHashPreimage"
	}

	for i, method := range contract.Methods {
		params := make([]string, len(method.Params))
		for i, p := range method.Params {
			params[i] = typeNodeToString(p.Type)
		}
		// D12 FE-F4: a private method's return type is resolved on first use
		// (lookupMethodSig): the declared type, else inferred from the body
		// with the full environment, so a helper defined after its caller is
		// still typed.
		tc.methodSigs[method.Name] = funcSig{params: params, returnType: "void"}
		if method.Visibility != "public" {
			tc.privateMethods[method.Name] = &contract.Methods[i]
		}
	}

	return tc
}

// lookupMethodSig is methodSigs[name] with a private method's return type
// resolved (D12 FE-F4).
func (tc *typeChecker) lookupMethodSig(name string) (funcSig, bool) {
	sig, ok := tc.methodSigs[name]
	if !ok {
		return sig, false
	}
	if m, isPrivate := tc.privateMethods[name]; isPrivate {
		sig.returnType = tc.methodReturnType(m)
	}
	return sig, true
}

// methodReturnType is what a call of private method `method` evaluates to
// (D12 FE-F4).
//
// A declared return type is authoritative (checkStatement enforces it on
// every `return`). Without one (Ruby has no syntax for it; TypeScript may
// omit it) the body is type-checked by a scratch checker with the real
// parameter environment and the types of its `return` values are unified.
// Values that do not unify, and a helper reached again while its own type is
// being inferred, are `<unknown>`: every operator whose lowering depends on
// the type then refuses to compile instead of guessing.
func (tc *typeChecker) methodReturnType(method *MethodNode) string {
	if method.ReturnType != nil {
		return typeNodeToString(method.ReturnType)
	}
	if t, ok := tc.inferredReturns[method.Name]; ok {
		return t
	}
	tc.inferredReturns[method.Name] = "<unknown>" // recursion guard; the validator refuses recursion
	scratch := newTypeChecker(tc.contract)
	scratch.inferredReturns = tc.inferredReturns
	// D12 FE-F4: an inference scratch checker's diagnostics are discarded, so it does no affine-consumption bookkeeping (an empty summary): computing the consumption summary from inside an inference would read the in-progress recursion guard of the helper being inferred and memoize '<unknown>' for its callers.
	scratch.consumedParams = map[string]methodConsumption{}
	scratch.sideEffects = tc.sideEffects
	var sink []string
	scratch.returnTypeSink = &sink
	scratch.checkMethod(*method)
	inferred := unifyReturnTypes(sink)
	tc.inferredReturns[method.Name] = inferred
	return inferred
}

// unifyReturnTypes unifies the types of a private method's `return` values
// (D12 FE-F4). No value-returning `return` = void; values in one family unify
// to that family; anything else is `<unknown>` — never a best-effort pick,
// because every typed operator refuses `<unknown>`.
func unifyReturnTypes(types []string) string {
	if len(types) == 0 {
		return "void"
	}
	all := func(pred func(string) bool) bool {
		for _, t := range types {
			if !pred(t) {
				return false
			}
		}
		return true
	}
	first := types[0]
	if all(func(t string) bool { return t == first }) {
		return first
	}
	if all(func(t string) bool { return bigintSubtypes[t] }) {
		return "bigint"
	}
	if all(func(t string) bool { return byteStringSubtypes[t] }) {
		return "ByteString"
	}
	return "<unknown>"
}

// operandFamily is the lowering family of a resolved type (D12 FE-F1): a
// byte string, a script number, or "" (none).
func operandFamily(t string) string {
	if byteStringSubtypes[t] {
		return OperandBytes
	}
	if bigintSubtypes[t] || t == "boolean" {
		return OperandNumeric
	}
	return ""
}

// UnresolvedOperandTypesMsg is D12 FE-F1's refusal; one wording in every tier.
func UnresolvedOperandTypesMsg(op, left, right string) string {
	return fmt.Sprintf("Cannot resolve the operand types of '%s' (got '%s' and '%s'): "+
		"it must be known whether the operands are byte strings or numbers", op, left, right)
}

// IncompatibleReturnTypesMsg is D12 FE-F4's refusal of an undeclared private
// return type whose values do not unify; one wording in every tier (distinct
// types in first-seen order).
func IncompatibleReturnTypesMsg(method string, types []string) string {
	var quoted []string
	seen := map[string]bool{}
	for _, t := range types {
		if !seen[t] {
			seen[t] = true
			quoted = append(quoted, "'"+t+"'")
		}
	}
	return fmt.Sprintf("Method '%s' returns values of incompatible types (%s); declare its return type",
		method, strings.Join(quoted, ", "))
}

// MissingReturnMsg is N-511's refusal; one wording in every tier.
func MissingReturnMsg(method, declared string) string {
	return fmt.Sprintf("Method '%s' declares return type '%s' but does not return a value on every path",
		method, declared)
}

// UndeclaredMissingReturnMsg is N-511's refusal for a helper with no declared
// return type; one wording in every tier.
func UndeclaredMissingReturnMsg(method string) string {
	return fmt.Sprintf("Method '%s' returns a value on some paths but not on every path", method)
}

// NonTailReturnMsg is F-0040's refusal; one wording in every tier.
func NonTailReturnMsg(method string) string {
	return fmt.Sprintf(
		"Method '%s': this `return` is not the last statement executed on its path. "+
			"Rúnar has no early exit, so the statements after it would still run and a "+
			"later `return` would replace its value. A `return` may only end the method, "+
			"end an arm of a trailing if/else, or end the then-arm of a guard "+
			"`if (c) { ... return x; }` with no else that is itself in such a position. "+
			"It may not appear in a loop body. Restructure the helper as an if/else.",
		method)
}

// nonTailReturns is F-0040's rule: it returns every `return` in stmts that is
// not the last statement executed on its path.
//
// The ANF lowerer gives a helper the value of its LAST lowered binding. It
// rewrites exactly one early-exit shape: an `if` with no else whose then-arm
// ends in a `return`, followed by more statements (the rest becomes the
// else-arm; see lowerStatements). Any other `return` that is not last on its
// path is not an exit: the statements after it still run and a later `return`
// replaces its value. `if (a > 0) { if (b != s) { return false } } return true`
// compiled to a helper that is always true.
//
// This walk mirrors lowerStatements and reports every `return` the rewrite
// does not cover. It lives beside N-511 (not in the validator) so that it is
// reported together with the other per-method type errors.
func nonTailReturns(stmts []Statement) []ReturnStmt {
	var found []ReturnStmt
	for i, stmt := range stmts {
		last := i == len(stmts)-1
		ifStmt, isIf := stmt.(IfStmt)
		// The one early-exit shape the lowerer rewrites: the rest of the
		// list becomes the else-arm, so both are in tail position.
		if isIf && len(ifStmt.Else) == 0 && !last && branchEndsWithReturn(ifStmt.Then) {
			found = append(found, nonTailReturns(ifStmt.Then)...)
			found = append(found, nonTailReturns(stmts[i+1:])...)
			return found
		}
		if !last {
			found = append(found, findReturnStatements([]Statement{stmt})...)
			continue
		}
		if isIf {
			found = append(found, nonTailReturns(ifStmt.Then)...)
			found = append(found, nonTailReturns(ifStmt.Else)...)
		} else if forStmt, ok := stmt.(ForStmt); ok {
			found = append(found, findReturnStatements(forStmt.Body)...)
		}
	}
	return found
}

// returnsOnEveryPath is N-511's rule: a statement list returns a value on
// every path when one of its statements does; `return <value>` returns; an
// `if` returns only when it has an else and both arms return; a loop or an
// expression statement never counts. (Surfaces whose trailing expression is
// the value, .runar.rs / .runar.move / .runar.rb, turn it into a return in
// the parser.)
func returnsOnEveryPath(stmts []Statement) bool {
	for _, s := range stmts {
		switch st := s.(type) {
		case ReturnStmt:
			if st.Value != nil {
				return true
			}
		case IfStmt:
			if st.Else != nil && returnsOnEveryPath(st.Then) && returnsOnEveryPath(st.Else) {
				return true
			}
		}
	}
	return false
}

// hasBareReturn reports whether a value-less `return` appears anywhere in the
// list (N-511).
func hasBareReturn(stmts []Statement) bool {
	for _, s := range stmts {
		switch st := s.(type) {
		case ReturnStmt:
			if st.Value == nil {
				return true
			}
		case IfStmt:
			if hasBareReturn(st.Then) || hasBareReturn(st.Else) {
				return true
			}
		case ForStmt:
			if hasBareReturn(st.Body) {
				return true
			}
		}
	}
	return false
}

// DeclaredReturnMismatchMsg is D12 FE-F4's refusal; one wording in every tier.
func DeclaredReturnMismatchMsg(method, actual, declared string) string {
	return fmt.Sprintf("Method '%s' returns '%s', which is not assignable to its declared return type '%s'",
		method, actual, declared)
}

// N-321: a diagnostic may echo user-written type text of any length (a 4 MiB
// annotation made a ~4 MiB error). Every tier caps a typecheck message at
// MaxDiagnosticBytes and appends "...(N more bytes elided)"; real messages
// are far shorter, so ordinary diagnostics are unchanged.
const MaxDiagnosticBytes = 1024

func capDiagnostic(msg string) string {
	if len(msg) <= MaxDiagnosticBytes {
		return msg
	}
	cut := MaxDiagnosticBytes
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return fmt.Sprintf("%s...(%d more bytes elided)", msg[:cut], len(msg)-cut)
}

func (tc *typeChecker) addError(msg string) {
	msg = capDiagnostic(msg)
	loc := tc.currentStmtLoc
	if loc == nil {
		loc = tc.currentMethodLoc
	}
	tc.errors = append(tc.errors, Diagnostic{Message: msg, Severity: SeverityError, Loc: loc})
}

// addErrorAt anchors an error about an expression at that expression, as the
// TS reference does, when its position is known (every surface parser records
// it, N-463); otherwise it falls back to addError's statement/method anchor.
func (tc *typeChecker) addErrorAt(msg string, at Expression) {
	if loc := exprLoc(at); loc != nil {
		tc.addErrorWithLoc(msg, loc)
		return
	}
	tc.addError(msg)
}

// exprLoc is the position of e's first token, or nil when unknown (N-463).
// Only identifiers (`this` included), `this.x` and ByteString literals record
// a position, and only on .runar.ts. A composite expression starts where its
// leftmost child starts, which is the position TS reports for it (a
// parenthesised leftmost child is the exception: TS points at the `(`).
func exprLoc(e Expression) *SourceLocation {
	for {
		var loc SourceLocation
		switch x := e.(type) {
		case Identifier:
			loc = x.SourceLocation
		case PropertyAccessExpr:
			loc = x.SourceLocation
		case ByteStringLiteral:
			loc = x.SourceLocation
		case BinaryExpr:
			// N-472: the parser records where the whole expression
			// starts, which a leading `(` moves left of the leftmost leaf.
			if x.SourceLocation.Line != 0 {
				loc := x.SourceLocation
				return &loc
			}
			e = x.Left
			continue
		case UnaryExpr:
			// N-472: the operator token; the other surfaces record none.
			loc = x.SourceLocation
		case CallExpr:
			e = x.Callee
			continue
		case MemberExpr:
			e = x.Object
			continue
		case IndexAccessExpr:
			e = x.Object
			continue
		case TernaryExpr:
			e = x.Condition
			continue
		default:
			return nil
		}
		if loc.Line == 0 {
			return nil
		}
		return &loc
	}
}

// addOperandErrorAt anchors an operand type error at the operand, as TS does
// with `operand.sourceLocation` and no fallback (N-472): a bigint or boolean
// literal carries no location in any TS parser, so the diagnostic prints none
// rather than the statement. Any other operand without a recorded position
// (a surface that does not record it) keeps addErrorAt's statement anchor.
func (tc *typeChecker) addOperandErrorAt(msg string, operand Expression) {
	if exprLoc(operand) == nil {
		switch operand.(type) {
		case BigIntLiteral, BoolLiteral:
			tc.errors = append(tc.errors, Diagnostic{Message: capDiagnostic(msg), Severity: SeverityError})
			return
		}
	}
	tc.addErrorAt(msg, operand)
}

func (tc *typeChecker) addErrorWithLoc(msg string, loc *SourceLocation) {
	msg = capDiagnostic(msg)
	tc.errors = append(tc.errors, Diagnostic{Message: msg, Severity: SeverityError, Loc: loc})
}

// checkPropertyInitializers is N-234's fix: a scalar property initializer
// whose literal type does not match the declared property type compiled
// without complaint on every tier (`readonly x: bigint = toByteString('ab')`
// emitted a locking script that pushes a byte string where the contract's
// own arithmetic expects a script NUMBER). The validator only checks that an
// initializer IS a literal of one of the three families, never that it is a
// literal OF THE DECLARED TYPE. FixedArray properties are skipped here:
// their element-type check already lives in expand_fixed_arrays.go (N-133),
// which runs on the expanded array elements, not the whole-array
// initializer this pass sees. Mirrors the TS reference's method of the same
// name in 03-typecheck.ts.
func (tc *typeChecker) checkPropertyInitializers() {
	for _, prop := range tc.contract.Properties {
		if prop.Initializer == nil {
			continue
		}
		if _, isArray := prop.Type.(FixedArrayType); isArray {
			continue
		}
		initType := inferExprTypeStatic(prop.Initializer)
		if initType == "<unknown>" {
			continue
		}
		declaredType := typeNodeToString(prop.Type)
		if !isSubtype(initType, declaredType) {
			tc.addErrorWithLoc(fmt.Sprintf("type '%s' is not assignable to type '%s'", initType, declaredType), &prop.SourceLocation)
		}
	}
}

func (tc *typeChecker) checkConstructor() {
	ctor := tc.contract.Constructor
	env := newTypeEnv()

	// Set current method location for diagnostics
	tc.currentMethodLoc = &ctor.SourceLocation
	tc.currentMethod = nil

	// Reset affine tracking for this scope
	tc.consumedValues = make(map[string]bool)
	tc.affineAliases = make(map[string][]string)

	for _, param := range ctor.Params {
		env.define(param.Name, typeNodeToString(param.Type))
	}
	for _, prop := range tc.contract.Properties {
		env.define(prop.Name, typeNodeToString(prop.Type))
	}

	tc.checkStatements(ctor.Body, env)
}

func (tc *typeChecker) checkMethod(method MethodNode) {
	// Set current method location for diagnostics
	tc.currentMethodLoc = &method.SourceLocation
	tc.currentMethod = &method

	// `let p = []` takes its element type from a later assignment. A use may
	// come before that assignment in the text and after it at run time (a loop),
	// so the body is checked again with the types the pass learned, until it
	// learns none. Loops are not re-checked on their own: that is exponential
	// in their nesting depth.
	learned := make(map[int]string)
	errorCount := len(tc.errors)
	sinkCount := 0
	if tc.returnTypeSink != nil {
		sinkCount = len(*tc.returnTypeSink)
	}
	for pass := 1; ; pass++ {
		known := len(learned)
		env := newTypeEnv()
		env.learned = learned

		// Reset affine tracking for this method
		tc.consumedValues = make(map[string]bool)
		tc.affineAliases = make(map[string][]string)

		for _, param := range method.Params {
			env.define(param.Name, typeNodeToString(param.Type))
		}

		tc.currentReturnTypes = nil
		tc.checkStatements(method.Body, env)
		if len(learned) == known {
			break
		}
		if pass == maxTypingPasses {
			tc.addErrorWithLoc("Method '"+method.Name+"': too many empty arrays are copied before they are assigned; assign each before it is copied", &method.SourceLocation)
			break
		}
		tc.errors = tc.errors[:errorCount]
		if tc.returnTypeSink != nil {
			*tc.returnTypeSink = (*tc.returnTypeSink)[:sinkCount]
		}
	}

	// D12 FE-F4: an undeclared private return type is inferred by unifying the
	// returned values. Values that do not unify used to be typed by the FIRST
	// return (so `if (c) return 1n; return true;` was a bigint); now the call
	// would be `<unknown>`, which `assert` / `if` still accept. Refuse it here.
	if method.Visibility != "public" && method.ReturnType == nil {
		seen := tc.currentReturnTypes
		hasUnknown := false
		for _, t := range seen {
			if t == "<unknown>" {
				hasUnknown = true
			}
		}
		if len(seen) > 0 && !hasUnknown && unifyReturnTypes(seen) == "<unknown>" {
			tc.addErrorWithLoc(IncompatibleReturnTypesMsg(method.Name, seen), &method.SourceLocation)
		}
	}

	// N-511: a private method that declares a non-void return type, or that
	// declares none but returns a non-void value on some path, must return a
	// value on every path (rule: returnsOnEveryPath).
	if method.Visibility != "public" {
		missing := hasBareReturn(method.Body) || !returnsOnEveryPath(method.Body)
		if method.ReturnType != nil {
			if declared := typeNodeToString(method.ReturnType); declared != "void" && missing {
				tc.addErrorWithLoc(MissingReturnMsg(method.Name, declared), &method.SourceLocation)
			}
		} else if missing {
			for _, t := range tc.currentReturnTypes {
				if t != "void" {
					tc.addErrorWithLoc(UndeclaredMissingReturnMsg(method.Name), &method.SourceLocation)
					break
				}
			}
		}
	}

	// F-0040: in a private method, a `return` must be in tail position.
	if method.Visibility != "public" {
		for _, ret := range nonTailReturns(method.Body) {
			loc := ret.SourceLocation
			tc.addErrorWithLoc(NonTailReturnMsg(method.Name), &loc)
		}
	}

	// Crit-3 — reject mixing requireOutputP2PKH with addDataOutput in the
	// same method body. The intrinsic's compile-time output-offset
	// computation assumes a fixed 34-byte stride per output, which is
	// silently wrong when an OP_RETURN output (variable length) precedes
	// the indexed P2PKH output. Caller would get a runtime
	// OP_EQUALVERIFY failure only if the specific output index is
	// exercised — attackers could route the bond P2PKH through an
	// unmatched index. v1 forbids the mix; v2 may relax with a
	// variable-stride decoder.
	//
	// F-075: all three guards here read the method's effects from
	// ComputeSideEffectSummary, which follows the private-helper call graph —
	// the same analysis ANF lowering injects the continuation from, and ANF
	// lowering inlines private helpers. A body-local walk let a developer
	// disable every guard by moving the triggering call into a helper.
	effects := tc.methodEffects(method.Name)
	hasRequireP2PKH := effects.CallsRequireOutputP2PKH
	hasAddDataOutput := effects.HasDataOutput
	if hasRequireP2PKH && hasAddDataOutput {
		tc.addError(fmt.Sprintf(
			"method '%s' mixes requireOutputP2PKH() with addDataOutput() — "+
				"v1 of the intrinsic assumes a fixed 34-byte output stride and "+
				"variable-length OP_RETURN outputs break the offset computation; "+
				"split the addDataOutput call into a separate method", method.Name))
	}

	// Reject requireOutputP2PKH(0) in a method whose implicit single-output
	// state continuation ALSO claims output 0. A StatefulSmartContract method
	// that mutates state but uses no this.addOutput()/addRawOutput() re-creates
	// the contract's own (large codePart) script at output 0; requiring output
	// 0 to also be a 34-byte P2PKH is impossible (codePart >= 253 bytes forces a
	// 3-byte CompactSize length prefix, never the P2PKH template's 0x19), so the
	// contract is PERMANENTLY unspendable. The terminal case (no state mutation
	// -> no continuation) stays valid.
	//
	// R-300: "addOutput/addRawOutput layouts are left to the developer" used to
	// finish that sentence, and it was wrong — no layout the developer can pick
	// makes the offsets work. this.addOutput(...) writes the continuation
	// (codePart plus serialised state, hundreds of bytes) at output 0, so
	// outputIndex*34 lands INSIDE that script for every index. addRawOutput's
	// length is a runtime value, so the stride cannot be proven there either.
	// See conformance/negatives/N34-p2pkh-index-with-state-output.runar.ts.
	// Mirrors the TS reference guard in 03-typecheck.ts.
	if tc.contract != nil && tc.contract.ParentClass == "StatefulSmartContract" {
		if hasRequireP2PKH && effects.HasStateOutput {
			tc.addError(fmt.Sprintf(
				"method '%s' mixes requireOutputP2PKH() with this.addOutput()/addRawOutput() — "+
					"the intrinsic reads output i at byte offset i*34, which is only correct when "+
					"every earlier output is exactly 34 bytes, and a state-continuation output never "+
					"is (codePart plus serialised state). The assertion would read bytes from the "+
					"middle of the contract's own locking script, so the contract would be "+
					"permanently unspendable. Assert the payment from a separate method that emits "+
					"no output of its own", method.Name))
		}
		if effects.RequiresOutputP2PKHZero && effects.MutatesState && !effects.HasStateOutput {
			tc.addError(fmt.Sprintf(
				"method '%s' calls requireOutputP2PKH(0, ...) but also mutates state "+
					"without this.addOutput()/addRawOutput() — the auto-injected single-output state "+
					"continuation already claims output 0 (the contract's codePart), so output 0 cannot "+
					"simultaneously be the required 34-byte P2PKH. This contract would be permanently "+
					"unspendable. Assert the bond on a non-continuation output index, or make the method "+
					"terminal (no state mutation)", method.Name))
		}
		// D18: in a method that declares its own outputs, a path that writes
		// state and reaches no addOutput drops its write; D27: a write after a
		// path's last addOutput is dead on chain (see continuation_rules.go).
		if method.Visibility == "public" {
			switch ContinuationVerdict(tc.contract, method, effects) {
			case VerdictDropped:
				tc.addError(DroppedContinuationMessage(method.Name))
			case VerdictDeadWrite:
				tc.addError(DeadStateWriteMessage(method.Name))
			case VerdictUnboundOutput:
				tc.addError(UnboundOutputMessage(method.Name))
			}
		}
	}

	// D26: a lower-bound locktime gate needs an asserted domain pin on its
	// path (locktime_domain.go), in stateless and stateful contracts alike.
	// It sits here, beside D18 / D27, so a contract's other typecheck errors
	// (D14's unchecked-preimage extractor among them) are still reported.
	if tc.contract != nil && method.Visibility == "public" &&
		ContractReadsLocktime(tc.contract) && HasUnpinnedLocktimeGate(tc.contract, method) {
		tc.addError(LocktimeDomainMessage(method.Name))
	}
	// A bare super(...) is the base-constructor call in every lowerer, so a
	// method of that name never ran and its assert was dropped. Refused here,
	// not in the validator, so that D26 above is still reported with it.
	if method.Name == "super" {
		tc.addError("a method cannot be named 'super': a bare super(...) call means the base constructor and would never run " +
			"the method, so the checks in it would be dropped. Rename the method")
	}
	// currentBlockHeight() pins itself below 500000000, so a timestamp-domain
	// lower bound on it can never pass (locktime_domain.go).
	if ComparesCurrentBlockHeightToTimestamp(method) {
		tc.addError(CurrentBlockHeightTimestampMessage(method.Name))
	}
}

func (tc *typeChecker) checkStatements(stmts []Statement, env *typeEnv) {
	for _, stmt := range stmts {
		tc.checkStatement(stmt, env)
	}
}

func (tc *typeChecker) checkStatement(stmt Statement, env *typeEnv) {
	// Set statement-level source location for diagnostics
	prevStmtLoc := tc.currentStmtLoc
	if loc := stmtSourceLocation(stmt); loc != nil {
		tc.currentStmtLoc = loc
	}

	switch s := stmt.(type) {
	case VariableDeclStmt:
		initType := tc.inferExprType(s.Init, env)
		var declType string
		if s.Type != nil {
			declType = typeNodeToString(s.Type)
			if !isSubtype(initType, declType) {
				tc.addError(fmt.Sprintf("type '%s' is not assignable to type '%s'", initType, declType))
			}
			env.define(s.Name, declType)
		} else {
			declType = initType
			env.declare(s.Name, initType)
		}
		// Record affine alias when the new local is affine-typed and
		// its initializer is itself an affine origin (param or
		// contract property). 2026-04-30 audit finding F6.
		// F-0129: also when the local is NOT affine-typed but its
		// initializer carries affine origins (an upcast to ByteString, a
		// ternary, an array literal), so the lineage survives the binding.
		origins := tc.affineOriginsOfExpr(s.Init, env)
		if len(origins) == 0 && affineTypes[declType] {
			if origin := tc.affineOriginOfExpr(s.Init); origin != "" {
				origins = []string{origin}
			}
		}
		// A local with no origins shadows any alias of the same name for
		// the rest of its scope; the enclosing scope's alias comes back when
		// the scope ends (see snapshotAffineAliases).
		if len(origins) > 0 {
			tc.affineAliases[s.Name] = origins
		} else {
			delete(tc.affineAliases, s.Name)
		}

	case AssignmentStmt:
		tc.refuseContinuationAmountWrite(s.Target)
		tc.refuseBarePropertyWrite(s.Target, env)
		tc.refuseNonLvalueWrite(s.Target)
		targetType := tc.inferExprType(s.Target, env)
		valueType := tc.inferExprType(s.Value, env)
		if !isSubtype(valueType, targetType) {
			tc.addError(fmt.Sprintf("type '%s' is not assignable to type '%s'", valueType, targetType))
		}
		// `let p = []` has no element type until an array is assigned to it.
		if id, ok := s.Target.(Identifier); ok && targetType == "<unknown>[]" && valueType != "<unknown>[]" && strings.HasSuffix(valueType, "[]") {
			env.update(id.Name, valueType)
		}

	case IfStmt:
		condType := tc.inferExprType(s.Condition, env)
		if condType != "boolean" {
			tc.addError(fmt.Sprintf("if condition must be boolean, got '%s'", condType))
		}
		// F-222: the arms are mutually exclusive, so each is checked against
		// the consumed set as it stood before the if; afterwards a value
		// consumed in either arm counts as consumed.
		consumedBefore := make(map[string]bool, len(tc.consumedValues))
		for origin := range tc.consumedValues {
			consumedBefore[origin] = true
		}
		aliasesBefore := tc.snapshotAffineAliases()
		env.pushScope()
		tc.checkStatements(s.Then, env)
		env.popScope()
		tc.affineAliases = aliasesBefore
		consumedAfterThen := tc.consumedValues
		tc.consumedValues = consumedBefore
		if len(s.Else) > 0 {
			aliasesBeforeElse := tc.snapshotAffineAliases()
			env.pushScope()
			tc.checkStatements(s.Else, env)
			env.popScope()
			tc.affineAliases = aliasesBeforeElse
		}
		for origin := range consumedAfterThen {
			tc.consumedValues[origin] = true
		}

	case ForStmt:
		loopScope := len(env.scopes)
		repeats := loopMayRunTwice(s)
		aliasesBeforeLoop := tc.snapshotAffineAliases()
		env.pushScope()
		tc.checkStatement(s.Init, env)
		condType := tc.inferExprType(s.Condition, env)
		if condType != "boolean" {
			tc.addError(fmt.Sprintf("for loop condition must be boolean, got '%s'", condType))
		}
		// R-065: the update clause used to be skipped entirely, so
		// `for (let i = 0n; i < 3n; undefinedFn())` compiled clean -- a hole in
		// the rule that only Rúnar builtins and contract methods are callable
		// (CLAUDE.md names `console.log` explicitly). validator.go separately
		// restricts the clause to a unit-step advance; this is the type-level
		// half of the same guard.
		tc.checkStatement(s.Update, env)
		// F-110: the body runs once per iteration; see repeatingLoopScopes.
		if repeats {
			tc.repeatingLoopScopes = append(tc.repeatingLoopScopes, loopScope)
		}
		tc.checkStatements(s.Body, env)
		if repeats {
			tc.repeatingLoopScopes = tc.repeatingLoopScopes[:len(tc.repeatingLoopScopes)-1]
		}
		env.popScope()
		tc.affineAliases = aliasesBeforeLoop

	case ExpressionStmt:
		tc.inferExprType(s.Expr, env)

	case ReturnStmt:
		if s.Value != nil {
			valueType := tc.inferExprType(s.Value, env)
			if tc.returnTypeSink != nil {
				*tc.returnTypeSink = append(*tc.returnTypeSink, valueType)
			}
			tc.currentReturnTypes = append(tc.currentReturnTypes, valueType)
			// D12 FE-F4: the declared return type is enforced, strictly — an
			// unresolved value is not assignable to anything here.
			if tc.currentMethod != nil && tc.currentMethod.ReturnType != nil {
				declared := typeNodeToString(tc.currentMethod.ReturnType)
				if valueType == "<unknown>" || !isSubtype(valueType, declared) {
					tc.addError(DeclaredReturnMismatchMsg(tc.currentMethod.Name, valueType, declared))
				}
			}
		}
	}

	// Restore previous statement location
	tc.currentStmtLoc = prevStmtLoc
}

// stmtSourceLocation extracts the SourceLocation from a statement node, if available.
func stmtSourceLocation(stmt Statement) *SourceLocation {
	switch s := stmt.(type) {
	case VariableDeclStmt:
		if s.SourceLocation.File != "" || s.SourceLocation.Line > 0 {
			return &s.SourceLocation
		}
	case AssignmentStmt:
		if s.SourceLocation.File != "" || s.SourceLocation.Line > 0 {
			return &s.SourceLocation
		}
	case IfStmt:
		if s.SourceLocation.File != "" || s.SourceLocation.Line > 0 {
			return &s.SourceLocation
		}
	case ForStmt:
		if s.SourceLocation.File != "" || s.SourceLocation.Line > 0 {
			return &s.SourceLocation
		}
	case ExpressionStmt:
		if s.SourceLocation.File != "" || s.SourceLocation.Line > 0 {
			return &s.SourceLocation
		}
	case ReturnStmt:
		if s.SourceLocation.File != "" || s.SourceLocation.Line > 0 {
			return &s.SourceLocation
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Type inference
// ---------------------------------------------------------------------------

func (tc *typeChecker) inferExprType(expr Expression, env *typeEnv) string {
	switch e := expr.(type) {
	case BigIntLiteral:
		return "bigint"
	case BoolLiteral:
		return "boolean"
	case ByteStringLiteral:
		return "ByteString"

	case Identifier:
		if e.Name == "this" {
			return "<this>"
		}
		if e.Name == "super" {
			return "<super>"
		}
		if e.Name == "true" || e.Name == "false" {
			return "boolean"
		}
		// The blank identifier. `_ = x` is the Go / Rust / Zig discard idiom and
		// the Go DSL frontend emits it as an assignment TARGET, so it reaches the
		// identifier arm as a name to be typed. It is a discard, not a reference:
		// nothing is being looked up, so `undefined` is the wrong word for it.
		// Measured at the parent commit, go/rust/python/zig/ruby/java all compiled
		// `_ = doubled` to the same 7652957c009c77 while TS alone refused it with
		// "Undefined variable '_'" — invariant 1 (all seven parse all nine
		// surfaces) already broken for this shape. Listing it here rather than
		// letting the new fall-through reject it keeps the six tiers' bytes and
		// brings the seventh into line.
		if e.Name == "_" {
			return "<unknown>"
		}
		if t, ok := env.lookup(e.Name); ok {
			return t
		}
		if _, ok := builtinFunctions[e.Name]; ok {
			return "<builtin>"
		}
		// A contract property named without a receiver. Java lets a method say
		// `strikePrice` for `this.strikePrice`, and the Solidity frontend emits
		// the same shape; the TS reference tier has resolved it here since that
		// frontend landed. Without this the identifier types as `<unknown>` and
		// any operator that demands a type rejects valid source — a frontend
		// parity break the `--parse-only` matrix cannot see, because the
		// identifier PARSES fine and only fails to RESOLVE.
		if t, ok := tc.propTypes[e.Name]; ok {
			return t
		}
		if t, ok := knownGlobals[e.Name]; ok {
			return t
		}
		// GK-BUG-009 — a name that resolves to nothing is an error HERE, at the
		// only pass that can see the binding environment. It used to return
		// "<unknown>" silently, and "<unknown>" is compatible with everything
		// under isSubtype by design (R-092), so `notAThing === 1n` raised
		// nothing. `notAThing > 1n` did raise — the bigint-family check does not
		// admit "<unknown>" — which is why R-085's `>` pin read as closed while
		// the `===` path was wide open. Where the reference is reachable from
		// codegen, stack lowering later refuses to emit an OP_0 placeholder and
		// the compile still fails, but for the wrong reason and with a message
		// that calls the name a "method parameter"; where it is NOT reachable
		// (an uncalled private helper, a zero-iteration loop) nothing fired at
		// all and the contract compiled to a locking script.
		tc.addError(fmt.Sprintf("Undefined variable '%s'", e.Name))
		return "<unknown>"

	case PropertyAccessExpr:
		if t, ok := tc.propTypes[e.Property]; ok {
			return t
		}
		if _, ok := tc.methodSigs[e.Property]; ok {
			return "<method>"
		}
		if e.Property == "getStateScript" {
			return "<method>"
		}
		// D12 FE-F2: an undeclared property (a typo such as this.cnt for
		// this.count) must be an error here, or a write to it reaches no state
		// field and the method silently loses its continuation.
		tc.addError(fmt.Sprintf("Property '%s' does not exist on the contract", e.Property))
		return "<unknown>"

	case MemberExpr:
		objType := tc.inferExprType(e.Object, env)
		if objType == "<this>" {
			if t, ok := tc.propTypes[e.Property]; ok {
				return t
			}
			if _, ok := tc.methodSigs[e.Property]; ok {
				return "<method>"
			}
			if e.Property == "getStateScript" {
				return "<method>"
			}
			return "<unknown>"
		}
		if id, ok := e.Object.(Identifier); ok && id.Name == "SigHash" {
			return "bigint"
		}
		return "<unknown>"

	case BinaryExpr:
		return tc.checkBinaryExpr(e, env)

	case UnaryExpr:
		return tc.checkUnaryExpr(e, env)

	case CallExpr:
		return tc.checkCallExpr(e, env)

	case TernaryExpr:
		condType := tc.inferExprType(e.Condition, env)
		if condType != "boolean" {
			tc.addError(fmt.Sprintf("ternary condition must be boolean, got '%s'", condType))
		}
		consType := tc.inferExprType(e.Consequent, env)
		altType := tc.inferExprType(e.Alternate, env)
		if consType != altType {
			if isSubtype(altType, consType) {
				return consType
			}
			if isSubtype(consType, altType) {
				return altType
			}
			// N-099: arms related in NEITHER direction used to fall through to
			// `return consType`, silently retyping the alternate. A ByteString
			// and a bigint do not share a stack representation — one is a byte
			// string, the other a script number — so the retyped arm leaves the
			// wrong kind of value on the stack and everything downstream reads a
			// type the author never wrote. `ts`, `rust` and `java` already
			// refused this; `go`, `python`, `zig` and `ruby` accepted it.
			//
			// Ported from the TypeScript reference (Rust carries it verbatim),
			// wording included — hence the capital T, which differs from the
			// lowercase house style of the condition message above. That casing
			// divergence is pre-existing and left alone; the new message matches
			// TS so the seven tiers agree on it.
			//
			// `<unknown>` never reaches here: isSubtype treats it as top of the
			// lattice, so a private helper's return type is related to
			// everything, exactly as in TS.
			tc.addErrorAt(fmt.Sprintf(
				"Ternary branches have incompatible types: '%s' and '%s'", consType, altType), e)
		}
		return consType

	case IndexAccessExpr:
		objType := tc.inferExprType(e.Object, env)
		indexType := tc.inferExprType(e.Index, env)
		if !isBigintFamily(indexType) {
			tc.addError(fmt.Sprintf("array index must be bigint, got '%s'", indexType))
		}
		if strings.HasSuffix(objType, "[]") {
			return objType[:len(objType)-2]
		}
		// F-1420: `b[i]` is the unsigned value of the byte at `i`.
		if isByteFamily(objType) {
			return "bigint"
		}
		// Only a ByteString and a FixedArray have elements: `n[0n]` split the
		// bytes of a number, and `this[0]` those of an empty placeholder.
		if objType != "<unknown>" {
			tc.addError(fmt.Sprintf("Cannot index a value of type '%s'", objType))
		}
		return "<unknown>"

	case IncrementExpr:
		tc.refuseContinuationAmountWrite(e.Operand)
		tc.refuseBarePropertyWrite(e.Operand, env)
		tc.refuseNonLvalueWrite(e.Operand)
		operandType := tc.inferExprType(e.Operand, env)
		if !isBigintFamily(operandType) {
			tc.addError(fmt.Sprintf("++ operator requires bigint, got '%s'", operandType))
		}
		return "bigint"

	case DecrementExpr:
		tc.refuseContinuationAmountWrite(e.Operand)
		tc.refuseBarePropertyWrite(e.Operand, env)
		tc.refuseNonLvalueWrite(e.Operand)
		operandType := tc.inferExprType(e.Operand, env)
		if !isBigintFamily(operandType) {
			tc.addError(fmt.Sprintf("-- operator requires bigint, got '%s'", operandType))
		}
		return "bigint"

	case ArrayLiteralExpr:
		// F-063: without this arm every array literal typed as "<unknown>" —
		// which isSubtype accepts against anything, making checkMultiSig's
		// argument check vacuous — and its elements were never visited, so a
		// call nested in one never reached checkCallExpr's unknown-function
		// rule. Ported from the TS reference, wording included.
		if len(e.Elements) == 0 {
			return "<unknown>[]"
		}
		elemType := tc.inferExprType(e.Elements[0], env)
		for _, el := range e.Elements[1:] {
			et := tc.inferExprType(el, env)
			if !isSubtype(et, elemType) && et != "<unknown>" {
				tc.addError(fmt.Sprintf("Array element type mismatch: expected '%s', got '%s'", elemType, et))
			}
		}
		return elemType + "[]"
	}

	return "<unknown>"
}

func (tc *typeChecker) checkBinaryExpr(e BinaryExpr, env *typeEnv) string {
	leftType := tc.inferExprType(e.Left, env)
	rightType := tc.inferExprType(e.Right, env)

	// D12 FE-F1: the operators whose opcode depends on the operand family
	// record the family the TYPE CHECKER resolved; ANF lowering reads it and
	// nothing else. `+` and `& | ^` already refuse an operand that is neither
	// a byte string nor a number (below); equality accepted `<unknown>`, so it
	// is refused here rather than lowered as a guess.
	if isTypedBinaryOp(e.Op) {
		lf, rf := operandFamily(leftType), operandFamily(rightType)
		if lf != "" && lf == rf {
			if e.OperandType != nil {
				*e.OperandType = lf
			}
		} else if (lf == "" || rf == "") && (e.Op == "===" || e.Op == "!==") {
			tc.addErrorAt(UnresolvedOperandTypesMsg(e.Op, leftType, rightType), e)
		}
	}

	// Arithmetic: bigint x bigint -> bigint
	// Special case: ByteString + ByteString -> ByteString (OP_CAT / byte concatenation)
	switch e.Op {
	case "+":
		if isByteFamily(leftType) && isByteFamily(rightType) {
			return "ByteString"
		}
		if !isBigintFamily(leftType) {
			tc.addOperandErrorAt(fmt.Sprintf("left operand of '+' must be bigint or ByteString, got '%s'", leftType), e.Left)
		}
		if !isBigintFamily(rightType) {
			tc.addOperandErrorAt(fmt.Sprintf("right operand of '+' must be bigint or ByteString, got '%s'", rightType), e.Right)
		}
		return "bigint"

	case "-", "*", "/", "%":
		if !isBigintFamily(leftType) {
			tc.addOperandErrorAt(fmt.Sprintf("left operand of '%s' must be bigint, got '%s'", e.Op, leftType), e.Left)
		}
		if !isBigintFamily(rightType) {
			tc.addOperandErrorAt(fmt.Sprintf("right operand of '%s' must be bigint, got '%s'", e.Op, rightType), e.Right)
		}
		return "bigint"

	case "<", "<=", ">", ">=":
		if !isBigintFamily(leftType) {
			tc.addOperandErrorAt(fmt.Sprintf("left operand of '%s' must be bigint, got '%s'", e.Op, leftType), e.Left)
		}
		if !isBigintFamily(rightType) {
			tc.addOperandErrorAt(fmt.Sprintf("right operand of '%s' must be bigint, got '%s'", e.Op, rightType), e.Right)
		}
		return "boolean"

	case "===", "!==":
		// Allow comparison between compatible types. Exactly the reference
		// tier's rule: each side is tried as a subtype of the other, and
		// nothing else. The both-in-family clauses that used to sit here were
		// this tier's local patch for an isSubtype that lacked them (N-104);
		// isSubtype carries them now, so repeating them here would be a second
		// copy of the lattice to drift out of sync.
		compatible := isSubtype(leftType, rightType) || isSubtype(rightType, leftType)
		if !compatible {
			if leftType != "<unknown>" && rightType != "<unknown>" {
				tc.addErrorAt(fmt.Sprintf("cannot compare '%s' and '%s' with '%s'", leftType, rightType, e.Op), e)
			}
		}
		return "boolean"

	case "&&", "||":
		if leftType != "boolean" && leftType != "<unknown>" {
			tc.addOperandErrorAt(fmt.Sprintf("left operand of '%s' must be boolean, got '%s'", e.Op, leftType), e.Left)
		}
		if rightType != "boolean" && rightType != "<unknown>" {
			tc.addOperandErrorAt(fmt.Sprintf("right operand of '%s' must be boolean, got '%s'", e.Op, rightType), e.Right)
		}
		return "boolean"

	case "<<", ">>":
		if !isBigintFamily(leftType) {
			tc.addOperandErrorAt(fmt.Sprintf("left operand of '%s' must be bigint, got '%s'", e.Op, leftType), e.Left)
		}
		if !isBigintFamily(rightType) {
			tc.addOperandErrorAt(fmt.Sprintf("right operand of '%s' must be bigint, got '%s'", e.Op, rightType), e.Right)
		}
		return "bigint"

	case "&", "|", "^":
		// Bitwise operators: bigint x bigint -> bigint, or ByteString x ByteString -> ByteString
		if isByteFamily(leftType) && isByteFamily(rightType) {
			return "ByteString"
		}
		if !isBigintFamily(leftType) {
			tc.addOperandErrorAt(fmt.Sprintf("left operand of '%s' must be bigint or ByteString, got '%s'", e.Op, leftType), e.Left)
		}
		if !isBigintFamily(rightType) {
			tc.addOperandErrorAt(fmt.Sprintf("right operand of '%s' must be bigint or ByteString, got '%s'", e.Op, rightType), e.Right)
		}
		return "bigint"
	}

	return "<unknown>"
}

// addUnaryError anchors a unary operand error at the operator token when the
// parser recorded it (N-472, .runar.ts only), as TS does; otherwise at the
// statement.
func (tc *typeChecker) addUnaryError(msg string, e UnaryExpr) {
	if exprLoc(e) != nil {
		tc.addErrorAt(msg, e)
		return
	}
	tc.addError(msg)
}

func (tc *typeChecker) checkUnaryExpr(e UnaryExpr, env *typeEnv) string {
	operandType := tc.inferExprType(e.Operand, env)

	switch e.Op {
	case "!":
		if operandType != "boolean" && operandType != "<unknown>" {
			tc.addUnaryError(fmt.Sprintf("operand of '!' must be boolean, got '%s'", operandType), e)
		}
		return "boolean"
	case "-":
		if !isBigintFamily(operandType) {
			tc.addUnaryError(fmt.Sprintf("operand of unary '-' must be bigint, got '%s'", operandType), e)
		}
		return "bigint"
	case "~":
		// Bitwise NOT: bigint -> bigint, or ByteString -> ByteString.
		// D12 FE-F1: see checkBinaryExpr.
		if isByteFamily(operandType) {
			if e.OperandType != nil {
				*e.OperandType = OperandBytes
			}
			return "ByteString"
		}
		if isBigintFamily(operandType) && e.OperandType != nil {
			*e.OperandType = OperandNumeric
		}
		if !isBigintFamily(operandType) {
			tc.addUnaryError(fmt.Sprintf("operand of '~' must be bigint or ByteString, got '%s'", operandType), e)
		}
		return "bigint"
	}

	return "<unknown>"
}

// checkOutputIntrinsicArgs type-checks the arguments of the three output
// intrinsics — this.addOutput / this.addRawOutput / this.addDataOutput — and
// returns their result type.
//
// N-098: the first argument is the output's SATOSHI AMOUNT, and this tier used
// to accept any type there. That is not a missing lint. lowerAddOutput prepends
// the operand as `OP_8 OP_NUM2BIN`, so a ByteString in that slot is reinterpreted
// as a script number with no conversion and becomes the amount the covenant
// commits to: `blob: ByteString` and `blob: bigint` compiled to the SAME script,
// byte for byte. On the real @bsv/sdk Spend engine with `blob = 0x2a` only a
// 42-satoshi continuation validates, and blobs wider than 8 bytes abort at
// OP_NUM2BIN, making the UTXO unspendable.
//
// N-105: the SECOND argument of addRawOutput / addDataOutput is the created
// output's LOCKING SCRIPT, and this tier used to accept any type there too.
// lowerAddRawOutput takes OP_SIZE of the operand, varint-prefixes it and
// concatenates it after the amount — no conversion — so `n: bigint` and
// `n: ByteString` compiled to the SAME script, byte for byte. A script number
// on the stack is its minimal little-endian encoding, so the covenant commits
// to an output whose locking script IS those bytes. Executed on the real
// @bsv/sdk Spend engine against the exact opcode window this tier emits:
// n=0 gives an EMPTY locking script, n=81 gives OP_1 and n=118 gives OP_DUP —
// all three anyone-can-spend — while n=1000 gives 0xe8 0x03, an invalid
// opcode, and the output is unspendable.
//
// N-105 (2/2): the remaining three checks TS performs and this tier did not —
// the StatefulSmartContract gate, the arity of all three intrinsics, and the
// types of addOutput's state values. Each had an executed consequence:
// `addOutput(1000n)` dropped the state value from the continuation entirely
// (1352 hexchars where the correct call emits 1362), a surplus value was
// appended to a state serialization the next spend deserializes by fixed
// offsets, a ByteString state value was serialized where an 8-byte LE number
// belongs, and addRawOutput in a stateless SmartContract emitted a
// "continuation" for a contract with no state.
//
// Ported from the TypeScript reference (checkCallExpr's addOutput /
// addRawOutput / addDataOutput arms in
// packages/runar-compiler/src/passes/03-typecheck.ts), wording included.
//
// `<unknown>` is escaped exactly as TS escapes it — a private helper's declared
// return type is discarded at parse time in every tier, so `this.sats()` infers
// as `<unknown>` and must keep compiling.
func (tc *typeChecker) checkOutputIntrinsicArgs(name string, args []Expression, env *typeEnv) string {
	// N-105: all three intrinsics build an OUTPUT, and an output only exists
	// in a stateful contract. TS refuses the call outright and checks nothing
	// else, so the early return is part of the ported behaviour.
	if tc.contract == nil || tc.contract.ParentClass != "StatefulSmartContract" {
		tc.addError(fmt.Sprintf("%s() is only available in StatefulSmartContract", name))
		return "void"
	}

	if name == "addOutput" {
		// The surface form `this.addOutput(satoshis, .{ v1, v2, ... })` that Zig
		// and Move tuple syntax produce carries the state values in a trailing
		// array literal. anf_lower.go unwraps it with this same helper, so the
		// arity the check counts is the arity codegen will see.
		normalized := flattenAddOutputArgs(args)

		// N-107: count the state slots the continuation will actually carry,
		// not the DECLARED mutable properties. ExpandFixedArrays runs right
		// after this pass and splits `board: FixedArray<bigint, 3>` into
		// `board__0 .. board__2`, so a contract declaring `board` and `n`
		// emits FOUR state values. addOutput is positional against the emitted
		// values, which is why the declared count is the wrong question.
		//
		// This used to be `shapeCheckable := !hasFixedArrayState`: the rule was
		// scoped OUT of every contract with FixedArray state, because porting
		// it verbatim would have rejected Boardy (in
		// compilers/python/tests/test_r025_expand_fixed_arrays_field_preservation.py)
		// the way the reference tier did. The cost of that opt-out was silent:
		// a wrong-arity addOutput on a FixedArray contract was ACCEPTED here
		// and emitted a state continuation one slot short of the contract's own
		// state. Gate: conformance/negatives/N26-addoutput-arity-fixedarray.
		mutableProps := expandedStateSlots(tc.contract.Properties)
		expected := 1 + len(mutableProps)
		if len(normalized) != expected {
			tc.addError(fmt.Sprintf(
				"addOutput() expects %d argument(s): satoshis + %d state value(s), got %d",
				expected, len(mutableProps), len(normalized)))
		}
		if len(normalized) >= 1 {
			satType := tc.inferExprType(normalized[0], env)
			if !isBigintFamily(satType) && satType != "<unknown>" {
				tc.addErrorAt(fmt.Sprintf(
					"addOutput() first argument (satoshis) must be bigint, got '%s'", satType), args[0])
			}
		}
		for i := 0; i < len(mutableProps) && i+1 < len(normalized); i++ {
			argType := tc.inferExprType(normalized[i+1], env)
			propType := typeNodeToString(mutableProps[i].Type)
			if !isSubtype(argType, propType) && argType != "<unknown>" {
				tc.addErrorAt(fmt.Sprintf(
					"addOutput() argument %d (%s) must be '%s', got '%s'",
					i+2, mutableProps[i].Name, propType, argType), normalized[i+1])
			}
		}
		// Surplus arguments are still inferred, so a type error inside one
		// is not swallowed by the arity diagnostic. Mirrors TS.
		for i := expected; i < len(normalized); i++ {
			tc.inferExprType(normalized[i], env)
		}
		return "void"
	}

	// addRawOutput / addDataOutput — (satoshis, scriptBytes).
	if len(args) != 2 {
		tc.addError(fmt.Sprintf(
			"%s() expects 2 arguments (satoshis, scriptBytes), got %d", name, len(args)))
	}
	if len(args) >= 1 {
		satType := tc.inferExprType(args[0], env)
		if !isBigintFamily(satType) && satType != "<unknown>" {
			tc.addErrorAt(fmt.Sprintf(
				"%s() first argument (satoshis) must be bigint, got '%s'", name, satType), args[0])
		}
	}
	if len(args) >= 2 {
		// TS uses isSubtype against ByteString, not equality, so every
		// ByteString subtype (PubKey, Ripemd160, Sig, ...) stays accepted.
		scriptType := tc.inferExprType(args[1], env)
		if !isSubtype(scriptType, "ByteString") && scriptType != "<unknown>" {
			tc.addErrorAt(fmt.Sprintf(
				"%s() second argument (scriptBytes) must be ByteString, got '%s'", name, scriptType), args[1])
		}
	}
	return "void"
}

func (tc *typeChecker) checkCallExpr(e CallExpr, env *typeEnv) string {
	// super() call in constructor
	if id, ok := e.Callee.(Identifier); ok && id.Name == "super" {
		if tc.currentMethod != nil {
			tc.addError(fmt.Sprintf("super() is only valid in a constructor; method '%s' calls it. In a method its arguments "+
				"would be evaluated and dropped. Remove the call", tc.currentMethod.Name))
		}
		for _, arg := range e.Args {
			tc.inferExprType(arg, env)
		}
		return "void"
	}

	// Direct builtin call
	if id, ok := e.Callee.(Identifier); ok {
		// asm is a compile-time intrinsic — the parser has already rewritten
		// the { body, in_arity?, out_arity? } object-literal argument into
		// three positional args (body, in_arity, out_arity). The statement
		// form returns void; the expression form asm<T>({...}) carries the
		// captured return type on AsmReturnType and produces a value of that
		// type.
		if id.Name == "asm" {
			for _, arg := range e.Args {
				tc.inferExprType(arg, env)
			}
			if e.AsmReturnType != "" {
				return e.AsmReturnType
			}
			return "void"
		}
		// F-0029: a bare call that lowering would hand to a private method named
		// exactly like a built-in (same argument count, not an intrinsic
		// lowering takes first) would replace the built-in, so refuse it. A count
		// mismatch is refused below or by R-189 in lowering; `this.f(...)` names the
		// own method and stays legal.
		if _, ok := ir.BuiltinArity[id.Name]; (ok || id.Name == "merkleRootPoseidon2KB") && !ltLowersAsIntrinsic(id.Name, e.Args) {
			for _, m := range tc.contract.Methods {
				if m.Visibility == "private" && m.Name == id.Name && len(m.Params) == len(e.Args) {
					tc.addError(fmt.Sprintf("Private method '%s' is named like a built-in function, so the call to '%s' is ambiguous; rename the method.", id.Name, id.Name))
					break
				}
			}
		}
		// GK-BUG-006: the raw witness-assisted Groth16 marker is a compile
		// error. Stack lowering refuses it too, for --ir input.
		if id.Name == "assertGroth16WitnessAssisted" {
			tc.addError("assertGroth16WitnessAssisted() is refused: the raw witness-assisted Groth16 verifier never " +
				"sees the public inputs, so it accepts an honest proof of any statement the spender chooses (GK-BUG-006). " +
				"Call assertGroth16WitnessAssistedWithMSM() instead and bind the statement with pinnedPublicInputs in the " +
				"vk.json or groth16PublicInput(i) assertions in the method body, for slots 0, 2 and 3")
			for _, arg := range e.Args {
				tc.inferExprType(arg, env)
			}
			return "void"
		}
		// F-0159: bn254Pairing returns 12 Fp limbs that no Rúnar type can
		// hold, so every source-level call is refused here. For IR input,
		// compiler.checkProgramRules refuses the `call` and the unshadowed
		// `method_call` spellings (checkIRNoBn254Pairing). Stack lowering
		// itself does NOT refuse: hand-built ANF passed straight to the
		// exported codegen.LowerToStack still reaches the 12-limb arm.
		if id.Name == "bn254Pairing" {
			tc.addError(codegen.BN254PairingRefusal)
			for _, arg := range e.Args {
				tc.inferExprType(arg, env)
			}
			return "bigint"
		}
		// F-0160: bn254MultiPairing3 multiplies the pairing product by twelve
		// limbs nothing constrains; refused outright in every source surface,
		// and on IR by compiler.checkProgramRules (checkIRNoBn254Pairing).
		if id.Name == "bn254MultiPairing3" {
			tc.addError(codegen.BN254MultiPairing3Refusal)
			for _, arg := range e.Args {
				tc.inferExprType(arg, env)
			}
			return "boolean"
		}
		if sig, ok := builtinFunctions[id.Name]; ok {
			return tc.checkCallArgs(id.Name, sig, e.Args, env)
		}
		// Check if it's a known contract method
		if sig, ok := tc.lookupMethodSig(id.Name); ok {
			return tc.checkCallArgs(id.Name, sig, e.Args, env)
		}
		// Check if it's a local variable -- F-208: Rúnar has no
		// first-class functions, so a bound local can never be called.
		// This used to return "<unknown>" with no diagnostic, silently
		// accepting `const f: bigint = a; const r = f(a, a, a);`.
		if _, found := env.lookup(id.Name); found {
			tc.addError(fmt.Sprintf(
				"local variable '%s' is not callable — Rúnar has no first-class functions; only built-in functions and contract methods can be called", id.Name))
			for _, arg := range e.Args {
				tc.inferExprType(arg, env)
			}
			return "<unknown>"
		}
		// Give a targeted hint for the deliberately-omitted groth16Verify
		// orchestrator so users who try it don't get a bare "unknown
		// function" error.
		if id.Name == "groth16Verify" {
			tc.addError("groth16Verify() is not a lowerable builtin — use bn254MultiPairing4() with explicit proof preparation, " +
				"or open the method body with assertGroth16WitnessAssistedWithMSM(), bind slots 0, 2 and 3 with groth16PublicInput(i) " +
				"assertions or vk.json pinnedPublicInputs, and compile with CompileOptions.Groth16WAVKey set. " +
				"See integration/go/contracts/Groth16Verifier.runar.go and RollupGroth16WAMSM.runar.go for reference patterns.")
			for _, arg := range e.Args {
				tc.inferExprType(arg, env)
			}
			return "<unknown>"
		}
		tc.addError(fmt.Sprintf(
			"unknown function '%s' — only Rúnar built-in functions and contract methods are allowed", id.Name))
		for _, arg := range e.Args {
			tc.inferExprType(arg, env)
		}
		return "<unknown>"
	}

	// this.method() via PropertyAccessExpr
	if pa, ok := e.Callee.(PropertyAccessExpr); ok {
		if pa.Property == "getStateScript" {
		// R-173: the builtin takes none — it returns the contract's own state
		// script, which is a property of the contract, not of anything a caller
		// could pass. Five tiers used to accept arguments and DISCARD them: the
		// emitted hex was byte-identical to the zero-argument spelling, so an
		// author who believed the arguments meant something got a script that
		// ignored them, with no diagnostic. Message is the reference tier's.
			if len(e.Args) != 0 {
				tc.addError("getStateScript() takes no arguments")
			}
			return "ByteString"
		}
		if pa.Property == "addOutput" || pa.Property == "addRawOutput" || pa.Property == "addDataOutput" {
			return tc.checkOutputIntrinsicArgs(pa.Property, e.Args, env)
		}
		if sig, ok := tc.lookupMethodSig(pa.Property); ok {
			return tc.checkCallArgs(pa.Property, sig, e.Args, env)
		}
		tc.addError(fmt.Sprintf(
			"unknown method 'this.%s' — only Rúnar built-in methods and contract methods are allowed", pa.Property))
		for _, arg := range e.Args {
			tc.inferExprType(arg, env)
		}
		return "<unknown>"
	}

	// this.method() via MemberExpr
	if me, ok := e.Callee.(MemberExpr); ok {
		objType := tc.inferExprType(me.Object, env)
		if objType == "<this>" || (func() bool {
			id, ok := me.Object.(Identifier)
			return ok && id.Name == "this"
		})() {
			if me.Property == "getStateScript" {
				// R-173: see the property_access branch above.
				if len(e.Args) != 0 {
					tc.addError("getStateScript() takes no arguments")
				}
				return "ByteString"
			}
			if me.Property == "addOutput" || me.Property == "addRawOutput" || me.Property == "addDataOutput" {
				return tc.checkOutputIntrinsicArgs(me.Property, e.Args, env)
			}
			if sig, ok := tc.lookupMethodSig(me.Property); ok {
				return tc.checkCallArgs(me.Property, sig, e.Args, env)
			}
		}
		// Not this.method — reject (e.g. Math.floor)
		objName := "<expr>"
		if id, ok := me.Object.(Identifier); ok {
			objName = id.Name
		}
		tc.addError(fmt.Sprintf(
			"unknown function '%s.%s' — only Rúnar built-in functions and contract methods are allowed",
			objName, me.Property))
		for _, arg := range e.Args {
			tc.inferExprType(arg, env)
		}
		return "<unknown>"
	}

	// Fallback — unknown callee shape
	tc.addError("unsupported function call expression — only Rúnar built-in functions and contract methods are allowed")
	tc.inferExprType(e.Callee, env)
	for _, arg := range e.Args {
		tc.inferExprType(arg, env)
	}
	return "<unknown>"
}

func (tc *typeChecker) checkCallArgs(funcName string, sig funcSig, args []Expression, env *typeEnv) string {
	// assert special case
	if funcName == "assert" {
		if len(args) < 1 || len(args) > 2 {
			tc.addError(fmt.Sprintf("assert() expects 1 or 2 arguments, got %d", len(args)))
		}
		if len(args) >= 1 {
			condType := tc.inferExprType(args[0], env)
			if condType != "boolean" && condType != "<unknown>" {
				tc.addError(fmt.Sprintf("assert() condition must be boolean, got '%s'", condType))
			}
		}
		if len(args) >= 2 {
			tc.inferExprType(args[1], env)
			// F-0484: the message is not compiled, so a check written here would be lost.
			if _, ok := args[1].(ByteStringLiteral); !ok {
				tc.addError("assert() message must be a string literal")
			}
		}
		return sig.returnType
	}

	// checkMultiSig special case (Sig[] / PubKey[] arrays). Only the
	// arity is special; arg-type validation falls through to the
	// standard subtype loop below so callers cannot pass `bigint[]`
	// or other element types. 2026-04-30 audit finding F5.
	if funcName == "checkMultiSig" {
		if len(args) != 2 {
			tc.addError(fmt.Sprintf("checkMultiSig() expects 2 arguments, got %d", len(args)))
			for _, arg := range args {
				tc.inferExprType(arg, env)
			}
			tc.checkAffineConsumption(funcName, args, env)
			return sig.returnType
		}
		// Fall through to the standard subtype check below.
	}

	// extractPrevOutputScript / requireOutputP2PKH — the index arg MUST
	// be a compile-time integer literal so the ANF lowering can derive a
	// stable auto-injected witness-param name (extractPrevOutputScript) or
	// a constant byte offset (requireOutputP2PKH).
	if funcName == "extractPrevOutputScript" || funcName == "requireOutputP2PKH" {
		if len(args) >= 1 {
			lit, ok := args[0].(BigIntLiteral)
			// Accept `-N` (UnaryExpr "-" over BigIntLiteral) so the bounds
			// check below produces a clear "must be >= 0" rather than the
			// misleading "must be an integer literal" message.
			if !ok {
				if u, isUnary := args[0].(UnaryExpr); isUnary && u.Op == "-" {
					if inner, innerOk := u.Operand.(BigIntLiteral); innerOk && inner.Value != nil {
						neg := new(big.Int).Neg(inner.Value)
						// N-060: this arm exists ONLY to reach the
						// "must be >= 0" message below, so it must
						// surrender anything that is not actually
						// negative. `-0` negates to 0 and would sail
						// past that bound check, but ANF lowering
						// matches on a bare BigIntLiteral: on a
						// UnaryExpr it falls through to `load_const ""`
						// and the covenant the intrinsic was supposed
						// to install is silently absent. Report it as a
						// non-literal index instead.
						if neg.Sign() < 0 {
							lit = BigIntLiteral{Value: neg}
							ok = true
						}
					}
				}
			}
			if !ok {
				tc.addError(fmt.Sprintf("%s() argument 1 (index) must be an integer literal", funcName))
			} else if lit.Value != nil {
				// R-2: bound the index literal. For requireOutputP2PKH, the
				// emitted Stack-IR computes byte-offset = idx * 34; require
				// 0 <= idx <= 1000 to keep the offset well under script-int
				// max and to reject obvious nonsense (e.g. negative or
				// astronomically large).
				if !lit.Value.IsInt64() {
					tc.addError(fmt.Sprintf("%s() argument 1 (index) must fit in int64; got %s", funcName, lit.Value.String()))
				} else {
					idx := lit.Value.Int64()
					if idx < 0 {
						tc.addError(fmt.Sprintf("%s() argument 1 (index) must be >= 0; got %d", funcName, idx))
					}
					if funcName == "requireOutputP2PKH" && idx > 0 {
						tc.addError(fmt.Sprintf("requireOutputP2PKH() argument 1 (outputIndex) must be 0 in v1; got %d. The emitted Stack-IR reads output i at byte offset i*34, but Bitcoin outputs are variable length, so for i > 0 that offset is not an output boundary: an attacker sizes output 0 freely and places the expected 34 P2PKH bytes inside its OP_RETURN payload, leaving the transaction's real output i to pay whoever they like. Offset 0 IS a boundary, so index 0 is sound; other indexes need a CompactSize walk the v1 codegen does not emit", idx))
					}
				}
			}
		}
	}

	// extractPrevOutputScript variable-arity special case (2-arg full-hash
	// or 3-arg prefix-hash form). Validates types + literal-only on the
	// optional prefixLen, then returns the signature's return type to
	// bypass the standard arg-count check below (which would reject the
	// 3-arg form against the 2-arg sig table entry).
	if funcName == "extractPrevOutputScript" {
		if len(args) != 2 && len(args) != 3 {
			tc.addError(fmt.Sprintf("extractPrevOutputScript() expects 2 or 3 arguments, got %d", len(args)))
		}
		if len(args) >= 1 {
			tc.inferExprType(args[0], env) // already validated as literal above
		}
		if len(args) >= 2 {
			argType := tc.inferExprType(args[1], env)
			if !isSubtype(argType, "ByteString") && argType != "<unknown>" {
				tc.addError(fmt.Sprintf("argument 2 of extractPrevOutputScript(): expected 'ByteString', got '%s'", argType))
			}
		}
		if len(args) == 3 {
			lit, ok := args[2].(BigIntLiteral)
			if !ok {
				tc.addError("extractPrevOutputScript() argument 3 (prefixLen) must be an integer literal when supplied")
			} else if lit.Value != nil {
				// R-4: bound the prefixLen literal. The intrinsic hashes
				// substr(witness, 0, prefixLen) and compares against a
				// 32-byte SHA-256 hash. prefixLen < 32 is suspicious (the
				// prefix bytes don't even cover a hash-sized chunk).
				// prefixLen > 4 MiB exceeds MAX_SCRIPT_BYTES — wouldn't
				// fit in a legal Bitcoin Script anyway.
				if !lit.Value.IsInt64() {
					tc.addError(fmt.Sprintf("extractPrevOutputScript() argument 3 (prefixLen) must fit in int64; got %s", lit.Value.String()))
				} else {
					n := lit.Value.Int64()
					if n < 32 {
						tc.addError(fmt.Sprintf("extractPrevOutputScript() argument 3 (prefixLen) must be >= 32 (the hash assertion compares a 32-byte SHA-256); got %d", n))
					}
					if n > 4*1024*1024 {
						tc.addError(fmt.Sprintf("extractPrevOutputScript() argument 3 (prefixLen) must be <= MAX_SCRIPT_BYTES (4 MiB); got %d", n))
					}
				}
			}
			tc.inferExprType(args[2], env)
		}
		return sig.returnType
	}

	// requireOutputP2PKH, currentBlockHeight and continuationAmount need the
	// auto-injected txPreimage / _newAmount — only available in
	// StatefulSmartContract methods.
	if funcName == "requireOutputP2PKH" || funcName == "currentBlockHeight" || funcName == "continuationAmount" {
		if tc.contract != nil && tc.contract.ParentClass != "StatefulSmartContract" {
			tc.addError(fmt.Sprintf("%s() is only available in StatefulSmartContract methods", funcName))
		}
	}

	// merkleRootPoseidon2KB special case — variable arity:
	//   8 leaf elems + depth*8 proof elems + index + depth = depth*8 + 10
	// All arguments must be bigint. The last argument (depth) must be a
	// literal integer so that the codegen can unroll the loop.
	if funcName == "merkleRootPoseidon2KB" {
		for _, arg := range args {
			argType := tc.inferExprType(arg, env)
			if argType != "bigint" && argType != "<unknown>" {
				tc.addError(fmt.Sprintf("merkleRootPoseidon2KB() arguments must be bigint, got '%s'", argType))
			}
		}
		nArgs := len(args)
		if nArgs < 10 {
			tc.addError(fmt.Sprintf("merkleRootPoseidon2KB() requires at least 10 arguments (8 leaf + index + depth), got %d", nArgs))
		} else if (nArgs-10)%8 != 0 {
			tc.addError(fmt.Sprintf("merkleRootPoseidon2KB() argument count must be 8*depth + 10, got %d (remainder %d)", nArgs, (nArgs-10)%8))
		}
		return sig.returnType
	}

	// F-265: substr(witness, start, len) lowers to a raw OP_SPLIT argument.
	// A literal negative start used to type-check as plain 'bigint' (the
	// standard subtype loop below never inspects a literal's VALUE) and
	// compile to a script that aborts at runtime -- `-5n` minimal-encodes
	// to `<85>`, which OP_SPLIT rejects. Catch the literal case (bare or
	// unary-negated BigIntLiteral) at compile time, mirroring the
	// extractPrevOutputScript/requireOutputP2PKH "must be >= 0" pattern
	// above. A non-literal start (a variable or computed expression) has
	// no static value to check and is unaffected.
	if funcName == "substr" && len(args) >= 2 {
		lit, ok := args[1].(BigIntLiteral)
		if !ok {
			if u, isUnary := args[1].(UnaryExpr); isUnary && u.Op == "-" {
				if inner, innerOk := u.Operand.(BigIntLiteral); innerOk && inner.Value != nil {
					lit = BigIntLiteral{Value: new(big.Int).Neg(inner.Value)}
					ok = true
				}
			}
		}
		if ok && lit.Value != nil && lit.Value.Sign() < 0 {
			tc.addError(fmt.Sprintf("substr() argument 2 (start) must be >= 0; got %s", lit.Value.String()))
		}
	}

	// Standard arg count check
	if len(args) != len(sig.params) {
		tc.addError(fmt.Sprintf("%s() expects %d argument(s), got %d", funcName, len(sig.params), len(args)))
	}

	count := len(args)
	if count > len(sig.params) {
		count = len(sig.params)
	}

	for i := 0; i < count; i++ {
		argType := tc.inferExprType(args[i], env)
		expectedType := sig.params[i]
		if !isSubtype(argType, expectedType) && argType != "<unknown>" {
			tc.addError(fmt.Sprintf("argument %d of %s(): expected '%s', got '%s'", i+1, funcName, expectedType, argType))
		}
	}

	for i := count; i < len(args); i++ {
		tc.inferExprType(args[i], env)
	}

	// Affine type enforcement
	tc.checkAffineConsumption(funcName, args, env)

	return sig.returnType
}

// checkAffineConsumption enforces that affine-typed values (Sig,
// SigHashPreimage) are consumed at most once by a consuming function.
// Tracks consumption by *origin*, not variable name, so aliases
// (`const again = sig`) and property accesses (`this.sig`) cannot
// be used to launder a double-consumption past the affine check.
// 2026-04-30 audit finding F6.
func (tc *typeChecker) checkAffineConsumption(funcName string, args []Expression, env *typeEnv) {
	consumedIndices, ok := consumingFunctions[funcName]
	var consumedProps []string
	if !ok {
		// N-109: a call to a contract method consumes the arguments at the
		// parameter positions that method consumes.
		if _, isBuiltin := builtinFunctions[funcName]; isBuiltin {
			return
		}
		if _, isMethod := tc.methodSigs[funcName]; !isMethod {
			return
		}
		if tc.consumedParams == nil {
			tc.consumedParams = consumedParamSummary(tc.contract, tc.inferredReturns)
		}
		consumedIndices = tc.consumedParams[funcName].params
		consumedProps = tc.consumedParams[funcName].props
	}

	for _, paramIndex := range consumedIndices {
		if paramIndex >= len(args) {
			continue
		}

		arg := args[paramIndex]
		// F-0129: every affine origin the argument carries is consumed --
		// each element of an array literal (`checkMultiSig([sig, sig], ..)`),
		// an upcast alias, `toByteString(sig)`, either arm of a ternary.
		for _, origin := range tc.affineOriginsOfExpr(arg, env) {
			// Render a short label (source-form) for the diagnostic.
			label := origin
			if id, ok := arg.(Identifier); ok {
				label = id.Name
			} else if pa, ok := arg.(PropertyAccessExpr); ok {
				label = "this." + pa.Property
			} else if strings.HasPrefix(origin, "prop:") {
				label = "this." + strings.TrimPrefix(origin, "prop:")
			}

			if tc.consumedValues[origin] || tc.consumedPerLoopIteration(origin, env) {
				tc.addErrorAt(fmt.Sprintf("affine value '%s' has already been consumed", label), arg)
			} else {
				tc.consumedValues[origin] = true
			}
		}
	}

	// N-288: the call also consumes every property the method consumes.
	for _, origin := range consumedProps {
		if tc.consumedValues[origin] || tc.consumedPerLoopIteration(origin, env) {
			msg := fmt.Sprintf("affine value 'this.%s' has already been consumed", strings.TrimPrefix(origin, "prop:"))
			if len(args) > 0 {
				tc.addErrorAt(msg, args[0])
			} else {
				tc.addError(msg)
			}
		} else {
			tc.consumedValues[origin] = true
		}
	}
}

// consumedParamSummary runs the affine checker over each method body with
// throwaway diagnostics and records which parameters end up consumed (N-109).
// Reusing the checker inherits alias, if-arm and loop handling. Consumption
// only grows as summaries grow, so iterating until no entry changes
// terminates, also for recursive call graphs (refused separately by the
// validator). Mirrors consumedParamSummary in the TS reference 03-typecheck.ts.
// inferred is the caller's private-method return-type memo (D12 FE-F4), shared
// so the scratch checkers do not re-infer every helper from scratch (that was
// polynomial in the helper-chain length: N-180's 127-deep chain timed out).
func consumedParamSummary(contract *ContractNode, inferred map[string]string) map[string]methodConsumption {
	summary := make(map[string]methodConsumption, len(contract.Methods))
	for _, method := range contract.Methods {
		summary[method.Name] = methodConsumption{params: []int{}, props: []string{}}
	}
	for changed := true; changed; {
		changed = false
		for _, method := range contract.Methods {
			scratch := newTypeChecker(contract)
			scratch.inferredReturns = inferred
			scratch.consumedParams = summary
			consumed := scratch.consumedParamIndices(method)
			prev := summary[method.Name]
			if len(consumed.params) != len(prev.params) || len(consumed.props) != len(prev.props) {
				summary[method.Name] = consumed
				changed = true
			}
		}
	}
	return summary
}

// consumedParamIndices returns the indices of method's parameters its body
// consumes (N-109) and the property origin keys it consumes (N-288).
func (tc *typeChecker) consumedParamIndices(method MethodNode) methodConsumption {
	env := newTypeEnv()
	tc.currentMethodLoc = &method.SourceLocation
	tc.consumedValues = make(map[string]bool)
	tc.affineAliases = make(map[string][]string)
	for _, param := range method.Params {
		env.define(param.Name, typeNodeToString(param.Type))
	}
	tc.checkStatements(method.Body, env)
	indices := []int{}
	for i, param := range method.Params {
		if tc.consumedValues[param.Name] {
			indices = append(indices, i)
		}
	}
	props := []string{}
	for origin, consumed := range tc.consumedValues {
		if consumed && strings.HasPrefix(origin, "prop:") {
			props = append(props, origin)
		}
	}
	sort.Strings(props)
	return methodConsumption{params: indices, props: props}
}

// consumedPerLoopIteration reports whether origin is bound outside the
// innermost enclosing loop that may run two or more times, so this one
// syntactic consumption executes once per iteration -- a double use. A
// property, or a name the env does not bind (a bare-identifier property), is
// always outside (F-110).
func (tc *typeChecker) consumedPerLoopIteration(origin string, env *typeEnv) bool {
	if len(tc.repeatingLoopScopes) == 0 {
		return false
	}
	innermost := tc.repeatingLoopScopes[len(tc.repeatingLoopScopes)-1]
	if strings.HasPrefix(origin, "prop:") {
		return true
	}
	return env.scopeIndexOf(origin) < innermost
}

// loopMayRunTwice reports whether a for-statement may execute its body two or
// more times. Mirrors the trip count extractLoopShape unrolls; a shape it
// cannot resolve is refused elsewhere and is treated as repeating here (F-110).
func loopMayRunTwice(s ForStmt) bool {
	start := extractBigIntValue(s.Init.Init)
	bin, ok := s.Condition.(BinaryExpr)
	if start == nil || !ok {
		return true
	}
	bound := extractBigIntValue(bin.Right)
	if bound == nil {
		return true
	}
	count := new(big.Int)
	switch bin.Op {
	case "<":
		count.Sub(bound, start)
	case "<=":
		count.Sub(bound, start).Add(count, big.NewInt(1))
	case ">":
		count.Sub(start, bound)
	case ">=":
		count.Sub(start, bound).Add(count, big.NewInt(1))
	default:
		return true
	}
	return count.Cmp(big.NewInt(2)) >= 0
}

// affineOriginOfExpr returns the canonical origin key for affine
// tracking. Identifiers resolve through the alias map; property
// accesses use a "prop:<name>" namespace. Returns "" when the
// expression has no traceable affine origin.
func (tc *typeChecker) affineOriginOfExpr(expr Expression) string {
	expr = bareThisAsProperty(expr)
	if id, ok := expr.(Identifier); ok {
		// Reached only for an identifier with no recorded alias (F-0129:
		// aliased identifiers resolve through affineOriginsOfExpr first).
		if _, exists := tc.affineAliases[id.Name]; exists {
			return ""
		}
		return id.Name
	}
	if pa, ok := expr.(PropertyAccessExpr); ok {
		return "prop:" + pa.Property
	}
	return ""
}

// bareThisAsProperty turns a member read of the name `this` into the property
// access it denotes (F-0254). On surfaces whose receiver is spelled
// differently, a scalar `this.x` is a MemberExpr, yet lowering reads the same
// property, so the affine rule must see one origin for both spellings.
func bareThisAsProperty(expr Expression) Expression {
	if m, ok := expr.(MemberExpr); ok {
		if id, ok := m.Object.(Identifier); ok && id.Name == "this" {
			return PropertyAccessExpr{Property: m.Property}
		}
	}
	return expr
}

// snapshotAffineAliases copies the alias map (F-0129). Aliases follow
// lexical scope: the copy taken before a block is restored after it, so a
// same-named local in a sibling arm, or after the block, does not inherit an
// alias recorded inside it, and an enclosing alias is honoured again after an
// inner shadow. The lists are never mutated in place, so a shallow copy is
// enough.
func (tc *typeChecker) snapshotAffineAliases() map[string][]string {
	saved := make(map[string][]string, len(tc.affineAliases))
	for name, origins := range tc.affineAliases {
		saved[name] = origins
	}
	return saved
}

// affineOriginsOfExpr returns the affine origin keys an expression
// carries, one entry per affine value it can evaluate to (so a key may
// repeat) (F-0129):
//   - an aliased local: its recorded origins;
//   - an affine-typed identifier or property: its own origin;
//   - an array literal: its elements' origins, concatenated;
//   - a ternary: each origin at the larger of its counts in the two arms
//     (one arm runs, so `c ? sig : sig` carries `sig` once);
//   - `toByteString(x)`, an identity cast: x's origins.
//
// Anything else carries none. Mirrors affineOriginsOfExpr in the TS
// reference 03-typecheck.ts.
func (tc *typeChecker) affineOriginsOfExpr(expr Expression, env *typeEnv) []string {
	switch e := bareThisAsProperty(expr).(type) {
	case Identifier:
		if aliased, exists := tc.affineAliases[e.Name]; exists {
			return append([]string(nil), aliased...)
		}
		if t, found := env.lookup(e.Name); found && affineTypes[t] {
			return []string{e.Name}
		}
		return nil
	case PropertyAccessExpr:
		if affineTypes[tc.propTypes[e.Property]] {
			return []string{"prop:" + e.Property}
		}
		return nil
	case ArrayLiteralExpr:
		var result []string
		for _, el := range e.Elements {
			result = append(result, tc.affineOriginsOfExpr(el, env)...)
		}
		return result
	case TernaryExpr:
		result := tc.affineOriginsOfExpr(e.Consequent, env)
		alternate := tc.affineOriginsOfExpr(e.Alternate, env)
		count := func(list []string, origin string) int {
			n := 0
			for _, o := range list {
				if o == origin {
					n++
				}
			}
			return n
		}
		seen := map[string]bool{}
		for _, origin := range alternate {
			if seen[origin] {
				continue
			}
			seen[origin] = true
			for extra := count(alternate, origin) - count(result, origin); extra > 0; extra-- {
				result = append(result, origin)
			}
		}
		return result
	case CallExpr:
		if id, ok := e.Callee.(Identifier); ok && id.Name == "toByteString" && len(e.Args) == 1 {
			return tc.affineOriginsOfExpr(e.Args[0], env)
		}
		return nil
	}
	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Static (environment-free) expression typing
// ---------------------------------------------------------------------------

// inferExprTypeStatic performs lightweight expression type inference
// without a type environment. Used for property initializers (literals).
// D12 FE-F4: private-method return types are no longer inferred with it;
// see methodReturnType.
func inferExprTypeStatic(expr Expression) string {
	switch e := expr.(type) {
	case BigIntLiteral:
		return "bigint"
	case BoolLiteral:
		return "boolean"
	case ByteStringLiteral:
		return "ByteString"
	case Identifier:
		if e.Name == "true" || e.Name == "false" {
			return "boolean"
		}
		return "<unknown>"
	case BinaryExpr:
		switch e.Op {
		case "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>":
			return "bigint"
		default:
			// Comparison, equality, logical operators -> boolean
			return "boolean"
		}
	case UnaryExpr:
		if e.Op == "!" {
			return "boolean"
		}
		return "bigint" // '-' and '~'
	case CallExpr:
		if id, ok := e.Callee.(Identifier); ok {
			// Expression-form asm<T>({...}) statically yields type T.
			if id.Name == "asm" && e.AsmReturnType != "" {
				return e.AsmReturnType
			}
			if sig, ok := builtinFunctions[id.Name]; ok {
				return sig.returnType
			}
		}
		if pa, ok := e.Callee.(PropertyAccessExpr); ok {
			if sig, ok := builtinFunctions[pa.Property]; ok {
				return sig.returnType
			}
		}
		return "<unknown>"
	case TernaryExpr:
		consType := inferExprTypeStatic(e.Consequent)
		if consType != "<unknown>" {
			return consType
		}
		return inferExprTypeStatic(e.Alternate)
	case IncrementExpr, DecrementExpr:
		return "bigint"
	case ArrayLiteralExpr:
		return "<unknown>[]"
	}
	return "<unknown>"
}

func typeNodeToString(node TypeNode) string {
	if node == nil {
		return "<unknown>"
	}
	switch n := node.(type) {
	case PrimitiveType:
		return n.Name
	case FixedArrayType:
		return typeNodeToString(n.Element) + "[]"
	case CustomType:
		return n.Name
	}
	return "<unknown>"
}
