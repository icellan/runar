package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"
)

// DeployedCoverageLevel classifies how a concrete contract.GetLockingScript()
// relates to the certified artifact.Script and LeanCertificate.Deployment.
type DeployedCoverageLevel string

const (
	CoverageDeployedExact        DeployedCoverageLevel = "deployed-exact"
	CoverageDirectStatefulPrefix DeployedCoverageLevel = "direct-stateful-prefix"
	CoverageDirectStateless      DeployedCoverageLevel = "direct-stateless"
	CoverageTemplate             DeployedCoverageLevel = "template"
)

// VerifyLeanCertificateOptions configures Lean 4 proof certificate validation.
type VerifyLeanCertificateOptions struct {
	// RequireScriptSha256 requires leanCertificate.scriptSha256 to be present
	// and match SHA-256(bytes(artifact.script)). Nil defaults to true.
	RequireScriptSha256 *bool
	// ExpectedFold optionally pins the folding mode ("fold-off" or "fold-on").
	ExpectedFold string
	// ExpectedTheoremPrefix defaults to "RunarVerification." when empty; set
	// AllowAnyTheoremPrefix=true to disable prefix checking.
	ExpectedTheoremPrefix string
	AllowAnyTheoremPrefix bool
	// RequireDirect rejects "canonical-ctor" template certificates.
	RequireDirect bool
	// RequireExactLockingScript fails closed unless GetLockingScript() matches
	// artifact.script byte-for-byte with deployment=="direct" (or an allowed
	// stateful OP_RETURN suffix when AllowStatefulOpReturnSuffix is true).
	RequireExactLockingScript bool
	// AllowStatefulOpReturnSuffix permits `<certifiedScript>6a<stateHex>` on
	// stateful artifacts when RequireExactLockingScript is true.
	AllowStatefulOpReturnSuffix bool
}

// LeanCertificateVerificationResult holds the result of VerifyLeanCertificate.
type LeanCertificateVerificationResult struct {
	Valid                bool
	Reasons              []string
	Certificate          *LeanCertificate
	ComputedScriptSha256 string
	Scope                string // "direct" or "template"
}

// DeployedLockingScriptVerificationResult holds the result of verifying a
// concrete contract instance or deployed locking script.
type DeployedLockingScriptVerificationResult struct {
	LeanCertificateVerificationResult
	TemplateMatched          bool
	ExactLockingScriptCovered bool
	CoverageLevel            DeployedCoverageLevel
	FinalLockingScript       string
	FinalLockingScriptSha256 string
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isEvenHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ComputeArtifactScriptSha256 returns the lowercase SHA-256 hex digest of an
// artifact's raw locking-script bytes.
func ComputeArtifactScriptSha256(scriptHex string) (string, error) {
	if !isEvenHex(scriptHex) {
		return "", fmt.Errorf("ComputeArtifactScriptSha256: artifact.script must be an even-length hex string")
	}
	raw, err := hex.DecodeString(scriptHex)
	if err != nil {
		return "", fmt.Errorf("ComputeArtifactScriptSha256: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyLeanCertificate validates a RunarArtifact's attached Lean 4 proof
// certificate (zero compiler axioms, nativeDecideInTCB==false, theorem prefix,
// deployment/fold modes, and SHA-256 binding against artifact.Script).
func VerifyLeanCertificate(artifact *RunarArtifact, opts VerifyLeanCertificateOptions) LeanCertificateVerificationResult {
	if artifact == nil || artifact.LeanCertificate == nil {
		return LeanCertificateVerificationResult{
			Valid:   false,
			Reasons: []string{"artifact.leanCertificate is missing"},
		}
	}
	cert := artifact.LeanCertificate
	requireSha256 := true
	if opts.RequireScriptSha256 != nil {
		requireSha256 = *opts.RequireScriptSha256
	}
	expectedPrefix := opts.ExpectedTheoremPrefix
	if expectedPrefix == "" && !opts.AllowAnyTheoremPrefix {
		expectedPrefix = "RunarVerification."
	}

	var reasons []string

	if strings.TrimSpace(cert.Theorem) == "" {
		reasons = append(reasons, "leanCertificate.theorem must be a non-empty string")
	} else if expectedPrefix != "" && !strings.HasPrefix(cert.Theorem, expectedPrefix) {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.theorem must start with %q, got %q", expectedPrefix, cert.Theorem))
	}

	if cert.Deployment != "direct" && cert.Deployment != "parametric-ctor" && cert.Deployment != "canonical-ctor" {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.deployment must be \"direct\", \"parametric-ctor\", or \"canonical-ctor\", got %q", cert.Deployment))
	} else if opts.RequireDirect && cert.Deployment != "direct" {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.deployment must be \"direct\" when requireDirect=true, got %q (template certificate)", cert.Deployment))
	}

	if cert.Fold != "fold-off" && cert.Fold != "fold-on" {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.fold must be \"fold-off\" or \"fold-on\", got %q", cert.Fold))
	} else if opts.ExpectedFold != "" && cert.Fold != opts.ExpectedFold {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.fold expected %q, got %q", opts.ExpectedFold, cert.Fold))
	}

	if cert.CompilerAxioms != 0 {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.compilerAxioms must be 0, got %d", cert.CompilerAxioms))
	}

	if cert.NativeDecideInTCB {
		reasons = append(reasons, "leanCertificate.nativeDecideInTCB must be false, got true")
	}

	computedSha, err := ComputeArtifactScriptSha256(artifact.Script)
	if err != nil {
		reasons = append(reasons, "artifact.script must be an even-length hex string")
	}

	if cert.ScriptSha256 == "" {
		if requireSha256 {
			reasons = append(reasons, "leanCertificate.scriptSha256 is required but missing")
		}
	} else if !isLowerHex64(cert.ScriptSha256) {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got %q", cert.ScriptSha256))
	} else if err == nil && cert.ScriptSha256 != computedSha {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.scriptSha256 mismatch: certificate has %s, artifact.script hashes to %s", cert.ScriptSha256, computedSha))
	}

	scope := "template"
	if cert.Deployment == "direct" {
		scope = "direct"
	}

	return LeanCertificateVerificationResult{
		Valid:                len(reasons) == 0,
		Reasons:              reasons,
		Certificate:          cert,
		ComputedScriptSha256: computedSha,
		Scope:                scope,
	}
}

func classifyCoverageLevel(artifact *RunarArtifact, deployment, finalLockingScript string) DeployedCoverageLevel {
	if deployment != "direct" {
		return CoverageTemplate
	}
	certifiedHex := strings.ToLower(artifact.Script)
	if finalLockingScript == certifiedHex {
		return CoverageDeployedExact
	}
	if len(artifact.StateFields) > 0 && strings.HasPrefix(finalLockingScript, certifiedHex+"6a") {
		return CoverageDirectStatefulPrefix
	}
	return CoverageDirectStateless
}

// VerifyContractInstance verifies an already-instantiated RunarContract's
// certificate and final GetLockingScript() bytes immediately before deploy.
func VerifyContractInstance(contract *RunarContract, opts VerifyLeanCertificateOptions) DeployedLockingScriptVerificationResult {
	baseOpts := opts
	if opts.RequireExactLockingScript {
		baseOpts.RequireDirect = true
	}
	base := VerifyLeanCertificate(contract.Artifact, baseOpts)
	res := DeployedLockingScriptVerificationResult{
		LeanCertificateVerificationResult: base,
		TemplateMatched:                   base.Valid,
	}
	if base.Valid && base.Certificate != nil {
		finalHex := strings.ToLower(contract.GetLockingScript())
		finalSha, _ := ComputeArtifactScriptSha256(finalHex)
		level := classifyCoverageLevel(contract.Artifact, base.Certificate.Deployment, finalHex)
		res.FinalLockingScript = finalHex
		res.FinalLockingScriptSha256 = finalSha
		res.CoverageLevel = level
		res.ExactLockingScriptCovered = level == CoverageDeployedExact

		statefulAllowed := opts.AllowStatefulOpReturnSuffix && level == CoverageDirectStatefulPrefix
		if opts.RequireExactLockingScript && !res.ExactLockingScriptCovered && !statefulAllowed {
			res.Reasons = append(res.Reasons, fmt.Sprintf(
				"deployed locking script SHA-256 (%s, coverageLevel=%s) differs from certified template artifact.script SHA-256 (%s)",
				finalSha, level, base.ComputedScriptSha256,
			))
			res.Valid = false
		}
	}
	return res
}

// VerifyDeployedLockingScript instantiates a contract with constructorArgs and
// verifies both its Lean certificate and final rendered locking script.
func VerifyDeployedLockingScript(artifact *RunarArtifact, constructorArgs []interface{}, opts VerifyLeanCertificateOptions) DeployedLockingScriptVerificationResult {
	baseOpts := opts
	if opts.RequireExactLockingScript {
		baseOpts.RequireDirect = true
	}
	base := VerifyLeanCertificate(artifact, baseOpts)
	if !base.Valid || base.Certificate == nil {
		return DeployedLockingScriptVerificationResult{
			LeanCertificateVerificationResult: base,
			TemplateMatched:                   false,
			ExactLockingScriptCovered:         false,
		}
	}
	contract := NewRunarContract(artifact, constructorArgs)
	return VerifyContractInstance(contract, opts)
}

// AssertValidLeanCertificate is a fail-closed wrapper around VerifyLeanCertificate.
func AssertValidLeanCertificate(artifact *RunarArtifact, opts VerifyLeanCertificateOptions) (*LeanCertificate, error) {
	res := VerifyLeanCertificate(artifact, opts)
	if !res.Valid || res.Certificate == nil {
		return nil, fmt.Errorf("invalid Lean 4 certificate: %s", strings.Join(res.Reasons, "; "))
	}
	return res.Certificate, nil
}

// LeanDeployedVerifySpec is the exact JSON specification consumed by Lean's
// `runarVerify --verify-deployed <spec.json>` (Wave 89 cross-SDK parity).
type LeanDeployedVerifySpec struct {
	Name                   string                     `json:"name"`
	TemplateHex            string                     `json:"templateHex"`
	DeployedHex            string                     `json:"deployedHex"`
	ConstructorSlots       []LeanCtorSlotSpec         `json:"constructorSlots"`
	CodeSepIndexSlots      []LeanCodeSepSlotSpec      `json:"codeSepIndexSlots"`
	CodePartLenSlots       []LeanCodePartLenSlotSpec  `json:"codePartLenSlots"`
	EncodedConstructorArgs []string                   `json:"encodedConstructorArgs"`
	Inscription            *LeanInscriptionSpec       `json:"inscription,omitempty"`
	StateHex               string                     `json:"stateHex,omitempty"`
	StateFields            []LeanStateFieldSpec       `json:"stateFields,omitempty"`
	StateValues            map[string]interface{}     `json:"stateValues,omitempty"`
	IR                     interface{}                `json:"ir,omitempty"`
}

type LeanCtorSlotSpec struct {
	ParamIndex int `json:"paramIndex"`
	ByteOffset int `json:"byteOffset"`
}

type LeanCodeSepSlotSpec struct {
	ByteOffset   int `json:"byteOffset"`
	CodeSepIndex int `json:"codeSepIndex"`
}

type LeanCodePartLenSlotSpec struct {
	ByteOffset int `json:"byteOffset"`
}

type LeanInscriptionSpec struct {
	ContentType string `json:"contentType"`
	DataHex     string `json:"dataHex"`
}

type LeanStateFieldSpec struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	Index      int            `json:"index"`
	FixedArray *ABIFixedArray `json:"fixedArray,omitempty"`
}

type BuildLeanDeployedVerifySpecOptions struct {
	Name        string
	DeployedHex string
	IncludeIR   *bool
}

func unwrapFixedArrayLeafGo(ty string) string {
	cur := strings.TrimSpace(ty)
	for strings.HasPrefix(cur, "FixedArray<") && strings.HasSuffix(cur, ">") {
		inner := cur[len("FixedArray<") : len(cur)-1]
		depth := 0
		splitAt := -1
		for i := len(inner) - 1; i >= 0; i-- {
			switch inner[i] {
			case '>':
				depth++
			case '<':
				depth--
			case ',':
				if depth == 0 {
					splitAt = i
				}
			}
			if splitAt >= 0 {
				break
			}
		}
		if splitAt < 0 {
			break
		}
		cur = strings.TrimSpace(inner[:splitAt])
	}
	return cur
}

func serializeLeanStateValGo(val interface{}, leafTy string) (interface{}, bool) {
	if val == nil {
		return nil, false
	}
	rv := reflect.ValueOf(val)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		out := make([]interface{}, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			sv, ok := serializeLeanStateValGo(rv.Index(i).Interface(), leafTy)
			if !ok {
				return nil, false
			}
			out[i] = sv
		}
		return out, true
	}
	if leafTy == "bigint" {
		switch v := val.(type) {
		case *big.Int:
			if v == nil {
				return nil, false
			}
			return v.String(), true
		case big.Int:
			return v.String(), true
		case int:
			return strconv.FormatInt(int64(v), 10), true
		case int64:
			return strconv.FormatInt(v, 10), true
		case uint64:
			return strconv.FormatUint(v, 10), true
		case string:
			return strings.TrimSuffix(v, "n"), true
		default:
			return nil, false
		}
	}
	if leafTy == "boolean" {
		b, ok := val.(bool)
		return b, ok
	}
	s, ok := val.(string)
	if !ok {
		return nil, false
	}
	return strings.ToLower(s), true
}

// BuildLeanDeployedVerifySpec builds the exact JSON specification consumed by
// Lean's `runarVerify --verify-deployed <spec.json>` from a live RunarContract.
func BuildLeanDeployedVerifySpec(
	contract *RunarContract,
	constructorArgs []interface{},
	opts BuildLeanDeployedVerifySpecOptions,
) LeanDeployedVerifySpec {
	artifact := contract.Artifact
	computedDeployed := strings.ToLower(contract.GetLockingScript())
	codePartHex := strings.ToLower(contract.buildCodeScript())
	if contract.inscription != nil {
		codePartHex += strings.ToLower(BuildInscriptionEnvelope(contract.inscription.ContentType, contract.inscription.Data))
	}
	deployedHex := computedDeployed
	if opts.DeployedHex != "" {
		deployedHex = strings.ToLower(opts.DeployedHex)
	}

	var stateHex string
	if len(computedDeployed) > len(codePartHex) && strings.HasPrefix(computedDeployed, codePartHex+"6a") {
		stateHex = computedDeployed[len(codePartHex)+2:]
	}

	ctorSlots := make([]LeanCtorSlotSpec, len(artifact.ConstructorSlots))
	maxParamIdx := len(constructorArgs) - 1
	for i, s := range artifact.ConstructorSlots {
		ctorSlots[i] = LeanCtorSlotSpec{ParamIndex: s.ParamIndex, ByteOffset: s.ByteOffset}
		if s.ParamIndex > maxParamIdx {
			maxParamIdx = s.ParamIndex
		}
	}
	csSlots := make([]LeanCodeSepSlotSpec, len(artifact.CodeSepIndexSlots))
	for i, s := range artifact.CodeSepIndexSlots {
		csSlots[i] = LeanCodeSepSlotSpec{ByteOffset: s.ByteOffset, CodeSepIndex: s.CodeSepIndex}
	}
	lenSlots := make([]LeanCodePartLenSlotSpec, len(artifact.CodePartLenSlots))
	for i, s := range artifact.CodePartLenSlots {
		lenSlots[i] = LeanCodePartLenSlotSpec{ByteOffset: s.ByteOffset}
	}

	flatArgs := flattenFixedArrayCtorArgs(constructorArgs, artifact.ABI.Constructor.Params)
	if len(flatArgs)-1 > maxParamIdx {
		maxParamIdx = len(flatArgs) - 1
	}
	encodedArgs := make([]string, 0)
	for i := 0; i <= maxParamIdx; i++ {
		if i < len(flatArgs) && flatArgs[i] != nil {
			encodedArgs = append(encodedArgs, strings.ToLower(encodeArg(flatArgs[i])))
		} else {
			encodedArgs = append(encodedArgs, "00")
		}
	}

	name := opts.Name
	if name == "" {
		name = artifact.ContractName
	}
	spec := LeanDeployedVerifySpec{
		Name:                   name,
		TemplateHex:            strings.ToLower(artifact.Script),
		DeployedHex:            deployedHex,
		ConstructorSlots:       ctorSlots,
		CodeSepIndexSlots:      csSlots,
		CodePartLenSlots:       lenSlots,
		EncodedConstructorArgs: encodedArgs,
	}
	if contract.inscription != nil {
		spec.Inscription = &LeanInscriptionSpec{
			ContentType: contract.inscription.ContentType,
			DataHex:     strings.ToLower(contract.inscription.Data),
		}
	}
	if stateHex != "" {
		spec.StateHex = stateHex
		if len(artifact.StateFields) > 0 {
			sv := make(map[string]interface{})
			allOk := true
			for _, f := range artifact.StateFields {
				leafTy := f.Type
				if f.FixedArray != nil {
					leafTy = unwrapFixedArrayLeafGo(f.Type)
					hadGrouped := false
					if g, exists := contract.state[f.Name]; exists && g != nil {
						enc, ok := serializeLeanStateValGo(g, leafTy)
						if !ok {
							allOk = false
							break
						}
						sv[f.Name] = enc
						hadGrouped = true
					}
					allSynth := true
					for _, sn := range f.FixedArray.SyntheticNames {
						if v, exists := contract.state[sn]; exists && v != nil {
							enc, ok := serializeLeanStateValGo(v, leafTy)
							if !ok {
								allOk = false
								break
							}
							sv[sn] = enc
						} else {
							allSynth = false
						}
					}
					if !allOk || (!hadGrouped && !allSynth) {
						allOk = false
						break
					}
				} else {
					enc, ok := serializeLeanStateValGo(contract.state[f.Name], leafTy)
					if !ok {
						allOk = false
						break
					}
					sv[f.Name] = enc
				}
			}
			if allOk {
				sfs := make([]LeanStateFieldSpec, len(artifact.StateFields))
				for i, f := range artifact.StateFields {
					sfs[i] = LeanStateFieldSpec{
						Name:       f.Name,
						Type:       f.Type,
						Index:      f.Index,
						FixedArray: f.FixedArray,
					}
				}
				spec.StateFields = sfs
				spec.StateValues = sv
			}
		}
	}
	includeIR := opts.IncludeIR == nil || *opts.IncludeIR
	if includeIR && artifact.ANF != nil {
		spec.IR = artifact.ANF
	}
	return spec
}
