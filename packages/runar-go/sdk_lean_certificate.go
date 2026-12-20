package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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

	if cert.Deployment != "direct" && cert.Deployment != "canonical-ctor" {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.deployment must be \"direct\" or \"canonical-ctor\", got %q", cert.Deployment))
	} else if opts.RequireDirect && cert.Deployment != "direct" {
		reasons = append(reasons, fmt.Sprintf("leanCertificate.deployment must be \"direct\" when requireDirect=true, got %q (template-only canonical-ctor certificate)", cert.Deployment))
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
