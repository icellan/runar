package runar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type leanCertVectorFile struct {
	Vectors []struct {
		Name     string        `json:"name"`
		Artifact RunarArtifact `json:"artifact"`
		Options  struct {
			RequireScriptSha256 *bool  `json:"requireScriptSha256"`
			ExpectedFold        string `json:"expectedFold"`
			RequireDirect       bool   `json:"requireDirect"`
		} `json:"options"`
		ExpectValid bool   `json:"expectValid"`
		ExpectScope string `json:"expectScope"`
	} `json:"vectors"`
}

func TestLeanCertificateSharedVectors(t *testing.T) {
	vecPath := filepath.Join("..", "..", "conformance", "lean-certificate-vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read shared vectors: %v", err)
	}
	var vf leanCertVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal shared vectors: %v", err)
	}
	if len(vf.Vectors) == 0 {
		t.Fatal("expected non-empty shared certificate vectors")
	}
	for _, v := range vf.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			art := v.Artifact
			res := VerifyLeanCertificate(&art, VerifyLeanCertificateOptions{
				RequireScriptSha256: v.Options.RequireScriptSha256,
				ExpectedFold:        v.Options.ExpectedFold,
				RequireDirect:       v.Options.RequireDirect,
			})
			if res.Valid != v.ExpectValid {
				t.Fatalf("vector %s: got valid=%v (reasons=%v), want %v", v.Name, res.Valid, res.Reasons, v.ExpectValid)
			}
			if v.ExpectScope != "" && res.Scope != v.ExpectScope {
				t.Fatalf("vector %s: got scope=%q, want %q", v.Name, res.Scope, v.ExpectScope)
			}
		})
	}
}

func TestVerifyContractInstanceCoverageLevels(t *testing.T) {
	sha, err := ComputeArtifactScriptSha256("51")
	if err != nil {
		t.Fatal(err)
	}
	cert := &LeanCertificate{
		Theorem:           "RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees",
		Deployment:        "direct",
		Fold:              "fold-off",
		CompilerAxioms:    0,
		NativeDecideInTCB: false,
		ScriptSha256:      sha,
	}

	// 1. deployed-exact
	exactArt := &RunarArtifact{
		Version:         "runar-v0.4.4",
		ContractName:    "AlwaysTrue",
		Script:          "51",
		LeanCertificate: cert,
	}
	dep := VerifyDeployedLockingScript(exactArt, nil, VerifyLeanCertificateOptions{RequireExactLockingScript: true})
	if !dep.Valid || !dep.ExactLockingScriptCovered || dep.CoverageLevel != CoverageDeployedExact {
		t.Fatalf("expected deployed-exact valid, got %+v", dep)
	}

	// 2. direct-stateful-prefix
	stSha, _ := ComputeArtifactScriptSha256("517551")
	stArt := &RunarArtifact{
		Version:      "runar-v0.4.4",
		ContractName: "StatefulCounter",
		Script:       "517551",
		ABI: ABI{
			Constructor: ABIConstructor{Params: []ABIParam{{Name: "count", Type: "bigint"}}},
		},
		StateFields: []StateField{{Name: "count", Type: "bigint", Index: 0, CtorParamIndex: intPtr(0)}},
		LeanCertificate: &LeanCertificate{
			Theorem:           cert.Theorem,
			Deployment:        "direct",
			Fold:              "fold-off",
			CompilerAxioms:    0,
			NativeDecideInTCB: false,
			ScriptSha256:      stSha,
		},
	}
	strict := VerifyDeployedLockingScript(stArt, []interface{}{int64(1)}, VerifyLeanCertificateOptions{
		RequireExactLockingScript: true,
	})
	if strict.Valid || strict.CoverageLevel != CoverageDirectStatefulPrefix {
		t.Fatalf("expected strict stateful rejection with direct-stateful-prefix, got %+v", strict)
	}
	allowed := VerifyDeployedLockingScript(stArt, []interface{}{int64(1)}, VerifyLeanCertificateOptions{
		RequireExactLockingScript:   true,
		AllowStatefulOpReturnSuffix: true,
	})
	if !allowed.Valid || allowed.CoverageLevel != CoverageDirectStatefulPrefix {
		t.Fatalf("expected allowStatefulOpReturnSuffix acceptance, got %+v", allowed)
	}
}
