package runar

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestBuildLeanDeployedVerifySpecWave89(t *testing.T) {
	tplHex := "00ab000400000000819c6951"
	art := &RunarArtifact{
		Version:      "runar-v0.4.4",
		ContractName: "SampleGrid",
		Script:       tplHex,
		ABI: ABI{
			Constructor: ABIConstructor{Params: []ABIParam{{Name: "tag", Type: "ByteString"}}},
		},
		ConstructorSlots:  []ConstructorSlot{{ParamIndex: 0, ByteOffset: 0}},
		CodeSepIndexSlots: []CodeSepIndexSlot{{ByteOffset: 2, CodeSepIndex: 1}},
		CodePartLenSlots:  []CodePartLenSlot{{ByteOffset: 4}},
		StateFields: []StateField{{
			Name:         "grid",
			Type:         "FixedArray<FixedArray<bigint, 2>, 2>",
			Index:        1,
			InitialValue: []interface{}{[]interface{}{int64(1), int64(2)}, []interface{}{int64(3), int64(4)}},
			FixedArray: &ABIFixedArray{
				ElementType:    "FixedArray<bigint, 2>",
				Length:         2,
				SyntheticNames: []string{"grid__0", "grid__1", "grid__2", "grid__3"},
			},
		}},
	}
	c := NewRunarContract(art, []interface{}{"aabbcc"})
	spec := BuildLeanDeployedVerifySpec(c, []interface{}{"aabbcc"}, BuildLeanDeployedVerifySpecOptions{})
	if spec.TemplateHex != tplHex {
		t.Fatalf("templateHex = %q, want %q", spec.TemplateHex, tplHex)
	}
	if len(spec.EncodedConstructorArgs) != 1 || spec.EncodedConstructorArgs[0] != "03aabbcc" {
		t.Fatalf("encodedConstructorArgs = %v", spec.EncodedConstructorArgs)
	}
	wantState := "0100000000000000020000000000000003000000000000000400000000000000"
	if spec.StateHex != wantState {
		t.Fatalf("stateHex = %q, want %q", spec.StateHex, wantState)
	}
	if len(spec.StateFields) != 1 || spec.StateFields[0].FixedArray == nil || len(spec.StateFields[0].FixedArray.SyntheticNames) != 4 {
		t.Fatalf("unexpected stateFields: %+v", spec.StateFields)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("json.Marshal(spec): %v", err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded["deployedHex"] != c.GetLockingScript() {
		t.Fatalf("deployedHex mismatch")
	}

	// Wave 91: Live end-to-end check against Lean `runarVerify --verify-deployed` when RUNAR_VERIFY_BIN is set.
	if bin := os.Getenv("RUNAR_VERIFY_BIN"); bin != "" {
		tmpDir := t.TempDir()
		specPath := filepath.Join(tmpDir, "sample-grid.json")
		if err := os.WriteFile(specPath, raw, 0o600); err != nil {
			t.Fatalf("write spec: %v", err)
		}
		out, err := exec.Command(bin, "--allow-assembly-only", "--json", "--verify-deployed", specPath).CombinedOutput()
		if err != nil {
			t.Fatalf("runarVerify --verify-deployed SampleGrid failed: %v\n%s", err, string(out))
		}
		var res map[string]interface{}
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("parse runarVerify json: %v\n%s", err, string(out))
		}
		if res["ok"] != true || res["deployedByteMatch"] != true || res["assemblyMatch"] != true {
			t.Fatalf("expected ok=true & deployedByteMatch=true, got %s", string(out))
		}
		// Tampered deployedHex must fail
		tampered := spec
		tampered.DeployedHex = spec.DeployedHex + "51"
		tRaw, _ := json.Marshal(tampered)
		tPath := filepath.Join(tmpDir, "sample-grid-tampered.json")
		_ = os.WriteFile(tPath, tRaw, 0o600)
		if err := exec.Command(bin, "--allow-assembly-only", "--json", "--verify-deployed", tPath).Run(); err == nil {
			t.Fatalf("expected tampered SampleGrid deployedHex to be rejected by runarVerify")
		}
		// Full IR + universal parametric-ctor certification on real basic-p2pkh fixture
		p2pkhDir := filepath.Join("..", "..", "conformance", "tests", "basic-p2pkh")
		irRaw, err1 := os.ReadFile(filepath.Join(p2pkhDir, "expected-ir.json"))
		hexRaw, err2 := os.ReadFile(filepath.Join(p2pkhDir, "expected-script.hex"))
		if err1 == nil && err2 == nil {
			tpl := strings.TrimSpace(string(hexRaw))
			pkhArg := strings.Repeat("11", 20)
			p2pkhArt := &RunarArtifact{
				Version:          "runar-v0.4.4",
				ContractName:     "P2PKH",
				Script:           tpl,
				ABI:              ABI{Constructor: ABIConstructor{Params: []ABIParam{{Name: "pubKeyHash", Type: "Addr"}}}},
				ConstructorSlots: []ConstructorSlot{{ParamIndex: 0, ByteOffset: 2}},
			}
			p2pkhC := NewRunarContract(p2pkhArt, []interface{}{pkhArg})
			p2pkhSpec := BuildLeanDeployedVerifySpec(p2pkhC, []interface{}{pkhArg}, BuildLeanDeployedVerifySpecOptions{})
			p2pkhSpec.IR = json.RawMessage(irRaw)
			pRaw, _ := json.Marshal(p2pkhSpec)
			pPath := filepath.Join(tmpDir, "p2pkh.json")
			_ = os.WriteFile(pPath, pRaw, 0o600)
			pOut, pErr := exec.Command(bin, "--json", "--verify-deployed", pPath).CombinedOutput()
			if pErr != nil {
				t.Fatalf("runarVerify --verify-deployed P2PKH failed: %v\n%s", pErr, string(pOut))
			}
			if !strings.Contains(string(pOut), `"ok":true`) || !strings.Contains(string(pOut), `"templateVerified":true`) || !strings.Contains(string(pOut), `"verificationScope":"bound-program-and-assembly"`) || !strings.Contains(string(pOut), `compileHexSafe_complete_cf_acceptAgreesClean`) {
				t.Fatalf("expected certified bound-program-and-assembly on P2PKH, got %s", string(pOut))
			}
		}
	}
}
