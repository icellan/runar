package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/icellan/runar/compilers/go/compiler"
)

type leanVerifyCert struct {
	Theorem           string `json:"theorem"`
	Deployment        string `json:"deployment"`
	Fold              string `json:"fold"`
	CompilerAxioms    int    `json:"compilerAxioms"`
	NativeDecideInTCB bool   `json:"nativeDecideInTCB"`
}

type leanVerifyOutput struct {
	SchemaVersion    int             `json:"schemaVersion"`
	OK               bool            `json:"ok"`
	ByteMatch        *bool           `json:"byteMatch"`
	Certified        bool            `json:"certified"`
	CleanStack       bool            `json:"cleanStack"`
	MinimalData      bool            `json:"minimalData"`
	FullWrapper      bool            `json:"fullWrapper"`
	ActivePinAligned bool            `json:"activePinAligned"`
	Certificate      *leanVerifyCert `json:"certificate"`
	Error            string          `json:"error"`
}

func findRunarVerifyBin(startDir string) string {
	if fromEnv := os.Getenv("RUNAR_VERIFY_BIN"); fromEnv != "" {
		if _, err := os.Stat(fromEnv); err == nil {
			return fromEnv
		}
		return ""
	}
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	for {
		candidate := filepath.Join(dir, "runar-verification", ".lake", "build", "bin", "runarVerify")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func verifyArtifactWithLean(anfJSON []byte, scriptHex string, foldOn, ecOptOn, requireDirect bool) (*compiler.LeanCertificate, error) {
	cwd, _ := os.Getwd()
	verifyBin := findRunarVerifyBin(cwd)
	if verifyBin == "" {
		return nil, fmt.Errorf("Lean verifier binary `runarVerify` not found. Build it with `cd runar-verification && lake build runarVerify` or set RUNAR_VERIFY_BIN")
	}

	tmpDir, err := os.MkdirTemp("", "runar-go-lean-verify-")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir for runarVerify: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	irPath := filepath.Join(tmpDir, "contract.ir.json")
	hexPath := filepath.Join(tmpDir, "script.hex")
	if err := os.WriteFile(irPath, anfJSON, 0600); err != nil {
		return nil, fmt.Errorf("writing ANF IR: %w", err)
	}
	if err := os.WriteFile(hexPath, []byte(scriptHex), 0600); err != nil {
		return nil, fmt.Errorf("writing script hex: %w", err)
	}

	args := []string{}
	if foldOn {
		args = append(args, "--fold")
	}
	if ecOptOn {
		args = append(args, "--ec-opt")
	}
	if requireDirect {
		args = append(args, "--require-direct")
	}
	args = append(args, "--json", irPath, hexPath)

	cmd := exec.Command(verifyBin, args...)
	outBytes, runErr := cmd.Output()
	stdout := strings.TrimSpace(string(outBytes))
	if stdout == "" && runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("runarVerify failed: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("runarVerify failed: %w", runErr)
	}

	lines := strings.Split(stdout, "\n")
	lastLine := strings.TrimSpace(lines[len(lines)-1])
	var parsed leanVerifyOutput
	if err := json.Unmarshal([]byte(lastLine), &parsed); err != nil {
		return nil, fmt.Errorf("parsing runarVerify output: %w", err)
	}
	if runErr != nil || !parsed.OK {
		msg := parsed.Error
		if msg == "" {
			msg = "runarVerify rejected compilation"
		}
		return nil, fmt.Errorf("Lean verification failed: %s", msg)
	}
	if parsed.SchemaVersion != 2 {
		return nil, fmt.Errorf("Lean verification schemaVersion mismatch (expected 2, got %d)", parsed.SchemaVersion)
	}
	if parsed.ByteMatch == nil || !*parsed.ByteMatch || !parsed.Certified ||
		!parsed.CleanStack || !parsed.MinimalData || !parsed.FullWrapper || !parsed.ActivePinAligned {
		return nil, fmt.Errorf("Lean verification hardening gate failed (byteMatch=%v certified=%v cleanStack=%v minimalData=%v fullWrapper=%v activePinAligned=%v)",
			parsed.ByteMatch != nil && *parsed.ByteMatch, parsed.Certified, parsed.CleanStack, parsed.MinimalData, parsed.FullWrapper, parsed.ActivePinAligned)
	}
	if parsed.Certificate == nil || parsed.Certificate.Theorem == "" {
		return nil, fmt.Errorf("Lean verification returned missing certificate")
	}
	expectedFold := "fold-off"
	if foldOn {
		expectedFold = "fold-on"
	}
	if parsed.Certificate.Fold != expectedFold {
		return nil, fmt.Errorf("Lean verification fold mismatch (expected %s, got %s)", expectedFold, parsed.Certificate.Fold)
	}
	if requireDirect && parsed.Certificate.Deployment != "direct" {
		return nil, fmt.Errorf("Lean verification deployment must be direct (got %s)", parsed.Certificate.Deployment)
	}
	if parsed.Certificate.CompilerAxioms != 0 || parsed.Certificate.NativeDecideInTCB {
		return nil, fmt.Errorf("Lean verification trust-base failure: compilerAxioms=%d nativeDecideInTCB=%v",
			parsed.Certificate.CompilerAxioms, parsed.Certificate.NativeDecideInTCB)
	}

	rawScript, err := hex.DecodeString(scriptHex)
	if err != nil {
		return nil, fmt.Errorf("decoding compiled script hex: %w", err)
	}
	sum := sha256.Sum256(rawScript)
	return &compiler.LeanCertificate{
		Theorem:           parsed.Certificate.Theorem,
		Deployment:        parsed.Certificate.Deployment,
		Fold:              parsed.Certificate.Fold,
		CompilerAxioms:    parsed.Certificate.CompilerAxioms,
		NativeDecideInTCB: parsed.Certificate.NativeDecideInTCB,
		ScriptSha256:      hex.EncodeToString(sum[:]),
	}, nil
}
