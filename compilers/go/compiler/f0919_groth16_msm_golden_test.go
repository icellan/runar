package compiler

// F-0919: no byte pin covered assertGroth16WitnessAssistedWithMSM(). The
// conformance runner cannot compile such a contract (it passes no
// --groth16-wa-vk), so the pin lives here, in the only tier that emits it.
//
// The pin is a self-golden. What makes it more than "the compiler agrees with
// itself" is that the SAME bytes are executed on the go-sdk interpreter
// against the real SP1 v6.0.0 proof and verifying key
// (tests/vectors/sp1/v6.0.0): accepted, and refused when the contract names
// another program.

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

const (
	f0919ScriptLen    = 1526864
	f0919ScriptSHA256 = "57ae5eb34b6d8117c71164c809f48705b4bc42f009c377ab12255202ec862c84"
)

func TestGroth16WAMSM_F0919_SourceContractGoldenAndRealProof(t *testing.T) {
	src, err := filepath.Abs(filepath.Join("..", "..", "..", "integration", "go", "contracts", "StatelessGroth16WA.runar.go"))
	if err != nil {
		t.Fatal(err)
	}
	pubs := sp1PublicInputs(t)
	vk, err := bn254witness.LoadSP1VKFromFile(sp1VKPath(t))
	if err != nil {
		t.Fatalf("LoadSP1VKFromFile: %v", err)
	}
	w, err := bn254witness.BuildFromProofWithInputs(vk, sp1RawProof(t), pubs)
	if err != nil {
		t.Fatalf("BuildFromProofWithInputs: %v", err)
	}
	compile := func(programVKeyHash *big.Int) *Artifact {
		art, err := CompileFromSource(src, CompileOptions{
			Groth16WAVKey:          sp1VKPath(t),
			DisableConstantFolding: true,
			ConstructorArgs:        map[string]interface{}{"programVKeyHash": programVKeyHash},
		})
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		return art
	}

	art := compile(pubs[0])
	raw, err := hex.DecodeString(art.Script)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); len(raw) != f0919ScriptLen || got != f0919ScriptSHA256 {
		t.Errorf("MSM locking script moved: %d bytes sha256 %s, pinned %d bytes sha256 %s",
			len(raw), got, f0919ScriptLen, f0919ScriptSHA256)
	}

	if testing.Short() {
		return
	}
	if err := executeArtifactWithWitness(t, art, w); err != nil {
		t.Fatalf("the real SP1 v6.0.0 proof must be accepted: %v", err)
	}
	other := compile(new(big.Int).Add(pubs[0], big.NewInt(1)))
	if err := executeArtifactWithWitness(t, other, w); err == nil {
		t.Fatal("SECURITY: a contract naming another program accepted the proof")
	}
}
