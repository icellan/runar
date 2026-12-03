package helpers

import (
	"fmt"
	"strings"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// There is deliberately no locking-script builder here (F-0104). This
// package used to export BuildGroth16WALockingScript, which emitted the raw
// codegen.EmitGroth16VerifierWitnessAssisted verifier and described it as
// UTXO protection. That verifier does NOT bind public inputs and has no
// owner signature: anyone holding an honest proof of ANY statement under
// the same verifying key can spend it, and an observer can re-attach a
// broadcast witness to a transaction paying themselves. Deploy Groth16
// verifiers through the bound path instead: compiler.CompileGroth16WA (or
// `runarc groth16-wa --pub ...`), runar.NewGroth16WAContract, Deploy with
// an owner key, and CallWithWitness with a
// bn254witness.BuildFromProofWithInputs witness. The raw builder the
// regtest verifier-math test needs lives in groth16_wa_test.go, which is
// build-tagged test code and cannot be imported.

// BuildGroth16WAUnlockingScript serializes a witness bundle as the
// unlocking script hex. Witness values are pushed in the same order the
// verifier consumes them (matching bn254witness.Witness.ToStackOps). We do
// NOT route this through codegen.Emit because Emit() assumes a method body
// and may inject dispatch logic; the unlocking script should be pure push
// data only.
func BuildGroth16WAUnlockingScript(w *bn254witness.Witness) (string, error) {
	ops := w.ToStackOps()
	var sb strings.Builder
	for i, op := range ops {
		if op.Op != "push" {
			return "", fmt.Errorf("witness op %d is %q, expected push", i, op.Op)
		}
		if op.Value.Kind != "bigint" {
			return "", fmt.Errorf("witness op %d push kind %q, expected bigint", i, op.Value.Kind)
		}
		if op.Value.BigInt == nil {
			return "", fmt.Errorf("witness op %d has nil BigInt", i)
		}
		sb.WriteString(EncodePushBigInt(op.Value.BigInt))
	}
	return sb.String(), nil
}

// WitnessPushCount is a small helper for tests that need to log / reason
// about the number of witness values being pushed.
func WitnessPushCount(w *bn254witness.Witness) int {
	return len(w.ToStackOps())
}
