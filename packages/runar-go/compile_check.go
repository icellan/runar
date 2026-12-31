package runar

import (
	"os"
	"path/filepath"
	"slices"

	"github.com/icellan/runar/compilers/go/compiler"
)

// CompileCheck runs the Rúnar compiler up to ANF lowering (parse → validate →
// typecheck → expand fixed arrays → ANF) on a .runar.go contract file. Returns
// nil if the contract is valid Rúnar. It does not run stack lowering, whose few
// refusals (a stack deeper than the limit, for example) only a full compile sees.
//
// Use this in tests alongside business logic tests to ensure the contract
// will compile to Bitcoin Script:
//
//	func TestCompile(t *testing.T) {
//	    if err := runar.CompileCheck("MyContract.runar.go"); err != nil {
//	        t.Fatalf("Rúnar compile check failed: %v", err)
//	    }
//	}
//
// For a contract file of the package under test it also reports an error when the
// contract's methods run with Go's integer operators; see TestMain.
//
// CompileCheck has no vk.json, so a method calling
// AssertGroth16WitnessAssistedWithMSM whose statement is bound only by the
// vk.json's pinnedPublicInputs is refused here; use CompileCheckWithGroth16VK
// for such a contract.
func CompileCheck(contractFile string) error {
	return compileCheck(contractFile, compiler.CompileOptions{})
}

// CompileCheckWithGroth16VK is CompileCheck for a contract that will be
// compiled with a SP1-format Groth16 vk.json (CompileOptions.Groth16WAVKey /
// --groth16-wa-vk). The typecheck sees the vk.json's pinnedPublicInputs, so a
// method calling AssertGroth16WitnessAssistedWithMSM passes, exactly as it does
// in the compiler, when slots 0, 2 and 3 are each fixed by a pin or by an
// assertion in its body. A method that leaves one of them open is refused.
func CompileCheckWithGroth16VK(contractFile, vkPath string) error {
	return compileCheck(contractFile, compiler.CompileOptions{Groth16WAVKey: vkPath})
}

func compileCheck(contractFile string, opts compiler.CompileOptions) error {
	// F-1191: the compiler's own passes 1-4. A list of passes kept here stopped
	// at the typecheck, so it accepted contracts that ANF lowering refuses.
	if _, err := compiler.CompileSourceToIR(contractFile, opts); err != nil {
		return err
	}

	// The contract is valid. Its native methods must also run on Script's
	// operators, or the tests next to this check prove nothing about them.
	abs, err := filepath.Abs(contractFile)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	if filepath.Dir(abs) != cwd {
		return nil // not part of the package under test
	}
	native, err := contractFiles(cwd)
	if err != nil {
		return err
	}
	if slices.Contains(native, abs) {
		return scriptOperatorsError(abs)
	}
	return nil
}
