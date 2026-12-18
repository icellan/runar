//go:build integration

package helpers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/icellan/runar/compilers/go/compiler"
)

// F-0722 (CL-BUG-270): the integration compile helpers hand-rolled the
// pipeline and skipped pass 3b (ExpandFixedArrays). For a stateless contract
// with an initialized FixedArray property the helper byte-indexed a
// placeholder (a 10-byte script) where the shipped compiler emits a 30-byte
// dispatch chain; for a stateful FixedArray contract it failed outright with
// "deserialize_state: unsupported type: bigint[]".
//
// Proves: for these FixedArray contracts the SDK-artifact helpers now agree
// with the shipped compiler on the script, the helper's own source-string
// entry point does too, and the artifact no longer carries a constructor slot
// for a contract with no constructor parameters. Does not prove parity for
// every contract: the corpus-wide agreement was measured separately.
func TestF0722_SDKArtifactHelper_MatchesCompiler_FixedArray(t *testing.T) {
	cases := []string{
		"examples/ts/fixed-array-index/ArrayIndex.runar.ts",
		"examples/ts/fixed-array-write/ArrayWrite.runar.ts",
	}
	for _, rel := range cases {
		rel := rel
		t.Run(filepath.Base(rel), func(t *testing.T) {
			abs := filepath.Join(projectRoot(), rel)
			want, err := compiler.CompileFromSource(abs)
			if err != nil {
				t.Fatalf("shipped compiler: %v", err)
			}
			got, err := CompileToSDKArtifact(rel, nil)
			if err != nil {
				t.Fatalf("helper CompileToSDKArtifact: %v", err)
			}
			if got.Script != want.Script {
				t.Fatalf("helper script diverges from compiler\n helper  (%d bytes)=%s\n compiler(%d bytes)=%s",
					len(got.Script)/2, got.Script, len(want.Script)/2, want.Script)
			}
			if len(got.ConstructorSlots) != len(want.ConstructorSlots) {
				t.Fatalf("constructor slots: helper %v, compiler %v", got.ConstructorSlots, want.ConstructorSlots)
			}
			if len(got.ABI.Constructor.Params) != len(want.ABI.Constructor.Params) {
				t.Fatalf("constructor params: helper %v, compiler %v", got.ABI.Constructor.Params, want.ABI.Constructor.Params)
			}
		})
	}
}

func TestF0722_SourceStringHelper_MatchesCompiler_FixedArray(t *testing.T) {
	const rel = "examples/ts/fixed-array-index/ArrayIndex.runar.ts"
	abs := filepath.Join(projectRoot(), rel)
	want, err := compiler.CompileFromSource(abs)
	if err != nil {
		t.Fatalf("shipped compiler: %v", err)
	}
	src := readFileForTest(t, abs)
	got, err := CompileSourceStringToSDKArtifact(src, "ArrayIndex.runar.ts", nil)
	if err != nil {
		t.Fatalf("helper CompileSourceStringToSDKArtifact: %v", err)
	}
	if got.Script != want.Script {
		t.Fatalf("helper script diverges from compiler\n helper  =%s\n compiler=%s", got.Script, want.Script)
	}
}

func readFileForTest(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The two non-SDK entry points share the same pipeline gap.
func TestF0722_CompileContractHelpers_MatchCompiler_FixedArray(t *testing.T) {
	const rel = "examples/ts/fixed-array-index/ArrayIndex.runar.ts"
	abs := filepath.Join(projectRoot(), rel)
	want, err := compiler.CompileFromSource(abs)
	if err != nil {
		t.Fatalf("shipped compiler: %v", err)
	}
	got, err := CompileContract(rel, map[string]interface{}{})
	if err != nil {
		t.Fatalf("helper CompileContract: %v", err)
	}
	if got.Script != want.Script {
		t.Fatalf("CompileContract script diverges\n helper  =%s\n compiler=%s", got.Script, want.Script)
	}
	got2, err := CompileContract2(readFileForTest(t, abs), "ArrayIndex.runar.ts", map[string]interface{}{})
	if err != nil {
		t.Fatalf("helper CompileContract2: %v", err)
	}
	if got2.Script != want.Script {
		t.Fatalf("CompileContract2 script diverges\n helper  =%s\n compiler=%s", got2.Script, want.Script)
	}
}
