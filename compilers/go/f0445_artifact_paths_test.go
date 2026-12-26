package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// F-0445 (CL-BUG-284): the artifact carried the absolute path of the source,
// in sourceMap and in the ANF's sourceLoc. Only the --emit-source-map file was
// made repo-relative.
//
// Proves: the directory of a source outside the repository appears nowhere in
// the artifact, and a source inside it is named by its repo-relative path.
func TestArtifactCarriesNoAbsoluteSourcePath(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "runar-compiler-go")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	const rel = "examples/ts/stateful-counter/Counter.runar.ts"
	inRepo, err := filepath.Abs(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(inRepo)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "Counter.runar.ts")
	if err := os.WriteFile(outside, source, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ path, want string }{
		{outside, "Counter.runar.ts"},
		{inRepo, rel},
	} {
		out, err := exec.Command(bin, "--source", tc.path).Output()
		if err != nil {
			t.Fatalf("compile %s: %v", tc.path, err)
		}
		artifact := string(out)
		if strings.Contains(artifact, filepath.Dir(tc.path)) {
			t.Errorf("artifact names the directory %s", filepath.Dir(tc.path))
		}
		for _, field := range []string{`"sourceFile": "`, `"file": "`} {
			if !strings.Contains(artifact, field+tc.want+`"`) {
				t.Errorf("artifact has no %s%s\"", field, tc.want)
			}
		}
	}
}
