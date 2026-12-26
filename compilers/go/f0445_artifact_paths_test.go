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
// Proves: the source's directory appears nowhere in the artifact or the
// --emit-ir output, and the source is named relative to the nearest
// pnpm-workspace.yaml, else the nearest package.json or .git, else as typed
// when that stays below the working directory, else by its file name.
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
	tmp := t.TempDir()
	write := func(name string, content []byte) string {
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("npm/package.json", nil)
	write("git/.git/HEAD", nil)
	write("bare/artifacts/x", nil)
	const inDir = "contracts/Counter.runar.ts"
	npm := write("npm/"+inDir, source)
	git := write("git/"+inDir, source)
	bare := write("bare/"+inDir, source)

	for _, tc := range []struct{ cwd, path, want string }{
		{"npm", inRepo, rel},
		{"npm", npm, inDir},
		{"npm", inDir, inDir},
		{"npm/contracts", "Counter.runar.ts", inDir},
		{"npm", git, inDir},
		{"bare", bare, "Counter.runar.ts"},
		{"bare", "./" + inDir, inDir},
		{"bare/artifacts", "../" + inDir, "Counter.runar.ts"},
	} {
		for _, mode := range [][]string{nil, {"--emit-ir"}} {
			cmd := exec.Command(bin, append([]string{"--source", tc.path}, mode...)...)
			cmd.Dir = filepath.Join(tmp, tc.cwd)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("compile %s: %v", tc.path, err)
			}
			if strings.Contains(string(out), tmp) || strings.Contains(string(out), filepath.Dir(inRepo)) {
				t.Errorf("%s in %s %v: the output names the source's directory", tc.path, tc.cwd, mode)
			}
			fields := []string{`"file": "`}
			if mode == nil {
				fields = append(fields, `"sourceFile": "`)
			}
			for _, field := range fields {
				if !strings.Contains(string(out), field+tc.want+`"`) {
					t.Errorf("%s in %s %v: no %s%s\"", tc.path, tc.cwd, mode, field, tc.want)
				}
			}
		}
	}
}
