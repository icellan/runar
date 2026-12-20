package compiler

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F-0836 (CL-BUG-303): TestResolveConformanceFormat_MissingManifestEntryIsError
// built its throwaway fixture at conformance/tests/f312-synthetic-missing-ext,
// inside the shared tree the root package's TestConformanceGoldens reads with
// os.ReadDir. `go test ./...` runs the two packages as concurrent binaries, so
// the golden harness could see the half-built directory and classify it as a
// "missing-source" fixture; an interrupted run left it behind.
//
// Proves: the resolver takes its fixture root as a parameter and honours it,
// and no test file in this package writes into a path derived from
// conformanceDir() (directly, or through a variable assigned from it).
// Does not prove: that tests in other packages or languages leave the shared
// tree alone; the python .pytest_cache, the Java D18 temp directories and the
// Ruby issue100 spec file named in the same finding are not covered here.

func TestResolveConformanceFormatIn_HonoursItsRoot(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "synthetic")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "source.json"),
		[]byte(`{"sources": {".runar.ts": "x.runar.ts"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.runar.ts"), []byte("// x"), 0o644); err != nil {
		t.Fatal(err)
	}

	src, path, err := resolveConformanceFormatIn(root, "synthetic", ".runar.ts")
	if err != nil {
		t.Fatalf("resolving a fixture that exists under the given root: %v", err)
	}
	if string(src) != "// x" || !strings.HasPrefix(path, root) {
		t.Fatalf("resolved %q from %q, want the fixture under %q", src, path, root)
	}
	if _, _, err := resolveConformanceFormatIn(root, "synthetic", ".runar.sol"); err == nil {
		t.Fatalf("a format the manifest does not declare must be an error")
	}
	// The real tree is not consulted for a name only the temp root has.
	if _, err := os.Stat(filepath.Join(conformanceDir(), "synthetic")); err == nil {
		t.Fatalf("test fixture leaked into the shared conformance tree")
	}
}

var (
	// A write whose path mentions conformanceDir() directly.
	directWrite = regexp.MustCompile(`os\.(MkdirAll|Mkdir|WriteFile|Create|RemoveAll|Remove|Rename)\([^\n]*conformanceDir\(\)`)
	// `name := ...conformanceDir()...` / `name = ...`
	derivedVar = regexp.MustCompile(`(?m)^\s*(\w+)\s*:?=\s*[^\n]*conformanceDir\(\)`)
)

func TestNoTestWritesIntoTheSharedConformanceTree(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files found (%v)", err)
	}
	for _, f := range files {
		if f == "f0836_shared_tree_writes_test.go" {
			continue // this guard names the patterns it forbids
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		if m := directWrite.FindString(src); m != "" {
			t.Errorf("%s writes into a path built from conformanceDir(): %s", f, strings.TrimSpace(m))
		}
		for _, m := range derivedVar.FindAllStringSubmatch(src, -1) {
			use := regexp.MustCompile(`os\.(MkdirAll|Mkdir|WriteFile|Create|RemoveAll|Remove|Rename)\(\s*(filepath\.Join\()?` +
				regexp.QuoteMeta(m[1]) + `\b`)
			if loc := use.FindString(src); loc != "" {
				t.Errorf("%s writes into %s, which is derived from conformanceDir(): %s", f, m[1], strings.TrimSpace(loc))
			}
		}
	}
}
