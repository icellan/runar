package runar

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Testing-gap remediation Phase A5 (Go tier): machine-checked gate on the
// always-ack MockProvider escape hatches (NewAlwaysAckMockProvider,
// DisableBroadcastValidation, EnableBroadcastValidation(false)).
//
// A file may only use one of those escape hatches if it has a matching entry in
// always_ack_allowlist.json. A use is a direct one, or a reference to a helper
// that reaches one (F-0082): setupContractAndDeploy used to hand an always-ack
// provider to two files that the gate never saw. The gate is enforced in BOTH
// directions: it fails on unlisted always-ack usage (someone quietly
// re-disabling the fund-safety net) AND on stale entries (a file that no
// longer needs always-ack, or that was deleted) — so the list can only shrink.
//
// The scan reads every .go file below this directory. Direct uses are the three
// names above, any other EnableBroadcastValidation that is not a call with the
// literal `true`, a mention of the validateBroadcasts field, and a MockProvider
// made without a constructor (its zero value does not validate). A top-level
// func, method, var or type that reaches a direct use passes it on to every
// file that names it, through any number of helpers. Names are compared, not
// resolved, so a clash is flagged rather than missed.
//
// Known gaps: reflection, unsafe and go:linkname; `true` redeclared as a
// variable; a provider that a helper stores in a field or passes to a callback;
// hand-written Provider types that accept everything; and files outside this
// module (examples/, integration/).
//
// Mirrors packages/runar-sdk/src/__tests__/always-ack-allowlist.test.ts.

var alwaysAckPattern = regexp.MustCompile(
	`NewAlwaysAckMockProvider|DisableBroadcastValidation|EnableBroadcastValidation\(\s*false\s*\)`)

// maxAllowlistEntries is a ratchet, as in the other tiers: lower it when an
// entry is removed, never raise it.
const maxAllowlistEntries = 7

var validAllowlistCategories = map[string]bool{
	"structure-only": true,
	"negative-api":   true,
	"fixture-shape":  true,
	"pending-a3":     true,
}

type alwaysAckAllowlistEntry struct {
	File     string `json:"file"`
	Reason   string `json:"reason"`
	Category string `json:"category"`
}

type alwaysAckAllowlist struct {
	Comment string                    `json:"$comment"`
	Entries []alwaysAckAllowlistEntry `json:"entries"`
}

func readAlwaysAckAllowlist(t *testing.T) alwaysAckAllowlist {
	t.Helper()
	raw, err := os.ReadFile("always_ack_allowlist.json")
	if err != nil {
		t.Fatalf("read always_ack_allowlist.json: %v", err)
	}
	var al alwaysAckAllowlist
	if err := json.Unmarshal(raw, &al); err != nil {
		t.Fatalf("parse always_ack_allowlist.json: %v", err)
	}
	return al
}

// filesUsingAlwaysAck returns every file of this module that uses an always-ack
// escape hatch, directly or through a helper.
func filesUsingAlwaysAck(t *testing.T) map[string]bool {
	t.Helper()
	return scanAlwaysAck(t, ".")
}

// scanAlwaysAck scans the .go files below root and returns the slash-separated
// paths of those that use an escape hatch. The file that defines the hatches and
// this audit file are excluded: they name them, but not at a call site.
func scanAlwaysAck(t *testing.T, root string) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	files := map[string]*ast.File{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "sdk_provider.go" || rel == "always_ack_allowlist_test.go" {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(rel, "_test.go") && alwaysAckPattern.Match(body) {
			found[rel] = true
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, body, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files[rel] = f
		return nil
	})
	if err != nil {
		t.Fatalf("scan %s: %v", root, err)
	}

	s := alwaysAckScan{
		providerTypes: map[string]bool{"MockProvider": true},
		helpers:       map[string]map[string]bool{},
		exported:      map[string]bool{},
		packageVars:   map[string]map[string]bool{},
	}
	for rel, f := range files {
		dir := filepath.ToSlash(filepath.Dir(rel))
		if s.helpers[dir] == nil {
			s.helpers[dir] = map[string]bool{}
			s.packageVars[dir] = map[string]bool{}
		}
		for _, name := range packageVarNames(f) {
			s.packageVars[dir][name] = true
		}
	}
	// A helper can be declared after its user, or in a file read later: repeat
	// until a pass adds nothing.
	for changed := true; changed; {
		changed = false
		for rel, f := range files {
			if s.file(rel, f, found) {
				changed = true
			}
		}
	}
	return found
}

type alwaysAckScan struct {
	providerTypes map[string]bool            // MockProvider and types declared as it
	helpers       map[string]map[string]bool // directory -> names that reach a hatch
	exported      map[string]bool            // exported helpers of non-test files
	packageVars   map[string]map[string]bool // directory -> package-level vars
}

// file marks f and the helpers it declares. It reports whether it learned
// anything new.
func (s alwaysAckScan) file(rel string, f *ast.File, found map[string]bool) bool {
	dir := filepath.ToSlash(filepath.Dir(rel))
	changed := false
	mark := func(set map[string]bool, name string) {
		if name != "_" && !set[name] {
			set[name] = true
			changed = true
		}
	}
	helper := func(name string) {
		mark(s.helpers[dir], name)
		if ast.IsExported(name) && !strings.HasSuffix(rel, "_test.go") {
			mark(s.exported, name)
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if !s.uses(dir, d.Type) && (d.Body == nil || !s.uses(dir, d.Body)) {
				continue
			}
			mark(found, rel)
			if d.Name.Name != "init" {
				helper(d.Name.Name)
			}
			// `shared = NewAlwaysAckMockProvider(..)` in an init, TestMain or
			// helper makes the package variable a helper too.
			ast.Inspect(d, func(n ast.Node) bool {
				assign, ok := n.(*ast.AssignStmt)
				if !ok || assign.Tok != token.ASSIGN {
					return true
				}
				for i, lhs := range assign.Lhs {
					id, ok := lhs.(*ast.Ident)
					rhs := assign.Rhs[0]
					if len(assign.Rhs) == len(assign.Lhs) {
						rhs = assign.Rhs[i]
					}
					if ok && s.packageVars[dir][id.Name] && s.uses(dir, rhs) {
						helper(id.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					if s.providerTypes[typeName(sp.Type)] {
						mark(s.providerTypes, sp.Name.Name)
					}
				case *ast.ValueSpec:
					if s.uses(dir, sp) {
						mark(found, rel)
						for _, name := range sp.Names {
							helper(name.Name)
						}
					}
				}
			}
		}
	}
	return changed
}

// uses reports whether node names an escape hatch or a known helper.
func (s alwaysAckScan) uses(dir string, node ast.Node) bool {
	hit := false
	allowed := map[*ast.Ident]bool{} // the name in EnableBroadcastValidation(true)
	ast.Inspect(node, func(n ast.Node) bool {
		if hit {
			return false
		}
		switch n := n.(type) {
		case *ast.CallExpr:
			if len(n.Args) != 1 {
				return true
			}
			arg, _ := n.Args[0].(*ast.Ident)
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && arg != nil && arg.Name == "true" {
				allowed[sel.Sel] = true
			}
			if typeName(n.Fun) == "new" && s.providerTypes[typeName(n.Args[0])] {
				hit = true
			}
		case *ast.CompositeLit:
			hit = s.providerTypes[typeName(n.Type)]
		case *ast.ValueSpec:
			// `var p MockProvider` is the zero value; `var p *MockProvider` is nil.
			hit = n.Type != nil && len(n.Values) == 0 && s.providerTypes[typeName(n.Type)]
		case *ast.SelectorExpr:
			hit = s.exported[n.Sel.Name]
		case *ast.Ident:
			switch n.Name {
			case "NewAlwaysAckMockProvider", "DisableBroadcastValidation", "validateBroadcasts":
				hit = true
			case "EnableBroadcastValidation":
				hit = !allowed[n]
			default:
				hit = s.helpers[dir][n.Name]
			}
		}
		return !hit
	})
	return hit
}

// typeName is the last name of `T`, `pkg.T` or `(T)`, else "".
func typeName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.ParenExpr:
		return typeName(e.X)
	}
	return ""
}

func packageVarNames(f *ast.File) []string {
	var names []string
	for _, decl := range f.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
			for _, spec := range gd.Specs {
				for _, name := range spec.(*ast.ValueSpec).Names {
					names = append(names, name.Name)
				}
			}
		}
	}
	return names
}

// F-0082: one use per file. Every file is flagged except the clean ones.
func TestAlwaysAckAllowlist_ScanFollowsHelpers(t *testing.T) {
	bypass := map[string]string{
		"direct_test.go":        `func a() { NewAlwaysAckMockProvider("t") }`,
		"setup_test.go":         `func setup() *MockProvider { return NewAlwaysAckMockProvider("t") }`,
		"calls_helper_test.go":  `func b() { setup() }`,
		"relay_test.go":         `func relay() *MockProvider { return setup() }`,
		"calls_relay_test.go":   `func c() { relay() }`,
		"helper_value_test.go":  `func d() { f := setup; f() }`,
		"method_test.go":        "type fx struct{}\nfunc (fx) provider() *MockProvider { return setup() }",
		"calls_method_test.go":  `func e(x fx) { x.provider() }`,
		"package_var_test.go":   `var shared = NewAlwaysAckMockProvider("t")`,
		"uses_var_test.go":      `func g() { shared.Broadcast(nil) }`,
		"init_var_test.go":      "var late *MockProvider\nfunc init() { late = setup() }",
		"uses_init_var_test.go": `func h() { late.Broadcast(nil) }`,
		"method_value_test.go":  `func i(p *MockProvider) { p.DisableBroadcastValidation() }`,
		"enable_var_test.go":    `func j(p *MockProvider, off bool) { p.EnableBroadcastValidation(off) }`,
		"enable_value_test.go":  `func k(p *MockProvider) { f := p.EnableBroadcastValidation; f(false) }`,
		"field_test.go":         `func l(p *MockProvider) { p.validateBroadcasts = false }`,
		"literal_test.go":       `func m() { _ = &MockProvider{} }`,
		"new_test.go":           `func n() { _ = new(MockProvider) }`,
		"zero_test.go":          `func o() { var p MockProvider; p.Broadcast(nil) }`,
		"alias_test.go":         "type mp = MockProvider\nfunc q() { _ = mp{} }",
		"factory.go":            `func Factory() *MockProvider { return NewAlwaysAckMockProvider("t") }`,
		"sub/qualified_test.go": `func r() { runar.Factory() }`,
		"sub/direct_test.go":    `func s() { runar.NewAlwaysAckMockProvider("t") }`,
	}
	clean := map[string]string{
		"clean_test.go":      `func u() { p := NewMockProvider("t"); p.EnableBroadcastValidation(true) }`,
		"nil_test.go":        `func v() { var p *MockProvider; _ = p }`,
		"sub/setup_test.go":  `func setup() {}`,
		"sub/caller_test.go": `func w() { setup() }`,
	}
	root := t.TempDir()
	for _, set := range []map[string]string{bypass, clean} {
		for name, body := range set {
			path := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("package p\n"+body+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	found := scanAlwaysAck(t, root)
	for name := range bypass {
		if !found[name] {
			t.Errorf("%s uses an escape hatch, but the scan did not flag it", name)
		}
	}
	for name := range clean {
		if found[name] {
			t.Errorf("%s uses no escape hatch, but the scan flagged it", name)
		}
	}
}

func TestAlwaysAckAllowlist_IsUnderTheRatchetCeiling(t *testing.T) {
	if n := len(readAlwaysAckAllowlist(t).Entries); n > maxAllowlistEntries {
		t.Fatalf("always_ack_allowlist.json has %d entries, above the ceiling of %d. "+
			"Move the test to a validating provider instead of raising the ceiling.", n, maxAllowlistEntries)
	}
}

func TestAlwaysAckAllowlist_EntriesAreWellFormed(t *testing.T) {
	for _, e := range readAlwaysAckAllowlist(t).Entries {
		if strings.TrimSpace(e.File) == "" {
			t.Errorf("allowlist entry with empty file: %+v", e)
		}
		if strings.TrimSpace(e.Reason) == "" {
			t.Errorf("allowlist entry %q has no reason", e.File)
		}
		if !validAllowlistCategories[e.Category] {
			t.Errorf("allowlist entry %q has invalid category %q (want structure-only|negative-api|fixture-shape|pending-a3)",
				e.File, e.Category)
		}
	}
}

func TestAlwaysAckAllowlist_EveryEntryNamesAnExistingFile(t *testing.T) {
	for _, e := range readAlwaysAckAllowlist(t).Entries {
		if _, err := os.Stat(e.File); err != nil {
			t.Errorf("always_ack_allowlist.json names %q, which does not exist; remove the entry", e.File)
		}
	}
}

func TestAlwaysAckAllowlist_NoStaleEntries(t *testing.T) {
	usage := filesUsingAlwaysAck(t)
	for _, e := range readAlwaysAckAllowlist(t).Entries {
		if _, err := os.Stat(e.File); err != nil {
			continue // covered by the existence test
		}
		if !usage[e.File] {
			t.Errorf("always_ack_allowlist.json has a STALE entry for %q — the file no longer uses "+
				"NewAlwaysAckMockProvider / DisableBroadcastValidation / EnableBroadcastValidation(false). "+
				"Remove it: the allowlist must only shrink.", e.File)
		}
	}
}

func TestAlwaysAckAllowlist_NoUngovernedOptOut(t *testing.T) {
	listed := map[string]bool{}
	for _, e := range readAlwaysAckAllowlist(t).Entries {
		listed[e.File] = true
	}
	var unlisted []string
	for f := range filesUsingAlwaysAck(t) {
		if !listed[f] {
			unlisted = append(unlisted, f)
		}
	}
	sort.Strings(unlisted)
	if len(unlisted) > 0 {
		t.Fatalf("Unlisted always-ack MockProvider usage:\n  - %s\n"+
			"Add an entry to always_ack_allowlist.json with a file, reason and category "+
			"(structure-only|negative-api|fixture-shape|pending-a3), or fix the test to run "+
			"under the default validating provider instead.",
			strings.Join(unlisted, "\n  - "))
	}
}
