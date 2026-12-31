package runar

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
)

// TestMain runs a contract package's tests with Script's operators in the
// contract's methods:
//
//	func TestMain(m *testing.M) { runar.TestMain(m) }
//
// It rewrites the operators in the package's .runar.go files into calls, builds
// the test binary again with `go test -c -overlay`, and runs that binary with
// the same arguments. The files on disk do not change, and line numbers stay the
// same. It needs the `go` command and does not work with -cover. A binary from
// `go test -c` runs only in its package directory, where the contracts are. When
// the rewrite or the build fails, the tests fail; they never fall back to Go's
// operators.
//
// Go test code, and Go files other than .runar.go, keep Go's operators.
func TestMain(m interface{ Run() int }) {
	code, err := runWithScriptOperators(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "runar.TestMain: %v\n", err)
		code = 1
	}
	os.Exit(code)
}

func runWithScriptOperators(m interface{ Run() int }) (int, error) {
	dir, err := os.Getwd()
	if err != nil {
		return 0, err
	}
	files, err := contractFiles(dir)
	if err != nil {
		return 0, err
	}
	rebuilt := os.Getenv(rebuiltEnv) == dir
	if !rebuilt {
		if err := inPackageDirectory(dir); err != nil {
			return 0, err
		}
	}
	overlay := map[string]string{}
	tmp := ""
	for _, file := range files {
		if _, done := rewritten.Load(file); done {
			continue
		}
		src, changed, err := rewriteContract(file)
		if err != nil {
			return 0, err
		}
		if !changed {
			continue
		}
		if rebuilt {
			// Building once more would not change this, and would never end.
			return 0, fmt.Errorf("%s still has Go's operators after the rewrite", file)
		}
		if tmp == "" {
			if tmp, err = os.MkdirTemp("", "runar-script-operators-"); err != nil {
				return 0, err
			}
			defer os.RemoveAll(tmp)
		}
		out := filepath.Join(tmp, strconv.Itoa(len(overlay))+".go")
		if err := os.WriteFile(out, src, 0o600); err != nil {
			return 0, err
		}
		overlay[file] = out
	}
	if len(overlay) == 0 {
		return m.Run(), nil
	}
	spec, err := json.Marshal(map[string]any{"Replace": overlay})
	if err != nil {
		return 0, err
	}
	overlayFile, bin := filepath.Join(tmp, "overlay.json"), filepath.Join(tmp, "contract.test.exe")
	if err := os.WriteFile(overlayFile, spec, 0o600); err != nil {
		return 0, err
	}
	flags, err := buildFlags()
	if err != nil {
		return 0, err
	}
	args := append([]string{"test", "-c", "-overlay", overlayFile, "-o", bin}, flags...)
	compile := exec.Command("go", append(args, ".")...)
	compile.Stdout, compile.Stderr = os.Stderr, os.Stderr
	if err := compile.Run(); err != nil {
		return 0, fmt.Errorf("building the tests with Script's operators: %w", err)
	}
	run := exec.Command(bin, os.Args[1:]...)
	run.Env = append(os.Environ(), rebuiltEnv+"="+dir)
	run.Stdin, run.Stdout, run.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = run.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// inPackageDirectory refuses a test binary that runs anywhere but in its package
// directory, as `go test` runs it. Elsewhere its contracts are not found, and
// would keep Go's operators.
func inPackageDirectory(dir string) error {
	// The package's TestMain is what main.main called.
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	file := ""
	for {
		f, more := frames.Next()
		if f.Function == "main.main" {
			break
		}
		file = f.File
		if !more {
			return errors.New("call runar.TestMain from the package's TestMain")
		}
	}
	built := filepath.Dir(file)
	if filepath.IsAbs(file) {
		a, errA := os.Stat(built)
		b, errB := os.Stat(dir)
		if errA == nil && errB == nil && os.SameFile(a, b) {
			return nil
		}
	} else { // -trimpath leaves the import path
		out, err := exec.Command("go", "list", "-f", "{{.ImportPath}}", ".").Output()
		if err == nil && strings.TrimSpace(string(out)) == filepath.ToSlash(built) {
			return nil
		}
	}
	return fmt.Errorf("this test binary runs only in its package directory, %s, with the source and the go command: "+
		"it has to rewrite the contracts there", built)
}

// rebuiltEnv tells the rebuilt binary, by its package directory, that it is one.
const rebuiltEnv = "RUNAR_SCRIPT_OPERATORS_BUILT"

// contractFiles are the .runar.go files of dir that this binary was built from.
func contractFiles(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.runar.go"))
	if err != nil {
		return nil, err
	}
	ctx := build.Default
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-tags" {
				ctx.BuildTags = strings.Split(s.Value, ",")
			}
		}
	}
	var native []string
	for _, file := range files {
		match, err := ctx.MatchFile(dir, filepath.Base(file))
		if err != nil {
			return nil, err
		}
		if match {
			native = append(native, file)
		}
	}
	return native, nil
}

// buildFlags are the flags this binary was built with that change its behavior.
func buildFlags() ([]string, error) {
	var flags []string
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil, errors.New("this test binary has no build information")
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "-cover":
			if s.Value == "true" {
				return nil, errors.New("a contract package cannot be tested with -cover: " +
					"Go's coverage tool ignores the rewritten source; run go test without it")
			}
		case "-race", "-msan", "-asan", "-trimpath":
			if s.Value == "true" {
				flags = append(flags, s.Key)
			}
		case "-tags", "-ldflags", "-gcflags":
			flags = append(flags, s.Key+"="+s.Value)
		}
	}
	return flags, nil
}

// ---------------------------------------------------------------------------
// The rewrite
// ---------------------------------------------------------------------------

type edit struct {
	at, end int // replaces src[at:end]
	text    string
}

type rewriter struct {
	fset  *token.FileSet
	pkg   string // the name the file imports this package under
	edits []edit
	err   error
}

// rewriteContract returns the file with the operators in its function bodies
// replaced by calls, and whether it has any. Every edit stays on its line.
func rewriteContract(file string) ([]byte, bool, error) {
	src, err := os.ReadFile(file)
	if err != nil {
		return nil, false, err
	}
	r := &rewriter{fset: token.NewFileSet()}
	f, err := parser.ParseFile(r.fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, false, err
	}
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if path == "runar" || strings.HasSuffix(path, "/runar-go") {
			r.pkg = "runar"
			if imp.Name != nil {
				r.pkg = imp.Name.Name
			}
		}
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				ast.Inspect(d.Body, r.visit)
			}
		case *ast.GenDecl:
			// A call is not a constant expression, so an operator in a
			// package-level declaration cannot be rewritten.
			ast.Inspect(d, func(n ast.Node) bool {
				unary, ok := n.(*ast.UnaryExpr)
				if _, binary := n.(*ast.BinaryExpr); binary || ok && unary.Op == token.XOR {
					r.fail(n, "an operator outside a method cannot follow Script")
				}
				return true
			})
		}
	}
	if r.err != nil {
		return nil, false, r.err
	}
	if len(r.edits) == 0 {
		return src, false, nil
	}
	if r.pkg == "" || r.pkg == "." || r.pkg == "_" {
		return nil, false, fmt.Errorf("%s: import the runar package under a name", file)
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Body != nil {
			r.open(fn)
		}
	}
	last := len(src)
	r.edits = append(r.edits, edit{last, last, fmt.Sprintf("\nvar _ = %s.ScriptOperators(%q)\n", r.pkg, file)})

	sort.SliceStable(r.edits, func(i, j int) bool { return r.edits[i].at < r.edits[j].at })
	var out strings.Builder
	pos := 0
	for _, e := range r.edits {
		out.Write(src[pos:e.at])
		out.WriteString(e.text)
		pos = e.end
	}
	out.Write(src[pos:])
	return []byte(out.String()), true, nil
}

func (r *rewriter) fail(n ast.Node, msg string) {
	if r.err == nil {
		r.err = fmt.Errorf("%s: %s", r.fset.Position(n.Pos()), msg)
	}
}

func (r *rewriter) add(at, end int, text string) {
	r.edits = append(r.edits, edit{at, end, strings.ReplaceAll(text, "$", r.pkg)})
}

func (r *rewriter) offset(p token.Pos) int { return r.fset.Position(p).Offset }

// call turns `x OP y` into `prefix x, y)`. The closing edit of an inner
// expression must come before the outer one's at the same offset, so the
// children are visited here, between the two.
func (r *rewriter) call(prefix string, x ast.Expr, op token.Pos, opLen int, y ast.Expr) {
	at := r.offset(x.Pos())
	if constant(x) && constant(y) && !strings.HasSuffix(prefix, "&") {
		// Two untyped constants would make the call an `int`.
		r.add(at, at, prefix+"$.Bigint(")
		r.add(r.offset(x.End()), r.offset(x.End()), ")")
	} else {
		r.add(at, at, prefix)
		ast.Inspect(x, r.visit)
	}
	o := r.offset(op)
	r.add(o, o+opLen, ",")
	ast.Inspect(y, r.visit)
	r.add(r.offset(y.End()), r.offset(y.End()), ")")
}

func (r *rewriter) visit(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.GenDecl:
		if n.Tok == token.CONST {
			r.fail(n, "a constant declared in a method cannot follow Script; use a variable")
		}
	case *ast.SwitchStmt:
		if n.Tag != nil {
			r.fail(n, "a switch on a value compares with Go's ==; use if statements")
		}
	case *ast.BinaryExpr:
		op := n.Op.String()
		if constant(n.X) && constant(n.Y) && stringLiteral(n.X) {
			return false
		}
		switch n.Op {
		case token.LAND, token.LOR:
			return true
		case token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.AND, token.OR, token.XOR:
			r.call(fmt.Sprintf("$.ScriptBinary(%q, ", op), n.X, n.OpPos, len(op), n.Y)
		case token.SHL, token.SHR:
			r.call(fmt.Sprintf("$.ScriptShift(%q, ", op), n.X, n.OpPos, len(op), n.Y)
		case token.LSS, token.LEQ, token.GTR, token.GEQ:
			r.call(fmt.Sprintf("$.ScriptCompare(%q, ", op), n.X, n.OpPos, len(op), n.Y)
		case token.EQL:
			r.call("$.ScriptEqual(", n.X, n.OpPos, len(op), n.Y)
		case token.NEQ:
			r.call("!$.ScriptEqual(", n.X, n.OpPos, len(op), n.Y)
		default:
			r.fail(n, "operator "+op+" has no Script counterpart")
		}
		return false
	case *ast.UnaryExpr:
		if n.Op != token.SUB && n.Op != token.XOR {
			return true
		}
		if _, literal := n.X.(*ast.BasicLit); literal && n.Op == token.SUB {
			return false
		}
		at := r.offset(n.Pos())
		open, end := fmt.Sprintf("$.ScriptUnary(%q, ", n.Op), ")"
		if constant(n.X) {
			open, end = open+"$.Bigint(", "))"
		}
		r.add(at, at+1, open)
		ast.Inspect(n.X, r.visit)
		r.add(r.offset(n.End()), r.offset(n.End()), end)
		return false
	case *ast.IncDecStmt:
		at, tok := r.offset(n.Pos()), r.offset(n.TokPos)
		r.add(at, at, fmt.Sprintf("$.ScriptAssign(%q, &", n.Tok.String()[:1]))
		ast.Inspect(n.X, r.visit)
		r.add(tok, tok+2, ", 1)")
		return false
	case *ast.AssignStmt:
		if n.Tok == token.ASSIGN || n.Tok == token.DEFINE {
			return true
		}
		op := strings.TrimSuffix(n.Tok.String(), "=")
		name := "ScriptAssign"
		switch op {
		case "<<", ">>":
			name = "ScriptShiftAssign"
		case "&^":
			r.fail(n, "operator &^= has no Script counterpart")
			return false
		}
		r.call(fmt.Sprintf("$.%s(%q, &", name, op), n.Lhs[0], n.TokPos, len(op)+1, n.Rhs[0])
		return false
	case *ast.CallExpr:
		r.arguments(n)
		return false
	}
	return true
}

// arguments wraps the integers passed to a builtin. A contract's own methods and
// type conversions take a stack item as it is.
func (r *rewriter) arguments(call *ast.CallExpr) {
	ast.Inspect(call.Fun, r.visit)
	name := ""
	if id, ok := call.Fun.(*ast.Ident); ok && (id.Name == "min" || id.Name == "max") {
		// Go's own; no other builtin the Rúnar compiler accepts takes an integer.
		name = id.Name
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == r.pkg {
			name = sel.Sel.Name
		}
	}
	for i, a := range call.Args {
		wrap := ""
		switch name {
		case "", "Assert", "Bigint", "Int", "Bool", "ByteString":
		case "Num2Bin", "Int2Str", "Int2str", "Pack":
			wrap = "$.ScriptArg("
			if i == 0 {
				wrap = "$.ScriptNum2BinArg("
			}
		default:
			wrap = "$.ScriptArg("
		}
		if constant(a) {
			wrap = "" // an untyped constant holds no stack item
		}
		if wrap != "" {
			r.add(r.offset(a.Pos()), r.offset(a.Pos()), wrap)
		}
		ast.Inspect(a, r.visit)
		if wrap != "" {
			r.add(r.offset(a.End()), r.offset(a.End()), ")")
		}
	}
}

// open inserts the method prologue after the opening brace.
func (r *rewriter) open(fn *ast.FuncDecl) {
	recv := fn.Recv.List[0]
	if len(recv.Names) == 0 || recv.Names[0].Name == "_" {
		return // the body cannot reach the contract's state
	}
	if _, pointer := recv.Type.(*ast.StarExpr); !pointer {
		return // the method works on a copy and cannot change the state
	}
	args := recv.Names[0].Name
	for _, p := range fn.Type.Params.List {
		for _, name := range p.Names {
			if name.Name != "_" {
				args += ", " + name.Name
			}
		}
	}
	at := r.offset(fn.Body.Lbrace) + 1
	r.edits = append([]edit{{at, at, " defer " + r.pkg + ".ScriptMethod(" + args + ")(); "}}, r.edits...)
}

// constant reports whether e is built from literals alone.
func constant(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return constant(e.X)
	case *ast.UnaryExpr:
		return e.Op == token.SUB && constant(e.X)
	}
	return false
}

func stringLiteral(e ast.Expr) bool {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.BasicLit:
			return x.Kind == token.STRING
		default:
			return false
		}
	}
}
