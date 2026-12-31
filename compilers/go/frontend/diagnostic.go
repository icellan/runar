package frontend

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Severity represents the level of a compiler diagnostic.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Diagnostic represents a single compiler diagnostic (error or warning).
type Diagnostic struct {
	Message  string
	Loc      *SourceLocation
	Severity Severity
}

// MakeDiagnostic creates a diagnostic with the given message, severity, and optional location.
func MakeDiagnostic(message string, severity Severity, loc *SourceLocation) Diagnostic {
	return Diagnostic{Message: message, Severity: severity, Loc: loc}
}

// FormatMessage returns the diagnostic message with optional file:line:column
// prefix. The column is 0-based (N-078, R88a), so column 0 is a real position
// and prints as `:0`; only an unknown line (0) drops the column.
func (d Diagnostic) FormatMessage() string {
	if d.Loc != nil && d.Loc.File != "" {
		if d.Loc.Line > 0 {
			return fmt.Sprintf("%s:%d:%d: %s", d.Loc.File, d.Loc.Line, d.Loc.Column, d.Message)
		}
		return fmt.Sprintf("%s:%d: %s", d.Loc.File, d.Loc.Line, d.Message)
	}
	return d.Message
}

// GoBareStringLiteralMsg / ZigBareStringLiteralMsg are N-448's refusal (user
// decision R174) of a bare, non-empty string literal used as a ByteString
// value on .runar.go / .runar.zig: natively the literal is ASCII text but the
// compiler reads it as hex. Every tier's parser for the surface emits the text
// verbatim, at the literal's opening quote.
func GoBareStringLiteralMsg(lit string) string {
	return `bare string literal "` + lit + `" is ambiguous in .runar.go source: natively it is ASCII text but the compiler reads it as hex — ` +
		`write runar.HexToBytes("` + lit + `") for hex bytes or runar.ByteString("` + lit + `") for the text`
}

func ZigBareStringLiteralMsg(lit string) string {
	return `bare string literal "` + lit + `" is ambiguous in .runar.zig source: natively it is ASCII text but the compiler reads it as hex — ` +
		`write runar.hexToBytes("` + lit + `") for hex bytes`
}

// UnterminatedStringLiteralMsg is F-011's shared diagnostic (the TS
// reference's UNTERMINATED_STRING_LITERAL): every hand-written tokenizer emits
// it, at the opening quote, for a quoted literal that reaches a line break or
// end of file before its closing quote. On .runar.rs and for Python
// triple-quoted strings, which may span lines, only end of file counts.
const UnterminatedStringLiteralMsg = "unterminated string literal"

// UnterminatedBlockCommentMsg is F-0183's shared diagnostic for a .runar.rs or
// .runar.move block comment still open at end of file (the Rust tier's
// UNTERMINATED_BLOCK_COMMENT). It is reported at the outermost `/*`.
const UnterminatedBlockCommentMsg = "unterminated block comment"

// OptionalChainingMsg is N-121's refusal (user decision R85; the TS
// reference's OPTIONAL_CHAINING) of a .runar.ts `?.`, located at the `?`.
// Only the first `?.` in a file is reported.
const OptionalChainingMsg = "optional chaining '?.' is not supported"

// InvalidEscapeSequenceMsg is F-203's refusal of a .runar.py string or bytes
// literal escape CPython does not define for that literal kind (or, in a plain
// string, \N{..} / \u / \U, which the surface does not support), a \x not
// followed by two hex digits, or an octal escape above 0o377 (the TS
// reference's invalidEscapeSequenceMessage). esc is the backslash plus the
// escape letter, or the whole octal escape.
func InvalidEscapeSequenceMsg(esc string) string {
	return "invalid escape sequence '" + esc + "'"
}

// PyBytesNonASCIIMsg is F-203's (and CPython's) refusal of a non-ASCII
// character inside a .runar.py b'..' literal (the TS reference's
// PY_BYTES_NON_ASCII).
const PyBytesNonASCIIMsg = "bytes can only contain ASCII literal characters"

// ZigListCommaMsg is F-026's refusal of a .runar.zig call argument list or
// array literal whose elements are not separated by commas (the TS reference's
// ZIG_LIST_COMMA).
const ZigListCommaMsg = "expected ',' between list elements"

// UnexpectedStructBodyTokenMsg and ZigStructInitDotMsg are N-410's refusals of
// a .runar.zig struct-body token that is not a `pub const Contract` marker, a
// method or a `name:` field, and of a struct-init field without its leading
// `.` (the TS reference's unexpectedStructBodyTokenMessage / ZIG_STRUCT_INIT_DOT).
func UnexpectedStructBodyTokenMsg(token string) string {
	return fmt.Sprintf("Unexpected token in struct body: '%s'", token)
}

const ZigStructInitDotMsg = "expected '.' before struct-init field name"

// PyStatementLineBreakMsg is F-026's refusal of a second .runar.py statement
// on the same line (the TS reference's PY_STATEMENT_LINE_BREAK).
const PyStatementLineBreakMsg = "expected a line break between statements"

// JavaCharLiteralMsg is the TS reference's refusal of a Java char literal.
const JavaCharLiteralMsg = "char literals are unsupported in Rúnar Java contracts"

// UnsupportedStatementMsg is N-053's refusal of a .runar.rb / .runar.py
// statement whose first token can begin neither a statement nor an expression
// (the TS reference's unsupportedStatementMessage). `token` is the token's
// source text.
func UnsupportedStatementMsg(token string) string {
	return fmt.Sprintf("Unsupported statement starting with '%s'", token)
}

// pyChainedComparisonMsg is F-0916's refusal of a second comparison operator in
// one .runar.py comparison (the TS reference's PY_CHAINED_COMPARISON).
const pyChainedComparisonMsg = "chained comparison: Python reads `a == b == c` as `a == b and b == c`; add parentheses or `and`"

// hostPrecedenceMsg is F-0296's refusal of an unparenthesised expression that
// the host language of a surface groups differently than the shared precedence
// ladder does (the TS reference's hostPrecedenceMessage).
func hostPrecedenceMsg(ext, host, expr string) string {
	return fmt.Sprintf("ambiguous operator precedence in %s: `%s` groups differently in %s "+
		"than in Rúnar's other surfaces; add parentheses", ext, expr, host)
}

// UnexpectedClassBodyTokenMsg and UnexpectedTokenAfterClassMsg are N-004's
// refusals of a .runar.rb class-body token that is not `prop`, `runar_public`,
// `params`, `def` or a bare `private` / `public` marker, and of the first
// token after the class's `end` (the TS reference's
// unexpectedClassBodyTokenMessage / unexpectedTokenAfterClassMessage). Both
// used to be skipped, so an indented `=begin` (lexed as `=`, `begin`) let a
// "commented-out" method become the only spend path.
func UnexpectedClassBodyTokenMsg(token string) string {
	return fmt.Sprintf("Unexpected token in class body: '%s'", token)
}

func UnexpectedTokenAfterClassMsg(token string) string {
	return fmt.Sprintf("Unexpected token after class end: '%s'", token)
}

// ParameterRebindInBlockMsg is F-0035's refusal (the TS reference's
// parameterRebindInBlockMessage). `.runar.py` and `.runar.rb` have no
// declaration keyword, so a plain `name = expr` whose name is not yet a local
// of the method declares one. When the name is a parameter and the statement
// sits in an if branch or a loop body, that declaration is block-local and
// reads after the block see the caller's argument. `name` is the parameter as
// written in the source.
func ParameterRebindInBlockMsg(name string) string {
	return "'" + name + "' is a method parameter, and this format has no declaration keyword: " +
		"assigning to it inside an if branch or loop body would declare a new block-local variable " +
		"and leave the parameter unchanged after the block. " +
		"Copy the parameter into a local variable before the block and assign to that instead."
}

// DanglingRubyMethodDirectiveMsg is F-0429's refusal (the TS reference's
// danglingRubyMethodDirectiveMessage). A `.runar.rb` `runar_public` or
// `params` line that is not followed by the `def` it describes: kept pending
// across a `prop`, a bare `private` / `public` marker or the end of the class,
// it made a later helper a public spending path. `directive` is
// `runar_public` or `params`.
func DanglingRubyMethodDirectiveMsg(directive string) string {
	return "'" + directive + "' must be followed directly by the 'def' of the method it describes " +
		"(only 'runar_public', 'params' or 'runar_sighash' may come between); " +
		"a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. " +
		"Move it to the line above the method it describes."
}

// PyFromhexStringLiteralMsg is F-0432's refusal (the TS reference's
// PY_FROMHEX_STRING_LITERAL): `.runar.py` `bytes.fromhex(...)` takes exactly
// one str literal; a bytes literal (CPython raises TypeError) or any other
// argument is refused.
const PyFromhexStringLiteralMsg = "expected a string literal in bytes.fromhex()"

// LoopVariableRebindMsg is F-0428's refusal (the TS reference's
// loopVariableRebindMessage). A `.runar.py` / `.runar.rb` `for` loop whose
// variable already names a parameter or a local of the method: Python and
// Ruby keep the last iterated value bound after the loop, while Rúnar scopes
// the loop variable to the unrolled body, so a read after the loop saw the
// old value. `name` is the loop variable as written in the source.
func LoopVariableRebindMsg(name string) string {
	return "for-loop variable '" + name + "' already names a parameter or local variable of this method, or a property of the contract: " +
		"Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable " +
		"to the loop body, so a read after the loop would see the old value. " +
		"Give the loop variable a name of its own."
}

// NonIdentifierMemberNameMsg is F-0176's refusal of a .runar.ts property whose
// name is a quoted, numeric or computed name (the TS reference's
// NON_IDENTIFIER_MEMBER_NAME).
const NonIdentifierMemberNameMsg = "a class member name must be an identifier: quoted, numeric and computed member names are not supported"

// StaticMethodMsg is N-050's refusal of a static or class-level method (the
// TS reference's staticMethodMessage): `static` on .runar.ts / .runar.java,
// `@staticmethod` / `@classmethod` on .runar.py, `def self.m` on .runar.rb,
// and a `pub fn` without a self receiver on .runar.rs / .runar.zig. `name` is
// the method name as written in the source.
func StaticMethodMsg(name string) string {
	return "static methods are not allowed in Rúnar contracts; method '" + name + "' is declared static"
}

// JavaGenericNewMsg is F-0362 (round 2): type arguments after `new` in
// .runar.java. Generic array creation is not legal Java (javac: "generic array
// creation"), and the arguments used to be skipped.
const JavaGenericNewMsg = "type arguments are not supported after 'new' (generic array creation is not legal Java)"

// javaBareStringMsg is F-0426: a .runar.java string literal outside fromHex("...") and asm("...", ...).
const javaBareStringMsg = `bare String literals are not allowed in contracts; use ByteString.fromHex("...")`

// JavaFromHexReceiverMsg is F-0363: a .runar.java `x.fromHex("...")` whose
// receiver is not a Rúnar byte-string type (`T` or `runar.lang.types.T`). The
// literal fold used to erase any receiver, so `pk.fromHex("..")` or
// `Foo.fromHex("..")` compiled as the bare literal.
const JavaFromHexReceiverMsg = `fromHex("...") is only supported on a Rúnar byte-string type, e.g. ByteString.fromHex("...")`

// JavaMethodWithoutBodyMsg is F-0760: a .runar.java method declared without a body (`void f(...);`,
// abstract or not). It used to be given an empty body by TS, Go, Zig and Java.
func JavaMethodWithoutBodyMsg(name string) string {
	return "method '" + name + "' has no body; a .runar.java method must be declared with a body"
}

// JavaExtraTopLevelDeclarationMsg is F-0758's refusal of anything after the
// .runar.java contract class: a file declares exactly one class, and an extra
// declaration used to be silently discarded.
const JavaExtraTopLevelDeclarationMsg = "only one class declaration is allowed in a .runar.java file; nothing may follow the contract class"

// JavaAssertStatementMsg is F-0789's refusal of the Java `assert` keyword
// statement in a .runar.java method body. The Rúnar Java subset has no
// assertion statement (docs/formats/java.md); assertions are assertThat(...).
const JavaAssertStatementMsg = "the Java 'assert' statement is not supported in Rúnar contracts; use assertThat(...)"

// MethodNamedConstructorMsg is the diagnostic of F-0284.
// F-0284: a method whose AST name is `constructor` on any surface but
// .runar.java (which has its own sentence, F-0358). `constructor` is the AST
// name of the real constructor, so stack lowering and emit dropped the method
// by name (an empty script when it was the only one), or the parser installed
// it in place of the real constructor.
const MethodNamedConstructorMsg = "a method named 'constructor' is not allowed: the name is reserved for the contract constructor"

// JavaMethodNamedConstructorMsg is F-0358's refusal of an ordinary
// .runar.java method named `constructor`. `constructor` is the AST name of the
// real constructor, so such a method was installed as the constructor (Go,
// Python) or dropped from the method list (TS, Rust, Ruby, Java) while Zig
// kept it. The constructor is declared with the class name.
const JavaMethodNamedConstructorMsg = "a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name"

// StaticFieldMsg is F-0340 / F-0359's refusal of a `static` field on
// .runar.java. A static field lives on the class, not the instance, so it is
// not a contract property; it used to become an ordinary property (a
// synthesized constructor parameter, or mutable state when stateful). `name`
// is the field name as written in the source.
func StaticFieldMsg(name string) string {
	return "static fields are not allowed in Rúnar contracts; field '" + name + "' is declared static"
}

// MissingInitializerMsg is F-0260's refusal of a local declaration with no
// initializer (`let fee: bigint;`, Move `let fee;`, Solidity `int fee;`,
// Python `fee: Bigint`). spec/grammar.md's VariableDeclaration production
// requires `= Expression`. The text is the TS reference's verbatim. Defaulting
// the local to 0 instead turned `assert(paid >= fee)` into `paid >= 0`.
// `name` is the variable name as written in the source.
func MissingInitializerMsg(name string) string {
	return "Variable '" + name + "' must have an initializer"
}

// F-0775: `true` or `false` read as a value in .runar.py. Python has only
// `True` and `False`; four tiers took the lowercase name for the literal and
// three left it undefined.
const PyLowercaseBoolMsg = "true and false are not Python names: write True or False"

// F-0723: `vector<T>` in .runar.move. A script value has no dynamic length:
// one tier read the type as T, five as ByteString for any T, and one refused
// it.
const MoveNoVectorMsg = "vector<T> is not supported in .runar.move: use ByteString for bytes or FixedArray<T, N> for an array"

// F-0723: type arguments on a .runar.py type that takes none (`Bigint[3]`,
// `List[Bigint]`). Four tiers skipped the brackets and read `Bigint[3]` as
// one Bigint.
const PyNoTypeArgsMsg = "only FixedArray[T, N], Readonly[T] and EmbedAlways[T] take type arguments in .runar.py"

// F-0717: `/*` in .runar.zig. Zig has no block comments, and an unclosed one
// hid the rest of the file.
const ZigBlockCommentMsg = "Zig has no block comments: use // on each line"

// F-0717: a token that continues an expression at the start of a line in
// .runar.go. Go ends the statement at the line break, so `b := a` with `+ 1`
// below is not `a + 1`. The four tiers without automatic semicolons read it
// as one statement.
const GoLineBreakMsg = "Go ends the statement at the line break before this token: put the operator at the end of the line above"

// F-0717: two statements on one line of .runar.go without a `;` between them.
const GoGluedStatementsMsg = "expected ';' or a line break between statements"

// F-0717: a `return` in .runar.go with its value on a later line.
const GoReturnLineBreakMsg = "Go ends the return statement at the line break: put the value on the same line as return"

// F-0793: a `const` declaration inside a .runar.go method.
const GoLocalConstMsg = "const is not supported in a .runar.go method: declare the value with := or var"

// F-0038: `var ( ... )` inside a .runar.go method.
const GoVarGroupMsg = "var ( ... ) is not supported in a .runar.go method: write one var statement per name"

// F-0717: a `,` before the closing `)` or `]` in .runar.sol. Solidity refuses it.
const SolTrailingCommaMsg = "a trailing comma is not allowed in .runar.sol"

// F-0793: `for (let i = ...`, `for (let int i = ...` or `for (const i = ...` in .runar.sol.
const SolForTypeMsg = "declare the loop variable with its type, as in for (int i = 0; ...)"

// PyNoneValueMsg is X-0014's refusal of `None` used as a value in .runar.py
// (`fee = None`, `f(None)`, `return None`, `x == None`, a property `= None`).
// Rúnar has no null value; mapping `None` to 0 turned
// `fee = None; assert(paid >= fee)` into `paid >= 0`. The `-> None` return
// annotation is not a value and stays legal.
const PyNoneValueMsg = "None is not supported: Rúnar has no null value; initialise with an explicit value"

// OutsideContractMsg: F-0424, source before or after the one contract of a .runar.zig, .runar.sol
// or .runar.move file, and a stray closing bracket at the top level of a
// .runar.rs file, used to be skipped, so a method written there was lost.
const OutsideContractMsg = "unexpected source outside the contract: a contract file holds exactly one contract"

// MoveSecondStructMsg: F-0424, a second struct in a .runar.move module added
// its fields to the constructor.
const MoveSecondStructMsg = "more than one struct in the module: a contract module holds exactly one struct"

// SolSecondVisibilityMsg:
// F-0483: a second visibility keyword on a .runar.sol function was skipped, so a
// function also marked private became a spending entry point.
const SolSecondVisibilityMsg = "more than one visibility on a function: write exactly one of public, private, external or internal"

// SolRequireArgsMsg:
// F-0484: the second argument of a .runar.sol require was parsed and dropped, so
// a checkSig written there was not in the script.
const SolRequireArgsMsg = "require takes one argument: a second one, such as an error message, is not supported"

// MoveMutParamMsg:
// F-0455: &mut on a value parameter of a .runar.move function was dropped, and the
// TypeScript and Go tiers made the contract stateful for it.
const MoveMutParamMsg = "&mut on a parameter that is not the contract receiver: a method gets a copy, so its writes do not reach the caller"

// MoveAssertCodeMsg:
// F-0484: the error code of a .runar.move assert is not compiled. Any expression
// was accepted there, so a check_sig written there was not in the script.
const MoveAssertCodeMsg = "the error code of a Move assert must be an integer literal"

// MoveAssertEqCodeMsg (F-0484): assert_eq! has no error code; four tiers accepted one.
const MoveAssertEqCodeMsg = "assert_eq! takes two arguments, without an error code"

// MoveUnknownItemMsg:
// F-0424: anything else in a .runar.move module, such as a misspelled `public`,
// was skipped, so a method written there was lost.
const MoveUnknownItemMsg = "unexpected source in the module: a contract module holds only use lines, one struct and functions"

// RustOutsideFunctionMsg:
// F-0424: a function outside the contract's `impl` block in a .runar.rs file was
// skipped, so a method written there was lost.
const RustOutsideFunctionMsg = "function outside the contract's impl block: a method written there would not be part of the contract"

// ZigMissingContractMarkerMsg: F-0424, a .runar.zig struct without the marker
// is not a contract.
const ZigMissingContractMarkerMsg = "missing 'pub const Contract = runar.SmartContract;' or 'runar.StatefulSmartContract;'"

// PyImportAliasMsg is F-0427's refusal of `as` on a .runar.py import line,
// unless both names mean the same built-in (pyImportAliasRenames). Import lines
// are otherwise not read, so `from runar import sha256 as hash160` compiled
// `hash160(x)` to OP_HASH160 while Python calls sha256.
const PyImportAliasMsg = "import aliases that rename what they import are not supported: Rúnar resolves built-ins by name, so the alias would not mean the imported name; import it without 'as'"

// pyImportAliasRenames is false for `require_output_p2pkh as requireOutputP2PKH`
// (one name in two spellings) and for `bool_cast as bool`, the Python package's
// name for `bool`. The first letters must agree in case: `Sha256` is a type and
// `sha256` a hash.
func pyImportAliasRenames(name, alias string) bool {
	fold := func(s string) string {
		s = strings.ReplaceAll(s, "_", "")
		return s[:min(1, len(s))] + strings.ToLower(s[min(1, len(s)):])
	}
	return fold(name) != fold(alias) && !(name == "bool_cast" && alias == "bool")
}

// PublicAccessorMsg is F-0255's refusal of a `public` get/set accessor on
// .runar.ts (the TS reference's publicAccessorMessage). An accessor is never a
// contract method; a `public` one reads as a spending path that would not
// exist.
func PublicAccessorMsg(name string) string {
	return "accessor '" + name + "' is declared public: a get/set accessor is not a contract method " +
		"and never a spending entry point; declare a public method instead"
}

// CallInIgnoredMemberMsg refuses a get/set accessor or a static property of a
// .runar.ts contract that may hold a check (a call, throw or new): it is
// ignored. what is "accessor 'n'" or "static property 'n'". Shared wording, all
// seven tiers.
func CallInIgnoredMemberMsg(what string) string {
	return what + " may hold a check (a call, throw or new), but it is not part of the contract and never runs: the check would be dropped. Declare a method instead"
}

// MethodWithoutBodyMsg refuses a .runar.ts method declaration without `{ ... }`.
func MethodWithoutBodyMsg(name string) string {
	return "method '" + name + "' has no body, so nothing would be compiled for it"
}

// DecoratorMsg refuses a decorator on a .runar.ts contract class or member.
const DecoratorMsg = "decorators are not supported in a contract: a check in one would be dropped"

// UnsupportedClassMemberMsg is F-0269's refusal of a .runar.ts class member the
// contract AST has no place for (the TS reference's unsupportedClassMemberMessage).
func UnsupportedClassMemberMsg(kind string) string {
	return "unsupported class member: " + kind + ". A contract class holds only properties, a constructor and methods"
}

// UnknownReturnTypeDiagnostic is N-331's refusal of a method whose RETURN-type
// annotation names a type that is not a Rúnar type (the TS reference's
// checkReturnType). The AST keeps no return type, so every surface parser calls
// this where the annotation is spelled. It returns nil for any other type;
// "unknown" is the missing-annotation placeholder, diagnosed elsewhere.
//
// N-332: when isPublic, any non-void return type is also refused -- public
// methods are spending entry points and return void (spec/grammar.md:161).
func UnknownReturnTypeDiagnostic(t TypeNode, methodName string, loc SourceLocation, isPublic bool) *Diagnostic {
	if ct, ok := t.(CustomType); ok {
		if ct.Name == "unknown" {
			return nil
		}
		return &Diagnostic{
			Message:  "Type '" + ct.Name + "' of the return value of method '" + methodName + "' is not a Rúnar type",
			Severity: SeverityError,
			Loc:      &loc,
		}
	}
	if isPublic {
		if pt, ok := t.(PrimitiveType); !ok || pt.Name != "void" {
			return &Diagnostic{
				Message:  PublicReturnTypeMsg(methodName),
				Severity: SeverityError,
				Loc:      &loc,
			}
		}
	}
	return nil
}

// DeclaredReturnType is the declared return type a method node carries (D12
// FE-F4), or nil when the declaration names no usable Rúnar type (an unknown
// name is refused by UnknownReturnTypeDiagnostic; the "unknown" placeholder
// means "not given").
func DeclaredReturnType(t TypeNode) TypeNode {
	if t == nil {
		return nil
	}
	if _, ok := t.(CustomType); ok {
		return nil
	}
	return t
}

// PublicReturnTypeMsg is N-332's refusal of a PUBLIC method that declares a
// non-void return type (the TS reference's publicReturnTypeMessage).
func PublicReturnTypeMsg(methodName string) string {
	return "Public method '" + methodName + "' must not declare a return type: public methods are spending entry points and return void (spec/grammar.md:161)"
}

// BareJavaPropertyAssignmentMsg is N-023's (R49) refusal, on the .runar.java
// surface, of an assignment (=, op=, ++, --) to a bare property name that no
// local or parameter shadows (the TS reference's
// bareJavaPropertyAssignmentMessage). In Java that bare name IS the field.
func BareJavaPropertyAssignmentMsg(name string) string {
	return "bare assignment to property '" + name + "' is not allowed; write `this." + name + " = ...`"
}

// unsignedTypeMessage is F-1450's refusal of an unsigned integer type name on
// the .runar.rs and .runar.zig surfaces, or "" for any other name. Every Script
// integer is signed and nothing checks its range, so a `u64` would accept -1.
func unsignedTypeMessage(name string) string {
	width, isU := strings.CutPrefix(name, "u")
	if isU && (width == "size" || width != "" && strings.Trim(width, "0123456789") == "") {
		return "unsigned integer type '" + name + "' is not supported: Script integers are signed, so a negative value would pass; use i64 or Bigint and assert the range"
	}
	return ""
}

// expectedTokenMessage is a parser's "wanted this token, found that one"
// (F-0944), in the TS reference's words. An empty got is the end of the file.
func expectedTokenMessage(want, got string) string {
	switch got {
	case "":
		got = "end of file"
	case "\n":
		got = "end of line"
	}
	return "Expected '" + want + "', got '" + got + "'"
}

// lexDiag builds a tokenizer diagnostic located at line:col of file.
func lexDiag(msg, file string, line, col int) Diagnostic {
	return Diagnostic{Message: msg, Severity: SeverityError, Loc: &SourceLocation{File: file, Line: line, Column: col}}
}

// unexpectedCharDiag is N-214's refusal of a character a byte tokenizer does
// not recognise at src[i] (the TS reference's "Unexpected character '<c>'").
// It decodes the whole UTF-8 sequence, so `§` is reported as one character,
// and returns its byte length so the caller can step over it as one column.
func unexpectedCharDiag(src string, i int, file string, line, col int) (Diagnostic, int) {
	r, size := utf8.DecodeRuneInString(src[i:])
	return lexDiag(fmt.Sprintf("Unexpected character '%c'", r), file, line, col), size
}

// isASCIILetter is the letter class of the TS reference tokenizers' identifier
// rule ([A-Za-z]); N-407 keeps a non-ASCII letter out of identifiers.
func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}
