package frontend

import (
	"bytes"
	"fmt"
	"math/big"
	"strings"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// ParseJava parses a Java-syntax Rúnar contract (.runar.java) and produces
// the standard Rúnar AST. Uses a hand-written tokeniser and recursive
// descent parser — no javac/JavaParser library is available in the Go
// toolchain, so this reimplements the subset of Java syntax the Rúnar Java
// compiler (compilers/java/.../JavaParser.java) accepts.
//
// Surface subset supported:
//   - package decl (ignored), import decls (ignored, including static imports)
//   - one class extending SmartContract or StatefulSmartContract
//   - @Readonly fields (optional initializer), @Public methods
//   - constructor (class-named), with super(...) as first statement and
//     this.x = x assignments
//   - statements: typed local var-decls with initializer, this.x = ...
//     assignments, if/else, for, return, expression statements
//   - expressions: identifiers, int/bool literals, ByteString.fromHex("...")
//     BigInteger.valueOf(N), BigInteger.ZERO/ONE/TWO/TEN, binary ops, unary
//     (!, -, ~, prefix/postfix ++/--), method call, member access, this.foo,
//     ternary, array access, array literal via new T[] {...}
//   - type annotations: primitive types (boolean, BigInteger, Bigint, Boolean),
//     domain types (Addr, Sig, PubKey, ByteString, Sha256Digest, Ripemd160,
//     Point, P256Point, P384Point, SigHashPreimage, RabinSig, RabinPubKey,
//     OpCodeType); FixedArray<T, N> with integer-literal N.
func ParseJava(source []byte, fileName string) *ParseResult {
	// DoS-bound size guard, enforced at every exported parser entry, not
	// just ParseSource. F-177.
	if res := sourceSizeGuardResult(source); res != nil {
		return res
	}
	// X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
	if res := loneCRGuardResult(source); res != nil {
		return res
	}
	if msg := javaUnicodeEscapeMessage(source); msg != "" {
		return directiveGuardResult(msg)
	}
	return withNestingLimit(func() *ParseResult { return parseJavaSurface(source, fileName) })
}

// javaUnicodeEscapeMessage: javac turns `\uXXXX` into its character before it looks for comments, strings
// or tokens, and no hand-written `.runar.java` lexer does. An escaped line feed
// after `//` was code in the Java tier and a comment in the other six. Every tier
// refuses such an escape anywhere in the source, on the raw text. A backslash
// starts one only if an even number of backslashes stands directly before it.
// Line is 1 + the number of `\n` before it; column is 1 + the UTF-8 bytes between
// the last `\n` and it.
// "" when there is none.
func javaUnicodeEscapeMessage(source []byte) string {
	for i := 0; i+1 < len(source); i++ {
		if source[i] != '\\' {
			continue
		}
		if source[i+1] == '\\' {
			i++
			continue
		}
		if source[i+1] == 'u' {
			line := 1 + bytes.Count(source[:i], []byte("\n"))
			col := i - bytes.LastIndexByte(source[:i], '\n')
			return fmt.Sprintf(`unicode escape (\u) at line %d, column %d is not allowed in a .runar.java source file; write the character itself`, line, col)
		}
	}
	return ""
}

func parseJavaSurface(source []byte, fileName string) *ParseResult {
	tokens, lexErrors := javaTokenize(string(source), fileName)
	p := &javaParser{
		tokens:   tokens,
		pos:      0,
		fileName: fileName,
		errors:   lexErrors,
	}

	contract := p.parse()
	return &ParseResult{
		Contract: contract,
		Errors:   p.errors,
	}
}

// ---------------------------------------------------------------------------
// Token types
// ---------------------------------------------------------------------------

type javaTokKind int

const (
	javaTokEOF javaTokKind = iota
	// Keywords / reserved names (token-valued when scanned as idents)
	javaTokPackage
	javaTokImport
	javaTokStatic
	javaTokClass
	javaTokExtends
	javaTokImplements
	javaTokIf
	javaTokElse
	javaTokFor
	javaTokWhile
	javaTokReturn
	javaTokTrue
	javaTokFalse
	javaTokNew
	javaTokSuper
	javaTokThis
	javaTokNull
	// Other
	javaTokIdent
	javaTokNumber
	javaTokString
	javaTokAt // @
	// Punctuation
	javaTokLParen
	javaTokRParen
	javaTokLBrace
	javaTokRBrace
	javaTokLBracket
	javaTokRBracket
	javaTokSemi
	javaTokComma
	javaTokDot
	javaTokColon
	javaTokQuestion
	// Operators
	javaTokAssign    // =
	javaTokEqEq      // ==
	javaTokBangEq    // !=
	javaTokLt        // <
	javaTokLtEq      // <=
	javaTokGt        // >
	javaTokGtEq      // >=
	javaTokPlus      // +
	javaTokMinus     // -
	javaTokStar      // *
	javaTokSlash     // /
	javaTokPercent   // %
	javaTokBang      // !
	javaTokTilde     // ~
	javaTokAmp       // &
	javaTokPipe      // |
	javaTokCaret     // ^
	javaTokAmpAmp    // &&
	javaTokPipePipe  // ||
	javaTokPlusEq    // +=
	javaTokMinusEq   // -=
	javaTokStarEq    // *=
	javaTokSlashEq   // /=
	javaTokPercentEq // %=
	javaTokPlusPlus  // ++
	javaTokMinusMinus // --
	javaTokShl       // <<
	javaTokShr       // >>
	javaTokShlEq     // <<=
	javaTokShrEq     // >>=
	javaTokAmpEq     // &=
	javaTokPipeEq    // |=
	javaTokCaretEq   // ^=
)

type javaToken struct {
	kind  javaTokKind
	value string
	line  int
	col   int
	// F-026: a number token's text as written, and whether it is valid
	// only as the direct operand of a unary minus (`2147483648`).
	raw     string
	negOnly bool
}

// ---------------------------------------------------------------------------
// Tokeniser
// ---------------------------------------------------------------------------

var javaKeywords = map[string]javaTokKind{
	"package":    javaTokPackage,
	"import":     javaTokImport,
	"static":     javaTokStatic,
	"class":      javaTokClass,
	"extends":    javaTokExtends,
	"implements": javaTokImplements,
	"if":         javaTokIf,
	"else":       javaTokElse,
	"for":        javaTokFor,
	"while":      javaTokWhile,
	"return":     javaTokReturn,
	"true":       javaTokTrue,
	"false":      javaTokFalse,
	"new":        javaTokNew,
	"super":      javaTokSuper,
	"this":       javaTokThis,
	"null":       javaTokNull,
}

func javaTokenize(source, fileName string) ([]javaToken, []Diagnostic) {
	chars := []rune(source)
	var tokens []javaToken
	var errs []Diagnostic
	pos := 0
	line := 1
	// 0-based column, matching this tier's other format parsers
	// (parser_sol/python/move/gocontract) and the source-map convention
	// (1-based line, 0-based column). These tokenizers were 1-based, which
	// made source maps for this format anchor one char past every token.
	col := 0

	for pos < len(chars) {
		ch := chars[pos]
		l, c := line, col

		// Whitespace
		if ch == '\n' {
			line++
			col = 0
			pos++
			continue
		}
		// N-407: whitespace is exactly the TS reference's ' ', '\t', '\r'
		// ('\n' above); a non-ASCII space such as U+00A0 is refused below.
		if ch == ' ' || ch == '\t' || ch == '\r' {
			col++
			pos++
			continue
		}

		// Line comment: // ...
		if ch == '/' && pos+1 < len(chars) && chars[pos+1] == '/' {
			for pos < len(chars) && chars[pos] != '\n' {
				pos++
			}
			continue
		}

		// Block comment: /* ... */
		if ch == '/' && pos+1 < len(chars) && chars[pos+1] == '*' {
			pos += 2
			col += 2
			closed := false
			for pos+1 < len(chars) {
				if chars[pos] == '\n' {
					line++
					col = 0
					pos++
				} else if chars[pos] == '*' && chars[pos+1] == '/' {
					pos += 2
					col += 2
					closed = true
					break
				} else {
					pos++
					col++
				}
			}
			// F-0386: an unclosed comment swallows the rest of the file and is
			// reported at its opening `/*` (it used to end silently, leaving
			// the final rune to be lexed as code).
			if !closed {
				pos = len(chars)
				errs = append(errs, lexDiag(UnterminatedBlockCommentMsg, fileName, l, c))
			}
			continue
		}

		// Three-char operators: <<= and >>= (N-134). `>>>` / `>>>=` are not
		// supported and fall through to two-char tokens, as before.
		if pos+2 < len(chars) {
			three := string(chars[pos : pos+3])
			if three == "<<=" || three == ">>=" {
				kind := javaTokShlEq
				if three == ">>=" {
					kind = javaTokShrEq
				}
				tokens = append(tokens, javaToken{kind: kind, line: l, col: c})
				pos += 3
				col += 3
				continue
			}
		}

		// Two-char operators
		if pos+1 < len(chars) {
			two := string(chars[pos : pos+2])
			var kind javaTokKind
			matched := true
			switch two {
			case "==":
				kind = javaTokEqEq
			case "!=":
				kind = javaTokBangEq
			case "<=":
				kind = javaTokLtEq
			case ">=":
				kind = javaTokGtEq
			case "&&":
				kind = javaTokAmpAmp
			case "||":
				kind = javaTokPipePipe
			case "+=":
				kind = javaTokPlusEq
			case "-=":
				kind = javaTokMinusEq
			case "*=":
				kind = javaTokStarEq
			case "/=":
				kind = javaTokSlashEq
			case "%=":
				kind = javaTokPercentEq
			case "&=":
				kind = javaTokAmpEq
			case "|=":
				kind = javaTokPipeEq
			case "^=":
				kind = javaTokCaretEq
			case "++":
				kind = javaTokPlusPlus
			case "--":
				kind = javaTokMinusMinus
			case "<<":
				kind = javaTokShl
			case ">>":
				kind = javaTokShr
			default:
				matched = false
			}
			if matched {
				tokens = append(tokens, javaToken{kind: kind, line: l, col: c})
				pos += 2
				col += 2
				continue
			}
		}

		// Single-char tokens
		var singleKind javaTokKind
		singleMatched := true
		switch ch {
		case '(':
			singleKind = javaTokLParen
		case ')':
			singleKind = javaTokRParen
		case '{':
			singleKind = javaTokLBrace
		case '}':
			singleKind = javaTokRBrace
		case '[':
			singleKind = javaTokLBracket
		case ']':
			singleKind = javaTokRBracket
		case ';':
			singleKind = javaTokSemi
		case ',':
			singleKind = javaTokComma
		case '.':
			singleKind = javaTokDot
		case ':':
			singleKind = javaTokColon
		case '?':
			singleKind = javaTokQuestion
		case '@':
			singleKind = javaTokAt
		case '=':
			singleKind = javaTokAssign
		case '<':
			singleKind = javaTokLt
		case '>':
			singleKind = javaTokGt
		case '+':
			singleKind = javaTokPlus
		case '-':
			singleKind = javaTokMinus
		case '*':
			singleKind = javaTokStar
		case '/':
			singleKind = javaTokSlash
		case '%':
			singleKind = javaTokPercent
		case '!':
			singleKind = javaTokBang
		case '~':
			singleKind = javaTokTilde
		case '&':
			singleKind = javaTokAmp
		case '|':
			singleKind = javaTokPipe
		case '^':
			singleKind = javaTokCaret
		default:
			singleMatched = false
		}
		if singleMatched {
			tokens = append(tokens, javaToken{kind: singleKind, line: l, col: c})
			pos++
			col++
			continue
		}

		// Numeric literal (F-026): the whole glued [0-9A-Za-z_] run is one
		// Java integer literal (JLS 3.10.1), with Java's value: hex / octal /
		// binary int and long literals wrap to two's complement.
		if ch >= '0' && ch <= '9' {
			end := scanNumberEndRunes(chars, pos)
			text := string(chars[pos:end])
			col += end - pos
			pos = end
			tok := javaToken{kind: javaTokNumber, value: "0", line: l, col: c, raw: text}
			if lit := parseIntLiteral("java", text); lit != nil {
				tok.value, tok.negOnly = lit.Value.String(), lit.NegOnly
			} else {
				errs = append(errs, lexDiag(invalidIntegerLiteralMsg("java", text), fileName, l, c))
			}
			tokens = append(tokens, tok)
			continue
		}

		// Identifier / keyword
		// N-407: ASCII only, as the TS reference ([A-Za-z_$][A-Za-z0-9_$]*);
		// a non-ASCII letter is refused below.
		if ch == '_' || ch == '$' || isASCIILetter(ch) {
			var val strings.Builder
			for pos < len(chars) && (chars[pos] == '_' || chars[pos] == '$' ||
				isASCIILetter(chars[pos]) || (chars[pos] >= '0' && chars[pos] <= '9')) {
				val.WriteRune(chars[pos])
				pos++
				col++
			}
			name := val.String()
			if kw, ok := javaKeywords[name]; ok {
				tokens = append(tokens, javaToken{kind: kw, value: name, line: l, col: c})
			} else {
				tokens = append(tokens, javaToken{kind: javaTokIdent, value: name, line: l, col: c})
			}
			continue
		}

		// String literal: "..." (with escape handling)
		if ch == '"' {
			var val strings.Builder
			pos++
			col++
			// F-011: a Java string literal cannot span lines; one that
			// reaches a line break (escaped or not) or end of file is
			// unterminated and must never run on into the following lines.
			for pos < len(chars) && chars[pos] != '"' && chars[pos] != '\n' && chars[pos] != '\r' {
				if chars[pos] == '\\' && (pos+1 >= len(chars) || chars[pos+1] == '\n' || chars[pos+1] == '\r') {
					break
				}
				if chars[pos] == '\\' && pos+1 < len(chars) {
					// Minimal escape handling: preserve common escapes literally.
					esc := chars[pos+1]
					switch esc {
					case 'n':
						val.WriteRune('\n')
					case 't':
						val.WriteRune('\t')
					case 'r':
						val.WriteRune('\r')
					case '\\':
						val.WriteRune('\\')
					case '"':
						val.WriteRune('"')
					case '\'':
						val.WriteRune('\'')
					case '0':
						val.WriteRune(0)
					default:
						// F-0458: an escape this lexer does not decode keeps
						// its backslash, so no reader takes its letters for
						// digits.
						val.WriteRune('\\')
						val.WriteRune(esc)
					}
					pos += 2
					col += 2
					continue
				}
				if chars[pos] == '\n' {
					line++
					col = 1
				} else {
					col++
				}
				val.WriteRune(chars[pos])
				pos++
			}
			if pos < len(chars) && chars[pos] == '"' {
				pos++ // closing quote
				col++
			} else {
				errs = append(errs, lexDiag(UnterminatedStringLiteralMsg, fileName, l, c))
			}
			tokens = append(tokens, javaToken{kind: javaTokString, value: val.String(), line: l, col: c})
			continue
		}

		// Character literal: not supported. F-011: it used to be skipped with
		// no diagnostic, up to the next single quote wherever that was, which
		// silently dropped the code in between. Refuse it as the TS
		// reference does.
		if ch == '\'' {
			errs = append(errs, lexDiag(JavaCharLiteralMsg, fileName, l, c))
			pos++
			col++
			for pos < len(chars) && chars[pos] != '\'' {
				if chars[pos] == '\\' && pos+1 < len(chars) {
					pos += 2
					col += 2
					continue
				}
				pos++
				col++
			}
			if pos < len(chars) {
				pos++
				col++
			}
			// Refused above; no token produced.
			continue
		}

		// N-020: an unrecognised character is refused, as the TS reference
		// does, rather than skipped: skipping compiled `a.plus(§ b)` as
		// `a.plus(b)`.
		errs = append(errs, lexDiag(fmt.Sprintf("Unexpected character '%c'", ch), fileName, l, c))
		pos++
		col++
	}

	tokens = append(tokens, javaToken{kind: javaTokEOF, line: line, col: col})
	return tokens, errs
}

// ---------------------------------------------------------------------------
// Parser struct
// ---------------------------------------------------------------------------

type javaParser struct {
	tokens   []javaToken
	pos      int
	// pendingTypeArgClosers is F-0360 round 2: `>` tokens still owed by a
	// `>>` that closed two header type-argument lists.
	pendingTypeArgClosers int
	// calleeIsNameChain is F-0363 round 3: whether the callee of the call
	// recogniseLiteralCall is folding was written with identifiers and dots
	// alone. Set by parsePostfix immediately before each call.
	calleeIsNameChain bool
	// hexStringPos is F-0426: position of the string token the current call reads as hex, or -1.
	hexStringPos int
	fileName string
	errors   []Diagnostic

	// nest is F-213 measure (A): parse nesting.
	nest nestingCounter
}

func (p *javaParser) current() javaToken {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return javaToken{kind: javaTokEOF}
}

func (p *javaParser) peekAt(offset int) javaToken {
	if p.pos+offset < len(p.tokens) {
		return p.tokens[p.pos+offset]
	}
	return javaToken{kind: javaTokEOF}
}

func (p *javaParser) advance() javaToken {
	t := p.current()
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return t
}

func (p *javaParser) match(kind javaTokKind) bool {
	if p.current().kind == kind {
		p.advance()
		return true
	}
	return false
}

// javaTokSpelling is how each token kind is written in source, for
// diagnostics (F-0904). Punctuation and operator tokens carry no value, so
// without this a mismatch could only name them by their enum number.
var javaTokSpelling = map[javaTokKind]string{
	javaTokPackage: "package", javaTokImport: "import", javaTokStatic: "static",
	javaTokClass: "class", javaTokExtends: "extends", javaTokImplements: "implements",
	javaTokIf: "if", javaTokElse: "else", javaTokFor: "for", javaTokWhile: "while",
	javaTokReturn: "return", javaTokTrue: "true", javaTokFalse: "false",
	javaTokNew: "new", javaTokSuper: "super", javaTokThis: "this", javaTokNull: "null",
	javaTokAt: "@", javaTokLParen: "(", javaTokRParen: ")", javaTokLBrace: "{",
	javaTokRBrace: "}", javaTokLBracket: "[", javaTokRBracket: "]", javaTokSemi: ";",
	javaTokComma: ",", javaTokDot: ".", javaTokColon: ":", javaTokQuestion: "?",
	javaTokAssign: "=", javaTokEqEq: "==", javaTokBangEq: "!=", javaTokLt: "<",
	javaTokLtEq: "<=", javaTokGt: ">", javaTokGtEq: ">=", javaTokPlus: "+",
	javaTokMinus: "-", javaTokStar: "*", javaTokSlash: "/", javaTokPercent: "%",
	javaTokBang: "!", javaTokTilde: "~", javaTokAmp: "&", javaTokPipe: "|",
	javaTokCaret: "^", javaTokAmpAmp: "&&", javaTokPipePipe: "||",
	javaTokPlusEq: "+=", javaTokMinusEq: "-=", javaTokStarEq: "*=", javaTokSlashEq: "/=",
	javaTokPercentEq: "%=", javaTokPlusPlus: "++", javaTokMinusMinus: "--",
	javaTokShl: "<<", javaTokShr: ">>", javaTokShlEq: "<<=", javaTokShrEq: ">>=",
	javaTokAmpEq: "&=", javaTokPipeEq: "|=", javaTokCaretEq: "^=",
}

// javaKindName names a token kind for an "expected ..." diagnostic.
func javaKindName(kind javaTokKind) string {
	switch kind {
	case javaTokEOF:
		return "end of file"
	case javaTokIdent:
		return "identifier"
	case javaTokNumber:
		return "number"
	case javaTokString:
		return "string literal"
	}
	if s, ok := javaTokSpelling[kind]; ok {
		return "'" + s + "'"
	}
	return fmt.Sprintf("token %d", int(kind))
}

// javaFoundName names the token actually found: its source text when it has
// one, else the spelling of its kind.
func javaFoundName(t javaToken) string {
	if t.kind == javaTokEOF {
		return "end of file"
	}
	if t.value != "" {
		return "'" + t.value + "'"
	}
	return javaKindName(t.kind)
}

func (p *javaParser) expect(kind javaTokKind) javaToken {
	t := p.current()
	if t.kind != kind {
		// "expected token kind" is kept as the prefix: F-0360's test matches it.
		p.addErrorAt(fmt.Sprintf("expected token kind %s, got %s", javaKindName(kind), javaFoundName(t)), t)
	}
	return p.advance()
}

func (p *javaParser) addError(msg string) {
	t := p.current()
	p.addErrorAt(msg, t)
}

func (p *javaParser) addErrorAt(msg string, t javaToken) {
	loc := SourceLocation{File: p.fileName, Line: t.line, Column: t.col}
	p.errors = append(p.errors, Diagnostic{
		Message:  fmt.Sprintf("%s:%d:%d: %s", p.fileName, t.line, t.col, msg),
		Severity: SeverityError,
		Loc:      &loc,
	})
}

func (p *javaParser) loc() SourceLocation {
	t := p.current()
	return SourceLocation{File: p.fileName, Line: t.line, Column: t.col}
}

// ---------------------------------------------------------------------------
// Top-level parse
// ---------------------------------------------------------------------------

func (p *javaParser) parse() *ContractNode {
	// Skip package decl
	if p.current().kind == javaTokPackage {
		for p.current().kind != javaTokSemi && p.current().kind != javaTokEOF {
			p.advance()
		}
		p.match(javaTokSemi)
	}

	// Skip imports (including `import static ...`)
	for p.current().kind == javaTokImport {
		for p.current().kind != javaTokSemi && p.current().kind != javaTokEOF {
			p.advance()
		}
		p.match(javaTokSemi)
	}

	// Seek forward past any leading annotations / modifiers on the class
	// itself. We drop them all; there's no Rúnar-level meaning here beyond
	// what the class declaration carries.
	for p.current().kind == javaTokAt {
		p.skipAnnotation()
	}
	// Skip leading class modifiers (public, final, abstract — we accept any
	// but don't encode them).
	for p.current().kind == javaTokIdent {
		v := p.current().value
		if v == "public" || v == "private" || v == "protected" || v == "final" ||
			v == "abstract" || v == "static" {
			p.advance()
			continue
		}
		break
	}

	if p.current().kind != javaTokClass {
		return p.failNoClass()
	}
	return p.parseClass()
}

func (p *javaParser) failNoClass() *ContractNode {
	p.addError("no class declaration found — expected `class Name extends SmartContract`")
	return nil
}

func (p *javaParser) parseClass() *ContractNode {
	classLoc := p.loc()
	p.expect(javaTokClass)

	nameTok := p.expect(javaTokIdent)
	className := nameTok.value

	// extends ParentClass
	if p.current().kind != javaTokExtends {
		p.addError(fmt.Sprintf("contract class %s must extend SmartContract or StatefulSmartContract", className))
		return nil
	}
	p.advance() // consume 'extends'

	// Java allows fully-qualified names; keep only the rightmost segment.
	parentName := p.parseQualifiedNameTail()

	var parentClass string
	switch parentName {
	case "SmartContract":
		parentClass = "SmartContract"
	case "StatefulSmartContract":
		parentClass = "StatefulSmartContract"
	case "UnsafeSmartContract":
		parentClass = "UnsafeSmartContract"
	default:
		p.addError(fmt.Sprintf("unknown parent class: '%s', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract", parentName))
		return nil
	}

	// Optional `implements T, U` clause — ignore its contents. F-0360: the
	// list is parsed, not skipped to the next `{`, so stray tokens (or an
	// empty list) are refused.
	if p.current().kind == javaTokImplements {
		p.advance()
		p.skipTypeNameList(true)
	}

	p.expect(javaTokLBrace)

	var properties []PropertyNode
	var constructor *MethodNode
	var methods []MethodNode

	for p.current().kind != javaTokRBrace && p.current().kind != javaTokEOF {
		member := p.parseClassMember(className)
		if member == nil {
			continue
		}
		switch m := member.(type) {
		case *PropertyNode:
			properties = append(properties, *m)
		case javaConstructorMember:
			if constructor != nil {
				p.addError(fmt.Sprintf("%s has more than one constructor", className))
			}
			ctor := *m.node
			constructor = &ctor
		case *MethodNode:
			// F-0358: an ordinary method, even one spelled `constructor`
			// (refused at its declaration), never becomes the constructor.
			methods = append(methods, *m)
		}
	}
	p.expect(javaTokRBrace)

	// F-0758: one class per file. A stray `;` declares nothing (as in javac).
	for p.current().kind == javaTokSemi {
		p.advance()
	}
	if p.current().kind != javaTokEOF {
		p.addError(JavaExtraTopLevelDeclarationMsg)
	}

	// Synthesise a constructor if the source omitted one.
	if constructor == nil {
		ctor := javaSyntheticConstructor(properties, classLoc)
		constructor = &ctor
	}

	contract := &ContractNode{
		Name:        className,
		ParentClass: parentClass,
		Properties:  properties,
		Constructor: *constructor,
		Methods:     methods,
		SourceFile:  p.fileName,
	}
	p.checkBarePropertyAssignments(contract)
	return contract
}

// checkBarePropertyAssignments is N-023 (R49). In Java a bare name inside a
// method that no local or parameter shadows IS the field, so `count = ...`,
// `count += ...`, `count++` and `--count` write contract state. Lowering them
// as a local rebind dropped the state write silently, so the bare form is
// refused (mirrors the TS reference's checkBarePropertyAssignments). Shadowing
// follows Java block scope: parameters, a local from its declaration to the
// end of its block, a for-loop variable inside the loop. Bare reads are not
// touched.
func (p *javaParser) checkBarePropertyAssignments(c *ContractNode) {
	props := map[string]bool{}
	for _, pr := range c.Properties {
		props[pr.Name] = true
	}
	if len(props) == 0 {
		return
	}
	type scope []map[string]bool
	shadowed := func(sc scope, name string) bool {
		for _, s := range sc {
			if s[name] {
				return true
			}
		}
		return false
	}
	report := func(name string, loc SourceLocation) {
		l := loc
		p.errors = append(p.errors, Diagnostic{Message: BareJavaPropertyAssignmentMsg(name), Severity: SeverityError, Loc: &l})
	}
	checkTarget := func(e Expression, sc scope, loc SourceLocation) {
		// F-1388: `count[0] = ...` writes through its root, so follow the index chain.
		for {
			ia, ok := e.(IndexAccessExpr)
			if !ok {
				break
			}
			e = ia.Object
		}
		if id, ok := e.(Identifier); ok && props[id.Name] && !shadowed(sc, id.Name) {
			report(id.Name, loc)
		}
	}
	var walkExpr func(e Expression, sc scope, loc SourceLocation)
	walkExpr = func(e Expression, sc scope, loc SourceLocation) {
		switch x := e.(type) {
		case IncrementExpr:
			checkTarget(x.Operand, sc, loc)
			walkExpr(x.Operand, sc, loc)
		case DecrementExpr:
			checkTarget(x.Operand, sc, loc)
			walkExpr(x.Operand, sc, loc)
		case BinaryExpr:
			walkExpr(x.Left, sc, loc)
			walkExpr(x.Right, sc, loc)
		case UnaryExpr:
			walkExpr(x.Operand, sc, loc)
		case CallExpr:
			walkExpr(x.Callee, sc, loc)
			for _, a := range x.Args {
				walkExpr(a, sc, loc)
			}
		case MemberExpr:
			walkExpr(x.Object, sc, loc)
		case TernaryExpr:
			walkExpr(x.Condition, sc, loc)
			walkExpr(x.Consequent, sc, loc)
			walkExpr(x.Alternate, sc, loc)
		case IndexAccessExpr:
			walkExpr(x.Object, sc, loc)
			walkExpr(x.Index, sc, loc)
		case ArrayLiteralExpr:
			for _, el := range x.Elements {
				walkExpr(el, sc, loc)
			}
		}
	}
	var walkBlock func(body []Statement, outer scope)
	var walkStmt func(s Statement, sc scope)
	walkStmt = func(s Statement, sc scope) {
		switch x := s.(type) {
		case VariableDeclStmt:
			if x.Init != nil {
				walkExpr(x.Init, sc, x.SourceLocation)
			}
			sc[len(sc)-1][x.Name] = true
		case AssignmentStmt:
			checkTarget(x.Target, sc, x.SourceLocation)
			walkExpr(x.Target, sc, x.SourceLocation)
			walkExpr(x.Value, sc, x.SourceLocation)
		case IfStmt:
			walkExpr(x.Condition, sc, x.SourceLocation)
			walkBlock(x.Then, sc)
			if x.Else != nil {
				walkBlock(x.Else, sc)
			}
		case ForStmt:
			loop := append(append(scope{}, sc...), map[string]bool{})
			walkStmt(x.Init, loop)
			if x.Condition != nil {
				walkExpr(x.Condition, loop, x.SourceLocation)
			}
			if x.Update != nil {
				walkStmt(x.Update, loop)
			}
			walkBlock(x.Body, loop)
		case ReturnStmt:
			if x.Value != nil {
				walkExpr(x.Value, sc, x.SourceLocation)
			}
		case ExpressionStmt:
			walkExpr(x.Expr, sc, x.SourceLocation)
		}
	}
	walkBlock = func(body []Statement, outer scope) {
		sc := append(append(scope{}, outer...), map[string]bool{})
		for _, s := range body {
			walkStmt(s, sc)
		}
	}
	methods := append([]MethodNode{c.Constructor}, c.Methods...)
	for _, m := range methods {
		params := map[string]bool{}
		for _, pr := range m.Params {
			params[pr.Name] = true
		}
		walkBlock(m.Body, scope{params})
	}
}

// parseQualifiedNameTail reads `a.b.c` and returns the last identifier.
func (p *javaParser) parseQualifiedNameTail() string {
	if p.current().kind != javaTokIdent {
		return ""
	}
	name := p.advance().value
	for p.current().kind == javaTokDot {
		p.advance()
		if p.current().kind == javaTokIdent {
			name = p.advance().value
		} else {
			break
		}
	}
	return name
}

// skipAnnotation consumes a full `@Name` or `@Name(args)` annotation.
func (p *javaParser) skipAnnotation() {
	at := p.current()
	p.expect(javaTokAt)
	// Name (possibly qualified)
	name := ""
	defer func() {
		// F-0763: this skips class-level and parameter annotations, which
		// carry no sighash metadata; a `@Sighash` there annotates no method.
		if name == "Sighash" {
			loc := SourceLocation{File: p.fileName, Line: at.line, Column: at.col}
			p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &loc})
		}
	}()
	for p.current().kind == javaTokIdent {
		name = p.current().value
		p.advance()
		if p.current().kind == javaTokDot {
			p.advance()
			continue
		}
		break
	}
	// Optional (args)
	if p.current().kind == javaTokLParen {
		depth := 1
		p.advance()
		for depth > 0 && p.current().kind != javaTokEOF {
			switch p.current().kind {
			case javaTokLParen:
				depth++
			case javaTokRParen:
				depth--
			}
			p.advance()
		}
	}
}

// readAnnotationName consumes an `@Name` (or `@pkg.Name`) and returns the
// simple name. Leaves the parser positioned after any `(...)` arg list.
func (p *javaParser) readAnnotationName() string {
	p.expect(javaTokAt)
	name := ""
	for p.current().kind == javaTokIdent {
		name = p.advance().value
		if p.current().kind == javaTokDot {
			p.advance()
			continue
		}
		break
	}
	// Skip (args)
	if p.current().kind == javaTokLParen {
		depth := 1
		p.advance()
		for depth > 0 && p.current().kind != javaTokEOF {
			switch p.current().kind {
			case javaTokLParen:
				depth++
			case javaTokRParen:
				depth--
			}
			p.advance()
		}
	}
	return name
}

// ---------------------------------------------------------------------------
// Class-member parsing
// ---------------------------------------------------------------------------

// javaKnownMemberAnnotations are the annotation names Rúnar recognizes at
// member position, matching the TS reference (01-parse-java.ts,
// parseMember). F-205: anything else is a loud "unsupported annotation"
// diagnostic rather than a silent visibility downgrade.
var javaKnownMemberAnnotations = map[string]bool{
	"Readonly": true, "Public": true, "Stateful": true,
	"Override": true, "SuppressWarnings": true,
	// N-093: the native spellings of the `@embedAlways` / `@sighash`
	// directives.
	"EmbedAlways": true, "Sighash": true,
}

// javaAnnotationArgs (N-093) returns the `(` ... `)` tokens of the annotation
// spanning tokens[start:end] (empty when it has no argument list).
func (p *javaParser) javaAnnotationArgs(start, end int) []javaToken {
	i := start + 1 // past `@`
	for i < end && (p.tokens[i].kind == javaTokIdent || p.tokens[i].kind == javaTokDot) {
		i++
	}
	return p.tokens[i:end]
}

// parseClassMember returns *PropertyNode or *MethodNode (or nil on an error
// that was already reported).
// javaConstructorMember marks the member parsed from the class-name
// constructor syntax (F-0358): the kind is carried by type, not by the
// node's Name, so an ordinary method named `constructor` cannot become it.
type javaConstructorMember struct{ node *MethodNode }

func (p *javaParser) parseClassMember(className string) interface{} {
	// Collect annotations
	annotations := map[string]bool{}
	// N-093: `@EmbedAlways` / `@Sighash("FLAGS")`, the native spellings of
	// the `@embedAlways` / `@sighash` directives.
	var embedAlwaysLoc, sighashLoc *SourceLocation
	var sighashSpecs []*string
	for p.current().kind == javaTokAt {
		atLoc := p.loc()
		start := p.pos
		name := p.readAnnotationName()
		switch name {
		case "EmbedAlways":
			l := atLoc
			embedAlwaysLoc = &l
		case "Sighash":
			if sighashLoc == nil {
				l := atLoc
				sighashLoc = &l
			}
			args := p.javaAnnotationArgs(start, p.pos)
			// An escape, decoded or not, and a tab are refused: the tiers decode different ones.
			if len(args) == 3 && args[1].kind == javaTokString && !strings.ContainsAny(args[1].value, "\\\t\n\r") {
				sighashSpecs = append(sighashSpecs, nativeSighashSpec(args[1].value))
			} else {
				sighashSpecs = append(sighashSpecs, nil)
			}
		}
		if name != "" {
			annotations[name] = true
			if !javaKnownMemberAnnotations[name] {
				p.errors = append(p.errors, Diagnostic{
					Message:  fmt.Sprintf("unsupported annotation @%s", name),
					Severity: SeverityError,
					Loc:      &atLoc,
				})
			}
		}
	}

	// Collect modifiers (public/private/protected/static/final/etc)
	isStatic := false
	for p.current().kind == javaTokIdent || p.current().kind == javaTokStatic {
		if p.current().kind == javaTokStatic {
			// N-050: `static` lexes as its own token (for `import static`), so
			// it used to stop this loop and surface as an unrelated parse error.
			isStatic = true
			p.advance()
			continue
		}
		v := p.current().value
		if v == "public" || v == "private" || v == "protected" ||
			v == "final" || v == "static" || v == "abstract" {
			p.advance()
			continue
		}
		break
	}

	// At this point we expect either:
	//   - a return type / property type followed by an identifier (method or field)
	//   - the class name as a constructor
	//
	// Look ahead: if the first token is the class name followed by '(', it's a
	// constructor.
	if p.current().kind == javaTokIdent && p.current().value == className &&
		p.peekAt(1).kind == javaTokLParen {
		method := p.parseConstructor(className)
		if method == nil {
			return nil
		}
		// N-093: the constructor is neither a spending entry point nor a field.
		if sighashLoc != nil {
			p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: sighashLoc})
		}
		if embedAlwaysLoc != nil {
			p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@embedAlways"), Severity: SeverityError, Loc: embedAlwaysLoc})
		}
		// F-0358: the member kind travels with the node; the class loop
		// must not re-derive it from the name.
		return javaConstructorMember{method}
	}

	// Otherwise parse a type, then decide field vs method.
	if !p.isTypeStart() {
		// Unrecognised member — advance to recover.
		p.addError(fmt.Sprintf("unexpected token in class body: %q", p.current().value))
		p.advance()
		return nil
	}

	loc := p.loc()
	typ := p.parseType()

	// Field or method name
	if p.current().kind != javaTokIdent {
		p.addError("expected field or method name")
		p.advance()
		return nil
	}
	name := p.advance().value

	// Method: `name(...)`
	if p.current().kind == javaTokLParen {
		// N-050: a static method is not a contract method.
		if isStatic {
			p.errors = append(p.errors, Diagnostic{Message: StaticMethodMsg(name), Severity: SeverityError, Loc: &loc})
		}
		// F-0358: `constructor` is the AST name of the real constructor.
		if name == "constructor" {
			p.errors = append(p.errors, Diagnostic{Message: JavaMethodNamedConstructorMsg, Severity: SeverityError, Loc: &loc})
		}
		method := p.parseMethod(name, typ, annotations, loc)
		if embedAlwaysLoc != nil {
			p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@embedAlways"), Severity: SeverityError, Loc: embedAlwaysLoc})
		}
		sighashType, sighashErr := resolveNativeSighash(name, annotations["Public"], sighashSpecs)
		if sighashErr != "" {
			errLoc := loc
			p.errors = append(p.errors, Diagnostic{Message: sighashErr, Severity: SeverityError, Loc: &errLoc})
		}
		method.SighashType = sighashType
		return method
	}
	if sighashLoc != nil {
		p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: sighashLoc})
	}

	// F-0359: a static field is not a contract property (it used to become
	// an instance property, and so a synthesized constructor parameter or a
	// state field).
	if isStatic {
		p.errors = append(p.errors, Diagnostic{Message: StaticFieldMsg(name), Severity: SeverityError, Loc: &loc})
	}

	// Field: `= init;` or `;`
	var init Expression
	if p.match(javaTokAssign) {
		init = p.parseExpression()
	}
	p.expect(javaTokSemi)

	readonly := annotations["Readonly"]
	return &PropertyNode{
		Name:           name,
		Type:           typ,
		Readonly:       readonly,
		Initializer:    init,
		EmbedAlways:    embedAlwaysLoc != nil,
		SourceLocation: loc,
	}
}

// splitShr is F-0362: in type context the lexer's `>>` is two closing angle
// brackets, so it is split in place into two `>` tokens (the second one
// column to the right). Expression context keeps `>>` as right shift. Before
// this, `FixedArray<FixedArray<T, 2>>` and `FixedArray<FixedArray<T, 2> >`
// produced different diagnostics.
func (p *javaParser) splitShr() {
	if p.pos >= len(p.tokens) || p.tokens[p.pos].kind != javaTokShr {
		return
	}
	t := p.tokens[p.pos]
	first := javaToken{kind: javaTokGt, value: ">", line: t.line, col: t.col}
	second := javaToken{kind: javaTokGt, value: ">", line: t.line, col: t.col + 1}
	rest := append([]javaToken{second}, p.tokens[p.pos+1:]...)
	p.tokens = append(append(p.tokens[:p.pos:p.pos], first), rest...)
}

// expectRBracket requires the `]` closing an unsized bracket pair in an
// array type or an array creation (F-0385). The current token is not consumed
// on error, so a following `{` initializer is kept.
func (p *javaParser) expectRBracket(where string) {
	if p.match(javaTokRBracket) {
		return
	}
	p.addError(fmt.Sprintf("expected ']' to close the '[' of an %s, got %q", where, p.current().value))
}

// expectSemi requires the `;` that terminates a statement (F-0361). It used
// to be an optional match, so a missing terminator before the next statement
// or a closing brace was accepted silently. The token is not consumed on
// error, so parsing resumes at the next statement.
func (p *javaParser) expectSemi(after string) {
	if p.match(javaTokSemi) {
		return
	}
	got := p.current().value
	if p.current().kind == javaTokEOF {
		got = "end of file"
	}
	p.addError(fmt.Sprintf("expected ';' after %s, got %q", after, got))
}

// skipTypeNameList consumes a declaration-header type list (`implements` /
// `throws`): one or more comma-separated, optionally dot-qualified type
// names, with a type-argument list when generics is set (F-0360).
func (p *javaParser) skipTypeNameList(generics bool) {
	p.pendingTypeArgClosers = 0
	for {
		if !p.skipHeaderType(generics, false) {
			return
		}
		if p.pendingTypeArgClosers > 0 {
			// `Foo<Bar>>`: a closer with no type-argument list left to close.
			p.pendingTypeArgClosers = 0
			p.addError("unexpected '>' after a type-argument list")
			return
		}
		if !p.match(javaTokComma) {
			return
		}
	}
}

// skipHeaderType consumes one header type, `Name(.Name)*` with an optional
// type-argument list and, inside type arguments, `[]` suffixes (F-0360
// round 2). It reports and returns false when the type is malformed.
func (p *javaParser) skipHeaderType(generics, inArgs bool) bool {
	if p.current().kind != javaTokIdent {
		p.addError(fmt.Sprintf("expected a type name, got %q", p.current().value))
		return false
	}
	p.advance()
	for p.current().kind == javaTokDot && p.peekAt(1).kind == javaTokIdent {
		p.advance()
		p.advance()
	}
	if generics && p.current().kind == javaTokLt {
		// F-213: one counted nesting level per type-argument list (security
		// review: `implements A<A<A<...` used to recurse unbounded).
		if !nested(&p.nest, p.loc(), p.skipTypeArgs) {
			return false
		}
	}
	for inArgs && p.pendingTypeArgClosers == 0 &&
		p.current().kind == javaTokLBracket && p.peekAt(1).kind == javaTokRBracket {
		p.advance()
		p.advance()
	}
	return true
}

// skipTypeArgs consumes a type-argument list `<A, ? extends B, C<D>[]>`
// (F-0360 round 2). The first-round version counted angle brackets and
// stepped over every other token, braces included; now each argument must be
// a type or a wildcard. `>>` closes two lists (the second is owed through
// pendingTypeArgClosers).
func (p *javaParser) skipTypeArgs() bool {
	p.advance() // '<'
	for {
		if p.current().kind == javaTokQuestion {
			p.advance()
			if p.current().kind == javaTokExtends || p.current().kind == javaTokSuper {
				p.advance()
				if !p.skipHeaderType(true, true) {
					return false
				}
			}
		} else if !p.skipHeaderType(true, true) {
			return false
		}
		if p.pendingTypeArgClosers > 0 || !p.match(javaTokComma) {
			break
		}
	}
	if p.pendingTypeArgClosers > 0 {
		p.pendingTypeArgClosers--
		return true
	}
	switch p.current().kind {
	case javaTokGt:
		p.advance()
		return true
	case javaTokShr:
		p.advance()
		p.pendingTypeArgClosers = 1
		return true
	}
	p.addError(fmt.Sprintf("expected '>' to close a type-argument list, got %q", p.current().value))
	return false
}

// parseThrowsClause consumes an optional `throws X, Y` clause (F-0360).
func (p *javaParser) parseThrowsClause() {
	if p.current().kind == javaTokIdent && p.current().value == "throws" {
		p.advance()
		p.skipTypeNameList(false)
	}
}

// expectBodyOpen reports any token between a declaration header and its body
// (F-0360: such tokens used to be skipped silently), then recovers to the
// body. A method may also end in `;` (no body).
func (p *javaParser) expectBodyOpen(what string, allowSemi bool) {
	k := p.current().kind
	if k == javaTokLBrace || (allowSemi && k == javaTokSemi) {
		return
	}
	p.addError(fmt.Sprintf("unexpected token %q in the %s header; expected 'throws' or '{'", p.current().value, what))
	for p.current().kind != javaTokLBrace && p.current().kind != javaTokEOF &&
		!(allowSemi && p.current().kind == javaTokSemi) {
		p.advance()
	}
}

// parseConstructor parses `ClassName(params) { body }`. The class-name
// identifier is still the current token on entry.
func (p *javaParser) parseConstructor(className string) *MethodNode {
	loc := p.loc()
	if p.current().kind != javaTokIdent || p.current().value != className {
		p.addError("internal: parseConstructor called without class name")
		return nil
	}
	p.advance() // class name

	params := p.parseParamList()

	// Optional `throws X, Y` clause (F-0360: parsed, not skipped).
	p.parseThrowsClause()
	p.expectBodyOpen("constructor", false)

	body := p.parseBlock()

	return &MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           body,
		Visibility:     "public",
		SourceLocation: loc,
	}
}

// parseMethod parses `methodName(params) { body }` after the return type
// and method name have already been consumed.
func (p *javaParser) parseMethod(name string, returnType TypeNode, annotations map[string]bool, loc SourceLocation) *MethodNode {
	params := p.parseParamList()

	// Optional `throws X, Y` clause (F-0360: parsed, not skipped).
	p.parseThrowsClause()
	p.expectBodyOpen("method '"+name+"'", true)

	var body []Statement
	if p.current().kind == javaTokSemi {
		// F-0760: a method must have a body (it used to compile as empty).
		p.addError(JavaMethodWithoutBodyMsg(name))
		p.advance()
		body = nil
	} else {
		body = p.parseBlock()
	}

	visibility := "private"
	if annotations["Public"] {
		visibility = "public"
	}

	// Return type is not encoded in MethodNode; we accept void for public
	// methods but do not enforce it here. The typechecker handles rules.
	// N-331: an unknown name is refused here, where it is spelled.
	if d := UnknownReturnTypeDiagnostic(returnType, name, loc, visibility == "public"); d != nil {
		p.errors = append(p.errors, *d)
	}

	return &MethodNode{
		Name:           name,
		Params:         params,
		Body:           body,
		Visibility:     visibility,
		ReturnType:     DeclaredReturnType(returnType), // D12 FE-F4
		SourceLocation: loc,
	}
}

func (p *javaParser) parseParamList() []ParamNode {
	p.expect(javaTokLParen)
	var params []ParamNode
	for p.current().kind != javaTokRParen && p.current().kind != javaTokEOF {
		// Parameter annotations (e.g. @Nullable) — skip.
		for p.current().kind == javaTokAt {
			p.skipAnnotation()
		}
		// Optional `final`
		if p.current().kind == javaTokIdent && p.current().value == "final" {
			p.advance()
		}
		typ := p.parseType()
		if p.current().kind != javaTokIdent {
			p.addError("expected parameter name")
			if p.current().kind != javaTokRParen {
				p.advance()
			}
			continue
		}
		paramName := p.advance().value
		params = append(params, ParamNode{Name: paramName, Type: typ})
		if !p.match(javaTokComma) {
			break
		}
	}
	p.expect(javaTokRParen)
	return params
}

// javaSyntheticConstructor builds a default constructor analogous to the
// Java side's `syntheticConstructor`: super(all-uninitialised) + this.x = x
// for each uninitialised property.
func javaSyntheticConstructor(properties []PropertyNode, loc SourceLocation) MethodNode {
	var params []ParamNode
	var superArgs []Expression
	for _, prop := range properties {
		if prop.Initializer != nil {
			continue
		}
		params = append(params, ParamNode{Name: prop.Name, Type: prop.Type})
		superArgs = append(superArgs, Identifier{Name: prop.Name})
	}
	body := []Statement{
		ExpressionStmt{
			Expr:           CallExpr{Callee: Identifier{Name: "super"}, Args: superArgs},
			SourceLocation: loc,
		},
	}
	for _, prop := range properties {
		if prop.Initializer != nil {
			continue
		}
		body = append(body, AssignmentStmt{
			Target:         PropertyAccessExpr{Property: prop.Name},
			Value:          Identifier{Name: prop.Name},
			SourceLocation: loc,
		})
	}
	return MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           body,
		Visibility:     "public",
		SourceLocation: loc,
	}
}

// ---------------------------------------------------------------------------
// Type parsing
// ---------------------------------------------------------------------------

func (p *javaParser) isTypeStart() bool {
	t := p.current()
	if t.kind != javaTokIdent {
		return false
	}
	// Any identifier that isn't a reserved modifier starts a type.
	switch t.value {
	case "public", "private", "protected", "final", "static", "abstract":
		return false
	}
	return true
}

// parseType parses a Java type reference: `TypeName`, `pkg.Qualified`,
// `FixedArray<T, N>`, `FixedArray<T,N>[]`, etc. The parser only encodes
// FixedArray generics; other generic types collapse to their base name
// after consuming the type-argument list.
func (p *javaParser) parseType() TypeNode {
	if p.current().kind != javaTokIdent {
		p.addError("expected type name")
		p.advance()
		return CustomType{Name: "unknown"}
	}
	// Read qualified name — the tail is the simple name we use.
	simple := p.advance().value
	for p.current().kind == javaTokDot {
		p.advance()
		if p.current().kind == javaTokIdent {
			simple = p.advance().value
		} else {
			break
		}
	}

	// Generic arguments: <...>
	var generic []TypeNode
	if p.current().kind == javaTokLt {
		p.advance()
		// F-0362: the post statement also runs on `continue`.
		for p.splitShr(); p.current().kind != javaTokGt && p.current().kind != javaTokEOF; p.splitShr() {
			if p.current().kind == javaTokComma {
				p.advance()
				continue
			}
			// A type argument may be a type OR an integer literal (for
			// FixedArray<T, 32>). Record both possibilities as separate
			// "types" — integer literals surface through parseType() as an
			// error since there's no ident-start. Handle them inline.
			if p.current().kind == javaTokNumber {
				numTok := p.advance()
				// encode as a synthetic CustomType "N=<n>" — consumer detects.
				generic = append(generic, CustomType{Name: "<int:" + numTok.value + ">"})
				continue
			}
			generic = append(generic, nested(&p.nest, p.loc(), p.parseType))
		}
		p.splitShr()
		p.expect(javaTokGt)
	}

	// Trailing [] — multi-dim Java arrays are not part of the Rúnar subset,
	// but we accept the bracket pair and ignore it so declarations like
	// `int[] xs` produce a type name consumers can still reason about.
	for p.current().kind == javaTokLBracket {
		p.advance()
		// F-0385: `[` without `]` used to be accepted silently.
		p.expectRBracket("array type")
	}

	// FixedArray<T, N>
	if simple == "FixedArray" {
		if len(generic) != 2 {
			p.addError("FixedArray requires 2 type arguments (element, length)")
			return CustomType{Name: "FixedArray"}
		}
		element := generic[0]
		length := 0
		if ct, ok := generic[1].(CustomType); ok && strings.HasPrefix(ct.Name, "<int:") {
			rawNum := strings.TrimSuffix(strings.TrimPrefix(ct.Name, "<int:"), ">")
			bi := new(big.Int)
			if _, ok := bi.SetString(rawNum, 0); !ok {
				p.addError(fmt.Sprintf("FixedArray length must be an integer literal, got %q", rawNum))
			} else if bi.Sign() < 0 || !bi.IsInt64() {
				p.addError(fmt.Sprintf("FixedArray length out of range: %s", rawNum))
			} else {
				length = int(bi.Int64())
			}
		} else {
			p.addError("FixedArray length must be an integer literal")
		}
		return FixedArrayType{Element: element, Length: length}
	}

	return javaMapType(simple)
}

// javaMapType converts a simple Java type name to the Rúnar AST TypeNode.
func javaMapType(name string) TypeNode {
	switch name {
	case "boolean", "Boolean":
		return PrimitiveType{Name: "boolean"}
	case "BigInteger", "Bigint":
		return PrimitiveType{Name: "bigint"}
	case "bigint":
		return PrimitiveType{Name: "bigint"}
	case "ByteString":
		return PrimitiveType{Name: "ByteString"}
	case "PubKey":
		return PrimitiveType{Name: "PubKey"}
	case "Sig":
		return PrimitiveType{Name: "Sig"}
	case "Addr":
		return PrimitiveType{Name: "Addr"}
	case "Sha256", "Sha256Digest":
		return PrimitiveType{Name: "Sha256"}
	case "Ripemd160", "Hash160":
		return PrimitiveType{Name: "Ripemd160"}
	case "SigHashPreimage":
		return PrimitiveType{Name: "SigHashPreimage"}
	case "RabinSig":
		return PrimitiveType{Name: "RabinSig"}
	case "RabinPubKey":
		return PrimitiveType{Name: "RabinPubKey"}
	case "Point":
		return PrimitiveType{Name: "Point"}
	case "P256Point":
		return PrimitiveType{Name: "P256Point"}
	case "P384Point":
		return PrimitiveType{Name: "P384Point"}
	case "OpCodeType":
		return CustomType{Name: "OpCodeType"}
	case "void":
		return PrimitiveType{Name: "void"}
	}
	if IsPrimitiveType(name) {
		return PrimitiveType{Name: name}
	}
	return CustomType{Name: name}
}

// ---------------------------------------------------------------------------
// Statement parsing
// ---------------------------------------------------------------------------

func (p *javaParser) parseBlock() []Statement {
	p.expect(javaTokLBrace)
	var stmts []Statement
	for p.current().kind != javaTokRBrace && p.current().kind != javaTokEOF {
		s := p.parseStatement()
		if s != nil {
			stmts = append(stmts, s)
		}
	}
	p.expect(javaTokRBrace)
	return stmts
}

func (p *javaParser) parseStatement() Statement {
	return nestedStatement(&p.nest, p.loc(), p.parseStatementInner)
}

func (p *javaParser) parseStatementInner() Statement {
	loc := p.loc()

	// Bare { ... } — a nested block. We don't model nested blocks as a
	// distinct statement, so flatten by parsing the inner statements and
	// surfacing them as an ExpressionStmt(no-op). In practice Rúnar
	// contracts don't use nested blocks; produce an error like the Java
	// side does.
	if p.current().kind == javaTokLBrace {
		p.addError("nested blocks are unsupported in Rúnar contracts")
		p.parseBlock()
		return nil
	}

	switch p.current().kind {
	case javaTokIf:
		return p.parseIf(loc)
	case javaTokFor:
		return p.parseFor(loc)
	case javaTokWhile:
		// while is not part of the Java subset — behave like if this were
		// a for-loop without an initializer would require more care; for
		// now, reject.
		p.addError("while-loops are unsupported — use for(;cond;update)")
		// Recover by skipping.
		for p.current().kind != javaTokRBrace && p.current().kind != javaTokEOF {
			p.advance()
		}
		return nil
	case javaTokReturn:
		return p.parseReturn(loc)
	case javaTokSemi:
		// empty statement
		p.advance()
		return nil
	}

	// F-0789: the Java `assert` keyword statement is not Rúnar's assertion
	// (javac reads it as an AssertTree, a JVM runs it only under -ea). It used
	// to parse as a call to the builtin `assert` (`assert (c);`) or as a local
	// of type `assert` (`assert c;`). Refuse it and skip to the `;`.
	if p.current().kind == javaTokIdent && p.current().value == "assert" {
		p.addError(JavaAssertStatementMsg)
		for p.current().kind != javaTokSemi && p.current().kind != javaTokRBrace && p.current().kind != javaTokEOF {
			p.advance()
		}
		if p.current().kind == javaTokSemi {
			p.advance()
		}
		return nil
	}

	// Possibly a typed local var decl: `Type name = init;`
	if p.isVariableDeclStart() {
		return p.parseVariableDecl(loc)
	}

	// Otherwise: expression statement (assignment, method call, postfix ++/--).
	expr := p.parseExpression()

	// Assignment/compound assignment?
	switch p.current().kind {
	case javaTokAssign:
		p.advance()
		value := p.parseExpression()
		p.expectSemi("assignment") // F-0361: required, as in javac
		return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
	case javaTokPlusEq, javaTokMinusEq, javaTokStarEq, javaTokSlashEq, javaTokPercentEq,
		javaTokAmpEq, javaTokPipeEq, javaTokCaretEq, javaTokShlEq, javaTokShrEq:
		opTok := p.advance()
		rhs := p.parseExpression()
		p.expectSemi("compound assignment") // F-0361: required, as in javac
		op := javaCompoundOps[opTok.kind]
		return AssignmentStmt{
			Target:         expr,
			Value:          BinaryExpr{Op: op, Left: expr, Right: rhs},
			SourceLocation: loc,
		}
	}

	p.expectSemi("expression statement") // F-0361: required, as in javac
	return ExpressionStmt{Expr: expr, SourceLocation: loc}
}

// javaCompoundOps maps each compound assignment token to its binary operator:
// exactly TS's ten (01-parse-java.ts finishExpressionStatement). `t op= e`
// lowers to `t = t op e`.
var javaCompoundOps = map[javaTokKind]string{
	javaTokPlusEq: "+", javaTokMinusEq: "-", javaTokStarEq: "*", javaTokSlashEq: "/",
	javaTokPercentEq: "%", javaTokAmpEq: "&", javaTokPipeEq: "|", javaTokCaretEq: "^",
	javaTokShlEq: "<<", javaTokShrEq: ">>",
}

// isVariableDeclStart looks ahead to distinguish a typed local declaration
// (`Type name = init`) from an expression starting with an identifier.
// The heuristic: a TypeName (optionally qualified / with generics / []),
// followed by an identifier, followed by `=` or `;`, means a decl.
func (p *javaParser) isVariableDeclStart() bool {
	if p.current().kind != javaTokIdent {
		return false
	}
	save := p.pos
	// Scan a type pattern without emitting tokens-of-record.
	consumed := javaScanType(p.tokens, p.pos)
	if consumed < 0 {
		p.pos = save
		return false
	}
	// After the type we need Ident followed by `=` or `;`
	next := consumed
	if next >= len(p.tokens) || p.tokens[next].kind != javaTokIdent {
		p.pos = save
		return false
	}
	after := next + 1
	if after < len(p.tokens) {
		kind := p.tokens[after].kind
		if kind == javaTokAssign || kind == javaTokSemi {
			p.pos = save
			return true
		}
	}
	p.pos = save
	return false
}

// javaScanType advances through a type reference starting at pos and
// returns the index of the first token after the type, or -1 if no type
// was found.
func javaScanType(tokens []javaToken, pos int) int {
	if pos >= len(tokens) || tokens[pos].kind != javaTokIdent {
		return -1
	}
	// Qualified name
	pos++
	for pos < len(tokens) && tokens[pos].kind == javaTokDot {
		if pos+1 >= len(tokens) || tokens[pos+1].kind != javaTokIdent {
			break
		}
		pos += 2
	}
	// Generics: <...>
	if pos < len(tokens) && tokens[pos].kind == javaTokLt {
		depth := 1
		pos++
		for depth > 0 && pos < len(tokens) {
			switch tokens[pos].kind {
			case javaTokLt:
				depth++
			case javaTokGt:
				depth--
			case javaTokShr:
				// F-0362: `>>` closes two type-argument lists here.
				depth -= 2
			}
			pos++
		}
	}
	// Trailing []
	for pos+1 < len(tokens) && tokens[pos].kind == javaTokLBracket && tokens[pos+1].kind == javaTokRBracket {
		pos += 2
	}
	return pos
}

func (p *javaParser) parseVariableDecl(loc SourceLocation) Statement {
	typ := p.parseType()
	nameTok := p.expect(javaTokIdent)
	name := nameTok.value

	var init Expression
	if p.match(javaTokAssign) {
		init = p.parseExpression()
	} else {
		p.addError(fmt.Sprintf("local variable %s must have an initializer", name))
	}
	p.expectSemi("variable declaration") // F-0361: required, as in javac

	return VariableDeclStmt{
		Name:           name,
		Type:           typ,
		Mutable:        true,
		Init:           init,
		SourceLocation: loc,
	}
}

func (p *javaParser) parseIf(loc SourceLocation) Statement {
	p.expect(javaTokIf)
	p.expect(javaTokLParen)
	cond := p.parseExpression()
	p.expect(javaTokRParen)

	var thenStmts []Statement
	if p.current().kind == javaTokLBrace {
		thenStmts = p.parseBlock()
	} else {
		s := p.parseStatement()
		if s != nil {
			thenStmts = []Statement{s}
		}
	}

	var elseStmts []Statement
	if p.match(javaTokElse) {
		if p.current().kind == javaTokLBrace {
			elseStmts = p.parseBlock()
		} else if p.current().kind == javaTokIf {
			// else if — wrap the chained if as a single-statement else block.
			nested := p.parseStatement()
			if nested != nil {
				elseStmts = []Statement{nested}
			}
		} else {
			s := p.parseStatement()
			if s != nil {
				elseStmts = []Statement{s}
			}
		}
	}

	return IfStmt{
		Condition:      cond,
		Then:           thenStmts,
		Else:           elseStmts,
		SourceLocation: loc,
	}
}

func (p *javaParser) parseFor(loc SourceLocation) Statement {
	p.expect(javaTokFor)
	p.expect(javaTokLParen)

	// Initializer — must be a typed variable declaration.
	initLoc := p.loc()
	var init VariableDeclStmt
	if p.isVariableDeclStart() {
		stmt := p.parseVariableDecl(initLoc)
		if vd, ok := stmt.(VariableDeclStmt); ok {
			init = vd
		}
	} else {
		p.addError("for-loop must declare a typed loop variable")
		// Skip to the first semicolon inside the for-header.
		for p.current().kind != javaTokSemi && p.current().kind != javaTokRParen &&
			p.current().kind != javaTokEOF {
			p.advance()
		}
		p.match(javaTokSemi)
	}

	// Condition
	var cond Expression
	if p.current().kind != javaTokSemi {
		cond = p.parseExpression()
	}
	p.expect(javaTokSemi)

	// Update — may be i++, ++i, i--, --i, i = expr, or an expression.
	updateLoc := p.loc()
	var update Statement
	if p.current().kind != javaTokRParen {
		updateExpr := p.parseExpression()
		switch p.current().kind {
		case javaTokAssign:
			p.advance()
			value := p.parseExpression()
			update = AssignmentStmt{Target: updateExpr, Value: value, SourceLocation: updateLoc}
		case javaTokPlusEq, javaTokMinusEq, javaTokStarEq, javaTokSlashEq, javaTokPercentEq,
			javaTokAmpEq, javaTokPipeEq, javaTokCaretEq, javaTokShlEq, javaTokShrEq:
			opTok := p.advance()
			rhs := p.parseExpression()
			op := javaCompoundOps[opTok.kind]
			update = AssignmentStmt{
				Target:         updateExpr,
				Value:          BinaryExpr{Op: op, Left: updateExpr, Right: rhs},
				SourceLocation: updateLoc,
			}
		default:
			update = ExpressionStmt{Expr: updateExpr, SourceLocation: updateLoc}
		}
	}
	p.expect(javaTokRParen)

	var body []Statement
	if p.current().kind == javaTokLBrace {
		body = p.parseBlock()
	} else {
		s := p.parseStatement()
		if s != nil {
			body = []Statement{s}
		}
	}

	return ForStmt{
		Init:           init,
		Condition:      cond,
		Update:         update,
		Body:           body,
		SourceLocation: loc,
	}
}

func (p *javaParser) parseReturn(loc SourceLocation) Statement {
	p.expect(javaTokReturn)
	var value Expression
	if p.current().kind != javaTokSemi && p.current().kind != javaTokRBrace &&
		p.current().kind != javaTokEOF {
		value = p.parseExpression()
	}
	p.expectSemi("return") // F-0361: required, as in javac
	return ReturnStmt{Value: value, SourceLocation: loc}
}

// ---------------------------------------------------------------------------
// Expression parsing — precedence climbing
// ---------------------------------------------------------------------------

func (p *javaParser) parseExpression() Expression {
	return nested(&p.nest, p.loc(), p.parseTernary)
}

func (p *javaParser) parseTernary() Expression {
	cond := p.parseOr()
	if p.current().kind == javaTokQuestion {
		p.advance()
		thenExpr := p.parseExpression()
		p.expect(javaTokColon)
		elseExpr := p.parseExpression()
		return TernaryExpr{Condition: cond, Consequent: thenExpr, Alternate: elseExpr}
	}
	return cond
}

func (p *javaParser) parseOr() Expression {
	start := p.loc()
	left := p.parseAnd()
	for p.current().kind == javaTokPipePipe {
		p.advance()
		left = BinaryExpr{Op: "||", Left: left, Right: p.parseAnd(), SourceLocation: start}
	}
	return left
}

func (p *javaParser) parseAnd() Expression {
	start := p.loc()
	left := p.parseBitOr()
	for p.current().kind == javaTokAmpAmp {
		p.advance()
		left = BinaryExpr{Op: "&&", Left: left, Right: p.parseBitOr(), SourceLocation: start}
	}
	return left
}

func (p *javaParser) parseBitOr() Expression {
	start := p.loc()
	left := p.parseBitXor()
	for p.current().kind == javaTokPipe {
		p.advance()
		left = BinaryExpr{Op: "|", Left: left, Right: p.parseBitXor(), SourceLocation: start}
	}
	return left
}

func (p *javaParser) parseBitXor() Expression {
	start := p.loc()
	left := p.parseBitAnd()
	for p.current().kind == javaTokCaret {
		p.advance()
		left = BinaryExpr{Op: "^", Left: left, Right: p.parseBitAnd(), SourceLocation: start}
	}
	return left
}

func (p *javaParser) parseBitAnd() Expression {
	start := p.loc()
	left := p.parseEquality()
	for p.current().kind == javaTokAmp {
		p.advance()
		left = BinaryExpr{Op: "&", Left: left, Right: p.parseEquality(), SourceLocation: start}
	}
	return left
}

func (p *javaParser) parseEquality() Expression {
	start := p.loc()
	left := p.parseComparison()
	for {
		var op string
		switch p.current().kind {
		case javaTokEqEq:
			op = "==="
		case javaTokBangEq:
			op = "!=="
		default:
			return left
		}
		p.advance()
		left = foldJavaCompareToZero(op, left, p.parseComparison(), start)
	}
}

func (p *javaParser) parseComparison() Expression {
	start := p.loc()
	left := p.parseShift()
	for {
		var op string
		switch p.current().kind {
		case javaTokLt:
			op = "<"
		case javaTokLtEq:
			op = "<="
		case javaTokGt:
			op = ">"
		case javaTokGtEq:
			op = ">="
		default:
			return left
		}
		p.advance()
		left = foldJavaCompareToZero(op, left, p.parseShift(), start)
	}
}

func (p *javaParser) parseShift() Expression {
	start := p.loc()
	left := p.parseAddSub()
	for {
		var op string
		switch p.current().kind {
		case javaTokShl:
			op = "<<"
		case javaTokShr:
			op = ">>"
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseAddSub(), SourceLocation: start}
	}
}

func (p *javaParser) parseAddSub() Expression {
	start := p.loc()
	left := p.parseMulDiv()
	for {
		var op string
		switch p.current().kind {
		case javaTokPlus:
			op = "+"
		case javaTokMinus:
			op = "-"
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseMulDiv(), SourceLocation: start}
	}
}

func (p *javaParser) parseMulDiv() Expression {
	start := p.loc()
	left := p.parseUnary()
	for {
		var op string
		switch p.current().kind {
		case javaTokStar:
			op = "*"
		case javaTokSlash:
			op = "/"
		case javaTokPercent:
			op = "%"
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseUnary(), SourceLocation: start}
	}
}

func (p *javaParser) parseUnary() Expression {
	opLoc := p.loc()
	switch p.current().kind {
	case javaTokBang:
		p.advance()
		return UnaryExpr{Op: "!", Operand: nested(&p.nest, p.loc(), p.parseUnary), SourceLocation: opLoc}
	case javaTokMinus:
		p.advance()
		// F-026 / JLS 3.10.1: `2147483648` and `9223372036854775808L` are
		// legal only as the direct operand of this minus.
		if p.pos < len(p.tokens) && p.tokens[p.pos].kind == javaTokNumber {
			p.tokens[p.pos].negOnly = false
		}
		return UnaryExpr{Op: "-", Operand: nested(&p.nest, p.loc(), p.parseUnary), SourceLocation: opLoc}
	case javaTokPlus:
		// +x == x
		p.advance()
		return nested(&p.nest, p.loc(), p.parseUnary)
	case javaTokTilde:
		p.advance()
		return UnaryExpr{Op: "~", Operand: nested(&p.nest, p.loc(), p.parseUnary), SourceLocation: opLoc}
	case javaTokPlusPlus:
		p.advance()
		return IncrementExpr{Operand: nested(&p.nest, p.loc(), p.parseUnary), Prefix: true}
	case javaTokMinusMinus:
		p.advance()
		return DecrementExpr{Operand: nested(&p.nest, p.loc(), p.parseUnary), Prefix: true}
	}
	return p.parsePostfix()
}

func (p *javaParser) parsePostfix() Expression {
	// F-0363 (round 3): true while the expression so far is written with
	// identifiers and dots alone (no parentheses, call or index anywhere).
	// The `fromHex` literal fold is decided on this, with the parsed receiver.
	nameChain := p.current().kind == javaTokIdent
	expr := p.parsePrimary()
	for {
		switch p.current().kind {
		case javaTokDot:
			p.advance()
			// member access — `.Name`
			if p.current().kind != javaTokIdent {
				p.addError("expected identifier after '.'")
				return expr
			}
			propName := p.advance().value
			// `this.foo` → PropertyAccessExpr
			if id, ok := expr.(Identifier); ok && id.Name == "this" {
				expr = PropertyAccessExpr{Property: propName}
				continue
			}
			expr = MemberExpr{Object: expr, Property: propName}

		case javaTokLParen:
			// Method call
			p.advance()
			p.markIntrinsicString(expr, nameChain)
			var args []Expression
			for p.current().kind != javaTokRParen && p.current().kind != javaTokEOF {
				args = append(args, p.parseExpression())
				if !p.match(javaTokComma) {
					break
				}
			}
			p.expect(javaTokRParen)
			p.calleeIsNameChain = nameChain
			nameChain = false
			expr = p.recogniseLiteralCall(expr, args)

		case javaTokLBracket:
			nameChain = false
			p.advance()
			idx := p.parseExpression()
			p.expect(javaTokRBracket)
			expr = IndexAccessExpr{Object: expr, Index: idx}

		case javaTokPlusPlus:
			nameChain = false
			p.advance()
			expr = IncrementExpr{Operand: expr, Prefix: false}

		case javaTokMinusMinus:
			nameChain = false
			p.advance()
			expr = DecrementExpr{Operand: expr, Prefix: false}

		default:
			return expr
		}
	}
}

// markIntrinsicString is F-0426: it notes the string at the current token as hex
// when the call of callee consumes it: the first argument of a bare `asm(`, or
// the only argument of `X.fromHex(`, which recogniseLiteralCall folds or refuses.
// Decided on the parsed callee: `this.asm` and `(this).fromHex` are the
// contract's own methods.
func (p *javaParser) markIntrinsicString(callee Expression, nameChain bool) {
	p.hexStringPos = -1
	if p.pos+1 >= len(p.tokens) {
		return
	}
	id, isID := callee.(Identifier)
	isAsm := isID && id.Name == "asm" && nameChain
	me, isMember := callee.(MemberExpr)
	isFromHex := isMember && me.Property == "fromHex"
	next := p.tokens[p.pos+1].kind
	if (next == javaTokRParen && (isAsm || isFromHex)) || (next == javaTokComma && isAsm) {
		p.hexStringPos = p.pos
	}
}

// recogniseLiteralCall folds:
//   - Xxx.fromHex("deadbeef")             → ByteStringLiteral
//   - BigInteger.valueOf(<intlit>)        → BigIntLiteral
//   - Bigint.of(<intlit>)                 → BigIntLiteral
//   - Bigint.of(<expr>)                   → <expr>            (identity wrap)
//   - BigInteger.valueOf(<expr>)          → <expr>            (identity wrap)
//   - <expr>.value()                      → <expr>            (identity unwrap)
//   - a.plus(b) / a.minus(b) / ...        → BinaryExpr        (Bigint arith)
//   - a.neg()                             → UnaryExpr(-)
//   - a.abs()                             → CallExpr(abs, a)  (builtin)
//   - assertThat(c)                       → CallExpr(assert, c)
//
// Otherwise returns CallExpr{Callee, Args}.
func (p *javaParser) recogniseLiteralCall(callee Expression, args []Expression) Expression {
	if me, ok := callee.(MemberExpr); ok && me.Property == "fromHex" && len(args) == 1 {
		if bs, ok := args[0].(ByteStringLiteral); ok {
			// F-0363: only a Rúnar byte-string type may be the receiver;
			// the fold used to erase any receiver (`pk.fromHex`, `Foo.fromHex`).
			// Round 3: the receiver must also be written with identifiers
			// and dots alone, so a parenthesis anywhere in it
			// (`(runar.lang.types).ByteString`) is not dropped.
			if !p.calleeIsNameChain || !isJavaByteStringFactoryReceiver(me.Object) {
				p.addError(JavaFromHexReceiverMsg)
				return CallExpr{Callee: callee, Args: args}
			}
			return ByteStringLiteral{Value: bs.Value, SourceLocation: bs.SourceLocation}
		}
	}
	// BigInteger.valueOf(<intlit>) / Bigint.of(<intlit>) → BigIntLiteral.
	// Both the bare `BigInteger.valueOf` and the fully-qualified
	// `java.math.BigInteger.valueOf` spellings are accepted.
	if me, ok := callee.(MemberExpr); ok && len(args) == 1 {
		if isJavaBigIntegerValueOfCallee(me) || isJavaBigintOfCallee(me) {
			if lit, ok := args[0].(BigIntLiteral); ok {
				return BigIntLiteral{Value: new(big.Int).Set(lit.Value)}
			}
		}
	}
	// Bigint.of(<arbitrary expression>) / BigInteger.valueOf(<arbitrary expression>)
	// — identity at the Rúnar AST level. Bigint and BigInteger collapse to the
	// same BIGINT primitive, so the wrap is a no-op: lower to the inner
	// expression. Mirrors JavaParser.java's identity branch. Both bare and
	// `java.math.BigInteger.valueOf` are accepted.
	if me, ok := callee.(MemberExpr); ok && len(args) == 1 {
		if isJavaBigIntegerValueOfCallee(me) || isJavaBigintOfCallee(me) {
			return args[0]
		}
	}
	// <expr>.value() — unwrapping a Bigint back to its underlying BigInteger.
	// Symmetric no-op to Bigint.of(...) above.
	if me, ok := callee.(MemberExpr); ok && me.Property == "value" && len(args) == 0 {
		return me.Object
	}
	// <expr>.toByteString() — Java-side coercion of Point / Bigint / Sig /
	// PubKey wrappers to their raw byte form. Rúnar Point is structurally a
	// ByteString so the TS canonical sources pass Points directly to
	// builtins like `cat`. Lower to a no-op (drop the call, keep the
	// receiver) so the Java IR matches the canonical IR byte-for-byte.
	if me, ok := callee.(MemberExpr); ok && me.Property == "toByteString" && len(args) == 0 {
		return me.Object
	}
	// Bigint-wrapper arithmetic methods: `a.plus(b)` → BinaryExpr(+, a, b),
	// `a.neg()` → UnaryExpr(-, a), `a.abs()` → CallExpr(abs, a). Matched by
	// method name + arity; receiver type is not consulted (the typechecker
	// catches misuse). Mirrors JavaParser.tryLowerBigintMethod. The same
	// table also accepts the JDK `BigInteger` spellings (`add`, `subtract`,
	// `multiply`, `divide`, `shiftLeft`, `shiftRight`).
	if me, ok := callee.(MemberExpr); ok {
		if op, ok := javaBigintBinaryMethods[me.Property]; ok && len(args) == 1 {
			return BinaryExpr{Op: op, Left: me.Object, Right: args[0]}
		}
		if (me.Property == "neg" || me.Property == "negate") && len(args) == 0 {
			return UnaryExpr{Op: "-", Operand: me.Object}
		}
		// `a.not()` -> UnaryExpr(~, a). Mirrors java.math.BigInteger#not(); the
		// Bigint wrapper exposes the same method so Rúnar Java sources can use
		// it natively.
		if me.Property == "not" && len(args) == 0 {
			return UnaryExpr{Op: "~", Operand: me.Object}
		}
		if me.Property == "abs" && len(args) == 0 {
			return CallExpr{Callee: Identifier{Name: "abs"}, Args: []Expression{me.Object}}
		}
		// <expr>.equals(<expr>) — Java's value-equality method. Lower to the
		// canonical BinaryExpr(===, a, b). Receiver type is not consulted; the
		// typechecker rejects misuse.
		if me.Property == "equals" && len(args) == 1 {
			return BinaryExpr{Op: "===", Left: me.Object, Right: args[0]}
		}
	}
	// Static-imported `assertThat(cond)` is a builtin alias for `assert` in
	// the canonical Java BuiltinRegistry. Peer typecheckers only know
	// `assert`, so rewrite the callee here.
	if id, ok := callee.(Identifier); ok && id.Name == "assertThat" {
		return CallExpr{Callee: Identifier{Name: "assert"}, Args: args}
	}
	return CallExpr{Callee: callee, Args: args}
}

// javaBigintBinaryMethods maps Bigint-wrapper method names to canonical
// Rúnar BinaryOp strings. Mirrors JavaParser.BIGINT_BINARY_METHODS; unary
// `neg`/`abs` are handled separately at the call site. Receiver type is not
// consulted (parser has no type info at this stage); the typechecker rejects
// misuse (e.g. `someBoolean.plus(other)`).
//
// The map covers two spellings:
//   - Bigint wrapper (plus, minus, times, div, mod, shl, shr, ...)
//   - JDK BigInteger (add, subtract, multiply, divide, shiftLeft, shiftRight)
//
// Both lower to the same canonical BinaryExpr.
var javaBigintBinaryMethods = map[string]string{
	// Bigint wrapper spellings.
	"plus":  "+",
	"minus": "-",
	"times": "*",
	"div":   "/",
	"mod":   "%",
	"shl":   "<<",
	"shr":   ">>",
	"and":   "&",
	"or":    "|",
	"xor":   "^",
	"gt":    ">",
	"lt":    "<",
	"ge":    ">=",
	"le":    "<=",
	"eq":    "===",
	"neq":   "!==",
	// JDK BigInteger spellings.
	"add":        "+",
	"subtract":   "-",
	"multiply":   "*",
	"divide":     "/",
	"shiftLeft":  "<<",
	"shiftRight": ">>",
}

// isJavaBigIntegerValueOfCallee reports whether `me` is `BigInteger.valueOf`
// or the fully-qualified `java.math.BigInteger.valueOf`.
func isJavaBigIntegerValueOfCallee(me MemberExpr) bool {
	if me.Property != "valueOf" {
		return false
	}
	if id, ok := me.Object.(Identifier); ok && id.Name == "BigInteger" {
		return true
	}
	// java.math.BigInteger.valueOf — receiver chain is
	// MemberExpr{Object: MemberExpr{Object: Identifier("java"), Property: "math"},
	//            Property: "BigInteger"}.
	if outer, ok := me.Object.(MemberExpr); ok && outer.Property == "BigInteger" {
		if mid, ok := outer.Object.(MemberExpr); ok && mid.Property == "math" {
			if base, ok := mid.Object.(Identifier); ok && base.Name == "java" {
				return true
			}
		}
	}
	return false
}

// javaByteStringFactoryTypes are the Rúnar byte-string types that carry a
// static `fromHex` in the Java surface (runar.lang.types.*). F-0363.
var javaByteStringFactoryTypes = map[string]bool{
	"ByteString": true, "PubKey": true, "Sig": true, "Addr": true, "Sha256": true,
	"Sha256Digest": true, "Ripemd160": true, "Point": true, "P256Point": true,
	"P384Point": true, "SigHashPreimage": true, "RabinSig": true, "RabinPubKey": true,
	"OpCodeType": true,
}

// isJavaByteStringFactoryReceiver reports whether obj is `T` or
// `runar.lang.types.T` with T a byte-string type (F-0363).
func isJavaByteStringFactoryReceiver(obj Expression) bool {
	if id, ok := obj.(Identifier); ok {
		return javaByteStringFactoryTypes[id.Name]
	}
	outer, ok := obj.(MemberExpr)
	if !ok || !javaByteStringFactoryTypes[outer.Property] {
		return false
	}
	types, ok := outer.Object.(MemberExpr)
	if !ok || types.Property != "types" {
		return false
	}
	lang, ok := types.Object.(MemberExpr)
	if !ok || lang.Property != "lang" {
		return false
	}
	base, ok := lang.Object.(Identifier)
	return ok && base.Name == "runar"
}

// isJavaBigintOfCallee reports whether `me` is `Bigint.of`.
func isJavaBigintOfCallee(me MemberExpr) bool {
	if me.Property != "of" {
		return false
	}
	id, ok := me.Object.(Identifier)
	return ok && id.Name == "Bigint"
}

// foldJavaCompareToZero rewrites `<a>.compareTo(<b>) <cmp> 0` to `<a> <cmp> <b>`
// (and the symmetric `0 <cmp> <a>.compareTo(<b>)` to `<b> <cmp> <a>`). Java's
// BigInteger.compareTo returns -1/0/1, so the comparison-against-zero idiom is
// the standard JDK spelling for ordered comparison on BigInteger; we collapse
// to a single BinaryExpr so the canonical Rúnar AST matches the IR produced by
// `<a> <cmp> <b>` in other formats. Any other shape leaves compareTo as an
// unknown call (which the typechecker rejects loudly).
func foldJavaCompareToZero(op string, left, right Expression, start SourceLocation) Expression {
	if !isJavaComparisonOp(op) {
		return BinaryExpr{Op: op, Left: left, Right: right, SourceLocation: start}
	}
	if a, b, ok := compareToReceiverArg(left); ok {
		if lit, ok := right.(BigIntLiteral); ok && lit.Value.Sign() == 0 {
			return BinaryExpr{Op: op, Left: a, Right: b, SourceLocation: start}
		}
	}
	if a, b, ok := compareToReceiverArg(right); ok {
		if lit, ok := left.(BigIntLiteral); ok && lit.Value.Sign() == 0 {
			return BinaryExpr{Op: op, Left: b, Right: a, SourceLocation: start}
		}
	}
	return BinaryExpr{Op: op, Left: left, Right: right, SourceLocation: start}
}

func compareToReceiverArg(e Expression) (Expression, Expression, bool) {
	call, ok := e.(CallExpr)
	if !ok {
		return nil, nil, false
	}
	me, ok := call.Callee.(MemberExpr)
	if !ok {
		return nil, nil, false
	}
	if me.Property != "compareTo" || len(call.Args) != 1 {
		return nil, nil, false
	}
	return me.Object, call.Args[0], true
}

func isJavaComparisonOp(op string) bool {
	switch op {
	case "<", "<=", ">", ">=", "===", "!==":
		return true
	}
	return false
}

func (p *javaParser) parsePrimary() Expression {
	t := p.current()
	switch t.kind {
	case javaTokNumber:
		if t.negOnly {
			p.errors = append(p.errors, lexDiag(invalidIntegerLiteralMsg("java", t.raw), p.fileName, t.line, t.col))
		}
		p.advance()
		bi := new(big.Int)
		if _, ok := bi.SetString(t.value, 0); !ok {
			// Fall back to decimal parsing
			bi2 := new(big.Int)
			if _, ok := bi2.SetString(t.value, 10); !ok {
				p.addErrorAt(fmt.Sprintf("invalid integer literal %q", t.value), t)
				return BigIntLiteral{Value: big.NewInt(0)}
			}
			return BigIntLiteral{Value: bi2}
		}
		return BigIntLiteral{Value: bi}

	case javaTokString:
		// F-0426: a string literal is only the argument of fromHex or the body
		// of asm; Java reads any other as text, never as hex bytes.
		if p.pos != p.hexStringPos {
			p.addErrorAt(javaBareStringMsg, t)
		}
		p.advance()
		return ByteStringLiteral{Value: t.value, SourceLocation: SourceLocation{File: p.fileName, Line: t.line, Column: t.col}}

	case javaTokTrue:
		p.advance()
		return BoolLiteral{Value: true}

	case javaTokFalse:
		p.advance()
		return BoolLiteral{Value: false}

	case javaTokThis:
		p.advance()
		return Identifier{Name: "this"}

	case javaTokSuper:
		p.advance()
		return Identifier{Name: "super"}

	case javaTokLParen:
		p.advance()
		// Type cast `(Type) expr` is not supported; assume parenthesised
		// expression.
		expr := p.parseExpression()
		p.expect(javaTokRParen)
		return expr

	case javaTokNew:
		return p.parseNewExpression()

	case javaTokIdent:
		p.advance()
		// Fold BigInteger.ZERO / ONE / TWO / TEN as BigIntLiteral at the
		// member-access parsing stage (postfix). Here we just emit the
		// identifier; postfix resolves `.ZERO` to a MemberExpr which we
		// then re-interpret below.
		name := t.value
		expr := Expression(Identifier{Name: name, SourceLocation: SourceLocation{File: p.fileName, Line: t.line, Column: t.col}})
		// Peek for BigInteger.{ZERO,ONE,TWO,TEN} or Bigint.{ZERO,ONE,TWO,TEN}.
		// The Bigint wrapper re-exports BigInteger's constants so both
		// spellings are accepted (matches JavaParser.convertExpression).
		if (name == "BigInteger" || name == "Bigint") &&
			p.current().kind == javaTokDot &&
			p.peekAt(1).kind == javaTokIdent {
			switch p.peekAt(1).value {
			case "ZERO":
				p.advance()
				p.advance()
				return BigIntLiteral{Value: big.NewInt(0)}
			case "ONE":
				p.advance()
				p.advance()
				return BigIntLiteral{Value: big.NewInt(1)}
			case "TWO":
				p.advance()
				p.advance()
				return BigIntLiteral{Value: big.NewInt(2)}
			case "TEN":
				p.advance()
				p.advance()
				return BigIntLiteral{Value: big.NewInt(10)}
			}
		}
		return expr

	default:
		p.addErrorAt(fmt.Sprintf("unexpected token (kind=%d, value=%q) in expression", t.kind, t.value), t)
		p.advance()
		return Identifier{Name: "unknown"}
	}
}

// parseNewExpression parses `new T[] { e1, e2, ... }` (array literals) and
// `new BigInteger("decimal" [, radix])` (oversize-bigint literal escape
// hatch). Other `new` forms (constructor invocations) are not part of the
// Rúnar subset and produce an error.
func (p *javaParser) parseNewExpression() Expression {
	newTok := p.current()
	p.expect(javaTokNew)

	// Parse the element type by hand — we intentionally do NOT call
	// parseType() here because parseType() consumes a trailing `[]`, and
	// for `new T[] {...}` the `[]` needs to be visible to us so we can
	// confirm this is an array-literal form.
	if p.current().kind != javaTokIdent {
		p.addErrorAt("expected type after 'new'", newTok)
		return Identifier{Name: "unknown"}
	}
	// Track the final type-name segment so we can detect `new BigInteger(...)`.
	finalType := p.current().value
	p.advance()
	for p.current().kind == javaTokDot && p.peekAt(1).kind == javaTokIdent {
		p.advance() // consume '.'
		finalType = p.current().value
		p.advance() // consume ident
	}
	// F-0362 (round 2): `new T<...>` is generic array creation, which javac
	// refuses; the arguments used to be skipped, so the verdict depended on
	// the spelling of a nested `>>` closer in the other tiers. Refused here
	// (the skip below is recovery only).
	if p.current().kind == javaTokLt {
		p.addError(JavaGenericNewMsg)
		depth := 1
		p.advance()
		for depth > 0 && p.current().kind != javaTokEOF {
			switch p.current().kind {
			case javaTokLt:
				depth++
			case javaTokGt:
				depth--
			case javaTokShr:
				// F-0362: `>>` closes two type-argument lists here.
				depth -= 2
			}
			p.advance()
		}
	}

	// `new BigInteger("decimal" [, radix])` — escape hatch for bigint
	// constants whose magnitude exceeds Long.MAX_VALUE (a Java decimal
	// literal of that magnitude is not a valid `long`). Fold into a
	// BigIntLiteral at parse time so the ANF matches the canonical TS
	// source.
	if finalType == "BigInteger" && p.current().kind == javaTokLParen {
		p.advance() // '('
		if p.current().kind == javaTokString {
			raw := p.current().value
			p.advance()
			radix := 10
			if p.current().kind == javaTokComma {
				p.advance()
				// F-0757: the radix is an integer literal from 2 to 36
				// (java.math.BigInteger's Character.MIN_RADIX..MAX_RADIX),
				// checked BEFORE narrowing. It used to be narrowed through
				// Int64 and int unchecked, so radix 1 or a value past int
				// panicked big.Int.SetString, radix 0 meant SetString's
				// prefix auto-detection, and a bare comma kept radix 10.
				radixTok := p.current()
				if radixTok.kind != javaTokNumber {
					p.addErrorAt(fmt.Sprintf("cannot parse 'new BigInteger(%q, %s)': the radix must be an integer literal from 2 to 36", raw, radixTok.value), radixTok)
					return BigIntLiteral{Value: big.NewInt(0)}
				}
				r, ok := new(big.Int).SetString(radixTok.value, 0)
				if !ok || r.Cmp(big.NewInt(2)) < 0 || r.Cmp(big.NewInt(36)) > 0 {
					p.addErrorAt(fmt.Sprintf("cannot parse 'new BigInteger(%q, %s)'", raw, radixTok.value), radixTok)
					return BigIntLiteral{Value: big.NewInt(0)}
				}
				radix = int(r.Int64())
				p.advance()
			}
			// F-0757: the argument list must close here.
			p.expect(javaTokRParen)
			bi := new(big.Int)
			// F-0458: with an explicit base SetString takes one optional sign
			// and digits only, as java.math.BigInteger does; `_` is refused.
			if _, ok := bi.SetString(raw, radix); !ok {
				p.addErrorAt(fmt.Sprintf("cannot parse 'new BigInteger(%q, %d)'", raw, radix), newTok)
				return BigIntLiteral{Value: big.NewInt(0)}
			}
			return BigIntLiteral{Value: bi}
		}
		// Unknown shape — fall through to the generic error path below.
		// Skip a balanced '(...)'.
		depth := 1
		for depth > 0 && p.current().kind != javaTokEOF {
			switch p.current().kind {
			case javaTokLParen:
				depth++
			case javaTokRParen:
				depth--
			}
			p.advance()
		}
		p.addErrorAt("`new BigInteger(...)` only supports string-literal forms (`new BigInteger(\"decimal\")` or `new BigInteger(\"hex\", 16)`)", newTok)
		return BigIntLiteral{Value: big.NewInt(0)}
	}

	// Expect [] pair — unsized
	if !p.match(javaTokLBracket) {
		p.addErrorAt("expected '[' after 'new T'", p.current())
		return Identifier{Name: "unknown"}
	}
	// F-0385: the closing bracket is required; a missing one is reported and
	// the initializer brace is left in place for the element list.
	p.expectRBracket("array creation")

	// { elements }
	p.expect(javaTokLBrace)
	var elements []Expression
	for p.current().kind != javaTokRBrace && p.current().kind != javaTokEOF {
		elements = append(elements, p.parseExpression())
		if !p.match(javaTokComma) {
			break
		}
	}
	p.expect(javaTokRBrace)

	return ArrayLiteralExpr{Elements: elements}
}
