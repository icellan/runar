package frontend

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// zigWhileNoInitPlaceholder is the `while (cond) : (upd) { ... }` desugaring's
// merge placeholder (N-009). parseWhileStatement always synthesizes this name
// as the ForStmt's init; parseBlockStatements replaces it with the real
// preceding declaration when one matches the update target. A LEADING SPACE
// makes the name unspellable in `.runar.zig` source (no surface's identifier
// lexer produces a token containing whitespace), so a developer local can
// never collide with it -- a plain-identifier placeholder would let a local
// literally named "__while_no_init" that is not adjacent to its while alias
// the placeholder by string equality, and the ANF lowerer's condition-iterator
// check would then compare equal and silently unroll from this placeholder's
// start of 0 instead of the developer's real start.
const zigWhileNoInitPlaceholder = " __while_no_init"

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// ParseZig parses a Zig-syntax Rúnar contract (.runar.zig) and produces
// the standard AST.
func ParseZig(source []byte, fileName string) *ParseResult {
	// DoS-bound size guard, enforced at every exported parser entry, not
	// just ParseSource. F-177.
	if res := sourceSizeGuardResult(source); res != nil {
		return res
	}
	// X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
	if res := loneCRGuardResult(source); res != nil {
		return res
	}
	return withNestingLimit(func() *ParseResult { return parseZigSurface(source, fileName) })
}

func parseZigSurface(source []byte, fileName string) *ParseResult {
	p := &zigParser{
		fileName:             fileName,
		selfNames:            make(map[string]bool),
		statefulContextNames: make(map[string]bool),
		bareLiteralOK:        make(map[int]bool),
	}

	tokens := p.tokenize(string(source))
	p.tokens = tokens
	p.pos = 0

	contract, err := p.parseContract()
	if err != nil {
		// Keep the tokenizer's diagnostics (F-011: an unterminated literal
		// is the real cause of most structural errors that follow it).
		return &ParseResult{Errors: append(p.errors, Diagnostic{Message: err.Error(), Severity: SeverityError})}
	}
	if len(p.errors) > 0 {
		return &ParseResult{Contract: contract, Errors: p.errors}
	}
	return &ParseResult{Contract: contract}
}

// ---------------------------------------------------------------------------
// Token types
// ---------------------------------------------------------------------------

type zigTokenKind int

const (
	zigTokEOF zigTokenKind = iota
	zigTokIdent
	zigTokNumber
	zigTokString
	// Delimiters
	zigTokLParen    // (
	zigTokRParen    // )
	zigTokLBrace    // {
	zigTokRBrace    // }
	zigTokLBracket  // [
	zigTokRBracket  // ]
	zigTokSemicolon // ;
	zigTokComma     // ,
	zigTokDot       // .
	zigTokColon     // :
	zigTokAt        // @
	// Operators
	zigTokPlus    // +
	zigTokMinus   // -
	zigTokStar    // *
	zigTokSlash   // /
	zigTokPercent // %
	zigTokBang    // !
	zigTokTilde   // ~
	zigTokAmp     // &
	zigTokPipe    // |
	zigTokCaret   // ^
	zigTokAssign  // =
	zigTokLt      // <
	zigTokGt      // >
	// Two-character operators
	zigTokEqEq      // ==
	zigTokNotEq     // !=
	zigTokLtEq      // <=
	zigTokGtEq      // >=
	zigTokLShift    // <<
	zigTokRShift    // >>
	zigTokAmpAmp    // &&
	zigTokPipePipe  // ||
	zigTokPlusEq    // +=
	zigTokMinusEq   // -=
	zigTokStarEq    // *=
	zigTokSlashEq   // /=
	zigTokPercentEq // %=
	// Keywords
	zigTokPub
	zigTokConst
	zigTokVar
	zigTokFn
	zigTokStruct
	zigTokIf
	zigTokElse
	zigTokFor
	zigTokWhile
	zigTokReturn
	zigTokTrue
	zigTokFalse
	zigTokVoid
)

type zigToken struct {
	kind  zigTokenKind
	value string
	line  int
	col   int
}

// ---------------------------------------------------------------------------
// Parser struct
// ---------------------------------------------------------------------------

type zigParser struct {
	fileName             string
	tokens               []zigToken
	pos                  int
	errors               []Diagnostic
	contractName         string
	parentClass          string
	selfNames            map[string]bool
	statefulContextNames map[string]bool

	// ctorLoc (N-490) anchors the constructor statements the source does not
	// write (the implied super() and property assignments): the contract
	// struct's `struct` keyword.
	ctorLoc SourceLocation

	// nest is F-213 measure (A): parse nesting.
	nest nestingCounter

	// N-448: token indexes of string literals whose bare use is legal.
	bareLiteralOK map[int]bool

	// callCount (F-0548) counts the calls and `@mod`s parsed so far: `@mod`
	// copies its divisor, which must hold neither.
	callCount int
}

func (p *zigParser) addError(msg string) {
	p.errors = append(p.errors, Diagnostic{Message: msg, Severity: SeverityError})
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

var zigKeywords = map[string]zigTokenKind{
	"pub":    zigTokPub,
	"const":  zigTokConst,
	"var":    zigTokVar,
	"fn":     zigTokFn,
	"struct": zigTokStruct,
	"if":     zigTokIf,
	"else":   zigTokElse,
	"for":    zigTokFor,
	"while":  zigTokWhile,
	"return": zigTokReturn,
	"true":   zigTokTrue,
	"false":  zigTokFalse,
	"void":   zigTokVoid,
	"and":    zigTokAmpAmp,
	"or":     zigTokPipePipe,
}

func (p *zigParser) tokenize(source string) []zigToken {
	var tokens []zigToken
	pos := 0
	line := 1
	// 0-based column, matching this tier's other format parsers
	// (parser_sol/python/move/gocontract) and the source-map convention
	// (1-based line, 0-based column). These tokenizers were 1-based, which
	// made source maps for this format anchor one char past every token.
	col := 0

	advance := func() byte {
		ch := source[pos]
		pos++
		if ch == '\n' {
			line++
			col = 0
		} else {
			col++
		}
		return ch
	}

	peek := func() byte {
		if pos >= len(source) {
			return 0
		}
		return source[pos]
	}

	peekN := func(n int) byte {
		if pos+n >= len(source) {
			return 0
		}
		return source[pos+n]
	}

	add := func(kind zigTokenKind, value string, tokenLine, tokenCol int) {
		tokens = append(tokens, zigToken{kind: kind, value: value, line: tokenLine, col: tokenCol})
	}

	for pos < len(source) {
		ch := peek()
		tokenLine := line
		tokenCol := col

		// Whitespace
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			advance()
			continue
		}

		// Line comment: //
		if ch == '/' && peekN(1) == '/' {
			for pos < len(source) && peek() != '\n' {
				advance()
			}
			continue
		}

		// F-0717: Zig has no block comments. Skipped after the error.
		if ch == '/' && peekN(1) == '*' {
			p.errors = append(p.errors, lexDiag(ZigBlockCommentMsg, p.fileName, tokenLine, tokenCol))
			advance()
			advance()
			for pos < len(source)-1 {
				if peek() == '*' && peekN(1) == '/' {
					advance()
					advance()
					break
				}
				advance()
			}
			continue
		}

		// Two-character operators
		if pos+1 < len(source) {
			two := string(source[pos : pos+2])
			var twoKind zigTokenKind
			found := true
			switch two {
			case "==":
				twoKind = zigTokEqEq
			case "!=":
				twoKind = zigTokNotEq
			case "<=":
				twoKind = zigTokLtEq
			case ">=":
				twoKind = zigTokGtEq
			case "<<":
				twoKind = zigTokLShift
			case ">>":
				twoKind = zigTokRShift
			case "&&":
				twoKind = zigTokAmpAmp
			case "||":
				twoKind = zigTokPipePipe
			case "+=":
				twoKind = zigTokPlusEq
			case "-=":
				twoKind = zigTokMinusEq
			case "*=":
				twoKind = zigTokStarEq
			case "/=":
				twoKind = zigTokSlashEq
			case "%=":
				twoKind = zigTokPercentEq
			default:
				found = false
			}
			if found {
				advance()
				advance()
				add(twoKind, two, tokenLine, tokenCol)
				continue
			}
		}

		// Single-character operators and delimiters
		var oneKind zigTokenKind
		oneFound := true
		switch ch {
		case '(':
			oneKind = zigTokLParen
		case ')':
			oneKind = zigTokRParen
		case '{':
			oneKind = zigTokLBrace
		case '}':
			oneKind = zigTokRBrace
		case '[':
			oneKind = zigTokLBracket
		case ']':
			oneKind = zigTokRBracket
		case ';':
			oneKind = zigTokSemicolon
		case ',':
			oneKind = zigTokComma
		case '.':
			oneKind = zigTokDot
		case ':':
			oneKind = zigTokColon
		case '@':
			oneKind = zigTokAt
		case '+':
			oneKind = zigTokPlus
		case '-':
			oneKind = zigTokMinus
		case '*':
			oneKind = zigTokStar
		case '/':
			oneKind = zigTokSlash
		case '%':
			oneKind = zigTokPercent
		case '!':
			oneKind = zigTokBang
		case '~':
			oneKind = zigTokTilde
		case '&':
			oneKind = zigTokAmp
		case '|':
			oneKind = zigTokPipe
		case '^':
			oneKind = zigTokCaret
		case '=':
			oneKind = zigTokAssign
		case '<':
			oneKind = zigTokLt
		case '>':
			oneKind = zigTokGt
		default:
			oneFound = false
		}
		if oneFound {
			advance()
			add(oneKind, string(ch), tokenLine, tokenCol)
			continue
		}

		// String literals: "..."
		if ch == '"' {
			advance() // skip opening quote
			// N-181: a Builder, not `val += …`, which copied the whole
			// literal per byte (quadratic on a 4 MiB unterminated string).
			// WriteByte keeps the source bytes (UTF-8 intact); WriteRune(rune(b)) re-encoded each byte as Latin-1 (N-436).
			var val strings.Builder
			// F-011: a Zig string literal cannot span lines; one that reaches
			// a line break (escaped or not) or end of file is unterminated.
			for pos < len(source) && peek() != '"' && peek() != '\n' && peek() != '\r' {
				if peek() == '\\' {
					val.WriteByte(advance()) // F-0426: an escape keeps its backslash (never read as a hex digit)
					if pos >= len(source) || peek() == '\n' || peek() == '\r' {
						break
					}
					val.WriteByte(advance())
				} else {
					val.WriteByte(advance())
				}
			}
			if peek() == '"' {
				advance() // skip closing quote
			} else {
				p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, tokenLine, tokenCol))
			}
			add(zigTokString, val.String(), tokenLine, tokenCol)
			continue
		}

		// Numbers (F-026): the whole glued [0-9A-Za-z_] run is one Zig
		// integer literal; `0x` is an integer here, not a ByteString.
		if ch >= '0' && ch <= '9' {
			end := scanNumberEnd(source, pos)
			text := source[pos:end]
			for pos < end {
				advance()
			}
			num := "0"
			if lit := parseIntLiteral("zig", text); lit != nil {
				num = lit.Value.String()
			} else {
				p.errors = append(p.errors, lexDiag(invalidIntegerLiteralMsg("zig", text), p.fileName, tokenLine, tokenCol))
			}
			add(zigTokNumber, num, tokenLine, tokenCol)
			continue
		}

		// Identifiers and keywords
		if zigIsIdentStart(ch) {
			start := pos
			for pos < len(source) && zigIsIdentPart(peek()) {
				advance()
			}
			val := source[start:pos]
			if kw, ok := zigKeywords[val]; ok {
				add(kw, val, tokenLine, tokenCol)
			} else {
				add(zigTokIdent, val, tokenLine, tokenCol)
			}
			continue
		}

		// N-214: an unrecognised character is refused, as the TS reference
		// does, rather than skipped: skipping compiled `a + § b` as `a + b`.
		d, size := unexpectedCharDiag(source, pos, p.fileName, tokenLine, tokenCol)
		p.errors = append(p.errors, d)
		pos += size
		col++
	}

	tokens = append(tokens, zigToken{kind: zigTokEOF, value: "", line: line, col: col})
	return tokens
}

func zigIsIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func zigIsIdentPart(ch byte) bool {
	return zigIsIdentStart(ch) || (ch >= '0' && ch <= '9')
}

// ---------------------------------------------------------------------------
// Type mapping
// ---------------------------------------------------------------------------

var zigTypeMap = map[string]string{
	"i8":           "bigint",
	"i16":          "bigint",
	"i32":          "bigint",
	"i64":          "bigint",
	"i128":         "bigint",
	"isize":        "bigint",
	"comptime_int": "bigint",
	"Bigint":       "bigint",
	"BigintBig":    "bigint",
	"bool":         "boolean",
	"void":         "void",
	"ByteString":   "ByteString",
	"PubKey":       "PubKey",
	"Sig":          "Sig",
	"Sha256":       "Sha256",
	"Sha256Digest": "Sha256",
	"Ripemd160":    "Ripemd160",
	"Addr":         "Addr",
	"SigHashPreimage": "SigHashPreimage",
	"RabinSig":     "RabinSig",
	"RabinPubKey":  "RabinPubKey",
	"Point":        "Point",
	"P256Point":    "P256Point",
	"P384Point":    "P384Point",
}

func zigMapType(name string) string {
	if mapped, ok := zigTypeMap[name]; ok {
		return mapped
	}
	return name
}

func zigMakePrimitiveOrCustom(name string) TypeNode {
	if IsPrimitiveType(name) {
		return PrimitiveType{Name: name}
	}
	return CustomType{Name: name}
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------

func (p *zigParser) peek() zigToken {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return zigToken{kind: zigTokEOF}
}

func (p *zigParser) peekAt(offset int) zigToken {
	idx := p.pos + offset
	if idx < len(p.tokens) {
		return p.tokens[idx]
	}
	return zigToken{kind: zigTokEOF}
}

func (p *zigParser) advance() zigToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

// zigTokText is how a kind passed to expect is written in source (F-0944).
var zigTokText = map[zigTokenKind]string{
	zigTokAssign:    "=",
	zigTokColon:     ":",
	zigTokComma:     ",",
	zigTokConst:     "const",
	zigTokDot:       ".",
	zigTokFn:        "fn",
	zigTokIdent:     "identifier",
	zigTokLBrace:    "{",
	zigTokLParen:    "(",
	zigTokNumber:    "number",
	zigTokPub:       "pub",
	zigTokRBrace:    "}",
	zigTokRBracket:  "]",
	zigTokRParen:    ")",
	zigTokSemicolon: ";",
	zigTokStruct:    "struct",
}

func (p *zigParser) expect(kind zigTokenKind) zigToken {
	tok := p.advance()
	if tok.kind != kind {
		p.errors = append(p.errors, lexDiag(expectedTokenMessage(zigTokText[kind], tok.value), p.fileName, tok.line, tok.col))
	}
	return tok
}

func (p *zigParser) check(kind zigTokenKind) bool {
	return p.peek().kind == kind
}

func (p *zigParser) checkIdent(value string) bool {
	tok := p.peek()
	return tok.kind == zigTokIdent && tok.value == value
}

func (p *zigParser) match(kind zigTokenKind) bool {
	if p.check(kind) {
		p.advance()
		return true
	}
	return false
}

func (p *zigParser) loc() SourceLocation {
	tok := p.peek()
	return SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}
}

// ---------------------------------------------------------------------------
// Type parsing
// ---------------------------------------------------------------------------

type zigParsedType struct {
	typeNode TypeNode
	rawName  string
	readonly bool
	// embedAlways: `runar.EmbedAlways(T)`, the native spelling of
	// `@embedAlways` (N-093).
	embedAlways bool
}

func (p *zigParser) parseType() zigParsedType {
	// Array type: [N]T
	if p.check(zigTokLBracket) {
		p.advance() // '['
		lengthTok := p.expect(zigTokNumber)
		length, err := strconv.Atoi(lengthTok.value)
		if err != nil || length < 0 {
			p.addError(fmt.Sprintf("line %d: array length must be a non-negative integer, got %q", lengthTok.line, lengthTok.value))
			length = 0
		}
		p.expect(zigTokRBracket)
		elem := nested(&p.nest, p.loc(), p.parseType)
		return zigParsedType{
			typeNode: FixedArrayType{Element: elem.typeNode, Length: length},
			rawName:  elem.rawName,
		}
	}

	// runar.TypeName or runar.Readonly(T)
	if p.checkIdent("runar") && p.peekAt(1).kind == zigTokDot {
		p.advance() // 'runar'
		p.expect(zigTokDot)
		name := p.expect(zigTokIdent).value
		if name == "Readonly" && p.check(zigTokLParen) {
			p.expect(zigTokLParen)
			inner := nested(&p.nest, p.loc(), p.parseType)
			p.expect(zigTokRParen)
			inner.readonly = true
			return inner
		}
		if name == "EmbedAlways" && p.check(zigTokLParen) {
			p.expect(zigTokLParen)
			inner := nested(&p.nest, p.loc(), p.parseType)
			p.expect(zigTokRParen)
			inner.embedAlways = true
			return inner
		}
		mapped := zigMapType(name)
		return zigParsedType{typeNode: zigMakePrimitiveOrCustom(mapped), rawName: name}
	}

	// void keyword
	if p.check(zigTokVoid) {
		p.advance()
		return zigParsedType{typeNode: PrimitiveType{Name: "void"}, rawName: "void"}
	}

	// Simple identifier type
	if p.check(zigTokIdent) {
		loc := p.loc()
		name := p.advance().value
		if msg := unsignedTypeMessage(name); msg != "" {
			p.errors = append(p.errors, Diagnostic{Message: msg, Severity: SeverityError, Loc: &loc})
			return zigParsedType{typeNode: PrimitiveType{Name: "bigint"}, rawName: name}
		}
		mapped := zigMapType(name)
		return zigParsedType{typeNode: zigMakePrimitiveOrCustom(mapped), rawName: name}
	}

	// Fallback
	tok := p.advance()
	return zigParsedType{typeNode: CustomType{Name: "unknown"}, rawName: tok.value}
}

// parseParamType handles pointer/const qualifiers before the actual type
func (p *zigParser) parseParamType() zigParsedType {
	// Skip pointer/reference qualifiers: *, &
	for p.check(zigTokStar) || p.check(zigTokAmp) {
		p.advance()
	}
	// Skip const qualifier
	if p.check(zigTokConst) {
		p.advance()
	}
	return p.parseType()
}

// ---------------------------------------------------------------------------
// Contract parsing
// ---------------------------------------------------------------------------

func (p *zigParser) parseContract() (*ContractNode, error) {
	// Skip `const runar = @import("runar");`
	if !p.skipRunarImport() {
		p.addError("Expected `const runar = @import(\"runar\");` at the top of the file")
	}

	// Find `pub const Name = struct { ... };`
	// F-0424: the import, one contract struct, and nothing else.
	var outside *zigToken
	for p.peek().kind != zigTokEOF {
		if p.check(zigTokPub) &&
			p.peekAt(1).kind == zigTokConst &&
			p.peekAt(3).kind == zigTokAssign {
			contract := p.tryParseContractDecl()
			if contract != nil {
				if outside == nil && !p.check(zigTokEOF) {
					t := p.peek()
					outside = &t
				}
				if outside != nil {
					p.errors = append(p.errors, lexDiag(OutsideContractMsg, p.fileName, outside.line, outside.col))
				}
				return contract, nil
			}
		}
		t := p.advance()
		if outside == nil {
			outside = &t
		}
	}

	return nil, fmt.Errorf("expected Zig contract declaration `pub const Name = struct { ... };`")
}

func (p *zigParser) skipRunarImport() bool {
	start := p.pos
	if p.check(zigTokConst) {
		p.advance()
		if p.checkIdent("runar") {
			p.advance()
			if p.match(zigTokAssign) {
				if p.match(zigTokAt) {
					if p.checkIdent("import") {
						p.advance()
						p.expect(zigTokLParen)
						if p.check(zigTokString) {
							p.advance()
						}
						p.expect(zigTokRParen)
						p.match(zigTokSemicolon)
						return true
					}
				}
			}
		}
	}
	p.pos = start
	return false
}

func (p *zigParser) tryParseContractDecl() *ContractNode {
	start := p.pos

	p.expect(zigTokPub)
	p.expect(zigTokConst)
	nameTok := p.expect(zigTokIdent)
	if !p.check(zigTokAssign) {
		p.pos = start
		return nil
	}
	p.expect(zigTokAssign)
	if !p.check(zigTokStruct) {
		p.pos = start
		return nil
	}

	p.contractName = nameTok.value
	p.parentClass = "SmartContract"

	p.ctorLoc = p.loc()
	p.expect(zigTokStruct)
	p.expect(zigTokLBrace)

	var properties []PropertyNode
	var methods []MethodNode
	var constructor *MethodNode
	sawMarker := false

	for !p.check(zigTokRBrace) && !p.check(zigTokEOF) {
		// Contract marker: `pub const Contract = runar.SmartContract;`
		if p.check(zigTokPub) &&
			p.peekAt(1).kind == zigTokConst &&
			p.peekAt(2).kind == zigTokIdent &&
			p.peekAt(2).value == "Contract" {
			p.parseContractMarker()
			sawMarker = true
			continue
		}

		// Public method: `pub fn name(...)`
		if p.check(zigTokPub) && p.peekAt(1).kind == zigTokFn {
			method := p.parseMethod(true, &properties)
			if method != nil {
				if method.Name == "constructor" {
					if constructor != nil {
						loc := method.SourceLocation
						p.errors = append(p.errors, Diagnostic{Message: "duplicate constructor", Severity: SeverityError, Loc: &loc})
					}
					constructor = method
				} else {
					methods = append(methods, *method)
				}
			}
			continue
		}

		// Private method: `fn name(...)`
		if p.check(zigTokFn) {
			method := p.parseMethod(false, &properties)
			if method != nil {
				if method.Name == "constructor" {
					if constructor != nil {
						loc := method.SourceLocation
						p.errors = append(p.errors, Diagnostic{Message: "duplicate constructor", Severity: SeverityError, Loc: &loc})
					}
					constructor = method
				} else {
					methods = append(methods, *method)
				}
			}
			continue
		}

		// Field (property): `name: type [= init],`
		if p.check(zigTokIdent) {
			prop := p.parseField()
			properties = append(properties, prop)
			continue
		}

		// N-410: any other token is refused, never skipped.
		stray := p.advance()
		p.errors = append(p.errors, lexDiag(UnexpectedStructBodyTokenMsg(stray.value), p.fileName, stray.line, stray.col))
	}

	p.expect(zigTokRBrace)
	p.match(zigTokSemicolon)
	if !sawMarker {
		p.errors = append(p.errors, lexDiag(ZigMissingContractMarkerMsg, p.fileName, p.ctorLoc.Line, p.ctorLoc.Column))
	}

	// Collect set of property names that are mutated in any method body.
	mutatedProps := make(map[string]bool)
	for _, m := range methods {
		collectZigMutatedProperties(m.Body, mutatedProps)
	}

	// Auto-generate constructor if none provided
	if constructor == nil {
		ctor := p.autoGenerateConstructor(properties)
		constructor = &ctor
	}

	// The initializer of a property the constructor assigns is no longer
	// stripped here. anf_lower.go now applies that rule to EVERY surface
	// (see constructorAssignedProperties), keyed on the constructor
	// assignment rather than on a name match, so the Zig surface no longer
	// needs -- and must not keep -- a private copy that only fired when the
	// struct field and the `init` parameter happened to share a name.
	// readonly inference still reads the ORIGINAL initializer, exactly as
	// it did when the strip ran in the same expression.
	for i := range properties {
		hadInitializer := properties[i].Initializer != nil
		if p.parentClass == "SmartContract" || p.parentClass == "UnsafeSmartContract" {
			properties[i].Readonly = true
		} else if !properties[i].Readonly && !hadInitializer && !mutatedProps[properties[i].Name] {
			properties[i].Readonly = true
		}
	}

	// Rewrite bare method calls to this.method() calls
	methodNames := make(map[string]bool)
	for _, m := range methods {
		methodNames[m.Name] = true
	}
	methodNames["addOutput"] = true
	methodNames["addRawOutput"] = true
	methodNames["addDataOutput"] = true
	methodNames["getStateScript"] = true
	for i := range methods {
		rewriteBareMethodCallsGo(methods[i].Body, methodNames)
	}
	if constructor != nil {
		rewriteBareMethodCallsGo(constructor.Body, methodNames)
	}

	return &ContractNode{
		Name:        p.contractName,
		ParentClass: p.parentClass,
		Properties:  properties,
		Constructor: *constructor,
		Methods:     methods,
		SourceFile:  p.fileName,
	}
}

func (p *zigParser) parseContractMarker() {
	p.expect(zigTokPub)
	p.expect(zigTokConst)
	p.expect(zigTokIdent) // "Contract"
	p.expect(zigTokAssign)

	if p.checkIdent("runar") {
		p.advance()
		p.expect(zigTokDot)
		parentTok := p.expect(zigTokIdent)
		parent := parentTok.value
		if parent == "StatefulSmartContract" {
			p.parentClass = "StatefulSmartContract"
		} else if parent == "UnsafeSmartContract" {
			p.parentClass = "UnsafeSmartContract"
		} else {
			p.parentClass = "SmartContract"
			if parent != "SmartContract" {
				// N-014: an unknown base is refused, never folded to SmartContract.
				p.errors = append(p.errors, lexDiag(fmt.Sprintf("unknown parent class: '%s', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract", parent), p.fileName, parentTok.line, parentTok.col))
			}
		}
	}

	p.match(zigTokSemicolon)
}

func (p *zigParser) parseField() PropertyNode {
	loc := p.loc()
	name := p.expect(zigTokIdent).value
	p.expect(zigTokColon)
	parsedType := p.parseType()

	var initializer Expression
	if p.match(zigTokAssign) {
		initializer = p.parseExpression()
	}

	// N-033: fields are separated by `,`; only the last before `}` may omit it.
	p.expectListSeparator(zigTokRBrace)

	return PropertyNode{
		Name:           name,
		Type:           parsedType.typeNode,
		Readonly:       parsedType.readonly,
		Initializer:    initializer,
		EmbedAlways:    parsedType.embedAlways,
		SourceLocation: loc,
	}
}

// ---------------------------------------------------------------------------
// Method parsing
// ---------------------------------------------------------------------------

func (p *zigParser) parseMethod(isPublic bool, properties *[]PropertyNode) *MethodNode {
	loc := p.loc()
	if isPublic {
		p.expect(zigTokPub)
	}
	p.expect(zigTokFn)
	name := p.expect(zigTokIdent).value

	params, receiverName, statefulCtxNames := p.parseParamList()

	// N-050: a `pub fn` without a receiver of the contract type is a
	// namespace (static) function, not a contract method. A private one stays
	// a helper (the multi-method golden's computeThreshold), like R9.
	if isPublic && receiverName == "" && name != "init" {
		p.errors = append(p.errors, Diagnostic{Message: StaticMethodMsg(name), Severity: SeverityError, Loc: &loc})
	}
	// F-0284: the class loop finds the constructor by this name.
	if name == "constructor" {
		p.errors = append(p.errors, Diagnostic{Message: MethodNamedConstructorMsg, Severity: SeverityError, Loc: &loc})
	}

	// Return type. N-093: `runar.Sighash("FLAGS")` in its place is the
	// native spelling of the `@sighash` directive (natively it is `void`).
	var sighashSpecs []*string
	var declaredReturn TypeNode
	if p.checkIdent("runar") && p.peekAt(1).kind == zigTokDot &&
		p.peekAt(2).kind == zigTokIdent && p.peekAt(2).value == "Sighash" {
		p.advance()
		p.advance()
		p.advance()
		p.expect(zigTokLParen)
		arg := p.peek()
		count := 0
		depth := 0
		for !p.check(zigTokEOF) {
			k := p.peek().kind
			if k == zigTokRParen && depth == 0 {
				break
			}
			if k == zigTokLParen {
				depth++
			}
			if k == zigTokRParen {
				depth--
			}
			p.advance()
			count++
		}
		p.expect(zigTokRParen)
		if count == 1 && arg.kind == zigTokString {
			sighashSpecs = append(sighashSpecs, nativeSighashSpec(arg.value))
		} else {
			sighashSpecs = append(sighashSpecs, nil)
		}
	} else if !p.check(zigTokLBrace) {
		// The AST keeps no return type (anything before '{'); N-331 refuses an
		// unknown name. `init` returns the contract struct itself, which is
		// not a type to check.
		rt := p.parseType()
		if name != "init" {
			if d := UnknownReturnTypeDiagnostic(rt.typeNode, name, loc, isPublic); d != nil {
				p.errors = append(p.errors, *d)
			}
			// D12 FE-F4: the declared type is kept on the method.
			declaredReturn = DeclaredReturnType(rt.typeNode)
		}
	}

	// Set up self names for this method scope
	prevSelfNames := p.selfNames
	prevStatefulCtx := p.statefulContextNames
	p.selfNames = make(map[string]bool)
	if receiverName != "" {
		p.selfNames[receiverName] = true
	}
	p.statefulContextNames = make(map[string]bool)
	for k := range statefulCtxNames {
		p.statefulContextNames[k] = true
	}

	if name == "init" {
		// N-093: the constructor is not a spending entry point.
		if len(sighashSpecs) > 0 {
			errLoc := loc
			p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
		}
		ctor := p.parseConstructorMethod(loc, params, properties)
		p.selfNames = prevSelfNames
		p.statefulContextNames = prevStatefulCtx
		return &ctor
	}

	body := p.parseBlockStatements()
	p.selfNames = prevSelfNames
	p.statefulContextNames = prevStatefulCtx

	visibility := "private"
	if isPublic {
		visibility = "public"
	}

	sighashType, sighashErr := resolveNativeSighash(name, isPublic, sighashSpecs)
	if sighashErr != "" {
		errLoc := loc
		p.errors = append(p.errors, Diagnostic{Message: sighashErr, Severity: SeverityError, Loc: &errLoc})
	}

	return &MethodNode{
		Name:           name,
		Params:         params,
		Body:           body,
		Visibility:     visibility,
		SighashType:    sighashType,
		ReturnType:     declaredReturn,
		SourceLocation: loc,
	}
}

func (p *zigParser) parseParamList() (params []ParamNode, receiverName string, statefulCtxNames map[string]bool) {
	p.expect(zigTokLParen)
	statefulCtxNames = make(map[string]bool)
	index := 0

	for !p.check(zigTokRParen) && !p.check(zigTokEOF) {
		paramName := p.expect(zigTokIdent).value
		p.expect(zigTokColon)
		parsedType := p.parseParamType()

		isReceiver := index == 0 && parsedType.rawName == p.contractName

		if isReceiver {
			receiverName = paramName
		} else if parsedType.rawName == "StatefulContext" {
			// Zig stateful contracts thread an explicit StatefulContext
			// parameter through every state-mutating method body
			// (e.g. `ctx.txPreimage`, `ctx.addOutput(...)`). The compiler
			// re-injects this context when lowering, so the parameter is
			// dropped from the canonical IR — matching the Zig compiler's
			// own parse_zig.zig behavior. Recording the binding name lets
			// later passes rewrite `ctx.txPreimage` -> `this.txPreimage`
			// and `ctx.addOutput(...)` -> `this.addOutput(...)`.
			statefulCtxNames[paramName] = true
		} else {
			params = append(params, ParamNode{
				Name: paramName,
				Type: parsedType.typeNode,
			})
		}

		index++
		// N-033: parameters are separated by `,` (a trailing one is allowed).
		if !p.expectListSeparator(zigTokRParen) {
			break
		}
	}

	p.expect(zigTokRParen)
	return
}

func (p *zigParser) parseConstructorMethod(loc SourceLocation, params []ParamNode, properties *[]PropertyNode) MethodNode {
	body := p.parseConstructorBody(params, properties)
	return MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           body,
		Visibility:     "public",
		SourceLocation: loc,
	}
}

func (p *zigParser) parseConstructorBody(params []ParamNode, properties *[]PropertyNode) []Statement {
	p.expect(zigTokLBrace)

	superCall := p.createSuperCall(params)
	body := []Statement{superCall}
	foundReturnStruct := false

	for !p.check(zigTokRBrace) && !p.check(zigTokEOF) {
		// `return .{ .field = value, ... };`
		if p.check(zigTokReturn) &&
			p.peekAt(1).kind == zigTokDot &&
			p.peekAt(2).kind == zigTokLBrace {
			p.advance() // 'return'
			assignments := p.parseStructReturnAssignments()
			body = append(body, assignments...)
			foundReturnStruct = true
			p.match(zigTokSemicolon)
			continue
		}

		stmt := p.parseStatement()
		if stmt != nil {
			body = append(body, stmt)
		}
	}

	p.expect(zigTokRBrace)

	// If no return struct, auto-assign params to properties
	if !foundReturnStruct && properties != nil {
		paramNames := make(map[string]bool)
		for _, param := range params {
			paramNames[param.Name] = true
		}
		for _, prop := range *properties {
			if paramNames[prop.Name] {
				body = append(body, AssignmentStmt{
					Target:         PropertyAccessExpr{Property: prop.Name},
					Value:          Identifier{Name: prop.Name},
					SourceLocation: p.ctorLoc,
				})
			}
		}
	}

	return body
}

func (p *zigParser) parseStructReturnAssignments() []Statement {
	var assignments []Statement
	p.expect(zigTokDot)
	p.expect(zigTokLBrace)

	for !p.check(zigTokRBrace) && !p.check(zigTokEOF) {
		// N-410: Zig requires the leading `.` of a struct-init field.
		if !p.match(zigTokDot) {
			t := p.peek()
			p.errors = append(p.errors, lexDiag(ZigStructInitDotMsg, p.fileName, t.line, t.col))
		}
		field := p.expect(zigTokIdent).value
		p.expect(zigTokAssign)
		value := p.parseExpression()
		assignments = append(assignments, AssignmentStmt{
			Target:         PropertyAccessExpr{Property: field},
			Value:          value,
			SourceLocation: p.ctorLoc,
		})
		// N-033: struct-init fields are separated by `,` (a trailing one is allowed).
		if !p.expectListSeparator(zigTokRBrace) {
			break
		}
	}

	p.expect(zigTokRBrace)
	return assignments
}

// ---------------------------------------------------------------------------
// Helper: auto-generate constructor
// ---------------------------------------------------------------------------

func (p *zigParser) autoGenerateConstructor(properties []PropertyNode) MethodNode {
	var requiredProps []PropertyNode
	for _, prop := range properties {
		if prop.Initializer == nil {
			requiredProps = append(requiredProps, prop)
		}
	}

	params := make([]ParamNode, len(requiredProps))
	for i, prop := range requiredProps {
		params[i] = ParamNode{
			Name: prop.Name,
			Type: prop.Type,
		}
	}

	superArgs := make([]Expression, len(params))
	for i, param := range params {
		superArgs[i] = Identifier{Name: param.Name}
	}

	superCall := ExpressionStmt{
		Expr: CallExpr{
			Callee: Identifier{Name: "super"},
			Args:   superArgs,
		},
		SourceLocation: p.ctorLoc,
	}

	var body []Statement
	body = append(body, superCall)

	for _, prop := range requiredProps {
		body = append(body, AssignmentStmt{
			Target:         PropertyAccessExpr{Property: prop.Name},
			Value:          Identifier{Name: prop.Name},
			SourceLocation: p.ctorLoc,
		})
	}

	return MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           body,
		Visibility:     "public",
		SourceLocation: p.ctorLoc,
	}
}

func (p *zigParser) createSuperCall(params []ParamNode) Statement {
	args := make([]Expression, len(params))
	for i, param := range params {
		args[i] = Identifier{Name: param.Name}
	}
	return ExpressionStmt{
		Expr: CallExpr{
			Callee: Identifier{Name: "super"},
			Args:   args,
		},
		SourceLocation: p.ctorLoc,
	}
}

// ---------------------------------------------------------------------------
// Block and statement parsing
// ---------------------------------------------------------------------------

func (p *zigParser) parseBlockStatements() []Statement {
	p.expect(zigTokLBrace)
	var body []Statement
	for !p.check(zigTokRBrace) && !p.check(zigTokEOF) {
		stmt := p.parseStatement()
		if stmt != nil {
			// Merge `var i = 0; while (i < N) : (i += 1) { ... }` into ForStmt
			if forStmt, ok := stmt.(ForStmt); ok {
				if forStmt.Init.Name == zigWhileNoInitPlaceholder {
					loopTarget := zigGetLoopUpdateTargetName(forStmt)
					if loopTarget != "" && len(body) > 0 {
						if lastDecl, ok3 := body[len(body)-1].(VariableDeclStmt); ok3 && lastDecl.Name == loopTarget {
							body = body[:len(body)-1]
							forStmt.Init = lastDecl
							stmt = forStmt
						}
					}
				}
			}
			body = append(body, stmt)
		}
	}
	p.expect(zigTokRBrace)
	return body
}

func zigGetLoopUpdateTargetName(stmt ForStmt) string {
	if assign, ok := stmt.Update.(AssignmentStmt); ok {
		if ident, ok2 := assign.Target.(Identifier); ok2 {
			return ident.Name
		}
	}
	if exprStmt, ok := stmt.Update.(ExpressionStmt); ok {
		if ident, ok2 := exprStmt.Expr.(Identifier); ok2 {
			return ident.Name
		}
	}
	return ""
}

func (p *zigParser) parseStatement() Statement {
	return nestedStatement(&p.nest, p.loc(), p.parseStatementInner)
}

func (p *zigParser) parseStatementInner() Statement {
	loc := p.loc()

	// return statement
	if p.check(zigTokReturn) {
		p.advance()
		var value Expression
		if !p.check(zigTokSemicolon) {
			value = p.parseExpression()
		}
		p.expect(zigTokSemicolon)
		return ReturnStmt{Value: value, SourceLocation: loc}
	}

	// if statement
	if p.check(zigTokIf) {
		return p.parseIfStatement(loc)
	}

	// const/var declaration
	if p.check(zigTokConst) || p.check(zigTokVar) {
		return p.parseVariableDecl(loc)
	}

	// Discard pattern: `_ = expr;`. N-053: Zig's discard drops the VALUE, not
	// the evaluation — a helper called for its asserts must keep them, so
	// `expr` lowers as an expression statement. Only a bare name (the
	// unused-binding idiom `_ = self;` / `_ = param;`) is dropped: reading a
	// name has no effect.
	if p.checkIdent("_") && p.peekAt(1).kind == zigTokAssign {
		p.advance() // '_'
		p.advance() // '='
		expr := p.parseExpression()
		p.expect(zigTokSemicolon)
		if _, ok := expr.(Identifier); ok {
			return nil
		}
		return ExpressionStmt{Expr: expr, SourceLocation: loc}
	}

	// while statement
	if p.check(zigTokWhile) {
		return p.parseWhileStatement(loc)
	}

	// for statement (unsupported)
	if p.check(zigTokFor) {
		p.addError(fmt.Sprintf("line %d: unsupported Zig 'for' syntax -- use 'while' loops instead", loc.Line))
		p.skipUnsupportedBlock()
		return nil
	}

	// Expression or assignment statement
	target := p.parseExpression()

	// Simple assignment: target = value
	if p.match(zigTokAssign) {
		value := p.parseExpression()
		p.expect(zigTokSemicolon)
		return AssignmentStmt{Target: target, Value: value, SourceLocation: loc}
	}

	// Compound assignment: +=, -=, *=, /=, %=
	compoundOp := p.parseCompoundAssignmentOp()
	if compoundOp != "" {
		rhs := p.parseExpression()
		p.expect(zigTokSemicolon)
		return AssignmentStmt{
			Target: target,
			Value:  BinaryExpr{Op: compoundOp, Left: target, Right: rhs},
			SourceLocation: loc,
		}
	}

	p.expect(zigTokSemicolon)
	return ExpressionStmt{Expr: target, SourceLocation: loc}
}

func (p *zigParser) parseVariableDecl(loc SourceLocation) Statement {
	mutable := p.check(zigTokVar)
	p.advance() // 'const' or 'var'
	name := p.expect(zigTokIdent).value

	var typeNode TypeNode
	if p.check(zigTokColon) {
		p.advance()
		typeNode = p.parseType().typeNode
	}

	p.expect(zigTokAssign)
	init := p.parseExpression()
	p.expect(zigTokSemicolon)

	return VariableDeclStmt{
		Name:           name,
		Type:           typeNode,
		Mutable:        mutable,
		Init:           init,
		SourceLocation: loc,
	}
}

func (p *zigParser) parseIfStatement(loc SourceLocation) Statement {
	p.advance() // 'if'
	p.match(zigTokLParen)
	condition := p.parseExpression()
	p.match(zigTokRParen)
	thenBranch := p.parseBlockStatements()

	var elseBranch []Statement
	if p.match(zigTokElse) {
		if p.check(zigTokIf) {
			elseLoc := p.loc()
			elseBranch = []Statement{nested(&p.nest, elseLoc, func() Statement { return p.parseIfStatement(elseLoc) })}
		} else {
			elseBranch = p.parseBlockStatements()
		}
	}

	return IfStmt{
		Condition:      condition,
		Then:           thenBranch,
		Else:           elseBranch,
		SourceLocation: loc,
	}
}

// parseWhileStatement parses `while (cond) : (continue_expr) { body }`
// and emits a ForStmt.
func (p *zigParser) parseWhileStatement(loc SourceLocation) Statement {
	p.advance() // 'while'

	// Condition: while (i < 5)
	p.match(zigTokLParen)
	condition := p.parseExpression()
	p.match(zigTokRParen)

	// Continue expression: : (i += 1)
	var update Statement
	if p.match(zigTokColon) {
		p.match(zigTokLParen)
		updateTarget := p.parseExpression()
		compoundOp := p.parseCompoundAssignmentOp()
		if compoundOp != "" {
			rhs := p.parseExpression()
			update = AssignmentStmt{
				Target: updateTarget,
				Value:  BinaryExpr{Op: compoundOp, Left: updateTarget, Right: rhs},
				SourceLocation: loc,
			}
		} else {
			update = ExpressionStmt{Expr: updateTarget, SourceLocation: loc}
		}
		p.match(zigTokRParen)
	} else {
		// No continue expression -- synthesize no-op
		update = ExpressionStmt{
			Expr:           BigIntLiteral{Value: big.NewInt(0)},
			SourceLocation: loc,
		}
	}

	body := p.parseBlockStatements()

	return ForStmt{
		Init: VariableDeclStmt{
			Name:           zigWhileNoInitPlaceholder,
			Mutable:        true,
			Init:           BigIntLiteral{Value: big.NewInt(0)},
			SourceLocation: loc,
		},
		Condition:      condition,
		Update:         update,
		Body:           body,
		SourceLocation: loc,
	}
}

func (p *zigParser) parseCompoundAssignmentOp() string {
	if p.match(zigTokPlusEq) {
		return "+"
	}
	if p.match(zigTokMinusEq) {
		return "-"
	}
	if p.match(zigTokStarEq) {
		return "*"
	}
	if p.match(zigTokSlashEq) {
		return "/"
	}
	if p.match(zigTokPercentEq) {
		return "%"
	}
	return ""
}

func (p *zigParser) skipUnsupportedBlock() {
	for !p.check(zigTokLBrace) && !p.check(zigTokSemicolon) && !p.check(zigTokEOF) {
		p.advance()
	}
	if p.match(zigTokSemicolon) {
		return
	}
	if !p.check(zigTokLBrace) {
		return
	}
	depth := 0
	for !p.check(zigTokEOF) {
		if p.check(zigTokLBrace) {
			depth++
		}
		if p.check(zigTokRBrace) {
			depth--
			p.advance()
			if depth <= 0 {
				break
			}
			continue
		}
		p.advance()
	}
}

// ---------------------------------------------------------------------------
// Expression parsing (precedence climbing)
// ---------------------------------------------------------------------------

func (p *zigParser) parseExpression() Expression {
	return nested(&p.nest, p.loc(), p.parseOr)
}

func (p *zigParser) parseOr() Expression {
	start := p.loc()
	left := p.parseAnd()
	for p.match(zigTokPipePipe) {
		right := p.parseAnd()
		left = BinaryExpr{Op: "||", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *zigParser) parseAnd() Expression {
	start := p.loc()
	left := p.parseBitwiseOr()
	for p.match(zigTokAmpAmp) {
		right := p.parseBitwiseOr()
		left = BinaryExpr{Op: "&&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

// checkBitwiseMix is F-0296: Zig gives `&`, `^` and `|` one left-associative
// level, so an operator that binds tighter here groups differently after one
// that binds looser. at is the first token of the operand just parsed.
func (p *zigParser) checkBitwiseMix(at int) {
	before, op := p.tokens[at-1].kind, p.peek()
	expr := ""
	switch {
	case op.kind == zigTokCaret && before == zigTokPipe:
		expr = "a | b ^ c"
	case op.kind == zigTokAmp && before == zigTokPipe:
		expr = "a | b & c"
	case op.kind == zigTokAmp && before == zigTokCaret:
		expr = "a ^ b & c"
	default:
		return
	}
	p.errors = append(p.errors, lexDiag(hostPrecedenceMsg(".runar.zig", "Zig", expr), p.fileName, op.line, op.col))
}

func (p *zigParser) parseBitwiseOr() Expression {
	start := p.loc()
	left := p.parseBitwiseXor()
	for p.match(zigTokPipe) {
		right := p.parseBitwiseXor()
		left = BinaryExpr{Op: "|", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *zigParser) parseBitwiseXor() Expression {
	start := p.loc()
	left := p.parseBitwiseAnd()
	for p.match(zigTokCaret) {
		right := p.parseBitwiseAnd()
		left = BinaryExpr{Op: "^", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *zigParser) parseBitwiseAnd() Expression {
	start := p.loc()
	at := p.pos
	left := p.parseEquality()
	p.checkBitwiseMix(at)
	for p.match(zigTokAmp) {
		right := p.parseEquality()
		left = BinaryExpr{Op: "&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *zigParser) parseEquality() Expression {
	start := p.loc()
	left := p.parseComparison()
	for {
		if p.match(zigTokEqEq) {
			right := p.parseComparison()
			left = BinaryExpr{Op: "===", Left: left, Right: right, SourceLocation: start} // == -> ===
		} else if p.match(zigTokNotEq) {
			right := p.parseComparison()
			left = BinaryExpr{Op: "!==", Left: left, Right: right, SourceLocation: start} // != -> !==
		} else {
			break
		}
	}
	return left
}

func (p *zigParser) parseComparison() Expression {
	start := p.loc()
	left := p.parseShift()
	for {
		if p.match(zigTokLt) {
			right := p.parseShift()
			left = BinaryExpr{Op: "<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokLtEq) {
			right := p.parseShift()
			left = BinaryExpr{Op: "<=", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokGt) {
			right := p.parseShift()
			left = BinaryExpr{Op: ">", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokGtEq) {
			right := p.parseShift()
			left = BinaryExpr{Op: ">=", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *zigParser) parseShift() Expression {
	start := p.loc()
	left := p.parseAdditive()
	for {
		if p.match(zigTokLShift) {
			right := p.parseAdditive()
			left = BinaryExpr{Op: "<<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokRShift) {
			right := p.parseAdditive()
			left = BinaryExpr{Op: ">>", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *zigParser) parseAdditive() Expression {
	start := p.loc()
	left := p.parseMultiplicative()
	for {
		if p.match(zigTokPlus) {
			right := p.parseMultiplicative()
			left = BinaryExpr{Op: "+", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokMinus) {
			right := p.parseMultiplicative()
			left = BinaryExpr{Op: "-", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *zigParser) parseMultiplicative() Expression {
	start := p.loc()
	left := p.parseUnary()
	for {
		if p.match(zigTokStar) {
			right := p.parseUnary()
			left = BinaryExpr{Op: "*", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokSlash) {
			right := p.parseUnary()
			left = BinaryExpr{Op: "/", Left: left, Right: right, SourceLocation: start}
		} else if p.match(zigTokPercent) {
			right := p.parseUnary()
			left = BinaryExpr{Op: "%", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *zigParser) parseUnary() Expression {
	opLoc := p.loc()
	if p.match(zigTokBang) {
		operand := nested(&p.nest, p.loc(), p.parseUnary)
		return UnaryExpr{Op: "!", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(zigTokMinus) {
		operand := nested(&p.nest, p.loc(), p.parseUnary)
		return UnaryExpr{Op: "-", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(zigTokTilde) {
		operand := nested(&p.nest, p.loc(), p.parseUnary)
		return UnaryExpr{Op: "~", Operand: operand, SourceLocation: opLoc}
	}
	// Zig's `&` is the address-of operator used for slice coercion at call
	// sites like `&.{sig1, sig2}` (an anonymous-struct literal coerced to a
	// slice) and typed forms like `&[_]T{...}`. Slices have no Rúnar IR
	// analogue -- the inner array literal IS the IR node -- so we simply
	// skip the `&` and parse the operand. Recurse into parsePrimary
	// directly, mirroring 01-parse-zig.ts and parse_zig.zig: `&.foo()` is
	// not legal Zig and `&` never pairs with a postfix chain in practice.
	if p.match(zigTokAmp) {
		return p.parsePrimary()
	}
	expr := p.parsePrimary()
	return p.parsePostfixChain(expr)
}

// ---------------------------------------------------------------------------
// Primary expressions
// ---------------------------------------------------------------------------

func (p *zigParser) parsePrimary() Expression {
	tok := p.peek()

	// Slice-literal: &.{ elem, ... } -> array literal. Zig coerces an
	// anonymous tuple to []const T via this leading-`&` form (e.g.
	// `&.{ sig1, sig2 }` for runar.checkMultiSig). The `&` carries no
	// Rúnar semantics. `&` is otherwise a binary bitwise-and consumed
	// in parseBitwiseAnd, so it cannot appear at primary position.
	if tok.kind == zigTokAmp && p.peekAt(1).kind == zigTokDot && p.peekAt(2).kind == zigTokLBrace {
		p.advance() // '&'
		p.advance() // '.'
		p.advance() // '{'
		elements := p.parseListElements(zigTokRBrace)
		p.expect(zigTokRBrace)
		return ArrayLiteralExpr{Elements: elements}
	}

	// Anonymous struct literal: .{ elem, ... } -> array literal
	if tok.kind == zigTokDot && p.peekAt(1).kind == zigTokLBrace {
		p.advance() // '.'
		p.advance() // '{'
		elements := p.parseListElements(zigTokRBrace)
		p.expect(zigTokRBrace)
		return ArrayLiteralExpr{Elements: elements}
	}

	// Number literal
	if tok.kind == zigTokNumber {
		p.advance()
		return p.parseZigNumber(tok.value)
	}

	// String literal -> ByteStringLiteral
	if tok.kind == zigTokString {
		idx := p.pos
		p.advance()
		// N-448: a bare non-empty literal is refused (natively ASCII text, to
		// the compiler hex). Exempt: "", the argument of runar.hexToBytes and
		// the body of runar.asm.
		if tok.value != "" && !p.bareLiteralOK[idx] {
			loc := SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}
			p.errors = append(p.errors, MakeDiagnostic(ZigBareStringLiteralMsg(tok.value), SeverityError, &loc))
		}
		return ByteStringLiteral{Value: tok.value, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	}

	// Boolean literals
	if tok.kind == zigTokTrue {
		p.advance()
		return BoolLiteral{Value: true}
	}
	if tok.kind == zigTokFalse {
		p.advance()
		return BoolLiteral{Value: false}
	}

	// Parenthesized expression
	if tok.kind == zigTokLParen {
		p.advance()
		expr := p.parseExpression()
		p.expect(zigTokRParen)
		return expr
	}

	// `[_]T{...}` — typed array literal with inferred length. The element
	// type is parsed and discarded; Rúnar infers element types from the
	// literal contents. The element list is the same `{...}` form used by
	// `.{...}` anon-struct literals. Mirrors 01-parse-zig.ts and
	// parse_zig.zig.
	if tok.kind == zigTokLBracket && p.peekAt(1).kind == zigTokIdent && p.peekAt(1).value == "_" && p.peekAt(2).kind == zigTokRBracket {
		p.advance() // '['
		p.advance() // '_'
		p.advance() // ']'
		p.parseType() // discard element type
		p.expect(zigTokLBrace)
		elements := p.parseListElements(zigTokRBrace)
		p.expect(zigTokRBrace)
		return ArrayLiteralExpr{Elements: elements}
	}

	// Array literal: [elem, ...]
	if tok.kind == zigTokLBracket {
		p.advance()
		elements := p.parseListElements(zigTokRBracket)
		p.expect(zigTokRBracket)
		return ArrayLiteralExpr{Elements: elements}
	}

	// Zig @builtins: @divTrunc, @mod, @intCast, @as, ...
	if tok.kind == zigTokAt {
		p.advance()
		builtinName := p.expect(zigTokIdent).value
		return p.parseZigBuiltin(builtinName, tok.line, tok.col)
	}

	// Identifier (including runar.builtin handling)
	if tok.kind == zigTokIdent {
		p.advance()

		// runar.builtin(...) -> strip prefix
		if tok.value == "runar" && p.check(zigTokDot) {
			p.advance() // '.'
			builtin := p.expect(zigTokIdent).value

			// runar.bytesEq(a, b) -> BinaryExpr{===}
			if builtin == "bytesEq" && p.check(zigTokLParen) {
				p.advance() // '('
				left := p.parseExpression()
				p.expect(zigTokComma)
				right := p.parseExpression()
				p.expect(zigTokRParen)
				return BinaryExpr{Op: "===", Left: left, Right: right}
			}

			// runar.hexToBytes("deadbeef") -> ByteString literal "deadbeef".
			// Mirrors 01-parse-zig.ts and parse_zig.zig (N-090).
			if builtin == "hexToBytes" && p.check(zigTokLParen) {
				p.advance() // '('
				if p.check(zigTokString) {
					p.bareLiteralOK[p.pos] = true // N-448: the explicit hex spelling
				}
				arg := p.parseExpression()
				p.expect(zigTokRParen)
				if lit, ok := arg.(ByteStringLiteral); ok {
					return ByteStringLiteral{Value: lit.Value, SourceLocation: lit.SourceLocation}
				}
				p.addError(fmt.Sprintf("line %d: runar.hexToBytes expects a string literal argument", tok.line))
				return ByteStringLiteral{Value: ""}
			}

			// N-448: the first argument of runar.asm(...) is an opcode body.
			if builtin == "asm" && p.check(zigTokLParen) && p.peekAt(1).kind == zigTokString {
				p.bareLiteralOK[p.pos+1] = true
			}

			return Identifier{Name: builtin}
		}

		return Identifier{Name: tok.value, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	}

	// Fallback
	p.addError(fmt.Sprintf("line %d: unexpected token %q", tok.line, tok.value))
	p.advance()
	return BigIntLiteral{Value: big.NewInt(0)}
}

func (p *zigParser) parseZigBuiltin(name string, tokLine, tokCol int) Expression {
	// @divTrunc(a, b) -> a / b
	// @mod(a, b) -> ((a % b) + b) % b
	// F-0548: every builtin not listed here is refused. @truncate drops high
	// bits and @shlExact / @shrExact trap on lost bits; the script would do
	// neither.
	switch name {
	case "divTrunc", "mod":
		p.expect(zigTokLParen)
		left := p.parseExpression()
		p.expect(zigTokComma)
		callsBefore := p.callCount
		right := p.parseExpression()
		p.expect(zigTokRParen)
		if name == "divTrunc" {
			return BinaryExpr{Op: "/", Left: left, Right: right}
		}
		// F-0548: Zig's @mod takes the sign of the divisor, OP_MOD that of the
		// dividend. ((a % b) + b) % b is @mod(a, b) for either sign of b.
		if p.callCount != callsBefore {
			p.addError(fmt.Sprintf("line %d: the divisor of @mod must not contain a call or another @mod: assign it to a const first", tokLine))
			// The divisor is not repeated: refused @mods nested in it would
			// grow the tree exponentially.
			return BinaryExpr{Op: "%", Left: left, Right: right}
		}
		p.callCount++
		sum := BinaryExpr{Op: "+", Left: BinaryExpr{Op: "%", Left: left, Right: right}, Right: right}
		return BinaryExpr{Op: "%", Left: sum, Right: right}

	case "intCast":
		p.expect(zigTokLParen)
		inner := p.parseExpression()
		p.expect(zigTokRParen)
		return inner

	case "as":
		// @as(type, expr)
		p.expect(zigTokLParen)
		p.parseType() // skip type
		p.expect(zigTokComma)
		inner := p.parseExpression()
		p.expect(zigTokRParen)
		return inner

	case "import":
		p.expect(zigTokLParen)
		p.parseExpression()
		p.expect(zigTokRParen)
		return Identifier{Name: "__import"}
	}

	// Unknown @builtin
	if p.check(zigTokLParen) {
		p.advance() // '('
		var args []Expression
		args = append(args, p.parseExpression())
		for p.match(zigTokComma) {
			args = append(args, p.parseExpression())
		}
		p.expect(zigTokRParen)
		p.addError(fmt.Sprintf("line %d: unsupported Zig builtin '@%s'", tokLine, name))
		return CallExpr{Callee: Identifier{Name: name}, Args: args}
	}

	p.addError(fmt.Sprintf("line %d: unsupported Zig builtin '@%s'", tokLine, name))
	return Identifier{Name: name}
}

// ---------------------------------------------------------------------------
// Postfix chain: calls, member access, indexing
// ---------------------------------------------------------------------------

// parseListElements parses the elements of a call argument list or array
// literal up to (not including) close. F-026: Zig requires `,` between
// elements (a trailing one is allowed); without it a stray token after a
// literal used to become an extra element.
func (p *zigParser) parseListElements(close zigTokenKind) []Expression {
	var elements []Expression
	for !p.check(close) && !p.check(zigTokEOF) {
		elements = append(elements, p.parseExpression())
		if p.match(zigTokComma) {
			continue
		}
		if !p.check(close) {
			t := p.peek()
			p.errors = append(p.errors, lexDiag(ZigListCommaMsg, p.fileName, t.line, t.col))
		}
		break
	}
	return elements
}

// expectListSeparator is N-033: after a field, parameter or struct-init
// entry, consume the `,` that separates it from the next one. It reports
// ZigListCommaMsg at the current token and returns false when that token is
// neither `,` nor close; it never consumes close.
func (p *zigParser) expectListSeparator(close zigTokenKind) bool {
	if p.match(zigTokComma) || p.check(close) {
		return true
	}
	t := p.peek()
	p.errors = append(p.errors, lexDiag(ZigListCommaMsg, p.fileName, t.line, t.col))
	return false
}

// zigStatefulContextMembers are the `ctx.<member>` intrinsics a
// StatefulContext handle exposes.
var zigStatefulContextMembers = map[string]bool{
	"txPreimage": true, "getStateScript": true, "addOutput": true, "addRawOutput": true, "addDataOutput": true,
}

func (p *zigParser) parsePostfixChain(expr Expression) Expression {
	for {
		// Function call: expr(args...)
		if p.check(zigTokLParen) {
			p.advance() // '('
			args := p.parseListElements(zigTokRParen)
			p.expect(zigTokRParen)
			// N-453: the StatefulContext parameter is elided from every
			// method's parameter list, so a `self.helper(ctx, ...)` call
			// drops the bare handle too and the arities agree. Anywhere else
			// (including the output intrinsics) a bare `ctx` stays an
			// identifier and is refused as an undefined variable.
			if pa, ok := expr.(PropertyAccessExpr); ok && !zigStatefulContextMembers[pa.Property] {
				kept := args[:0]
				for _, a := range args {
					if id, ok := a.(Identifier); ok && p.statefulContextNames[id.Name] {
						continue
					}
					kept = append(kept, a)
				}
				args = kept
			}
			p.callCount++
			expr = CallExpr{Callee: expr, Args: args}
			continue
		}

		// Member access: expr.name
		if p.check(zigTokDot) {
			p.advance() // '.'
			prop := p.advance().value

			// self.prop -> PropertyAccessExpr
			if ident, ok := expr.(Identifier); ok && p.selfNames[ident.Name] {
				expr = PropertyAccessExpr{Property: prop}
			} else if ident, ok := expr.(Identifier); ok && p.statefulContextNames[ident.Name] {
				// StatefulContext member access -> PropertyAccessExpr for intrinsics
				if prop == "txPreimage" || prop == "getStateScript" || prop == "addOutput" || prop == "addRawOutput" || prop == "addDataOutput" {
					expr = PropertyAccessExpr{Property: prop}
				} else {
					expr = MemberExpr{Object: expr, Property: prop}
				}
			} else {
				expr = MemberExpr{Object: expr, Property: prop}
			}
			continue
		}

		// Index access: expr[index]
		if p.check(zigTokLBracket) {
			p.advance() // '['
			index := p.parseExpression()
			p.expect(zigTokRBracket)
			expr = IndexAccessExpr{Object: expr, Index: index}
			continue
		}

		break
	}
	return expr
}

// ---------------------------------------------------------------------------
// Number parsing
// ---------------------------------------------------------------------------

func (p *zigParser) parseZigNumber(s string) Expression {
	// F-026: the tokenizer already validated the literal and wrote its
	// decimal value (a Zig `0x` literal is an integer, not a ByteString).
	bi := new(big.Int)
	if _, ok := bi.SetString(s, 10); !ok {
		p.addError(fmt.Sprintf("line %d: invalid number literal %q", p.peek().line, s))
		return BigIntLiteral{Value: big.NewInt(0)}
	}
	return BigIntLiteral{Value: bi}
}

// Ensure the strings import is used
var _ = strings.HasPrefix

// collectZigMutatedProperties walks a list of statements and records the
// names of contract properties that are the target of an assignment or
// increment/decrement. Used to determine which StatefulSmartContract fields
// are mutable.
func collectZigMutatedProperties(body []Statement, out map[string]bool) {
	for _, stmt := range body {
		collectZigMutatedInStmt(stmt, out)
	}
}

// zigWrittenProperty returns the property an assignment target writes:
// `self.p` and also an indexed write into it, `self.p[i]` or `self.p[i][j]`
// (F-0132). Only the indexed object is followed; a property read inside an
// index expression is not a write.
func zigWrittenProperty(target Expression) (string, bool) {
	for {
		ia, ok := target.(IndexAccessExpr)
		if !ok {
			break
		}
		target = ia.Object
	}
	if pa, ok := target.(PropertyAccessExpr); ok {
		return pa.Property, true
	}
	return "", false
}

func collectZigMutatedInStmt(stmt Statement, out map[string]bool) {
	switch s := stmt.(type) {
	case AssignmentStmt:
		if name, ok := zigWrittenProperty(s.Target); ok {
			out[name] = true
		}
		collectZigMutatedInExpr(s.Target, out)
		collectZigMutatedInExpr(s.Value, out)
	case *AssignmentStmt:
		if name, ok := zigWrittenProperty(s.Target); ok {
			out[name] = true
		}
		collectZigMutatedInExpr(s.Target, out)
		collectZigMutatedInExpr(s.Value, out)
	case VariableDeclStmt:
		collectZigMutatedInExpr(s.Init, out)
	case *VariableDeclStmt:
		collectZigMutatedInExpr(s.Init, out)
	case ExpressionStmt:
		collectZigMutatedInExpr(s.Expr, out)
	case *ExpressionStmt:
		collectZigMutatedInExpr(s.Expr, out)
	case ReturnStmt:
		if s.Value != nil {
			collectZigMutatedInExpr(s.Value, out)
		}
	case *ReturnStmt:
		if s.Value != nil {
			collectZigMutatedInExpr(s.Value, out)
		}
	case IfStmt:
		collectZigMutatedInExpr(s.Condition, out)
		collectZigMutatedProperties(s.Then, out)
		collectZigMutatedProperties(s.Else, out)
	case *IfStmt:
		collectZigMutatedInExpr(s.Condition, out)
		collectZigMutatedProperties(s.Then, out)
		collectZigMutatedProperties(s.Else, out)
	case ForStmt:
		collectZigMutatedInExpr(s.Init.Init, out)
		collectZigMutatedInExpr(s.Condition, out)
		collectZigMutatedInStmt(s.Update, out)
		collectZigMutatedProperties(s.Body, out)
	case *ForStmt:
		collectZigMutatedInExpr(s.Init.Init, out)
		collectZigMutatedInExpr(s.Condition, out)
		collectZigMutatedInStmt(s.Update, out)
		collectZigMutatedProperties(s.Body, out)
	}
}

func collectZigMutatedInExpr(expr Expression, out map[string]bool) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case BinaryExpr:
		collectZigMutatedInExpr(e.Left, out)
		collectZigMutatedInExpr(e.Right, out)
	case UnaryExpr:
		collectZigMutatedInExpr(e.Operand, out)
	case CallExpr:
		collectZigMutatedInExpr(e.Callee, out)
		for _, a := range e.Args {
			collectZigMutatedInExpr(a, out)
		}
	case MemberExpr:
		collectZigMutatedInExpr(e.Object, out)
	case TernaryExpr:
		collectZigMutatedInExpr(e.Condition, out)
		collectZigMutatedInExpr(e.Consequent, out)
		collectZigMutatedInExpr(e.Alternate, out)
	case IndexAccessExpr:
		collectZigMutatedInExpr(e.Object, out)
		collectZigMutatedInExpr(e.Index, out)
	case IncrementExpr:
		if pa, ok := e.Operand.(PropertyAccessExpr); ok {
			out[pa.Property] = true
		}
		collectZigMutatedInExpr(e.Operand, out)
	case DecrementExpr:
		if pa, ok := e.Operand.(PropertyAccessExpr); ok {
			out[pa.Property] = true
		}
		collectZigMutatedInExpr(e.Operand, out)
	}
}
