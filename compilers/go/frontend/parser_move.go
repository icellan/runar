package frontend

import (
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// ParseMove parses a Move-style Rúnar contract and produces the standard AST.
func ParseMove(source []byte, fileName string) *ParseResult {
	// DoS-bound size guard, enforced at every exported parser entry, not
	// just ParseSource. F-177.
	if res := sourceSizeGuardResult(source); res != nil {
		return res
	}
	// X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
	if res := loneCRGuardResult(source); res != nil {
		return res
	}
	return withNestingLimit(func() *ParseResult { return parseMoveSurface(source, fileName) })
}

func parseMoveSurface(source []byte, fileName string) *ParseResult {
	p := &moveParser{
		fileName: fileName,
	}

	tokens := p.tokenize(string(source))
	p.tokens = tokens
	p.pos = 0

	contract, err := p.parseModule()
	if err != nil {
		return &ParseResult{Errors: []Diagnostic{{Message: err.Error(), Severity: SeverityError}}}
	}
	p.errors = append(p.errors, p.idents.collisionDiagnostics()...)
	if len(p.errors) > 0 {
		return &ParseResult{Contract: contract, Errors: p.errors}
	}
	return &ParseResult{Contract: contract}
}

// ---------------------------------------------------------------------------
// Token types (reusing a similar model to the Solidity parser)
// ---------------------------------------------------------------------------

type moveTokenKind int

const (
	moveTokEOF moveTokenKind = iota
	moveTokIdent
	moveTokNumber
	moveTokString
	moveTokLBrace    // {
	moveTokRBrace    // }
	moveTokLParen    // (
	moveTokRParen    // )
	moveTokLBracket  // [
	moveTokRBracket  // ]
	moveTokSemicolon // ;
	moveTokComma     // ,
	moveTokDot       // .
	moveTokColon     // :
	moveTokColonColon // ::
	moveTokAssign    // =
	moveTokEqEq      // ==
	moveTokNotEq     // !=
	moveTokLt        // <
	moveTokLtEq      // <=
	moveTokGt        // >
	moveTokGtEq      // >=
	moveTokPlus      // +
	moveTokMinus     // -
	moveTokStar      // *
	moveTokSlash     // /
	moveTokPercent   // %
	moveTokBang      // !
	moveTokTilde     // ~
	moveTokAmp       // &
	moveTokPipe      // |
	moveTokCaret     // ^
	moveTokAmpAmp    // &&
	moveTokPipePipe  // ||
	moveTokPlusPlus  // (not native in Move, but we support it for flexibility)
	moveTokMinusMinus
	moveTokPlusEq    // +=
	moveTokMinusEq   // -=
	moveTokStarEq    // *=
	moveTokSlashEq   // /=
	moveTokPercentEq // %=
	moveTokQuestion  // ?
	moveTokArrow     // ->
	moveTokShl       // <<
	moveTokShr       // >>
	moveTokHash      // `#` directly before `[` (N-093 attribute opener)
)

// moveAttribute (N-093) is one parsed `#[...]` attribute (see parseAttributes).
// kind is "embed_always" or "sighash"; flags is the sighash flag text, nil
// when malformed.
type moveAttribute struct {
	kind  string
	flags *string
	loc   SourceLocation
}

type moveToken struct {
	kind  moveTokenKind
	value string
	line  int
	col   int
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

type moveParser struct {
	fileName string
	tokens   []moveToken
	pos      int
	errors   []Diagnostic

	// F-017: declared (spelling, Rúnar name) pairs.
	idents declaredIdents

	// nest is F-213 measure (A): parse nesting.
	nest nestingCounter
}

func (p *moveParser) addError(msg string) {
	p.errors = append(p.errors, Diagnostic{Message: msg, Severity: SeverityError})
}

func (p *moveParser) tokenize(source string) []moveToken {
	var tokens []moveToken
	line := 1
	col := 0
	i := 0

	for i < len(source) {
		ch := source[i]

		// Newlines
		if ch == '\n' {
			line++
			col = 0
			i++
			continue
		}
		if ch == '\r' {
			i++
			if i < len(source) && source[i] == '\n' {
				i++
			}
			line++
			col = 0
			continue
		}

		// Whitespace
		if ch == ' ' || ch == '\t' {
			i++
			col++
			continue
		}

		// Single-line comment
		if i+1 < len(source) && ch == '/' && source[i+1] == '/' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}

		// Multi-line comment. F-0183: block comments nest, as in the Move
		// compiler: each `/*` opens a level and each `*/` closes one, so a
		// function commented out around an inner comment stays commented
		// out. A comment still open at end of file is refused.
		if i+1 < len(source) && ch == '/' && source[i+1] == '*' {
			openLine, openCol := line, col
			i += 2
			col += 2
			depth := 1
			for depth > 0 && i < len(source) {
				if i+1 < len(source) && source[i] == '/' && source[i+1] == '*' {
					depth++
					i += 2
					col += 2
					continue
				}
				if i+1 < len(source) && source[i] == '*' && source[i+1] == '/' {
					depth--
					i += 2
					col += 2
					continue
				}
				if source[i] == '\n' {
					line++
					col = 0
				} else {
					col++
				}
				i++
			}
			if depth > 0 {
				p.errors = append(p.errors, lexDiag(UnterminatedBlockCommentMsg, p.fileName, openLine, openCol))
			}
			continue
		}

		startCol := col

		// N-093: `#[` opens an attribute (`#[embed_always]`, `#[sighash(...)]`).
		// A `#` not followed by `[` is refused below like any unknown character.
		if ch == '#' && i+1 < len(source) && source[i+1] == '[' {
			tokens = append(tokens, moveToken{kind: moveTokHash, value: "#", line: line, col: startCol})
			i++
			col++
			continue
		}

		// String literals
		if ch == '"' || ch == '\'' {
			quote := ch
			i++
			col++
			start := i
			// F-011: a literal that reaches a line break (escaped or not) or
			// end of file is unterminated; it must never run on into the
			// following lines.
			for i < len(source) && source[i] != quote && source[i] != '\n' && source[i] != '\r' {
				if source[i] == '\\' {
					if i+1 >= len(source) || source[i+1] == '\n' || source[i+1] == '\r' {
						i++
						col++
						break
					}
					i++
					col++
				}
				i++
				col++
			}
			val := source[start:i]
			if i < len(source) && source[i] == quote {
				i++ // skip closing quote
				col++
				// N-019: this surface has no quoted literal; a terminated one
				// is refused as an unexpected character (as the TS reference).
				p.errors = append(p.errors, lexDiag(fmt.Sprintf("Unexpected character '%c'", quote), p.fileName, line, startCol))
			} else {
				p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, line, startCol))
			}
			tokens = append(tokens, moveToken{kind: moveTokString, value: val, line: line, col: startCol})
			continue
		}

		// Numbers
		if ch >= '0' && ch <= '9' {
			if ch == '0' && i+1 < len(source) && source[i+1] == 'x' {
				// F-026: a lowercase `0x` is a ByteString literal on this
				// surface, whatever its length (as the TS reference; an odd
				// length is refused downstream).
				i += 2
				col += 2
				hexStart := i
				for i < len(source) && moveIsHexDigit(source[i]) {
					i++
					col++
				}
				tokens = append(tokens, moveToken{kind: moveTokString, value: source[hexStart:i], line: line, col: startCol})
				continue
			}
			// F-026: the whole glued [0-9A-Za-z_] run is one Move literal.
			end := scanNumberEnd(source, i)
			text := source[i:end]
			col += end - i
			i = end
			value := "0"
			if lit := parseIntLiteral("move", text); lit != nil {
				value = lit.Value.String()
			} else {
				p.errors = append(p.errors, lexDiag(invalidIntegerLiteralMsg("move", text), p.fileName, line, startCol))
			}
			tokens = append(tokens, moveToken{kind: moveTokNumber, value: value, line: line, col: startCol})
			continue
		}

		// Identifiers and keywords
		if moveIsIdentStart(ch) {
			start := i
			for i < len(source) && moveIsIdentPart(source[i]) {
				i++
				col++
			}
			// Handle assert! and assert_eq! macros
			if i < len(source) && source[i] == '!' {
				tokens = append(tokens, moveToken{kind: moveTokIdent, value: source[start:i] + "!", line: line, col: startCol})
				i++ // skip '!'
				col++
				continue
			}
			tokens = append(tokens, moveToken{kind: moveTokIdent, value: source[start:i], line: line, col: startCol})
			continue
		}

		// Two-character operators
		if i+1 < len(source) {
			two := source[i : i+2]
			var twoKind moveTokenKind
			found := true
			switch two {
			case "::":
				twoKind = moveTokColonColon
			case "==":
				twoKind = moveTokEqEq
			case "!=":
				twoKind = moveTokNotEq
			case "<=":
				twoKind = moveTokLtEq
			case ">=":
				twoKind = moveTokGtEq
			case "&&":
				twoKind = moveTokAmpAmp
			case "||":
				twoKind = moveTokPipePipe
			case "++":
				twoKind = moveTokPlusPlus
			case "--":
				twoKind = moveTokMinusMinus
			case "+=":
				twoKind = moveTokPlusEq
			case "-=":
				twoKind = moveTokMinusEq
			case "*=":
				twoKind = moveTokStarEq
			case "/=":
				twoKind = moveTokSlashEq
			case "%=":
				twoKind = moveTokPercentEq
			case "->":
				twoKind = moveTokArrow
			case "<<":
				twoKind = moveTokShl
			case ">>":
				twoKind = moveTokShr
			default:
				found = false
			}
			if found {
				tokens = append(tokens, moveToken{kind: twoKind, value: two, line: line, col: startCol})
				i += 2
				col += 2
				continue
			}
		}

		// Single-character operators
		var oneKind moveTokenKind
		oneFound := true
		switch ch {
		case '{':
			oneKind = moveTokLBrace
		case '}':
			oneKind = moveTokRBrace
		case '(':
			oneKind = moveTokLParen
		case ')':
			oneKind = moveTokRParen
		case '[':
			oneKind = moveTokLBracket
		case ']':
			oneKind = moveTokRBracket
		case ';':
			oneKind = moveTokSemicolon
		case ',':
			oneKind = moveTokComma
		case '.':
			oneKind = moveTokDot
		case ':':
			oneKind = moveTokColon
		case '=':
			oneKind = moveTokAssign
		case '<':
			oneKind = moveTokLt
		case '>':
			oneKind = moveTokGt
		case '+':
			oneKind = moveTokPlus
		case '-':
			oneKind = moveTokMinus
		case '*':
			oneKind = moveTokStar
		case '/':
			oneKind = moveTokSlash
		case '%':
			oneKind = moveTokPercent
		case '!':
			oneKind = moveTokBang
		case '~':
			oneKind = moveTokTilde
		case '&':
			oneKind = moveTokAmp
		case '|':
			oneKind = moveTokPipe
		case '^':
			oneKind = moveTokCaret
		case '?':
			oneKind = moveTokQuestion
		default:
			oneFound = false
		}

		if oneFound {
			tokens = append(tokens, moveToken{kind: oneKind, value: string(ch), line: line, col: startCol})
			i++
			col++
			continue
		}

		// N-214: an unrecognised character (including a `#` not followed by
		// `[`) is refused, as the TS reference does, rather than skipped:
		// skipping compiled `a + § b` as `a + b`.
		d, size := unexpectedCharDiag(source, i, p.fileName, line, startCol)
		p.errors = append(p.errors, d)
		i += size
		col++
	}

	tokens = append(tokens, moveToken{kind: moveTokEOF, value: "", line: line, col: col})
	return tokens
}

func moveIsHexDigit(ch byte) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

func moveIsIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func moveIsIdentPart(ch byte) bool {
	return moveIsIdentStart(ch) || (ch >= '0' && ch <= '9')
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------

func (p *moveParser) peek() moveToken {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return moveToken{kind: moveTokEOF}
}

func (p *moveParser) advance() moveToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

// moveTokText is how a kind passed to expect is written in source (F-0944).
var moveTokText = map[moveTokenKind]string{
	moveTokColon:     ":",
	moveTokComma:     ",",
	moveTokGt:        ">",
	moveTokIdent:     "identifier",
	moveTokLBrace:    "{",
	moveTokLBracket:  "[",
	moveTokLParen:    "(",
	moveTokNumber:    "number",
	moveTokRBrace:    "}",
	moveTokRBracket:  "]",
	moveTokRParen:    ")",
	moveTokSemicolon: ";",
}

func (p *moveParser) expect(kind moveTokenKind) moveToken {
	tok := p.advance()
	if tok.kind != kind {
		p.errors = append(p.errors, lexDiag(expectedTokenMessage(moveTokText[kind], tok.value), p.fileName, tok.line, tok.col))
	}
	return tok
}

func (p *moveParser) expectIdent(value string) moveToken {
	tok := p.advance()
	if tok.kind != moveTokIdent || tok.value != value {
		p.addError(fmt.Sprintf("line %d: expected '%s', got %q", tok.line, value, tok.value))
	}
	return tok
}

func (p *moveParser) check(kind moveTokenKind) bool {
	return p.peek().kind == kind
}

func (p *moveParser) checkIdent(value string) bool {
	tok := p.peek()
	return tok.kind == moveTokIdent && tok.value == value
}

func (p *moveParser) match(kind moveTokenKind) bool {
	if p.check(kind) {
		p.advance()
		return true
	}
	return false
}

func (p *moveParser) matchIdent(value string) bool {
	if p.checkIdent(value) {
		p.advance()
		return true
	}
	return false
}

func (p *moveParser) loc() SourceLocation {
	tok := p.peek()
	return SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}
}

// ---------------------------------------------------------------------------
// Name conversion: snake_case to camelCase
// ---------------------------------------------------------------------------

func snakeToCamel(s string) string {
	parts := strings.Split(s, "_")
	if len(parts) <= 1 {
		return s
	}
	var result strings.Builder
	result.Grow(len(s))
	result.WriteString(parts[0])
	for _, part := range parts[1:] {
		if len(part) > 0 {
			result.WriteRune(unicode.ToUpper(rune(part[0])))
			result.WriteString(part[1:])
		}
	}
	return result.String()
}

// moveBuiltinMap maps Move-style snake_case builtins to Rúnar camelCase.
var moveBuiltinMap = map[string]string{
	"check_sig":       "checkSig",
	"check_multi_sig": "checkMultiSig",
	"check_preimage":  "checkPreimage",
	"hash_160":        "hash160",
	"hash_256":        "hash256",
	"sha_256":         "sha256",
	"ripemd_160":      "ripemd160",
	"num_2_bin":       "num2bin",
	"bin_2_num":       "bin2num",
	"reverse_bytes":   "reverseBytes",
	"hash160":         "hash160",
	"hash256":         "hash256",
	"sha256":          "sha256",
	"ripemd160":       "ripemd160",
	"num2bin":         "num2bin",
	"bin2num":         "bin2num",
	"abs":             "abs",
	"min":             "min",
	"max":             "max",
	"within":          "within",
	"len":             "len",
	"pack":            "pack",
	"unpack":          "unpack",
	// Post-quantum signature verification (FIPS 205 SLH-DSA parameter sets).
	// Both snake_case and pre-camelCased forms are accepted.
	"verify_wots":              "verifyWOTS",
	"verifyWots":               "verifyWOTS",
	"verifyWOTS":               "verifyWOTS",
	"verify_wots_plus":         "verifyWOTSPlus",
	"verifyWotsPlus":           "verifyWOTSPlus",
	"verifyWOTSPlus":           "verifyWOTSPlus",
	"verify_slhdsa_sha2_128s":  "verifySLHDSA_SHA2_128s",
	"verify_slh_dsa_sha2_128s": "verifySLHDSA_SHA2_128s",
	"verifySlhdsaSha2128s":     "verifySLHDSA_SHA2_128s",
	"verifySlhDsaSha2128s":     "verifySLHDSA_SHA2_128s",
	"verify_slhdsa_sha2_128f":  "verifySLHDSA_SHA2_128f",
	"verify_slh_dsa_sha2_128f": "verifySLHDSA_SHA2_128f",
	"verifySlhdsaSha2128f":     "verifySLHDSA_SHA2_128f",
	"verifySlhDsaSha2128f":     "verifySLHDSA_SHA2_128f",
	"verify_slhdsa_sha2_192s":  "verifySLHDSA_SHA2_192s",
	"verify_slh_dsa_sha2_192s": "verifySLHDSA_SHA2_192s",
	"verifySlhdsaSha2192s":     "verifySLHDSA_SHA2_192s",
	"verifySlhDsaSha2192s":     "verifySLHDSA_SHA2_192s",
	"verify_slhdsa_sha2_192f":  "verifySLHDSA_SHA2_192f",
	"verify_slh_dsa_sha2_192f": "verifySLHDSA_SHA2_192f",
	"verifySlhdsaSha2192f":     "verifySLHDSA_SHA2_192f",
	"verifySlhDsaSha2192f":     "verifySLHDSA_SHA2_192f",
	"verify_slhdsa_sha2_256s":  "verifySLHDSA_SHA2_256s",
	"verify_slh_dsa_sha2_256s": "verifySLHDSA_SHA2_256s",
	"verifySlhdsaSha2256s":     "verifySLHDSA_SHA2_256s",
	"verifySlhDsaSha2256s":     "verifySLHDSA_SHA2_256s",
	"verify_slhdsa_sha2_256f":  "verifySLHDSA_SHA2_256f",
	"verify_slh_dsa_sha2_256f": "verifySLHDSA_SHA2_256f",
	"verifySlhdsaSha2256f":     "verifySLHDSA_SHA2_256f",
	"verifySlhDsaSha2256f":     "verifySLHDSA_SHA2_256f",
	// P-256 EC builtins
	"p256_add":               "p256Add",
	"p256_mul":               "p256Mul",
	"p256_mul_gen":           "p256MulGen",
	"p256_negate":            "p256Negate",
	"p256_on_curve":          "p256OnCurve",
	"p256_encode_compressed": "p256EncodeCompressed",
	"verify_ecdsa_p256":      "verifyECDSA_P256",
	// P-384 EC builtins
	"p384_add":               "p384Add",
	"p384_mul":               "p384Mul",
	"p384_mul_gen":           "p384MulGen",
	"p384_negate":            "p384Negate",
	"p384_on_curve":          "p384OnCurve",
	"p384_encode_compressed": "p384EncodeCompressed",
	"verify_ecdsa_p384":      "verifyECDSA_P384",
	// Pre-camelCased forms also accepted (matches the canonical TS Move parser,
	// whose regex preserves the literal `_P` boundary).
	"verifyECDSA_P256":        "verifyECDSA_P256",
	"verifyECDSA_P384":        "verifyECDSA_P384",
}

func moveMapBuiltin(name string) string {
	if mapped, ok := moveBuiltinMap[name]; ok {
		return mapped
	}
	return snakeToCamel(name)
}

// moveMapType maps Move-style type names to Rúnar types.
func moveMapType(name string) TypeNode {
	switch name {
	// R-183: `Bigint` is accepted here for parity with the other six tiers.
	case "u64", "u128", "u256", "Int", "Bigint":
		return PrimitiveType{Name: "bigint"}
	case "bool", "Bool":
		return PrimitiveType{Name: "boolean"}
	case "vector", "Bytes":
		return PrimitiveType{Name: "ByteString"}
	case "address":
		return PrimitiveType{Name: "Addr"}
	}
	// Handle snake_case type conversions
	camel := snakeToCamel(name)
	if IsPrimitiveType(camel) {
		return PrimitiveType{Name: camel}
	}
	if IsPrimitiveType(name) {
		return PrimitiveType{Name: name}
	}
	return CustomType{Name: camel}
}

// ---------------------------------------------------------------------------
// Module parsing
// ---------------------------------------------------------------------------

func (p *moveParser) parseModule() (*ContractNode, error) {
	// F-0424: `use` lines go inside the module.
	for p.checkIdent("use") {
		p.errors = append(p.errors, lexDiag(OutsideContractMsg, p.fileName, p.peek().line, p.peek().col))
		p.skipUseDecl()
	}

	// `unsafe module Name { ... }` marks an UnsafeSmartContract — the
	// asm-escape-hatch base class. Plain `module Name { ... }` infers
	// SmartContract / StatefulSmartContract structurally as before.
	isUnsafe := p.matchIdent("unsafe")

	// module Name { ... }
	// N-490: the synthesized constructor is anchored at the first struct's
	// `struct` keyword (the `resource` token when it stands alone), or at
	// `module` when the contract declares no struct.
	ctorLoc := p.loc()
	sawStruct := false
	if !p.matchIdent("module") {
		return nil, fmt.Errorf("expected 'module' keyword")
	}

	nameTok := p.expect(moveTokIdent)
	moduleName := nameTok.value

	p.expect(moveTokLBrace)

	// Parse module body
	var properties []PropertyNode
	var methods []MethodNode
	parentClass := "SmartContract" // default
	if isUnsafe {
		parentClass = "UnsafeSmartContract"
	}
	unknownEnd := -1 // where the last run of unknown tokens ended

	for !p.check(moveTokRBrace) && !p.check(moveTokEOF) {
		// N-093: attributes before a function (`#[sighash(...)]`). Anything
		// else they precede reads neither directive, so each one is refused.
		attrs := p.parseAttributes()
		if len(attrs) > 0 && !p.checkIdent("public") && !p.checkIdent("fun") {
			p.reportLostAttributes(attrs)
		}

		// Skip use declarations inside the module
		if p.checkIdent("use") {
			p.skipUseDecl()
			continue
		}

		// resource struct or struct
		if p.checkIdent("resource") || p.checkIdent("struct") {
			isStateful := p.checkIdent("resource")
			kindLoc := p.loc()
			if isStateful {
				p.advance() // skip "resource"
				if !isUnsafe {
					parentClass = "StatefulSmartContract"
				}
				if p.checkIdent("struct") {
					kindLoc = p.loc()
				}
			}
			if !sawStruct {
				sawStruct = true
				ctorLoc = kindLoc
			} else {
				p.errors = append(p.errors, lexDiag(MoveSecondStructMsg, p.fileName, kindLoc.Line, kindLoc.Column))
			}
			props, namesStateful := p.parseMoveStruct()
			if namesStateful && !isUnsafe {
				parentClass = "StatefulSmartContract"
			}
			properties = append(properties, props...)
			for _, prop := range props {
				if !prop.Readonly && !isUnsafe {
					parentClass = "StatefulSmartContract"
				}
			}
			continue
		}

		// public fun or fun
		if p.checkIdent("public") || p.checkIdent("fun") {
			method, hasMutRecv := p.parseMoveFunction(attrs)
			if hasMutRecv && !isUnsafe {
				parentClass = "StatefulSmartContract"
			}
			methods = append(methods, method)
			continue
		}

		// F-0424: one error for a run of unknown tokens.
		if p.pos != unknownEnd {
			p.errors = append(p.errors, lexDiag(MoveUnknownItemMsg, p.fileName, p.peek().line, p.peek().col))
		}
		p.advance()
		unknownEnd = p.pos
	}

	p.expect(moveTokRBrace)
	if t := p.peek(); t.kind != moveTokEOF {
		p.errors = append(p.errors, lexDiag(OutsideContractMsg, p.fileName, t.line, t.col))
	}

	// Build constructor from properties
	constructor := p.buildMoveConstructor(properties, ctorLoc)

	return &ContractNode{
		Name:        moduleName,
		ParentClass: parentClass,
		Properties:  properties,
		Constructor: constructor,
		Methods:     methods,
		SourceFile:  p.fileName,
	}, nil
}

func (p *moveParser) skipUseDecl() {
	// use path::to::module::{Type1, Type2};
	for !p.check(moveTokSemicolon) && !p.check(moveTokEOF) {
		p.advance()
	}
	p.match(moveTokSemicolon)
}

// ---------------------------------------------------------------------------
// Struct parsing
// ---------------------------------------------------------------------------

// parseMoveStruct returns the properties, and whether `has` names
// StatefulSmartContract as the base class (F-0455).
func (p *moveParser) parseMoveStruct() ([]PropertyNode, bool) {
	p.expectIdent("struct")

	// struct name
	p.expect(moveTokIdent) // skip struct name (same as module name)

	// Optional: has key, store, copy, drop abilities
	namesStateful := false
	if p.checkIdent("has") {
		p.advance()
		for p.peek().kind == moveTokIdent || p.peek().kind == moveTokComma {
			if p.advance().value == "StatefulSmartContract" {
				namesStateful = true
			}
		}
	}

	p.expect(moveTokLBrace)

	var props []PropertyNode
	for !p.check(moveTokRBrace) && !p.check(moveTokEOF) {
		// N-093: `#[embed_always]` before a field is the native spelling of
		// `@embedAlways`; `#[sighash(...)]` here annotates nothing.
		embedAlways := false
		for _, attr := range p.parseAttributes() {
			if attr.kind == "embed_always" {
				embedAlways = true
			} else {
				p.reportLostAttributes([]moveAttribute{attr})
			}
		}
		nameTok := p.expect(moveTokIdent)
		fieldName := p.idents.declare(nameTok.value, snakeToCamel(nameTok.value))

		p.expect(moveTokColon)

		// Fields marked `&mut T` become mutable properties on the contract.
		// Plain `T` or `&T` are readonly.
		readonly := true
		if p.check(moveTokAmp) {
			p.advance()
			if p.matchIdent("mut") {
				readonly = false
			}
		}

		typeNode := p.parseMoveTypeNode()

		// Optional initializer: = value
		var initializer Expression
		if p.match(moveTokAssign) {
			initializer = p.parseMoveExpression()
		}

		props = append(props, PropertyNode{
			Name:           fieldName,
			Type:           typeNode,
			Readonly:       readonly,
			Initializer:    initializer,
			EmbedAlways:    embedAlways,
			SourceLocation: p.loc(),
		})

		p.match(moveTokComma)
	}

	p.expect(moveTokRBrace)
	return props, namesStateful
}

func (p *moveParser) parseMoveTypeName() string {
	// Handle & references
	if p.match(moveTokAmp) {
		// &mut or &
		if p.matchIdent("mut") {
			// &mut Type
		}
	}

	nameTok := p.expect(moveTokIdent)
	name := nameTok.value

	// Handle path types: module::Type
	for p.match(moveTokColonColon) {
		nextTok := p.expect(moveTokIdent)
		name = nextTok.value // use the final component
	}

	if name != "FixedArray" && p.check(moveTokLt) {
		msg := fmt.Sprintf("type '%s' takes no type arguments", name)
		if name == "vector" {
			msg = MoveNoVectorMsg
		}
		p.errors = append(p.errors, lexDiag(msg, p.fileName, nameTok.line, nameTok.col))
	}

	// Handle generic types: Type<T>
	if p.match(moveTokLt) {
		depth := 1
		for depth > 0 && !p.check(moveTokEOF) {
			if p.check(moveTokLt) {
				depth++
				p.advance()
				continue
			}
			if p.check(moveTokGt) {
				depth--
				p.advance()
				continue
			}
			if p.check(moveTokShr) {
				// `>>` closes two nested generic argument lists at once.
				depth -= 2
				if depth < 0 {
					depth = 0
				}
				p.advance()
				continue
			}
			p.advance()
		}
	}

	return name
}

// parseMoveTypeNode parses a Move-style type into a TypeNode, including
// nested `FixedArray<T, N>` generics. The Move lexer eagerly forms `>>`
// as a shift token, so when a generic argument list close encounters
// `>>` we split it in place into two `>` tokens.
func (p *moveParser) parseMoveTypeNode() TypeNode {
	// Handle & references
	if p.match(moveTokAmp) {
		if p.matchIdent("mut") {
			// &mut Type
		}
	}

	nameTok := p.expect(moveTokIdent)
	name := nameTok.value

	// Handle path types: module::Type
	for p.match(moveTokColonColon) {
		nextTok := p.expect(moveTokIdent)
		name = nextTok.value
	}

	// FixedArray<T, N> — nestable. Closes split `>>` shift tokens.
	if name == "FixedArray" && p.check(moveTokLt) {
		p.advance() // <
		inner := nested(&p.nest, p.loc(), p.parseMoveTypeNode)
		p.expect(moveTokComma)
		lenTok := p.expect(moveTokNumber)
		length := 0
		if bi := new(big.Int); bi != nil {
			if _, ok := bi.SetString(lenTok.value, 0); ok && bi.IsInt64() && bi.Sign() >= 0 {
				length = int(bi.Int64())
			} else {
				p.addError(fmt.Sprintf("FixedArray length must be a non-negative integer literal, got %q", lenTok.value))
			}
		}
		p.consumeMoveGenericClose()
		return FixedArrayType{Element: inner, Length: length}
	}

	if name == "vector" && p.check(moveTokLt) {
		p.errors = append(p.errors, lexDiag(MoveNoVectorMsg, p.fileName, nameTok.line, nameTok.col))
		p.advance() // <
		nested(&p.nest, p.loc(), p.parseMoveTypeNode)
		p.consumeMoveGenericClose()
		return PrimitiveType{Name: "ByteString"}
	}

	// F-0723: no other type takes arguments. Skip them after the error.
	if p.check(moveTokLt) {
		p.errors = append(p.errors, lexDiag(fmt.Sprintf("type '%s' takes no type arguments", name), p.fileName, nameTok.line, nameTok.col))
		p.advance()
		depth := 1
		for depth > 0 && !p.check(moveTokEOF) {
			if p.check(moveTokLt) {
				depth++
				p.advance()
				continue
			}
			if p.check(moveTokGt) {
				depth--
				p.advance()
				continue
			}
			if p.check(moveTokShr) {
				depth -= 2
				if depth < 0 {
					depth = 0
				}
				p.advance()
				continue
			}
			p.advance()
		}
	}

	return moveMapType(name)
}

// consumeMoveGenericClose closes a generic-argument list. Accepts either
// a plain `>` or splits a `>>` shift token in place into two `>` so that
// an enclosing generic close can consume the second half.
func (p *moveParser) consumeMoveGenericClose() {
	if p.check(moveTokGt) {
		p.advance()
		return
	}
	if p.check(moveTokShr) {
		// Mutate the current `>>` into `>` in place — the next close will
		// consume the remaining `>`.
		tok := &p.tokens[p.pos]
		tok.kind = moveTokGt
		tok.value = ">"
		tok.col++
		return
	}
	p.expect(moveTokGt)
}

// ---------------------------------------------------------------------------
// Function parsing
// ---------------------------------------------------------------------------

// parseAttributes (N-093) parses `#[...]` attributes. Only `#[embed_always]`
// and `#[sighash(FLAGS)]` exist; any other attribute is refused (it would
// otherwise be ignored). For `sighash`, flags is the `|`-joined identifier
// list, or nil when the parentheses hold anything else or are missing.
// Mirrors parseAttributes in the TS reference (01-parse-move.ts).
func (p *moveParser) parseAttributes() []moveAttribute {
	var attrs []moveAttribute
	for p.check(moveTokHash) {
		loc := p.loc()
		p.advance()
		p.expect(moveTokLBracket)
		name := ""
		if p.check(moveTokIdent) {
			name = p.advance().value
		}
		var flags *string
		hasArgs := false
		if p.check(moveTokLParen) {
			hasArgs = true
			p.advance()
			text := ""
			ok := true
			depth := 1
			for !p.check(moveTokEOF) {
				t := p.peek()
				if t.kind == moveTokLParen {
					depth++
				}
				if t.kind == moveTokRParen {
					depth--
					if depth == 0 {
						break
					}
				}
				if t.kind == moveTokIdent || t.kind == moveTokPipe {
					text += t.value
				} else {
					ok = false
				}
				p.advance()
			}
			p.expect(moveTokRParen)
			if ok {
				flags = nativeSighashSpec(text)
			}
		}
		for !p.check(moveTokRBracket) && !p.check(moveTokEOF) {
			p.advance()
		}
		p.expect(moveTokRBracket)
		switch {
		case name == "embed_always" && !hasArgs:
			attrs = append(attrs, moveAttribute{kind: "embed_always", loc: loc})
		case name == "sighash":
			attrs = append(attrs, moveAttribute{kind: "sighash", flags: flags, loc: loc})
		default:
			shown := name
			if hasArgs {
				shown += "(...)"
			}
			errLoc := loc
			p.errors = append(p.errors, Diagnostic{Message: unknownMoveAttributeMessage(shown), Severity: SeverityError, Loc: &errLoc})
		}
	}
	return attrs
}

// reportLostAttributes (N-093) refuses each attribute that annotates nothing
// that reads it.
func (p *moveParser) reportLostAttributes(attrs []moveAttribute) {
	for _, attr := range attrs {
		directive := "@embedAlways"
		if attr.kind == "sighash" {
			directive = "@sighash"
		}
		errLoc := attr.loc
		p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg(directive), Severity: SeverityError, Loc: &errLoc})
	}
}

func (p *moveParser) parseMoveFunction(attrs []moveAttribute) (MethodNode, bool) {
	loc := p.loc()
	visibility := "private"

	if p.matchIdent("public") {
		visibility = "public"
	}

	p.expectIdent("fun")

	nameTok := p.expect(moveTokIdent)
	name := p.idents.declare(nameTok.value, snakeToCamel(nameTok.value))

	params, hasMutRecv := p.parseMoveParams()

	// Optional return type: : Type
	hasReturnType := false
	var returnType TypeNode
	if p.match(moveTokColon) {
		// N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
		rt := p.parseMoveTypeNode()
		if d := UnknownReturnTypeDiagnostic(rt, name, loc, visibility == "public"); d != nil {
			p.errors = append(p.errors, *d)
		}
		returnType = DeclaredReturnType(rt)
		hasReturnType = true
	}

	body := p.parseMoveBlock()
	// Every nested block folded itself on the way up, so a stub that survives
	// to here — at ANY depth — is a `while` the bounded-loop model cannot
	// represent. Refuse it rather than lower a dummy iterator.
	p.reportUnfoldedMoveWhiles(body)

	// Move allows an implicit return of the final expression when the function
	// declares a return type. Convert the trailing expression statement into
	// an explicit return so downstream type inference can see it.
	// N-511: also through the arms of a trailing if/else.
	if hasReturnType {
		promoteTailReturns(body, true)
	}

	// N-093: `#[sighash(FLAGS)]` on the function; `#[embed_always]` here
	// annotates nothing.
	var lost []moveAttribute
	var sighashSpecs []*string
	for _, a := range attrs {
		if a.kind == "sighash" {
			sighashSpecs = append(sighashSpecs, a.flags)
		} else {
			lost = append(lost, a)
		}
	}
	p.reportLostAttributes(lost)
	sighashType, sighashErr := resolveNativeSighash(name, visibility == "public", sighashSpecs)
	if sighashErr != "" {
		errLoc := loc
		p.errors = append(p.errors, Diagnostic{Message: sighashErr, Severity: SeverityError, Loc: &errLoc})
	}

	return MethodNode{
		Name:           name,
		Params:         params,
		Body:           body,
		Visibility:     visibility,
		SighashType:    sighashType,
		ReturnType:     returnType,
		SourceLocation: loc,
	}, hasMutRecv
}

// parseAssertCode skips the optional error code of assert!, which must be an
// integer literal (F-0484).
func (p *moveParser) parseAssertCode() {
	if !p.match(moveTokComma) {
		return
	}
	t := p.peek()
	if _, ok := p.parseMoveExpression().(BigIntLiteral); !ok {
		p.errors = append(p.errors, lexDiag(MoveAssertCodeMsg, p.fileName, t.line, t.col))
	}
}

func (p *moveParser) parseMoveParams() ([]ParamNode, bool) {
	p.expect(moveTokLParen)
	var params []ParamNode
	hasMutRecv := false

	for !p.check(moveTokRParen) && !p.check(moveTokEOF) {
		// Skip &self, self, &mut self, contract: &ContractName
		if p.checkIdent("self") {
			p.advance()
			if p.match(moveTokComma) {
				continue
			}
			break
		}

		// Check for & prefix
		isMut := false
		if p.check(moveTokAmp) {
			p.advance()
			if p.matchIdent("mut") {
				isMut = true
			}
		}

		nameTok := p.expect(moveTokIdent)
		paramName := nameTok.value

		p.expect(moveTokColon)

		// Check for & in type
		if p.check(moveTokAmp) {
			p.advance()
			if p.matchIdent("mut") {
				isMut = true
			}
		}

		typeName := p.parseMoveTypeName()

		// Skip self/contract parameters
		if paramName == "self" || paramName == "contract" {
			if isMut {
				hasMutRecv = true
			}
			if p.match(moveTokComma) {
				continue
			}
			break
		}

		if isMut {
			p.errors = append(p.errors, lexDiag(MoveMutParamMsg, p.fileName, nameTok.line, nameTok.col))
		}

		camelName := p.idents.declare(paramName, snakeToCamel(paramName))
		params = append(params, ParamNode{
			Name: camelName,
			Type: moveMapType(typeName),
		})

		if !p.match(moveTokComma) {
			break
		}
	}

	p.expect(moveTokRParen)
	return params, hasMutRecv
}

// ---------------------------------------------------------------------------
// Block parsing
// ---------------------------------------------------------------------------

func (p *moveParser) parseMoveBlock() []Statement {
	p.expect(moveTokLBrace)
	var stmts []Statement
	for !p.check(moveTokRBrace) && !p.check(moveTokEOF) {
		// Move permits stray semicolons as empty-statement terminators after a
		// block-valued expression (e.g. `};` after an if/while body). Skip them
		// so they don't break parsing.
		if p.match(moveTokSemicolon) {
			continue
		}
		stmt := p.parseMoveStatement()
		if stmt != nil {
			stmts = append(stmts, stmt)
		}
	}
	p.expect(moveTokRBrace)
	return foldMoveWhileAsFor(stmts)
}

// moveWhileStubIter is the iterator name parseMoveWhile gives the synthetic
// ForStmt it emits for a `while` that has not yet been folded into a counting
// loop. It is a placeholder, never a real induction variable —
// reportUnfoldedMoveWhiles refuses any that survives the fold.
const moveWhileStubIter = "_w"

// moveWhileShapeDiagnostic is emitted for a `while` that is not a
// representable bounded counting loop.
const moveWhileShapeDiagnostic = "Move `while` must be a bounded counting loop: " +
	"`let i = K; while (i < N) { ...; i = i + 1; }`, or the counting-down form " +
	"`let i = K; while (i > N) { ...; i = i - 1; }`. The iterator declaration, " +
	"the comparison direction and a unit step must all agree."

// foldMoveWhileAsFor folds the canonical Move bounded-loop patterns
//
//	let i: Int = K;          let i: Int = K;
//	while (i < N) {          while (i > N) {
//	  ...                      ...
//	  i = i + 1;               i = i - 1;
//	}                        }
//
// into a single ForStmt whose init/condition/update match what TypeScript's
// native for-loop would produce, so downstream ANF lowering emits identical
// bounded-loop IR across all formats.
//
// The COUNTING-DOWN column used to be missing: the fold matched `i = i + …`
// only, so `i = i - 1` fell through to the unfolded stub — a ForStmt over the
// dummy iterator `_w = 0` — and ANF lowering read start 0 off the dummy,
// inferred step -1 from the `>`, and computed a trip count of 0. The loop
// body, and every assertion in it, was dropped with no diagnostic.
//
// The step must be a literal 1 whose SIGN agrees with the comparison
// direction. `i = i + 2` used to fold to `i++` and silently run the wrong
// iterator values; `i = i - 1` under `i < N` never terminates.
func foldMoveWhileAsFor(stmts []Statement) []Statement {
	if len(stmts) == 0 {
		return stmts
	}
	out := make([]Statement, 0, len(stmts))
	for i := 0; i < len(stmts); i++ {
		s := stmts[i]
		if i+1 < len(stmts) {
			if decl, ok := s.(VariableDeclStmt); ok {
				if stub, ok2 := stmts[i+1].(ForStmt); ok2 && isMoveWhileStub(stub) {
					if folded, ok3 := foldMoveCountingWhile(decl, stub); ok3 {
						out = append(out, folded)
						i++ // skip consumed while
						continue
					}
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// isMoveWhileStub reports whether stmt is the synthetic shape parseMoveWhile
// emits for an unfolded `while`.
func isMoveWhileStub(stmt ForStmt) bool {
	return stmt.Init.Name == moveWhileStubIter
}

// foldMoveCountingWhile folds decl + a `while` stub into a real counting
// ForStmt, reporting false when the pair is not a representable counting loop.
func foldMoveCountingWhile(decl VariableDeclStmt, stub ForStmt) (Statement, bool) {
	iterName := decl.Name
	// N-115: `while (5 > i)` folds exactly like `while (i < 5)`.
	cond, ok := normalizeLoopCondition(stub.Condition, iterName).(BinaryExpr)
	if !ok {
		return nil, false
	}
	if leftID, lok := cond.Left.(Identifier); !lok || leftID.Name != iterName {
		return nil, false
	}

	// `<`/`<=` counts up, `>`/`>=` counts down. Any other comparison is not a
	// loop bound the unrolled model can represent.
	var ascending bool
	switch cond.Op {
	case "<", "<=":
		ascending = true
	case ">", ">=":
		ascending = false
	default:
		return nil, false
	}

	// The step is the last statement of the while body.
	if len(stub.Body) == 0 {
		return nil, false
	}
	last := stub.Body[len(stub.Body)-1]
	assign, ok := last.(AssignmentStmt)
	if !ok {
		return nil, false
	}
	if tgtID, tok := assign.Target.(Identifier); !tok || tgtID.Name != iterName {
		return nil, false
	}
	rhs, ok := assign.Value.(BinaryExpr)
	if !ok || (rhs.Op != "+" && rhs.Op != "-") {
		return nil, false
	}

	isIter := func(e Expression) bool {
		id, iok := e.(Identifier)
		return iok && id.Name == iterName
	}
	isOne := func(e Expression) bool {
		lit, lok := e.(BigIntLiteral)
		return lok && lit.Value != nil && lit.Value.Cmp(big.NewInt(1)) == 0
	}
	// Accept `i + 1`, `1 + i` (addition only) and `i - 1`.
	var unitStep bool
	if rhs.Op == "+" {
		unitStep = (isIter(rhs.Left) && isOne(rhs.Right)) || (isOne(rhs.Left) && isIter(rhs.Right))
	} else {
		unitStep = isIter(rhs.Left) && isOne(rhs.Right)
	}
	if !unitStep {
		return nil, false
	}
	// The step's sign must agree with the comparison direction.
	if ascending != (rhs.Op == "+") {
		return nil, false
	}

	var update Expression
	if ascending {
		update = IncrementExpr{Operand: Identifier{Name: iterName}, Prefix: false}
	} else {
		update = DecrementExpr{Operand: Identifier{Name: iterName}, Prefix: false}
	}

	return ForStmt{
		Init: VariableDeclStmt{
			Name:           iterName,
			Type:           decl.Type,
			Mutable:        true,
			Init:           decl.Init,
			SourceLocation: decl.SourceLocation,
		},
		Condition:      cond,
		Update:         ExpressionStmt{Expr: update, SourceLocation: stub.SourceLocation},
		Body:           stub.Body[:len(stub.Body)-1],
		SourceLocation: stub.SourceLocation,
	}, true
}

// reportUnfoldedMoveWhiles reports every `while` stub that survived the fold,
// at any nesting depth.
//
// A surviving stub is not a loop — it is a ForStmt over a dummy iterator, and
// every downstream pass reads a trip count off it as if it were real.
// Refusing is the only honest outcome.
func (p *moveParser) reportUnfoldedMoveWhiles(stmts []Statement) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case ForStmt:
			if isMoveWhileStub(s) {
				p.addError(moveWhileShapeDiagnostic)
			}
			p.reportUnfoldedMoveWhiles(s.Body)
		case IfStmt:
			p.reportUnfoldedMoveWhiles(s.Then)
			p.reportUnfoldedMoveWhiles(s.Else)
		}
	}
}

// ---------------------------------------------------------------------------
// Statement parsing
// ---------------------------------------------------------------------------

func (p *moveParser) parseMoveStatement() Statement {
	return nestedStatement(&p.nest, p.loc(), p.parseMoveStatementInner)
}

func (p *moveParser) parseMoveStatementInner() Statement {
	loc := p.loc()

	// let [mut] name [: Type] = expr;
	if p.checkIdent("let") {
		return p.parseMoveLetDecl(loc)
	}

	// assert!(expr, code) or assert_eq!(a, b)
	if p.checkIdent("assert!") || p.checkIdent("assert_eq!") {
		return p.parseMoveAssert(loc)
	}

	// if condition { ... } [else { ... }]
	if p.checkIdent("if") {
		return p.parseMoveIf(loc)
	}

	// loop / while / for (Move uses loop/while primarily)
	if p.checkIdent("while") {
		return p.parseMoveWhile(loc)
	}
	if p.checkIdent("loop") {
		return p.parseMoveLoop(loc)
	}

	// return expr;
	if p.checkIdent("return") {
		return p.parseMoveReturn(loc)
	}

	// Expression statement or assignment
	return p.parseMoveExprStatement(loc)
}

func (p *moveParser) parseMoveLetDecl(loc SourceLocation) Statement {
	p.expectIdent("let")

	mutable := false
	if p.matchIdent("mut") {
		mutable = true
	}

	nameTok := p.expect(moveTokIdent)
	varName := p.idents.declare(nameTok.value, snakeToCamel(nameTok.value))

	var typeNode TypeNode
	if p.match(moveTokColon) {
		typeName := p.parseMoveTypeName()
		typeNode = moveMapType(typeName)
	}

	var init Expression
	if p.match(moveTokAssign) {
		init = p.parseMoveExpression()
	} else {
		// F-0260: refused (spec/grammar.md requires an initializer); the
		// zero placeholder only keeps the AST well-formed after the error.
		declLoc := loc
		p.errors = append(p.errors, Diagnostic{Message: MissingInitializerMsg(nameTok.value), Severity: SeverityError, Loc: &declLoc})
		init = BigIntLiteral{Value: big.NewInt(0)}
	}

	p.expect(moveTokSemicolon)

	return VariableDeclStmt{
		Name:           varName,
		Type:           typeNode,
		Mutable:        mutable,
		Init:           init,
		SourceLocation: loc,
	}
}

func (p *moveParser) parseMoveAssert(loc SourceLocation) Statement {
	tok := p.advance() // consume assert! or assert_eq!

	p.expect(moveTokLParen)

	if tok.value == "assert_eq!" {
		// assert_eq!(a, b) -> assert(a === b)
		left := p.parseMoveExpression()
		p.expect(moveTokComma)
		right := p.parseMoveExpression()
		if p.match(moveTokComma) {
			p.errors = append(p.errors, lexDiag(MoveAssertEqCodeMsg, p.fileName, p.peek().line, p.peek().col))
			p.parseMoveExpression()
		}
		p.expect(moveTokRParen)
		p.expect(moveTokSemicolon)

		return ExpressionStmt{
			Expr: CallExpr{
				Callee: Identifier{Name: "assert"},
				Args:   []Expression{BinaryExpr{Op: "===", Left: left, Right: right}},
			},
			SourceLocation: loc,
		}
	}

	// assert!(expr, code)
	expr := p.parseMoveExpression()
	// Skip optional error code
	p.parseAssertCode()
	p.expect(moveTokRParen)
	p.expect(moveTokSemicolon)

	return ExpressionStmt{
		Expr:           CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{expr}},
		SourceLocation: loc,
	}
}

func (p *moveParser) parseMoveIf(loc SourceLocation) Statement {
	p.expectIdent("if")

	// Move uses parens around conditions optionally
	hasParen := p.match(moveTokLParen)
	condition := p.parseMoveExpression()
	if hasParen {
		p.expect(moveTokRParen)
	}

	thenBlock := p.parseMoveBlock()

	var elseBlock []Statement
	if p.matchIdent("else") {
		if p.checkIdent("if") {
			elseLoc := p.loc()
			elseStmt := nested(&p.nest, elseLoc, func() Statement { return p.parseMoveIf(elseLoc) })
			elseBlock = []Statement{elseStmt}
		} else {
			elseBlock = p.parseMoveBlock()
		}
	}

	return IfStmt{
		Condition:      condition,
		Then:           thenBlock,
		Else:           elseBlock,
		SourceLocation: loc,
	}
}

func (p *moveParser) parseMoveWhile(loc SourceLocation) Statement {
	p.expectIdent("while")

	hasParen := p.match(moveTokLParen)
	condition := p.parseMoveExpression()
	if hasParen {
		p.expect(moveTokRParen)
	}

	body := p.parseMoveBlock()

	// Convert while loop to a for loop with no init/update for AST compatibility
	return ForStmt{
		Init: VariableDeclStmt{
			Name: moveWhileStubIter, Mutable: true, Init: BigIntLiteral{Value: big.NewInt(0)}, SourceLocation: loc,
		},
		Condition:      condition,
		Update:         ExpressionStmt{Expr: BigIntLiteral{Value: big.NewInt(0)}, SourceLocation: loc},
		Body:           body,
		SourceLocation: loc,
	}
}

func (p *moveParser) parseMoveLoop(loc SourceLocation) Statement {
	p.expectIdent("loop")

	body := p.parseMoveBlock()

	// Convert loop {} to for(;;) {} — infinite loop with true condition
	return ForStmt{
		Init: VariableDeclStmt{
			Name: "_l", Mutable: true, Init: BigIntLiteral{Value: big.NewInt(0)}, SourceLocation: loc,
		},
		Condition:      BoolLiteral{Value: true},
		Update:         ExpressionStmt{Expr: BigIntLiteral{Value: big.NewInt(0)}, SourceLocation: loc},
		Body:           body,
		SourceLocation: loc,
	}
}

func (p *moveParser) parseMoveReturn(loc SourceLocation) Statement {
	p.expectIdent("return")
	var value Expression
	if !p.check(moveTokSemicolon) && !p.check(moveTokRBrace) {
		value = p.parseMoveExpression()
	}
	p.match(moveTokSemicolon)
	return ReturnStmt{Value: value, SourceLocation: loc}
}

func (p *moveParser) parseMoveExprStatement(loc SourceLocation) Statement {
	expr := p.parseMoveExpression()
	if expr == nil {
		p.advance()
		return nil
	}

	// Check for assignment: expr = value
	if p.match(moveTokAssign) {
		value := p.parseMoveExpression()
		p.expect(moveTokSemicolon)
		return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
	}

	// Check for compound assignment
	compoundOps := map[moveTokenKind]string{
		moveTokPlusEq:    "+",
		moveTokMinusEq:   "-",
		moveTokStarEq:    "*",
		moveTokSlashEq:   "/",
		moveTokPercentEq: "%",
	}
	for kind, binOp := range compoundOps {
		if p.match(kind) {
			right := p.parseMoveExpression()
			p.expect(moveTokSemicolon)
			value := BinaryExpr{Op: binOp, Left: expr, Right: right}
			return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
		}
	}

	p.match(moveTokSemicolon)
	return ExpressionStmt{Expr: expr, SourceLocation: loc}
}

// ---------------------------------------------------------------------------
// Expression parsing (recursive descent with precedence)
// ---------------------------------------------------------------------------

func (p *moveParser) parseMoveExpression() Expression {
	return nested(&p.nest, p.loc(), p.parseMoveOr)
}

func (p *moveParser) parseMoveOr() Expression {
	start := p.loc()
	left := p.parseMoveAnd()
	for p.match(moveTokPipePipe) {
		right := p.parseMoveAnd()
		left = BinaryExpr{Op: "||", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *moveParser) parseMoveAnd() Expression {
	start := p.loc()
	left := p.parseMoveBitwiseOr()
	for p.match(moveTokAmpAmp) {
		right := p.parseMoveBitwiseOr()
		left = BinaryExpr{Op: "&&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *moveParser) parseMoveBitwiseOr() Expression {
	start := p.loc()
	left := p.parseMoveBitwiseXor()
	for p.match(moveTokPipe) {
		right := p.parseMoveBitwiseXor()
		left = BinaryExpr{Op: "|", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *moveParser) parseMoveBitwiseXor() Expression {
	start := p.loc()
	left := p.parseMoveBitwiseAnd()
	for p.match(moveTokCaret) {
		right := p.parseMoveBitwiseAnd()
		left = BinaryExpr{Op: "^", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *moveParser) parseMoveBitwiseAnd() Expression {
	start := p.loc()
	left := p.parseMoveEquality()
	for p.match(moveTokAmp) {
		right := p.parseMoveEquality()
		left = BinaryExpr{Op: "&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *moveParser) parseMoveEquality() Expression {
	start := p.loc()
	left := p.parseMoveComparison()
	for {
		if p.match(moveTokEqEq) {
			right := p.parseMoveComparison()
			left = BinaryExpr{Op: "===", Left: left, Right: right, SourceLocation: start} // Map == to ===
		} else if p.match(moveTokNotEq) {
			right := p.parseMoveComparison()
			left = BinaryExpr{Op: "!==", Left: left, Right: right, SourceLocation: start} // Map != to !==
		} else {
			break
		}
	}
	return left
}

func (p *moveParser) parseMoveComparison() Expression {
	start := p.loc()
	left := p.parseMoveShift()
	for {
		if p.match(moveTokLt) {
			right := p.parseMoveShift()
			left = BinaryExpr{Op: "<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokLtEq) {
			right := p.parseMoveShift()
			left = BinaryExpr{Op: "<=", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokGt) {
			right := p.parseMoveShift()
			left = BinaryExpr{Op: ">", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokGtEq) {
			right := p.parseMoveShift()
			left = BinaryExpr{Op: ">=", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *moveParser) parseMoveShift() Expression {
	start := p.loc()
	left := p.parseMoveAdditive()
	for {
		if p.match(moveTokShl) {
			right := p.parseMoveAdditive()
			left = BinaryExpr{Op: "<<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokShr) {
			right := p.parseMoveAdditive()
			left = BinaryExpr{Op: ">>", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *moveParser) parseMoveAdditive() Expression {
	start := p.loc()
	left := p.parseMoveMultiplicative()
	for {
		if p.match(moveTokPlus) {
			right := p.parseMoveMultiplicative()
			left = BinaryExpr{Op: "+", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokMinus) {
			right := p.parseMoveMultiplicative()
			left = BinaryExpr{Op: "-", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *moveParser) parseMoveMultiplicative() Expression {
	start := p.loc()
	left := p.parseMoveUnary()
	for {
		if p.match(moveTokStar) {
			right := p.parseMoveUnary()
			left = BinaryExpr{Op: "*", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokSlash) {
			right := p.parseMoveUnary()
			left = BinaryExpr{Op: "/", Left: left, Right: right, SourceLocation: start}
		} else if p.match(moveTokPercent) {
			right := p.parseMoveUnary()
			left = BinaryExpr{Op: "%", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *moveParser) parseMoveUnary() Expression {
	opLoc := p.loc()
	if p.match(moveTokBang) {
		operand := nested(&p.nest, p.loc(), p.parseMoveUnary)
		return UnaryExpr{Op: "!", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(moveTokMinus) {
		operand := nested(&p.nest, p.loc(), p.parseMoveUnary)
		return UnaryExpr{Op: "-", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(moveTokTilde) {
		operand := nested(&p.nest, p.loc(), p.parseMoveUnary)
		return UnaryExpr{Op: "~", Operand: operand, SourceLocation: opLoc}
	}
	// Skip & (reference) — it's a no-op in the Rúnar context
	if p.match(moveTokAmp) {
		if p.matchIdent("mut") {
			// &mut expr — skip both
		}
		return nested(&p.nest, p.loc(), p.parseMoveUnary)
	}
	// Dereference * — also a no-op
	if p.check(moveTokStar) && p.isDeref() {
		p.advance()
		return nested(&p.nest, p.loc(), p.parseMoveUnary)
	}
	return p.parseMovePostfix()
}

func (p *moveParser) isDeref() bool {
	// Simple heuristic: if * is followed by an identifier or (, it's a dereference
	if p.pos+1 < len(p.tokens) {
		next := p.tokens[p.pos+1]
		return next.kind == moveTokIdent || next.kind == moveTokLParen
	}
	return false
}

func (p *moveParser) parseMovePostfix() Expression {
	expr := p.parseMovePrimary()
	for {
		if p.match(moveTokDot) {
			propTok := p.expect(moveTokIdent)
			propName := snakeToCamel(propTok.value)

			// Check if this is a method call
			if p.check(moveTokLParen) {
				args := p.parseMoveCallArgs()
				// Handle contract.field -> PropertyAccessExpr
				if ident, ok := expr.(Identifier); ok && (ident.Name == "self" || ident.Name == "contract") {
					// contract.method() or self.method()
					expr = CallExpr{
						Callee: MemberExpr{Object: Identifier{Name: "this"}, Property: propName},
						Args:   args,
					}
				} else {
					expr = CallExpr{
						Callee: MemberExpr{Object: expr, Property: propName},
						Args:   args,
					}
				}
			} else {
				// Property access
				if ident, ok := expr.(Identifier); ok && (ident.Name == "self" || ident.Name == "contract") {
					expr = PropertyAccessExpr{Property: propName}
				} else {
					expr = MemberExpr{Object: expr, Property: propName}
				}
			}
		} else if p.match(moveTokLBracket) {
			index := p.parseMoveExpression()
			p.expect(moveTokRBracket)
			expr = IndexAccessExpr{Object: expr, Index: index}
		} else if p.match(moveTokPlusPlus) {
			expr = IncrementExpr{Operand: expr, Prefix: false}
		} else if p.match(moveTokMinusMinus) {
			expr = DecrementExpr{Operand: expr, Prefix: false}
		} else {
			break
		}
	}
	return expr
}

func (p *moveParser) parseMovePrimary() Expression {
	tok := p.peek()

	switch tok.kind {
	case moveTokNumber:
		p.advance()
		return parseMoveNumber(tok.value)
	case moveTokString:
		p.advance()
		return ByteStringLiteral{Value: tok.value, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	case moveTokIdent:
		p.advance()
		name := tok.value

		// Boolean literals
		if name == "true" {
			return BoolLiteral{Value: true}
		}
		if name == "false" {
			return BoolLiteral{Value: false}
		}
		if name == "self" || name == "contract" {
			return Identifier{Name: name}
		}

		// Handle path access: module::function(...)
		if p.match(moveTokColonColon) {
			nextTok := p.expect(moveTokIdent)
			name = nextTok.value
			// Continue consuming :: segments
			for p.match(moveTokColonColon) {
				nextTok = p.expect(moveTokIdent)
				name = nextTok.value
			}
		}

		// Map builtins
		mappedName := moveMapBuiltin(name)

		// Function call
		if p.check(moveTokLParen) {
			args := p.parseMoveCallArgs()
			// Free helper functions in Move take `contract: &Self` as the first
			// argument. The parser drops `contract` from helper parameter lists
			// on the definition side, so strip a matching `contract`/`self` at
			// call sites as well. The anf lowering pass then routes the resulting
			// bare-identifier call through the private-method inlining path.
			if len(args) > 0 {
				if id, ok := args[0].(Identifier); ok && (id.Name == "contract" || id.Name == "self") {
					args = args[1:]
				}
			}
			return CallExpr{Callee: Identifier{Name: mappedName, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}, Args: args}
		}

		return Identifier{Name: mappedName, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}

	case moveTokLParen:
		p.advance()
		expr := p.parseMoveExpression()
		p.expect(moveTokRParen)
		return expr

	case moveTokLBracket:
		// Array literal: [a, b, c]
		return p.parseMoveArrayLiteral()

	default:
		p.addError(fmt.Sprintf("line %d: unexpected token %q", tok.line, tok.value))
		p.advance()
		return BigIntLiteral{Value: big.NewInt(0)}
	}
}

// parseMoveArrayLiteral handles bare [a, b, c] array-literal expressions.
func (p *moveParser) parseMoveArrayLiteral() Expression {
	p.expect(moveTokLBracket)
	var elements []Expression
	for !p.check(moveTokRBracket) && !p.check(moveTokEOF) {
		elem := p.parseMoveExpression()
		elements = append(elements, elem)
		if !p.match(moveTokComma) {
			break
		}
	}
	p.expect(moveTokRBracket)
	return ArrayLiteralExpr{Elements: elements}
}

func (p *moveParser) parseMoveCallArgs() []Expression {
	p.expect(moveTokLParen)
	var args []Expression
	for !p.check(moveTokRParen) && !p.check(moveTokEOF) {
		arg := p.parseMoveExpression()
		args = append(args, arg)
		if !p.match(moveTokComma) {
			break
		}
	}
	p.expect(moveTokRParen)
	return args
}

func parseMoveNumber(s string) Expression {
	// Strip type suffixes like u64, u128, etc.
	for _, suffix := range []string{"u256", "u128", "u64", "u32", "u16", "u8"} {
		s = strings.TrimSuffix(s, suffix)
	}
	bi := new(big.Int)
	if _, ok := bi.SetString(s, 0); !ok {
		return BigIntLiteral{Value: big.NewInt(0)}
	}
	return BigIntLiteral{Value: bi}
}

// ---------------------------------------------------------------------------
// Constructor builder
// ---------------------------------------------------------------------------

func (p *moveParser) buildMoveConstructor(properties []PropertyNode, ctorLoc SourceLocation) MethodNode {
	// Only non-initialized properties become constructor params
	var uninitProps []PropertyNode
	for _, prop := range properties {
		if prop.Initializer == nil {
			uninitProps = append(uninitProps, prop)
		}
	}

	var params []ParamNode
	for _, prop := range uninitProps {
		params = append(params, ParamNode{Name: prop.Name, Type: prop.Type})
	}

	superArgs := make([]Expression, len(uninitProps))
	for i, prop := range uninitProps {
		superArgs[i] = Identifier{Name: prop.Name}
	}

	body := []Statement{
		ExpressionStmt{
			Expr: CallExpr{
				Callee: Identifier{Name: "super"},
				Args:   superArgs,
			},
			SourceLocation: ctorLoc,
		},
	}

	for _, prop := range uninitProps {
		body = append(body, AssignmentStmt{
			Target:         PropertyAccessExpr{Property: prop.Name},
			Value:          Identifier{Name: prop.Name},
			SourceLocation: ctorLoc,
		})
	}

	return MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           body,
		Visibility:     "public",
		SourceLocation: ctorLoc,
	}
}
