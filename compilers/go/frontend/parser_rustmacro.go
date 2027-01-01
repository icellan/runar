package frontend

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// ParseRustMacro parses a Rust macro-style Rúnar contract (.runar.rs) and
// produces the standard Rúnar AST. Uses a hand-written tokenizer and
// recursive descent parser.
func ParseRustMacro(source []byte, fileName string) *ParseResult {
	// DoS-bound size guard, enforced at every exported parser entry, not
	// just ParseSource. F-177.
	if res := sourceSizeGuardResult(source); res != nil {
		return res
	}
	// X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
	if res := loneCRGuardResult(source); res != nil {
		return res
	}
	return withNestingLimit(func() *ParseResult { return parseRustMacroSurface(source, fileName) })
}

func parseRustMacroSurface(source []byte, fileName string) *ParseResult {
	tokens, lexErrors := rustTokenize(string(source), fileName)
	p := &rustMacroParser{
		tokens:   tokens,
		pos:      0,
		fileName: fileName,
		errors:   lexErrors,
	}

	contract := p.parse()
	p.errors = append(p.errors, p.idents.collisionDiagnostics()...)
	return &ParseResult{
		Contract: contract,
		Errors:   p.errors,
	}
}

// ---------------------------------------------------------------------------
// Token types
// ---------------------------------------------------------------------------

type rustTokKind int

const (
	rustTokEOF rustTokKind = iota
	rustTokUse
	rustTokStruct
	rustTokImpl
	rustTokFn
	rustTokPub
	rustTokLet
	rustTokMut
	rustTokIf
	rustTokElse
	rustTokFor
	rustTokReturn
	rustTokIn
	rustTokTrue
	rustTokFalse
	rustTokSelf
	rustTokAssertMacro
	rustTokAssertEqMacro
	rustTokIdent
	rustTokNumber
	rustTokHexString // 0x... or double-quoted string
	rustTokHashBracket
	rustTokLParen
	rustTokRParen
	rustTokLBrace
	rustTokRBrace
	rustTokLBracket
	rustTokRBracket
	rustTokSemi
	rustTokComma
	rustTokDot
	rustTokColon
	rustTokColonColon
	rustTokArrow
	rustTokPlus
	rustTokMinus
	rustTokStar
	rustTokSlash
	rustTokPercent
	rustTokEqEq
	rustTokBangEq
	rustTokLt
	rustTokLtEq
	rustTokGt
	rustTokGtEq
	rustTokAmpAmp
	rustTokPipePipe
	rustTokAmp
	rustTokPipe
	rustTokCaret
	rustTokTilde
	rustTokBang
	rustTokEq
	rustTokPlusEq
	rustTokMinusEq
	rustTokDotDot
	rustTokShl
	rustTokShr
)

type rustToken struct {
	kind  rustTokKind
	value string
	line  int
	col   int
	// F-026: a number token's text as written, and whether it is valid
	// only under a unary minus (`128i8`).
	raw     string
	negOnly bool
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

func rustTokenize(source, fileName string) ([]rustToken, []Diagnostic) {
	chars := []rune(source)
	var tokens []rustToken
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

		// Line comments: // and ///
		if ch == '/' && pos+1 < len(chars) && chars[pos+1] == '/' {
			for pos < len(chars) && chars[pos] != '\n' {
				pos++
				col++
			}
			continue
		}

		// Block comments: /* ... */. F-0183: they nest, as in rustc: each
		// `/*` opens a level and each `*/` closes one, so a method commented
		// out around an inner comment stays commented out. A comment still
		// open at end of file is refused, never ended silently.
		if ch == '/' && pos+1 < len(chars) && chars[pos+1] == '*' {
			pos += 2
			col += 2
			depth := 1
			for depth > 0 && pos < len(chars) {
				if chars[pos] == '\n' {
					line++
					col = 0
					pos++
				} else if pos+1 < len(chars) && chars[pos] == '/' && chars[pos+1] == '*' {
					depth++
					pos += 2
					col += 2
				} else if pos+1 < len(chars) && chars[pos] == '*' && chars[pos+1] == '/' {
					depth--
					pos += 2
					col += 2
				} else {
					pos++
					col++
				}
			}
			if depth > 0 {
				errs = append(errs, lexDiag(UnterminatedBlockCommentMsg, fileName, l, c))
			}
			continue
		}

		// #[ attribute opener
		if ch == '#' && pos+1 < len(chars) && chars[pos+1] == '[' {
			tokens = append(tokens, rustToken{kind: rustTokHashBracket, line: l, col: c})
			pos += 2
			col += 2
			continue
		}

		// Two-char operators
		if pos+1 < len(chars) {
			two := string(chars[pos : pos+2])
			var kind rustTokKind
			matched := true
			switch two {
			case "::":
				kind = rustTokColonColon
			case "->":
				kind = rustTokArrow
			case "==":
				kind = rustTokEqEq
			case "!=":
				kind = rustTokBangEq
			case "<=":
				kind = rustTokLtEq
			case ">=":
				kind = rustTokGtEq
			case "&&":
				kind = rustTokAmpAmp
			case "||":
				kind = rustTokPipePipe
			case "+=":
				kind = rustTokPlusEq
			case "-=":
				kind = rustTokMinusEq
			case "..":
				kind = rustTokDotDot
			case "<<":
				kind = rustTokShl
			case ">>":
				kind = rustTokShr
			default:
				matched = false
			}
			if matched {
				tokens = append(tokens, rustToken{kind: kind, line: l, col: c})
				pos += 2
				col += 2
				continue
			}
		}

		// F-0215: `++` and `--` are refused wherever they stand, then read as two signs.
		if (ch == '+' || ch == '-') && pos+1 < len(chars) && chars[pos+1] == ch {
			kind, msg := rustTokPlus, rustIncrementMsg
			if ch == '-' {
				kind, msg = rustTokMinus, rustDecrementMsg
			}
			errs = append(errs, lexDiag(msg, fileName, l, c))
			tokens = append(tokens, rustToken{kind: kind, line: l, col: c}, rustToken{kind: kind, line: l, col: c + 1})
			pos += 2
			col += 2
			continue
		}

		// Single-char tokens
		var singleKind rustTokKind
		singleMatched := true
		switch ch {
		case '(':
			singleKind = rustTokLParen
		case ')':
			singleKind = rustTokRParen
		case '{':
			singleKind = rustTokLBrace
		case '}':
			singleKind = rustTokRBrace
		case '[':
			singleKind = rustTokLBracket
		case ']':
			singleKind = rustTokRBracket
		case ';':
			singleKind = rustTokSemi
		case ',':
			singleKind = rustTokComma
		case '.':
			singleKind = rustTokDot
		case ':':
			singleKind = rustTokColon
		case '+':
			singleKind = rustTokPlus
		case '-':
			singleKind = rustTokMinus
		case '*':
			singleKind = rustTokStar
		case '/':
			singleKind = rustTokSlash
		case '%':
			singleKind = rustTokPercent
		case '<':
			singleKind = rustTokLt
		case '>':
			singleKind = rustTokGt
		case '&':
			singleKind = rustTokAmp
		case '|':
			singleKind = rustTokPipe
		case '^':
			singleKind = rustTokCaret
		case '~':
			singleKind = rustTokTilde
		case '!':
			singleKind = rustTokBang
		case '=':
			singleKind = rustTokEq
		default:
			singleMatched = false
		}
		if singleMatched {
			tokens = append(tokens, rustToken{kind: singleKind, line: l, col: c})
			pos++
			col++
			continue
		}

		// Hex literal: 0x...
		if ch == '0' && pos+1 < len(chars) && chars[pos+1] == 'x' {
			var val strings.Builder
			pos += 2
			col += 2
			for pos < len(chars) && rustIsHexDigit(chars[pos]) {
				val.WriteRune(chars[pos])
				pos++
				col++
			}
			tokens = append(tokens, rustToken{kind: rustTokHexString, value: val.String(), line: l, col: c})
			continue
		}

		// Number (F-026): the whole glued [0-9A-Za-z_] run is one Rust
		// integer literal (a lowercase `0x` was taken above as a ByteString).
		if ch >= '0' && ch <= '9' {
			end := scanNumberEndRunes(chars, pos)
			text := string(chars[pos:end])
			col += end - pos
			pos = end
			tok := rustToken{kind: rustTokNumber, value: "0", line: l, col: c, raw: text}
			if lit := parseIntLiteral("rs", text); lit != nil {
				tok.value, tok.negOnly = lit.Value.String(), lit.NegOnly
			} else {
				errs = append(errs, lexDiag(invalidIntegerLiteralMsg("rs", text), fileName, l, c))
			}
			tokens = append(tokens, tok)
			continue
		}

		// Identifier / keyword
		// N-407: ASCII only, as the TS reference ([A-Za-z_][A-Za-z0-9_]*);
		// a non-ASCII letter is refused below.
		if ch == '_' || isASCIILetter(ch) {
			var val strings.Builder
			for pos < len(chars) && (chars[pos] == '_' || isASCIILetter(chars[pos]) || (chars[pos] >= '0' && chars[pos] <= '9')) {
				val.WriteRune(chars[pos])
				pos++
				col++
			}
			name := val.String()
			// Check for assert! / assert_eq!
			if (name == "assert" || name == "assert_eq") && pos < len(chars) && chars[pos] == '!' {
				pos++
				col++
				kind := rustTokAssertMacro
				if name == "assert_eq" {
					kind = rustTokAssertEqMacro
				}
				tokens = append(tokens, rustToken{kind: kind, line: l, col: c})
				continue
			}
			// X-0052: a raw string has no escapes, so read as an ordinary string
			// `r"\"` ran on and the text of the next string became code.
			if name == "r" || name == "br" || name == "cr" {
				q := pos
				for q < len(chars) && chars[q] == '#' {
					q++
				}
				if q < len(chars) && chars[q] == '"' {
					errs = append(errs, lexDiag(rustRawStringMsg, fileName, l, c))
				}
			}
			kind := rustKeyword(name)
			tokens = append(tokens, rustToken{kind: kind, value: name, line: l, col: c})
			continue
		}

		// Double-quoted string — treated as hex ByteString
		if ch == '"' {
			var val strings.Builder
			pos++
			col++
			for pos < len(chars) && chars[pos] != '"' {
				// A backslash escapes the next character (as in the TS
				// reference), so `\"` does not close the literal.
				if chars[pos] == '\\' && pos+1 < len(chars) {
					val.WriteRune(chars[pos])
					pos++
					col++
				}
				val.WriteRune(chars[pos])
				// N-406: a newline inside the literal advances the line, as TS.
				if chars[pos] == '\n' {
					line++
					col = 0
				} else {
					col++
				}
				pos++
			}
			// F-011: Rust strings may span lines, so only end of file leaves
			// one unterminated.
			if pos < len(chars) {
				pos++ // skip closing "
				col++
			} else {
				errs = append(errs, lexDiag(UnterminatedStringLiteralMsg, fileName, l, c))
			}
			tokens = append(tokens, rustToken{kind: rustTokHexString, value: val.String(), line: l, col: c})
			continue
		}

		// N-020: an unrecognised character is refused, as the TS reference
		// does, rather than skipped: skipping compiled `a + § b` as `a + b`.
		errs = append(errs, lexDiag(fmt.Sprintf("Unexpected character '%c'", ch), fileName, l, c))
		pos++
		col++
	}

	tokens = append(tokens, rustToken{kind: rustTokEOF, line: line, col: col})
	return tokens, errs
}

func rustKeyword(name string) rustTokKind {
	switch name {
	case "use":
		return rustTokUse
	case "struct":
		return rustTokStruct
	case "impl":
		return rustTokImpl
	case "fn":
		return rustTokFn
	case "pub":
		return rustTokPub
	case "let":
		return rustTokLet
	case "mut":
		return rustTokMut
	case "if":
		return rustTokIf
	case "else":
		return rustTokElse
	case "for":
		return rustTokFor
	case "return":
		return rustTokReturn
	case "in":
		return rustTokIn
	case "true":
		return rustTokTrue
	case "false":
		return rustTokFalse
	case "self":
		return rustTokSelf
	}
	return rustTokIdent
}

func rustIsHexDigit(ch rune) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

// ---------------------------------------------------------------------------
// Parser internals
// ---------------------------------------------------------------------------

type rustMacroParser struct {
	tokens   []rustToken
	pos      int
	fileName string
	errors   []Diagnostic

	// F-017: declared (spelling, Rúnar name) pairs.
	idents declaredIdents

	// nest is F-213 measure (A): parse nesting.
	nest nestingCounter

	// attrText is the text of the attribute parsed last, for the exact comparison with a
	// known attribute and for messages: names, `::` and parentheses, cut off
	// with ` ...` at anything else. The compact text skips the rest, so
	// `#[readonly = false]` read as `#[readonly]` (F-0425).
	attrText string
}

func (p *rustMacroParser) current() rustToken {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return rustToken{kind: rustTokEOF}
}

func (p *rustMacroParser) advance() rustToken {
	t := p.current()
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return t
}

// rustTokText is how a kind passed to expect is written in source (F-0944).
var rustTokText = map[rustTokKind]string{
	rustTokColon:    ":",
	rustTokComma:    ",",
	rustTokDot:      ".",
	rustTokDotDot:   "..",
	rustTokEq:       "=",
	rustTokFn:       "fn",
	rustTokIdent:    "identifier",
	rustTokImpl:     "impl",
	rustTokLBrace:   "{",
	rustTokLBracket: "[",
	rustTokLParen:   "(",
	rustTokNumber:   "number",
	rustTokRBrace:   "}",
	rustTokRBracket: "]",
	rustTokRParen:   ")",
	rustTokSemi:     ";",
	rustTokStruct:   "struct",
}

func (p *rustMacroParser) expect(kind rustTokKind) {
	if p.current().kind != kind {
		t := p.current()
		got := t.value
		if got == "" { // punctuation tokens carry no text
			got = rustTokText[t.kind]
		}
		p.errors = append(p.errors, lexDiag(expectedTokenMessage(rustTokText[kind], got), p.fileName, t.line, t.col))
	}
	p.advance()
}

func (p *rustMacroParser) match(kind rustTokKind) bool {
	if p.current().kind == kind {
		p.advance()
		return true
	}
	return false
}

func (p *rustMacroParser) loc() SourceLocation {
	t := p.current()
	return SourceLocation{File: p.fileName, Line: t.line, Column: t.col}
}

// ---------------------------------------------------------------------------
// Top-level parse
// ---------------------------------------------------------------------------

func (p *rustMacroParser) parse() *ContractNode {
	// Skip use declarations
	for p.current().kind == rustTokUse {
		for p.current().kind != rustTokSemi && p.current().kind != rustTokEOF {
			p.advance()
		}
		p.match(rustTokSemi)
	}

	var contractName string
	var parentClass string
	var properties []PropertyNode
	var methods []MethodNode
	// N-490: the synthesized constructor is anchored at the contract's
	// `struct` keyword, not a fake 1:1.
	var ctorLoc SourceLocation
	// D10: where a `tx_preimage` field was declared, if one was.
	var txPreimageLoc *SourceLocation
	// X-0052: the type each impl block names, checked once the contract is known.
	type implType struct {
		name string
		loc  SourceLocation
	}
	var implTypes []implType
	depth := 0 // open brackets of the items being skipped
	outsideFunction := false

	for p.current().kind != rustTokEOF {
		if p.current().kind == rustTokHashBracket {
			attr := p.parseAttribute()

			switch {
			case p.attrText == "runar::contract" || p.attrText == "runar::stateful_contract" || p.attrText == "runar::unsafe_contract":
				// X-0052: exactly one contract struct, at the top level.
				structLoc := p.loc()
				if contractName != "" {
					p.errors = append(p.errors, Diagnostic{Message: rustSecondContractMsg, Severity: SeverityError, Loc: &structLoc})
				}
				if depth != 0 {
					p.errors = append(p.errors, Diagnostic{Message: rustNestedContractMsg, Severity: SeverityError, Loc: &structLoc})
				}
				if attr == "runar::stateful_contract" {
					parentClass = "StatefulSmartContract"
				} else if attr == "runar::unsafe_contract" {
					parentClass = "UnsafeSmartContract"
				}
				// Parse: (pub)? struct Name { ... }
				p.match(rustTokPub)
				ctorLoc = p.loc()
				p.expect(rustTokStruct)
				if p.current().kind == rustTokIdent {
					contractName = p.current().value
					p.advance()
				}
				p.expect(rustTokLBrace)

				for p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
					// Field attributes, any number and order: #[readonly], and
					// N-093's #[embed_always] (the native spelling of
					// `@embedAlways`). A #[sighash(...)] here annotates
					// nothing and is refused.
					readonly := false
					embedAlways := false
					for p.current().kind == rustTokHashBracket {
						fieldAttr := p.parseDirectiveAttribute()
						switch {
						case fieldAttr.kind == "embed_always":
							embedAlways = true
						case fieldAttr.kind == "sighash":
							errLoc := fieldAttr.loc
							p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
						case p.attrText == "readonly":
							readonly = true
						case isRustCfgAttr(fieldAttr.content):
							errLoc := p.loc()
							p.errors = append(p.errors, Diagnostic{Message: rustUnsupportedCfgMsg, Severity: SeverityError, Loc: &errLoc})
						default:
							errLoc := p.loc()
							p.errors = append(p.errors, Diagnostic{Message: fmt.Sprintf(rustUnsupportedFieldAttrFmt, p.attrText), Severity: SeverityError, Loc: &errLoc})
						}
					}

					// Skip optional pub visibility on fields
					p.match(rustTokPub)

					loc := p.loc()
					if p.current().kind == rustTokIdent {
						fieldName := p.current().value
						p.advance()
						p.expect(rustTokColon)
						fieldType := p.parseRustType()
						p.match(rustTokComma)

						// Skip txPreimage — implicit stateful param, not a contract property.
						// D10: remember where it was declared; a contract that resolves
						// to stateless is refused below.
						camelName := p.idents.declare(fieldName, rustSnakeToCamel(fieldName))
						if camelName == "txPreimage" {
							fieldLoc := loc
							txPreimageLoc = &fieldLoc
						}
						if camelName != "txPreimage" {
							properties = append(properties, PropertyNode{
								Name:           camelName,
								Type:           fieldType,
								Readonly:       readonly,
								EmbedAlways:    embedAlways,
								SourceLocation: loc,
							})
						}
					} else {
						p.advance() // skip unexpected token
					}
				}
				p.expect(rustTokRBrace)

			case strings.HasPrefix(attr, "runar::methods"):
				// #[runar::methods] is no longer supported — bare `impl` blocks
				// are discovered directly. Emit a migration diagnostic; the
				// `impl` branch below still parses the block.
				p.errors = append(p.errors, Diagnostic{
					Message:  "#[runar::methods] is no longer supported — write a bare 'impl ContractName { ... }' block instead",
					Severity: SeverityError,
				})

			// X-0052: conditional compilation decides what is in the contract.
			case attr == "cfg(test)":
				p.skipTestOnlyItem()

			case isRustCfgAttr(attr) && depth == 0:
				errLoc := p.loc()
				p.errors = append(p.errors, Diagnostic{Message: rustUnsupportedCfgMsg, Severity: SeverityError, Loc: &errLoc})

			default:
				// Unknown attribute — skip
			}
		} else if p.current().kind == rustTokImpl {
			implLoc := p.loc()
			if depth != 0 {
				p.errors = append(p.errors, Diagnostic{Message: rustNestedImplMsg, Severity: SeverityError, Loc: &implLoc})
				p.advance()
				continue
			}
			if p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == rustTokIdent {
				implTypes = append(implTypes, implType{name: p.tokens[p.pos+1].value, loc: implLoc})
			}
			methods = append(methods, p.parseImplBlock()...)
		} else {
			switch p.current().kind {
			case rustTokLParen, rustTokLBracket, rustTokLBrace:
				depth++
			case rustTokRParen, rustTokRBracket, rustTokRBrace:
				if depth == 0 {
					p.errors = append(p.errors, lexDiag(OutsideContractMsg, p.fileName, p.current().line, p.current().col))
				} else {
					depth--
				}
			case rustTokFn, rustTokSelf:
				// F-0424: a method here is lost. `self` catches one whose `fn` is misspelled.
				if p.current().kind == rustTokFn || !outsideFunction {
					outsideFunction = true
					p.errors = append(p.errors, lexDiag(RustOutsideFunctionMsg, p.fileName, p.current().line, p.current().col))
				}
			}
			p.advance()
		}
	}

	if contractName == "" {
		p.errors = append(p.errors, Diagnostic{Message: "no Rúnar contract struct found in Rust source", Severity: SeverityError})
		return nil
	}

	for _, t := range implTypes {
		if t.name != contractName {
			errLoc := t.loc
			p.errors = append(p.errors, Diagnostic{
				Message:  fmt.Sprintf("impl block for '%s' is not allowed in a contract file: only the contract struct '%s' may have impl blocks; move it to another file", t.name, contractName),
				Severity: SeverityError,
				Loc:      &errLoc,
			})
		}
	}

	// Derive parent class from property mutability (any non-readonly = stateful)
	if parentClass == "" {
		allReadonly := true
		for _, prop := range properties {
			if !prop.Readonly {
				allReadonly = false
				break
			}
		}
		if allReadonly {
			parentClass = "SmartContract"
		} else {
			parentClass = "StatefulSmartContract"
		}
	}

	// D10: tx_preimage is the implicit preimage of a STATEFUL contract,
	// checked at every public method's entry. A contract that resolves to
	// stateless never checks it.
	if txPreimageLoc != nil && parentClass != "StatefulSmartContract" {
		p.errors = append(p.errors, Diagnostic{Message: StatelessTxPreimageMessage, Severity: SeverityError, Loc: txPreimageLoc})
	}

	// Extract init() as property initializers
	var finalMethods []MethodNode
	for _, m := range methods {
		if m.Name == "init" && len(m.Params) == 0 {
			// N-093: init() is not a spending entry point, so a #[sighash]
			// on it would be dropped with the method.
			if m.SighashType != nil {
				errLoc := m.SourceLocation
				p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
			}
			for _, stmt := range m.Body {
				applied := false
				if assign, ok := stmt.(AssignmentStmt); ok {
					if pa, ok := assign.Target.(PropertyAccessExpr); ok {
						for i := range properties {
							if properties[i].Name == pa.Property {
								properties[i].Initializer = assign.Value
								applied = true
								break
							}
						}
					}
				}
				if !applied {
					p.errors = append(p.errors, Diagnostic{Message: InitStatementMessage, Severity: SeverityError, Loc: nestingStmtLoc(stmt)})
				}
			}
		} else {
			finalMethods = append(finalMethods, m)
		}
	}
	methods = finalMethods

	// Build constructor (only non-initialized properties)
	var uninitProps []PropertyNode
	for _, prop := range properties {
		if prop.Initializer == nil {
			uninitProps = append(uninitProps, prop)
		}
	}

	constructorParams := make([]ParamNode, len(uninitProps))
	for i, prop := range uninitProps {
		constructorParams[i] = ParamNode{Name: prop.Name, Type: prop.Type}
	}

	superArgs := make([]Expression, len(uninitProps))
	for i, prop := range uninitProps {
		superArgs[i] = Identifier{Name: prop.Name}
	}

	superCall := ExpressionStmt{
		Expr: CallExpr{
			Callee: Identifier{Name: "super"},
			Args:   superArgs,
		},
		SourceLocation: ctorLoc,
	}

	ctorBody := make([]Statement, 0, 1+len(uninitProps))
	ctorBody = append(ctorBody, superCall)
	for _, prop := range uninitProps {
		ctorBody = append(ctorBody, AssignmentStmt{
			Target:         PropertyAccessExpr{Property: prop.Name},
			Value:          Identifier{Name: prop.Name},
			SourceLocation: ctorLoc,
		})
	}

	return &ContractNode{
		Name:        contractName,
		ParentClass: parentClass,
		Properties:  properties,
		Constructor: MethodNode{
			Name:           "constructor",
			Params:         constructorParams,
			Body:           ctorBody,
			Visibility:     "public",
			SourceLocation: ctorLoc,
		},
		Methods:    methods,
		SourceFile: p.fileName,
	}
}

// ---------------------------------------------------------------------------
// Attribute parsing
// ---------------------------------------------------------------------------

// rustDirectiveAttr (N-093) classifies one field/method attribute: kind is
// "embed_always", "sighash" (flags = the |-joined identifier list, nil when
// malformed) or "other" (content = the compact attribute text).
type rustDirectiveAttr struct {
	kind    string
	flags   *string
	content string
	loc     SourceLocation
}

// parseDirectiveAttribute (N-093) parses one attribute and classifies it as
// one of the two directives. `#[embed_always]` and `#[sighash(FLAGS)]`
// (optionally `runar::`-qualified) are the native spellings of
// `@embedAlways` / `@sighash`. For `sighash`, flags is the `|`-joined
// identifier list, or nil when the parentheses are missing or hold any other
// token. Every other attribute is returned as "other" with its compact text,
// exactly as parseAttribute returns it. Mirrors the TS reference
// parseDirectiveAttribute (01-parse-rust.ts).
func (p *rustMacroParser) parseDirectiveAttribute() rustDirectiveAttr {
	loc := p.loc()
	start := p.pos
	content := p.parseAttribute()
	end := p.pos - 1 // the closing `]`
	if end < start+1 {
		end = start + 1
	}
	toks := p.tokens[start+1 : end] // inside `#[` ... `]`
	i := 0
	if len(toks) >= 2 && toks[0].kind == rustTokIdent && toks[0].value == "runar" && toks[1].kind == rustTokColonColon {
		i = 2
	}
	name := ""
	if i < len(toks) && toks[i].kind == rustTokIdent {
		name = toks[i].value
	}
	rest := toks[min(i+1, len(toks)):]
	if name == "embed_always" && len(rest) == 0 {
		return rustDirectiveAttr{kind: "embed_always", loc: loc}
	}
	if name == "sighash" {
		ok := len(rest) >= 2 && rest[0].kind == rustTokLParen && rest[len(rest)-1].kind == rustTokRParen
		text := ""
		if ok {
			for _, t := range rest[1 : len(rest)-1] {
				switch t.kind {
				case rustTokIdent:
					text += t.value
				case rustTokPipe:
					text += "|"
				default:
					ok = false
				}
			}
		}
		var flags *string
		if ok {
			flags = nativeSighashSpec(text)
		}
		return rustDirectiveAttr{kind: "sighash", flags: flags, loc: loc}
	}
	return rustDirectiveAttr{kind: "other", content: content}
}

func (p *rustMacroParser) setAttrText(toks []rustToken) {
	p.attrText = ""
	for i, t := range toks {
		switch {
		case t.kind == rustTokIdent && (i == 0 || toks[i-1].kind != rustTokIdent):
			p.attrText += t.value
		case t.kind == rustTokColonColon:
			p.attrText += "::"
		case t.kind == rustTokLParen:
			p.attrText += "("
		case t.kind == rustTokRParen:
			p.attrText += ")"
		default:
			p.attrText = strings.TrimLeft(p.attrText+" ...", " ")
			return
		}
	}
}

// parseAttribute consumes an already-peeked HashBracket (#[) and collects
// the attribute text up to the matching ].
func (p *rustMacroParser) parseAttribute() string {
	p.advance() // consume #[
	start := p.pos
	defer func() { p.setAttrText(p.tokens[start:max(start, p.pos-1)]) }()
	var attr strings.Builder
	depth := 1
	for depth > 0 && p.current().kind != rustTokEOF {
		switch p.current().kind {
		case rustTokLBracket:
			depth++
			p.advance()
		case rustTokRBracket:
			depth--
			p.advance()
		case rustTokIdent:
			attr.WriteString(p.current().value)
			p.advance()
		case rustTokColonColon:
			attr.WriteString("::")
			p.advance()
		case rustTokLParen:
			attr.WriteByte('(')
			p.advance()
		case rustTokRParen:
			attr.WriteByte(')')
			p.advance()
		default:
			p.advance()
		}
	}
	return attr.String()
}

// ---------------------------------------------------------------------------
// Type parsing
// ---------------------------------------------------------------------------

func (p *rustMacroParser) parseRustType() TypeNode {
	// Skip optional & and mut (reference types)
	p.match(rustTokAmp)
	p.match(rustTokMut)

	// Fixed-size array: `[T; N]`. Recurses on the element, so the nested
	// `[[Bigint; 2]; 2]` surface produces the same
	// FixedArrayType{Element: FixedArrayType{...}} shape the TS / Rust / Ruby
	// tiers build.
	if p.current().kind == rustTokLBracket {
		p.advance()
		element := nested(&p.nest, p.loc(), p.parseRustType)
		p.expect(rustTokSemi)
		lengthTok := p.current()
		p.expect(rustTokNumber)
		length := 0
		if lengthTok.kind == rustTokNumber {
			if n, err := strconv.Atoi(lengthTok.value); err == nil {
				length = n
			}
		}
		p.expect(rustTokRBracket)
		return FixedArrayType{Element: element, Length: length}
	}

	if p.current().kind == rustTokIdent {
		name := p.current().value
		loc := p.loc()
		p.advance()
		if msg := unsignedTypeMessage(name); msg != "" {
			p.errors = append(p.errors, Diagnostic{Message: msg, Severity: SeverityError, Loc: &loc})
			return PrimitiveType{Name: "bigint"}
		}
		mapped := rustMapType(name)
		if IsPrimitiveType(mapped) {
			return PrimitiveType{Name: mapped}
		}
		return CustomType{Name: mapped}
	}
	p.advance()
	return CustomType{Name: "unknown"}
}

func rustMapType(name string) string {
	switch name {
	case "Bigint", "Int", "i64", "i128":
		return "bigint"
	// BigintBig is packages/runar-rs's num_bigint::BigInt, the wide half of a
	// pair whose narrow half (Bigint = i64) REFUSES what it cannot represent.
	// A different Rust runtime type, the same Script primitive: reaching for
	// it must not change one emitted byte. R-RustBigint.
	case "BigintBig":
		return "bigint"
	case "Bool", "bool":
		return "boolean"
	case "ByteString", "Vec":
		return "ByteString"
	case "String":
		return "ByteString"
	case "Sha256Digest":
		// N-108: runar-lang's cross-language spelling of `Sha256` (types.ts:
		// `export type Sha256Digest = Sha256`). Resolved per SURFACE, and the
		// Rust DSL surface spells it -- the reference tier maps it in
		// 01-parse-rust.ts, as do Python, Ruby and Java. Go, Rust and Zig did
		// not, so `current_hash: Sha256Digest` reached the validator as an
		// opaque custom type and was refused in three tiers out of seven.
		// parser_gocontract.go, parser_java.go, parser_python.go, parser_ruby.go
		// and parser_zig.go all already carry this arm; this was the gap.
		return "Sha256"
	}
	// Pass through Rúnar primitives: PubKey, Sig, Addr, Sha256, Ripemd160, etc.
	return name
}

// ---------------------------------------------------------------------------
// Impl block parsing
// ---------------------------------------------------------------------------

// X-0052: which impl blocks may hold contract methods. Same sentences in all
// seven tiers.
const (
	rustNestedImplMsg     = "impl block inside another item (module, function or macro): a contract's impl blocks must be at the top level of the file"
	rustSecondContractMsg = "more than one contract struct in the file: a contract file holds exactly one contract struct"
	rustNestedContractMsg = "contract struct inside another item (module, function or macro): the contract struct must be at the top level of the file"
	// F-0425: an attribute the parser does not know is refused, not dropped. A
	// misspelled #[readonly] made the field mutable state, and with it the
	// contract a stateful one; a misspelled #[sighash(...)] lost the sighash
	// type.
	rustUnsupportedFieldAttrFmt  = "unsupported attribute #[%s] on a contract field (expected readonly or embed_always)"
	rustUnsupportedMethodAttrFmt = "unsupported attribute #[%s] on a contract method (expected sighash)"
	rustUnsupportedCfgMsg = "conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is, and the item under it is not part of the contract"
	// F-0215: every tier's .runar.rs parser emits these verbatim.
	rustIncrementMsg      = "'++' is not supported in .runar.rs source; write x += 1 to increment"
	rustDecrementMsg      = "'--' is not supported in .runar.rs source; write x -= 1 to decrement, or -(-x) to negate twice"
	rustRawStringMsg      = "raw string literals (r\"...\", br\"...\", cr\"...) are not supported: write an ordinary string"
)

// isRustCfgAttr reports whether the attribute compiles its item conditionally.
func isRustCfgAttr(attr string) bool {
	return strings.HasPrefix(attr, "cfg(") || strings.HasPrefix(attr, "cfg_attr(")
}

// skipTestOnlyItem (X-0052) skips the item under `#[cfg(test)]`. rustc leaves it out of the
// contract, so its impl blocks and functions are not contract methods.
// `const`, `static`, `use` and `type` items end at their `;`: a `}` at
// depth 0 can close a block operand (`{1} + {2}`). Any other item also
// ends at the `}` of its body.
func (p *rustMacroParser) skipTestOnlyItem() {
	loc := p.loc()
	depth := 0
	item := "unknown" // then "const", "semi" or "block"
	for p.current().kind != rustTokEOF {
		kind := p.current().kind
		if depth == 0 && item == "const" {
			item = "semi"
			if v := p.current().value; kind == rustTokFn || v == "unsafe" || v == "async" || v == "extern" {
				item = "block"
			}
		} else if depth == 0 && item == "unknown" && kind != rustTokHashBracket && kind != rustTokLParen && kind != rustTokPub {
			switch v := p.current().value; {
			case v == "const":
				item = "const"
			case kind == rustTokUse || v == "static" || v == "type":
				item = "semi"
			default:
				item = "block"
			}
		}
		switch kind {
		case rustTokLParen, rustTokLBracket, rustTokHashBracket, rustTokLBrace:
			depth++
		case rustTokRParen, rustTokRBracket, rustTokRBrace:
			if depth == 0 {
				return // the enclosing block ends
			}
			depth--
		}
		p.advance()
		if depth == 0 && (kind == rustTokSemi || kind == rustTokRBrace && item != "semi") {
			return
		}
	}
	p.errors = append(p.errors, Diagnostic{Message: "unterminated #[cfg(test)] item", Severity: SeverityError, Loc: &loc})
}

// parseImplBlock parses a bare `impl ContractName { ... }` block and returns its
// methods. The caller checks the type name (X-0052). `pub fn`
// marks a public spending entry point; bare `fn` is a private helper.
func (p *rustMacroParser) parseImplBlock() []MethodNode {
	var methods []MethodNode
	p.expect(rustTokImpl)
	// Skip the type name.
	if p.current().kind == rustTokIdent {
		p.advance()
	}
	p.expect(rustTokLBrace)

	for p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
		// #[public] is no longer supported — `pub fn` marks public methods.
		// N-093: #[sighash(FLAGS)] is the native spelling of `@sighash`;
		// #[embed_always] on a method annotates nothing and is refused.
		var sighashSpecs []*string
		var unknown []Diagnostic
		testOnly := false
		for p.current().kind == rustTokHashBracket {
			methodAttr := p.parseDirectiveAttribute()
			if methodAttr.kind == "sighash" {
				sighashSpecs = append(sighashSpecs, methodAttr.flags)
			} else if methodAttr.kind == "embed_always" {
				errLoc := methodAttr.loc
				p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@embedAlways"), Severity: SeverityError, Loc: &errLoc})
			} else if p.attrText == "public" {
				p.errors = append(p.errors, Diagnostic{
					Message:  "#[public] is no longer supported — use 'pub fn' for public methods",
					Severity: SeverityError,
				})
			} else if methodAttr.content == "cfg(test)" {
				testOnly = true
			} else if isRustCfgAttr(methodAttr.content) {
				errLoc := p.loc()
				p.errors = append(p.errors, Diagnostic{Message: rustUnsupportedCfgMsg, Severity: SeverityError, Loc: &errLoc})
			} else {
				errLoc := p.loc()
				unknown = append(unknown, Diagnostic{Message: fmt.Sprintf(rustUnsupportedMethodAttrFmt, p.attrText), Severity: SeverityError, Loc: &errLoc})
			}
		}
		if testOnly {
			p.skipTestOnlyItem()
			continue
		}
		p.errors = append(p.errors, unknown...)

		visibility := "private"
		if p.current().kind == rustTokPub {
			p.advance()
			visibility = "public"
		}
		if p.current().kind != rustTokFn {
			for range sighashSpecs {
				errLoc := p.loc()
				p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
			}
			sighashSpecs = nil
		}
		method := p.parseFunction(visibility)
		sighashType, sighashErr := resolveNativeSighash(method.Name, visibility == "public", sighashSpecs)
		if sighashErr != "" {
			errLoc := method.SourceLocation
			p.errors = append(p.errors, Diagnostic{Message: sighashErr, Severity: SeverityError, Loc: &errLoc})
		}
		method.SighashType = sighashType
		methods = append(methods, method)
	}
	p.expect(rustTokRBrace)
	return methods
}

// ---------------------------------------------------------------------------
// Function parsing
// ---------------------------------------------------------------------------

func (p *rustMacroParser) parseFunction(visibility string) MethodNode {
	loc := p.loc()
	p.expect(rustTokFn)

	rawName := "unknown"
	if p.current().kind == rustTokIdent {
		rawName = p.current().value
		p.advance()
	} else {
		p.expect(rustTokIdent)
	}
	name := p.idents.declare(rawName, rustSnakeToCamel(rawName))

	p.expect(rustTokLParen)
	var params []ParamNode
	hasSelf := false

	for p.current().kind != rustTokRParen && p.current().kind != rustTokEOF {
		// Skip &self, &mut self, self
		if p.current().kind == rustTokAmp {
			p.advance()
			p.match(rustTokMut)
			if p.current().kind == rustTokSelf {
				hasSelf = true
				p.advance()
				p.match(rustTokComma)
				continue
			}
		}
		if p.current().kind == rustTokSelf {
			hasSelf = true
			p.advance()
			p.match(rustTokComma)
			continue
		}

		if p.current().kind == rustTokIdent {
			paramName := p.current().value
			p.advance()
			p.expect(rustTokColon)
			paramType := p.parseRustType()
			params = append(params, ParamNode{
				Name: p.idents.declare(paramName, rustSnakeToCamel(paramName)),
				Type: paramType,
			})
		} else {
			p.advance()
		}
		if p.current().kind != rustTokRParen {
			p.expect(rustTokComma)
		}
	}
	p.expect(rustTokRParen)

	// N-050: a `pub fn` without a self receiver is an associated (static)
	// function, not a contract method. A private one stays a helper (R9).
	if visibility == "public" && !hasSelf {
		p.errors = append(p.errors, Diagnostic{Message: StaticMethodMsg(rawName), Severity: SeverityError, Loc: &loc})
	}

	// Optional return type: -> Type
	hasReturnType := p.current().kind == rustTokArrow
	var returnType TypeNode
	if hasReturnType {
		p.advance()
		// N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
		rt := p.parseRustType()
		if d := UnknownReturnTypeDiagnostic(rt, rawName, loc, visibility == "public"); d != nil {
			p.errors = append(p.errors, *d)
		}
		returnType = DeclaredReturnType(rt)
	}

	p.expect(rustTokLBrace)
	var body []Statement
	for p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
		if stmt := p.parseStatement(); stmt != nil {
			body = append(body, stmt)
		}
	}
	p.expect(rustTokRBrace)

	// N-511: as on .runar.move, only a declared return type makes the last
	// expression the return value.
	if hasReturnType {
		promoteTailReturns(body, true)
	}

	return MethodNode{
		Name:           name,
		Params:         params,
		Body:           body,
		Visibility:     visibility,
		ReturnType:     returnType,
		SourceLocation: loc,
	}
}

// ---------------------------------------------------------------------------
// Statement parsing
// ---------------------------------------------------------------------------

func (p *rustMacroParser) parseStatement() Statement {
	return nestedStatement(&p.nest, p.loc(), p.parseStatementInner)
}

func (p *rustMacroParser) parseStatementInner() Statement {
	loc := p.loc()

	// assert!(expr)
	if p.current().kind == rustTokAssertMacro {
		p.advance()
		p.expect(rustTokLParen)
		expr := p.parseExpression()
		p.expect(rustTokRParen)
		p.match(rustTokSemi)
		return ExpressionStmt{
			Expr: CallExpr{
				Callee: Identifier{Name: "assert"},
				Args:   []Expression{expr},
			},
			SourceLocation: loc,
		}
	}

	// assert_eq!(a, b)
	if p.current().kind == rustTokAssertEqMacro {
		p.advance()
		p.expect(rustTokLParen)
		left := p.parseExpression()
		p.expect(rustTokComma)
		right := p.parseExpression()
		p.expect(rustTokRParen)
		p.match(rustTokSemi)
		return ExpressionStmt{
			Expr: CallExpr{
				Callee: Identifier{Name: "assert"},
				Args: []Expression{BinaryExpr{
					Op:    "===",
					Left:  left,
					Right: right,
				}},
			},
			SourceLocation: loc,
		}
	}

	// let [mut] name [: Type] = expr;
	if p.current().kind == rustTokLet {
		p.advance()
		mutable := p.match(rustTokMut)
		varName := "unknown"
		if p.current().kind == rustTokIdent {
			varName = p.idents.declare(p.current().value, rustSnakeToCamel(p.current().value))
			p.advance()
		}
		var typeNode TypeNode
		if p.current().kind == rustTokColon {
			p.advance()
			typeNode = p.parseRustType()
		}
		p.expect(rustTokEq)
		init := p.parseExpression()
		p.match(rustTokSemi)
		return VariableDeclStmt{
			Name:           varName,
			Type:           typeNode,
			Mutable:        mutable,
			Init:           init,
			SourceLocation: loc,
		}
	}

	// if expr { ... } [else { ... }]
	if p.current().kind == rustTokIf {
		p.advance()
		condition := p.parseExpression()
		p.expect(rustTokLBrace)
		var thenBranch []Statement
		for p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
			if s := p.parseStatement(); s != nil {
				thenBranch = append(thenBranch, s)
			}
		}
		p.expect(rustTokRBrace)
		var elseBranch []Statement
		if p.current().kind == rustTokElse {
			p.advance()
			if p.current().kind == rustTokIf {
				// `else if ...` is sugar for `else { if ... }` -- same AST as
				// the nested form, which every other tier already produces.
				if s := p.parseStatement(); s != nil {
					elseBranch = append(elseBranch, s)
				}
			} else {
				p.expect(rustTokLBrace)
				for p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
					if s := p.parseStatement(); s != nil {
						elseBranch = append(elseBranch, s)
					}
				}
				p.expect(rustTokRBrace)
			}
		}
		return IfStmt{
			Condition:      condition,
			Then:           thenBranch,
			Else:           elseBranch,
			SourceLocation: loc,
		}
	}

	// for var in expr { ... }
	if p.current().kind == rustTokFor {
		p.advance()
		varName := "_i"
		if p.current().kind == rustTokIdent {
			varName = p.idents.declare(p.current().value, rustSnakeToCamel(p.current().value))
			p.advance()
		}
		p.match(rustTokIn)
		// Two loop headers, both of them real Rust that iterates exactly these
		// values:
		//
		//   for i in a..b         -> a, a+1, … b-1  (ascending)
		//   for i in (a..b).rev() -> b-1, b-2, … a  (DESCENDING)
		//
		// `.rev()` is what lets the Rust surface spell a countdown. A Rust
		// range only ever ascends — `(5..2)` is empty — so `step = -1` was
		// unreachable from this surface and no fixture could exercise it
		// across all nine. `Iterator::rev` reverses the half-open range: the
		// descending loop starts at `b - 1` and ends at `a` INCLUSIVE, which
		// is why the guard below is `>=` against `a`.
		hasParen := p.current().kind == rustTokLParen
		if hasParen {
			p.advance()
		}
		rangeStart := p.parseExpression()
		p.expect(rustTokDotDot)
		rangeEnd := p.parseExpression()

		descending := false
		if hasParen {
			p.expect(rustTokRParen)
			p.expect(rustTokDot)
			method := p.current()
			if method.kind == rustTokIdent {
				p.advance()
			}
			if method.value != "rev" {
				p.errors = append(p.errors, Diagnostic{
					Message:  fmt.Sprintf("line %d: unsupported range method '.%s()' in for loop — only '.rev()' is supported", method.line, method.value),
					Severity: SeverityError,
				})
			}
			p.expect(rustTokLParen)
			p.expect(rustTokRParen)
			descending = true
		}

		// `(a..b).rev()` starts at `b - 1`. The unrolled loop model needs that
		// start as a compile-time literal — it synthesizes iteration k as
		// `start + k*step` — so fold the subtraction here when `b` is one, and
		// otherwise hand the un-foldable expression straight through so ANF
		// lowering raises its own "Cannot determine loop start" diagnostic
		// rather than this parser inventing a second wording for the same rule.
		startExpr := rangeStart
		endExpr := rangeEnd
		if descending {
			if upper, ok := literalIntValue(rangeEnd); ok {
				startExpr = BigIntLiteral{Value: new(big.Int).Sub(upper, big.NewInt(1))}
			} else {
				startExpr = rangeEnd
			}
			endExpr = rangeStart
		}

		p.expect(rustTokLBrace)
		var body []Statement
		for p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
			if s := p.parseStatement(); s != nil {
				body = append(body, s)
			}
		}
		p.expect(rustTokRBrace)
		// Desugar: for i in start..end { body } → for (let i = start; i < end; i++) { body }
		initStmt := VariableDeclStmt{
			Name:           varName,
			Mutable:        true,
			Init:           startExpr,
			SourceLocation: loc,
		}
		condOp := "<"
		var updateExpr Expression = IncrementExpr{Operand: Identifier{Name: varName}, Prefix: false}
		if descending {
			condOp = ">="
			updateExpr = DecrementExpr{Operand: Identifier{Name: varName}, Prefix: false}
		}
		cond := BinaryExpr{
			Op:    condOp,
			Left:  Identifier{Name: varName},
			Right: endExpr,
		}
		update := ExpressionStmt{
			Expr:           updateExpr,
			SourceLocation: loc,
		}
		return ForStmt{
			Init:           initStmt,
			Condition:      cond,
			Update:         update,
			Body:           body,
			SourceLocation: loc,
		}
	}

	// return [expr];
	if p.current().kind == rustTokReturn {
		p.advance()
		var value Expression
		if p.current().kind != rustTokSemi && p.current().kind != rustTokRBrace && p.current().kind != rustTokEOF {
			value = p.parseExpression()
		}
		p.match(rustTokSemi)
		return ReturnStmt{Value: value, SourceLocation: loc}
	}

	// Expression statement (including assignments, compound assignments)
	expr := p.parseExpression()

	// Simple assignment: lhs = rhs
	if p.current().kind == rustTokEq {
		p.advance()
		value := p.parseExpression()
		p.match(rustTokSemi)
		return AssignmentStmt{
			Target:         rustConvertSelfAccess(expr),
			Value:          value,
			SourceLocation: loc,
		}
	}

	// Compound assignment: lhs += rhs  /  lhs -= rhs
	if p.current().kind == rustTokPlusEq {
		p.advance()
		rhs := p.parseExpression()
		p.match(rustTokSemi)
		target := rustConvertSelfAccess(expr)
		return AssignmentStmt{
			Target:         target,
			Value:          BinaryExpr{Op: "+", Left: target, Right: rhs},
			SourceLocation: loc,
		}
	}
	if p.current().kind == rustTokMinusEq {
		p.advance()
		rhs := p.parseExpression()
		p.match(rustTokSemi)
		target := rustConvertSelfAccess(expr)
		return AssignmentStmt{
			Target:         target,
			Value:          BinaryExpr{Op: "-", Left: target, Right: rhs},
			SourceLocation: loc,
		}
	}

	p.match(rustTokSemi)
	return ExpressionStmt{Expr: expr, SourceLocation: loc}
}

// rustConvertSelfAccess turns self.field → PropertyAccessExpr{Property: "field"}.
func rustConvertSelfAccess(expr Expression) Expression {
	if me, ok := expr.(MemberExpr); ok {
		if id, ok := me.Object.(Identifier); ok && id.Name == "self" {
			return PropertyAccessExpr{Property: me.Property}
		}
	}
	return expr
}

// ---------------------------------------------------------------------------
// Expression parsing — precedence climbing
// ---------------------------------------------------------------------------

func (p *rustMacroParser) parseExpression() Expression {
	return nested(&p.nest, p.loc(), p.parseOr)
}

func (p *rustMacroParser) parseOr() Expression {
	start := p.loc()
	left := p.parseAnd()
	for p.current().kind == rustTokPipePipe {
		p.advance()
		right := p.parseAnd()
		left = BinaryExpr{Op: "||", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *rustMacroParser) parseAnd() Expression {
	start := p.loc()
	left := p.parseBitOr()
	for p.current().kind == rustTokAmpAmp {
		p.advance()
		right := p.parseBitOr()
		left = BinaryExpr{Op: "&&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *rustMacroParser) parseBitOr() Expression {
	start := p.loc()
	left := p.parseBitXor()
	for p.current().kind == rustTokPipe {
		p.advance()
		left = BinaryExpr{Op: "|", Left: left, Right: p.parseBitXor(), SourceLocation: start}
	}
	return left
}

func (p *rustMacroParser) parseBitXor() Expression {
	start := p.loc()
	left := p.parseBitAnd()
	for p.current().kind == rustTokCaret {
		p.advance()
		left = BinaryExpr{Op: "^", Left: left, Right: p.parseBitAnd(), SourceLocation: start}
	}
	return left
}

func (p *rustMacroParser) parseBitAnd() Expression {
	start := p.loc()
	left := p.parseEquality()
	for p.current().kind == rustTokAmp {
		p.advance()
		left = BinaryExpr{Op: "&", Left: left, Right: p.parseEquality(), SourceLocation: start}
	}
	return left
}

func (p *rustMacroParser) parseEquality() Expression {
	start := p.loc()
	left := p.parseComparison()
	for {
		var op string
		switch p.current().kind {
		case rustTokEqEq:
			op = "==="
		case rustTokBangEq:
			op = "!=="
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseComparison(), SourceLocation: start}
	}
}

func (p *rustMacroParser) parseComparison() Expression {
	start := p.loc()
	left := p.parseShift()
	for {
		var op string
		switch p.current().kind {
		case rustTokLt:
			op = "<"
		case rustTokLtEq:
			op = "<="
		case rustTokGt:
			op = ">"
		case rustTokGtEq:
			op = ">="
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseShift(), SourceLocation: start}
	}
}

func (p *rustMacroParser) parseShift() Expression {
	start := p.loc()
	left := p.parseAddSub()
	for {
		var op string
		switch p.current().kind {
		case rustTokShl:
			op = "<<"
		case rustTokShr:
			op = ">>"
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseAddSub(), SourceLocation: start}
	}
}

func (p *rustMacroParser) parseAddSub() Expression {
	start := p.loc()
	left := p.parseMulDiv()
	for {
		var op string
		switch p.current().kind {
		case rustTokPlus:
			op = "+"
		case rustTokMinus:
			op = "-"
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseMulDiv(), SourceLocation: start}
	}
}

func (p *rustMacroParser) parseMulDiv() Expression {
	start := p.loc()
	left := p.parseUnary()
	for {
		var op string
		switch p.current().kind {
		case rustTokStar:
			op = "*"
		case rustTokSlash:
			op = "/"
		case rustTokPercent:
			op = "%"
		default:
			return left
		}
		p.advance()
		left = BinaryExpr{Op: op, Left: left, Right: p.parseUnary(), SourceLocation: start}
	}
}

func (p *rustMacroParser) parseUnary() Expression {
	opLoc := p.loc()
	switch p.current().kind {
	case rustTokBang:
		p.advance()
		return UnaryExpr{Op: "!", Operand: nested(&p.nest, p.loc(), p.parseUnary), SourceLocation: opLoc}
	case rustTokMinus:
		p.advance()
		// F-026: a signed-suffix minimum (`128i8`) is legal under this
		// minus, through parentheses, as rustc's overflowing_literals lint.
		k, opens := p.pos, 0
		for k < len(p.tokens) && p.tokens[k].kind == rustTokLParen {
			k++
			opens++
		}
		if k < len(p.tokens) && p.tokens[k].kind == rustTokNumber && p.tokens[k].negOnly {
			closed := true
			for j := 1; j <= opens; j++ {
				if k+j >= len(p.tokens) || p.tokens[k+j].kind != rustTokRParen {
					closed = false
				}
			}
			if closed {
				p.tokens[k].negOnly = false
			}
		}
		return UnaryExpr{Op: "-", Operand: nested(&p.nest, p.loc(), p.parseUnary), SourceLocation: opLoc}
	case rustTokTilde:
		p.advance()
		return UnaryExpr{Op: "~", Operand: nested(&p.nest, p.loc(), p.parseUnary), SourceLocation: opLoc}
	case rustTokAmp:
		// & and &mut are reference-taking operators — skip them. Counted
		// as a prefix operator (F-213), as the TS reference counts it.
		p.advance()
		p.match(rustTokMut)
		return nested(&p.nest, p.loc(), p.parsePostfix)
	}
	return p.parsePostfix()
}

func (p *rustMacroParser) parsePostfix() Expression {
	expr := p.parsePrimary()
	for {
		switch p.current().kind {
		case rustTokLParen:
			// Function call
			p.advance()
			var args []Expression
			for p.current().kind != rustTokRParen && p.current().kind != rustTokEOF {
				args = append(args, p.parseExpression())
				if p.current().kind != rustTokRParen {
					p.expect(rustTokComma)
				}
			}
			p.expect(rustTokRParen)
			// `.clone()` is a Rust borrow-checker artifact — in Rúnar, values
			// are copied by default, so strip it and keep the receiver.
			if len(args) == 0 {
				if me, ok := expr.(MemberExpr); ok && me.Property == "clone" {
					expr = me.Object
					continue
				}
			}
			expr = CallExpr{Callee: expr, Args: args}

		case rustTokDot:
			// Member access or method call
			p.advance()
			propName := "unknown"
			if p.current().kind == rustTokIdent {
				propName = rustSnakeToCamel(p.current().value)
				p.advance()
			}
			// self.field → PropertyAccessExpr
			if id, ok := expr.(Identifier); ok && id.Name == "self" {
				expr = PropertyAccessExpr{Property: propName}
			} else {
				expr = MemberExpr{Object: expr, Property: propName}
			}

		case rustTokColonColon:
			// Path separator (e.g. Type::method) — just take the last segment
			p.advance()
			if p.current().kind == rustTokIdent {
				name := rustSnakeToCamel(p.current().value)
				p.advance()
				expr = Identifier{Name: name}
			}

		case rustTokLBracket:
			// Index access
			p.advance()
			index := p.parseExpression()
			p.expect(rustTokRBracket)
			expr = IndexAccessExpr{Object: expr, Index: index}

		default:
			return expr
		}
	}
}

func (p *rustMacroParser) parsePrimary() Expression {
	t := p.current()
	switch t.kind {
	case rustTokNumber:
		if t.negOnly {
			p.errors = append(p.errors, lexDiag(invalidIntegerLiteralMsg("rs", t.raw), p.fileName, t.line, t.col))
		}
		p.advance()
		bi := new(big.Int)
		if _, ok := bi.SetString(t.value, 0); !ok {
			p.errors = append(p.errors, Diagnostic{
				Message:  fmt.Sprintf("invalid integer literal '%s' at %s:%d:%d", t.value, p.fileName, t.line, t.col),
				Severity: SeverityError,
				Loc:      &SourceLocation{File: p.fileName, Line: t.line, Column: t.col},
			})
			return BigIntLiteral{Value: big.NewInt(0)}
		}
		return BigIntLiteral{Value: bi}

	case rustTokHexString:
		p.advance()
		return ByteStringLiteral{Value: t.value, SourceLocation: SourceLocation{File: p.fileName, Line: t.line, Column: t.col}}

	case rustTokTrue:
		p.advance()
		return BoolLiteral{Value: true}

	case rustTokFalse:
		p.advance()
		return BoolLiteral{Value: false}

	case rustTokSelf:
		p.advance()
		return Identifier{Name: "self"}

	case rustTokLParen:
		p.advance()
		expr := p.parseExpression()
		p.expect(rustTokRParen)
		return expr

	case rustTokLBracket:
		// Array literal: [a, b, c]
		return p.parseRustArrayLiteral()

	case rustTokIdent:
		p.advance()
		mapped := rustMapBuiltin(t.value)
		return Identifier{Name: mapped, SourceLocation: SourceLocation{File: p.fileName, Line: t.line, Column: t.col}}

	default:
		p.advance()
		p.errors = append(p.errors, Diagnostic{
			Message:  fmt.Sprintf("unsupported token (kind=%d, value=%q) at %s:%d:%d — not valid in Rúnar contract", t.kind, t.value, p.fileName, t.line, t.col),
			Severity: SeverityError,
			Loc:      &SourceLocation{File: p.fileName, Line: t.line, Column: t.col},
		})
		return Identifier{Name: "unknown"}
	}
}

// parseRustArrayLiteral handles bare [a, b, c] array-literal expressions in
// the Rust DSL parser. References (`&expr`) are stripped at the unary layer
// by `parseUnary`, so element parsing simply delegates to parseExpression.
func (p *rustMacroParser) parseRustArrayLiteral() Expression {
	p.expect(rustTokLBracket)
	var elements []Expression
	for p.current().kind != rustTokRBracket && p.current().kind != rustTokEOF {
		elem := p.parseExpression()
		elements = append(elements, elem)
		if !p.match(rustTokComma) {
			break
		}
	}
	p.expect(rustTokRBracket)
	return ArrayLiteralExpr{Elements: elements}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// StatelessTxPreimageMessage is the D10 diagnostic every tier shares: a
// `tx_preimage` field is the implicit preimage of a stateful contract, and in
// a contract that resolves to stateless nothing checks it.
const StatelessTxPreimageMessage = "a stateless contract cannot declare tx_preimage: nothing checks it against " +
	"the spending transaction, so every field read from it is unverified; use #[runar::stateful_contract], " +
	"or take the preimage as a method parameter and assert!(check_preimage(&preimage))"

// rustSnakeToCamel converts snake_case to camelCase.
// e.g. pub_key_hash → pubKeyHash, check_sig → checkSig, count → count.
func rustSnakeToCamel(name string) string {
	parts := strings.Split(name, "_")
	if len(parts) <= 1 {
		return name
	}
	var b strings.Builder
	b.WriteString(parts[0])
	for _, part := range parts[1:] {
		if len(part) == 0 {
			continue
		}
		runes := []rune(part)
		b.WriteRune(unicode.ToUpper(runes[0]))
		b.WriteString(string(runes[1:]))
	}
	return b.String()
}

// rustMapBuiltin maps Rust-style builtin names to canonical Rúnar names.
func rustMapBuiltin(name string) string {
	// Handle names that snake_to_camel can't produce correctly
	switch name {
	case "bool_cast":
		return "bool"
	case "verify_wots":
		return "verifyWOTS"
	case "verify_wots_plus":
		return "verifyWOTSPlus"
	case "verify_slh_dsa_sha2_128s":
		return "verifySLHDSA_SHA2_128s"
	case "verify_slh_dsa_sha2_128f":
		return "verifySLHDSA_SHA2_128f"
	case "verify_slh_dsa_sha2_192s":
		return "verifySLHDSA_SHA2_192s"
	case "verify_slh_dsa_sha2_192f":
		return "verifySLHDSA_SHA2_192f"
	case "verify_slh_dsa_sha2_256s":
		return "verifySLHDSA_SHA2_256s"
	case "verify_slh_dsa_sha2_256f":
		return "verifySLHDSA_SHA2_256f"
	case "bin_2_num":
		return "bin2num"
	case "num_2_bin":
		return "num2bin"
	// The arbitrary-precision encoder spellings from packages/runar-rs.
	// Mapped here, BEFORE camelisation, so the answer does not depend on this
	// tier's snakeToCamel. Without them the typechecker answers "unknown
	// function" -- a TYPECHECK diagnostic, which --parse-only cannot see.
	// R-RustBigint.
	case "bin2num_big":
		return "bin2num"
	case "num2bin_big":
		return "num2bin"
	case "to_byte_string":
		return "toByteString"
	case "verify_ecdsa_p256":
		return "verifyECDSA_P256"
	case "verify_ecdsa_p384":
		return "verifyECDSA_P384"
	}
	// General: snake_case → camelCase, then return as-is
	return rustSnakeToCamel(name)
}
