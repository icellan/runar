package frontend

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// ParsePython parses a Python-syntax Rúnar contract (.runar.py) and produces
// the standard AST.
func ParsePython(source []byte, fileName string) *ParseResult {
	// DoS-bound size guard, enforced at every exported parser entry, not
	// just ParseSource. F-177.
	if res := sourceSizeGuardResult(source); res != nil {
		return res
	}
	// X-0008: the dispatcher's separator refusal, here too (a lone CR stays
	// allowed on this surface).
	if res := separatorGuardResult(source); res != nil {
		return res
	}
	return withNestingLimit(func() *ParseResult { return parsePythonSurface(source, fileName) })
}

func parsePythonSurface(source []byte, fileName string) *ParseResult {
	p := &pyParser{
		fileName: fileName,
	}

	tokens := p.tokenize(string(source))
	p.tokens = tokens
	p.pos = 0

	contract, err := p.parseContract()
	if err != nil {
		// N-077: tokenizer diagnostics (e.g. an unterminated string literal)
		// are accumulated in p.errors during tokenize() above, before this
		// parse error is raised. Surface them ahead of the parse error
		// instead of discarding them, matching the TS reference (which
		// keeps a single running errors array across tokenize + parse).
		errs := append([]Diagnostic{}, p.errors...)
		errs = append(errs, Diagnostic{Message: err.Error(), Severity: SeverityError})
		return &ParseResult{Errors: errs}
	}
	p.errors = append(p.errors, p.idents.collisionDiagnostics()...)
	if len(p.errors) > 0 {
		return &ParseResult{Contract: contract, Errors: p.errors}
	}
	return &ParseResult{Contract: contract}
}

// ---------------------------------------------------------------------------
// Token types
// ---------------------------------------------------------------------------

type pyTokenKind int

const (
	pyTokEOF pyTokenKind = iota
	pyTokIdent
	pyTokNumber
	pyTokString
	pyTokLBrace    // { (not used in Python syntax, but kept for consistency)
	pyTokRBrace    // }
	pyTokLParen    // (
	pyTokRParen    // )
	pyTokLBracket  // [
	pyTokRBracket  // ]
	pyTokSemicolon // ; (rare in Python)
	pyTokComma     // ,
	pyTokDot       // .
	pyTokColon     // :
	pyTokAssign    // =
	pyTokEqEq      // ==
	pyTokNotEq     // !=
	pyTokLt        // <
	pyTokLtEq      // <=
	pyTokGt        // >
	pyTokGtEq      // >=
	pyTokPlus      // +
	pyTokMinus     // -
	pyTokStar      // *
	pyTokSlash     // /
	pyTokPercent   // %
	pyTokBang      // !
	pyTokTilde     // ~
	pyTokAmp       // &
	pyTokPipe      // |
	pyTokCaret     // ^
	pyTokAmpAmp    // && (synthetic — produced from 'and')
	pyTokPipePipe  // || (synthetic — produced from 'or')
	pyTokPlusEq    // +=
	pyTokMinusEq   // -=
	pyTokStarEq    // *=
	pyTokSlashEq   // /= (maps to integer div assign, since // is int-div)
	pyTokPercentEq // %=
	pyTokAt        // @
	pyTokSlashSlash // // (integer division)
	pyTokStarStar   // **
	pyTokArrow      // ->
	pyTokLShift     // <<
	pyTokRShift     // >>
	pyTokIndent     // synthetic INDENT
	pyTokDedent     // synthetic DEDENT
	pyTokNewline    // synthetic NEWLINE (logical line end)
)

type pyToken struct {
	kind  pyTokenKind
	value string
	line  int
	col   int
	// isBytes marks a pyTokString that came from a b'..' literal (its value
	// is hex). N-093: only a str literal is a sighash flag spec.
	isBytes bool
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

type pyParser struct {
	fileName string
	tokens   []pyToken
	pos      int
	errors   []Diagnostic

	// lastRelational is F-0916: the first `<`-class operator of the comparison parsed last.
	lastRelational *pyToken

	// nest is F-213 measure (A): parse nesting.
	nest nestingCounter

	// F-017: declared (spelling, Rúnar name) pairs.
	idents declaredIdents

	// N-046: the locals already bound in the current method, so a later
	// `name = expr` of one of them is emitted as an AssignmentStmt, not a
	// fresh VariableDeclStmt. Python is function-scoped, so rebinding an
	// existing local inside a loop body or an if-arm IS an assignment; ANF
	// lowering alpha-renames a VariableDeclStmt that reuses an enclosing
	// binding's name. Snapshot/restored around if-branches and loop bodies
	// exactly as the Ruby parser's declaredLocals.
	declaredLocals map[string]bool
	// F-0035: the current method's parameters (AST names), and the
	// statement-list nesting (1 is the method body itself).
	methodParams map[string]bool
	blockDepth   int
	// F-0428 (round 2): every `for` loop variable of the class, checked
	// against the property names once the whole class is parsed.
	loopVars []loopVarRef
}

// loopVarRef (F-0428, round 2) is one `for` loop variable: its AST name, its
// source spelling and where it was written.
type loopVarRef struct {
	name, raw string
	loc       SourceLocation
}

// refuseLoopVarProperties (F-0428, round 2) refuses each loop variable named
// like a property: a bare name that is not a local reads the property on the
// .runar.py / .runar.rb surfaces, so a read after the loop would see it.
func refuseLoopVarProperties(errs []Diagnostic, loopVars []loopVarRef, properties []PropertyNode) []Diagnostic {
	for _, lv := range loopVars {
		for _, prop := range properties {
			if prop.Name == lv.name {
				loc := lv.loc
				errs = append(errs, Diagnostic{Message: LoopVariableRebindMsg(lv.raw), Severity: SeverityError, Loc: &loc})
				break
			}
		}
	}
	return errs
}

// setMethodParams (F-0035) records the parameters of the method being parsed.
func (p *pyParser) setMethodParams(params []ParamNode) {
	p.methodParams = make(map[string]bool, len(params))
	for _, param := range params {
		p.methodParams[param.Name] = true
	}
}

func (p *pyParser) snapshotLocals() map[string]bool {
	out := make(map[string]bool, len(p.declaredLocals))
	for k := range p.declaredLocals {
		out[k] = true
	}
	return out
}

// restoreLocals (N-046) resets the tracked locals to a COPY of saved, so a
// later branch cannot mutate the snapshot.
func (p *pyParser) restoreLocals(saved map[string]bool) {
	p.declaredLocals = make(map[string]bool, len(saved))
	for k := range saved {
		p.declaredLocals[k] = true
	}
}

// pySelfLoopVariable is the F-0466 refusal of `for self in ...`.
const pySelfLoopVariable = "'self' is the contract and cannot be a loop variable"

// bindLocal (N-046) returns the statement for `name = init`: an assignment
// when the method already bound name, otherwise a declaration.
func (p *pyParser) bindLocal(name string, rawName string, typ TypeNode, init Expression, loc SourceLocation) Statement {
	// F-0466: `self` is the receiver, never a local. Left as an assignment to a
	// name nothing declares, it is refused by the type checker.
	if rawName == "self" || p.declaredLocals[name] {
		return AssignmentStmt{Target: Identifier{Name: name}, Value: init, SourceLocation: loc}
	}
	// F-0035: a block-local declaration that shadows a parameter is refused.
	if p.blockDepth > 1 && p.methodParams[name] {
		p.errors = append(p.errors, Diagnostic{Message: ParameterRebindInBlockMsg(rawName), Severity: SeverityError, Loc: &loc})
	}
	if p.declaredLocals == nil {
		p.declaredLocals = make(map[string]bool)
	}
	p.declaredLocals[name] = true
	return VariableDeclStmt{Name: name, Type: typ, Mutable: true, Init: init, SourceLocation: loc}
}

func (p *pyParser) addError(msg string) {
	p.errors = append(p.errors, Diagnostic{Message: msg, Severity: SeverityError})
}

func (p *pyParser) tokenize(source string) []pyToken {
	// Phase 1: produce raw tokens with line/col info, tracking newlines
	// Phase 2: insert INDENT/DEDENT tokens based on indentation

	raw := p.tokenizeRaw(source)
	return p.insertIndentation(raw)
}

// tokenizeRaw produces tokens including NEWLINE tokens but without INDENT/DEDENT.
func (p *pyParser) tokenizeRaw(source string) []pyToken {
	var tokens []pyToken
	line := 1
	col := 0
	i := 0
	parenDepth := 0 // tracks nesting inside (), [], {}

	for i < len(source) {
		ch := source[i]

		// Newlines — emit NEWLINE token only if not inside parens
		if ch == '\n' || ch == '\r' {
			if ch == '\r' {
				i++
				if i < len(source) && source[i] == '\n' {
					i++
				}
			} else {
				i++
			}
			if parenDepth == 0 {
				tokens = append(tokens, pyToken{kind: pyTokNewline, value: "\n", line: line, col: col})
			}
			line++
			col = 0
			continue
		}

		// Whitespace (non-newline) — skip
		if ch == ' ' || ch == '\t' {
			i++
			col++
			continue
		}

		// Single-line comment: # ...
		if ch == '#' {
			for i < len(source) && source[i] != '\n' && source[i] != '\r' {
				i++
			}
			continue
		}

		startCol := col

		// Byte string literals: b'...' or b"..."
		if ch == 'b' && i+1 < len(source) && (source[i+1] == '\'' || source[i+1] == '"') {
			quote := source[i+1]
			i += 2
			col += 2
			start := i
			// F-011: a single-line literal that reaches a line break (escaped
			// or not) or end of file is unterminated; it must never run on
			// into the following lines.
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
			} else {
				p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, line, startCol))
			}
			// F-203: decode escapes as CPython does for a bytes literal.
			_, hexVal, decErr := decodePyLiteral(val, true)
			if decErr != "" {
				p.errors = append(p.errors, lexDiag(decErr, p.fileName, line, startCol))
			}
			tokens = append(tokens, pyToken{kind: pyTokString, value: hexVal, line: line, col: startCol, isBytes: true})
			continue
		}

		// String literals (single or double quoted, including triple-quoted)
		if ch == '"' || ch == '\'' {
			quote := ch
			// Check for triple-quote
			if i+2 < len(source) && source[i+1] == quote && source[i+2] == quote {
				// Triple-quoted string — always a docstring in Rúnar.
				// Skip it without emitting a token.
				i += 3
				col += 3
				openLine := line
				for i+2 < len(source) {
					if source[i] == quote && source[i+1] == quote && source[i+2] == quote {
						break
					}
					// F-0216: a backslash escapes the next character, so an
					// escaped quote never closes the string (CPython).
					if source[i] == '\\' {
						i++
						col++
					}
					if source[i] == '\n' {
						line++
						col = 0
					} else {
						col++
					}
					i++
				}
				if i+2 < len(source) {
					i += 3
					col += 3
				} else {
					// F-011: still open at end of file.
					p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, openLine, startCol))
					i = len(source)
				}
				continue
			}
			i++
			col++
			start := i
			// F-011: see the byte-string case above.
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
			} else {
				p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, line, startCol))
			}
			// F-203: a str literal decodes the same escapes as CPython does.
			text, _, decErr := decodePyLiteral(val, false)
			if decErr != "" {
				p.errors = append(p.errors, lexDiag(decErr, p.fileName, line, startCol))
			}
			tokens = append(tokens, pyToken{kind: pyTokString, value: text, line: line, col: startCol})
			continue
		}

		// Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
		if ch >= '0' && ch <= '9' {
			end := scanNumberEnd(source, i)
			text := source[i:end]
			col += end - i
			i = end
			numStr := "0"
			if lit := parseIntLiteral("py", text); lit != nil {
				numStr = lit.Value.String()
			} else {
				p.errors = append(p.errors, lexDiag(invalidIntegerLiteralMsg("py", text), p.fileName, line, startCol))
			}
			tokens = append(tokens, pyToken{kind: pyTokNumber, value: numStr, line: line, col: startCol})
			continue
		}

		// Identifiers and keywords
		if pyIsIdentStart(ch) {
			start := i
			for i < len(source) && pyIsIdentPart(source[i]) {
				i++
				col++
			}
			word := source[start:i]

			// Map Python boolean keywords
			switch word {
			case "and":
				tokens = append(tokens, pyToken{kind: pyTokAmpAmp, value: "and", line: line, col: startCol})
			case "or":
				tokens = append(tokens, pyToken{kind: pyTokPipePipe, value: "or", line: line, col: startCol})
			case "not":
				tokens = append(tokens, pyToken{kind: pyTokBang, value: "not", line: line, col: startCol})
			default:
				tokens = append(tokens, pyToken{kind: pyTokIdent, value: word, line: line, col: startCol})
			}
			continue
		}

		// Three-character operators
		if i+2 < len(source) {
			three := source[i : i+3]
			switch three {
			case "<<=", ">>=":
				// Compound shift-assign — we don't support these, skip
			case "//=":
				tokens = append(tokens, pyToken{kind: pyTokSlashEq, value: "//=", line: line, col: startCol})
				i += 3
				col += 3
				continue
			case "**=":
				// Power-assign — not supported in Rúnar
			}
		}

		// Two-character operators
		if i+1 < len(source) {
			two := source[i : i+2]
			var twoKind pyTokenKind
			found := true
			switch two {
			case "==":
				twoKind = pyTokEqEq
			case "!=":
				twoKind = pyTokNotEq
			case "<=":
				twoKind = pyTokLtEq
			case ">=":
				twoKind = pyTokGtEq
			case "+=":
				twoKind = pyTokPlusEq
			case "-=":
				twoKind = pyTokMinusEq
			case "*=":
				twoKind = pyTokStarEq
			case "%=":
				twoKind = pyTokPercentEq
			case "//":
				twoKind = pyTokSlashSlash
			case "**":
				twoKind = pyTokStarStar
			case "->":
				twoKind = pyTokArrow
			case "<<":
				twoKind = pyTokLShift
			case ">>":
				twoKind = pyTokRShift
			default:
				found = false
			}
			if found {
				tokens = append(tokens, pyToken{kind: twoKind, value: two, line: line, col: startCol})
				i += 2
				col += 2
				continue
			}
		}

		// Single-character operators and punctuation
		var oneKind pyTokenKind
		oneFound := true
		switch ch {
		case '(':
			oneKind = pyTokLParen
			parenDepth++
		case ')':
			oneKind = pyTokRParen
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			oneKind = pyTokLBracket
			parenDepth++
		case ']':
			oneKind = pyTokRBracket
			if parenDepth > 0 {
				parenDepth--
			}
		case ',':
			oneKind = pyTokComma
		case '.':
			oneKind = pyTokDot
		case ':':
			oneKind = pyTokColon
		case '=':
			oneKind = pyTokAssign
		case '<':
			oneKind = pyTokLt
		case '>':
			oneKind = pyTokGt
		case '+':
			oneKind = pyTokPlus
		case '-':
			oneKind = pyTokMinus
		case '*':
			oneKind = pyTokStar
		case '/':
			oneKind = pyTokSlash
		case '%':
			oneKind = pyTokPercent
		case '!':
			oneKind = pyTokBang
		case '~':
			oneKind = pyTokTilde
		case '&':
			oneKind = pyTokAmp
		case '|':
			oneKind = pyTokPipe
		case '^':
			oneKind = pyTokCaret
		case '@':
			oneKind = pyTokAt
		default:
			oneFound = false
		}

		if oneFound {
			tokens = append(tokens, pyToken{kind: oneKind, value: string(ch), line: line, col: startCol})
			i++
			col++
			continue
		}

		// N-033: a character the TS reference does not tokenize (`;`, `{`,
		// `}`, `$`, `?`, ...) is refused, never skipped.
		d, size := unexpectedCharDiag(source, i, p.fileName, line, col)
		p.errors = append(p.errors, d)
		i += size
		col++
	}

	// Ensure final NEWLINE
	if len(tokens) == 0 || tokens[len(tokens)-1].kind != pyTokNewline {
		tokens = append(tokens, pyToken{kind: pyTokNewline, value: "\n", line: line, col: col})
	}

	tokens = append(tokens, pyToken{kind: pyTokEOF, value: "", line: line, col: col})
	return tokens
}

// insertIndentation processes raw tokens and inserts INDENT/DEDENT tokens
// based on leading whitespace at the start of each logical line.
func (p *pyParser) insertIndentation(raw []pyToken) []pyToken {
	var result []pyToken
	indentStack := []int{0}
	atLineStart := true
	i := 0

	for i < len(raw) {
		tok := raw[i]

		if tok.kind == pyTokNewline {
			result = append(result, tok)
			atLineStart = true
			i++
			continue
		}

		if tok.kind == pyTokEOF {
			// Emit DEDENT for each remaining indent level
			for len(indentStack) > 1 {
				result = append(result, pyToken{kind: pyTokDedent, value: "", line: tok.line, col: tok.col})
				indentStack = indentStack[:len(indentStack)-1]
			}
			result = append(result, tok)
			break
		}

		if atLineStart {
			atLineStart = false
			indent := tok.col // col is already the column offset
			currentIndent := indentStack[len(indentStack)-1]

			if indent > currentIndent {
				indentStack = append(indentStack, indent)
				result = append(result, pyToken{kind: pyTokIndent, value: "", line: tok.line, col: tok.col})
			} else if indent < currentIndent {
				for len(indentStack) > 1 && indentStack[len(indentStack)-1] > indent {
					indentStack = indentStack[:len(indentStack)-1]
					result = append(result, pyToken{kind: pyTokDedent, value: "", line: tok.line, col: tok.col})
				}
			}
		}

		result = append(result, tok)
		i++
	}

	return result
}

// pySimpleEscapes are the single-character escapes CPython defines for both
// bytes and str literals (F-203).
var pySimpleEscapes = map[byte]byte{
	'\\': 0x5c, '\'': 0x27, '"': 0x22, 'a': 0x07, 'b': 0x08,
	'f': 0x0c, 'n': 0x0a, 'r': 0x0d, 't': 0x09, 'v': 0x0b,
}

func pyIsOctal(c byte) bool { return c >= '0' && c <= '7' }

func pyIsHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// decodePyLiteral decodes the body of a .runar.py quoted literal (the text
// between the quotes) the way CPython decodes a bytes (bytes = true) or str
// literal — the TS reference's decodePyLiteral (F-203). It returns the decoded
// text, its bytes as hex (meaningful for bytes only; \xHH keeps its two hex
// digits verbatim) and the first refusal, or "". A body ending in a lone
// backslash only arises for an unterminated literal, which the tokenizer
// already refuses; it is dropped.
func decodePyLiteral(body string, bytes bool) (string, string, string) {
	var text, hex strings.Builder
	push := func(v int) {
		if bytes {
			text.WriteByte(byte(v))
		} else {
			text.WriteRune(rune(v))
		}
		fmt.Fprintf(&hex, "%02x", v)
	}
	i := 0
	for i < len(body) {
		c := body[i]
		if bytes && c >= 0x80 {
			return text.String(), hex.String(), PyBytesNonASCIIMsg
		}
		if c != '\\' {
			text.WriteByte(c)
			if bytes {
				fmt.Fprintf(&hex, "%02x", c)
			}
			i++
			continue
		}
		if i+1 >= len(body) {
			break
		}
		e := body[i+1]
		if v, ok := pySimpleEscapes[e]; ok {
			push(int(v))
			i += 2
			continue
		}
		if pyIsOctal(e) {
			j := i + 1
			for j < len(body) && j < i+4 && pyIsOctal(body[j]) {
				j++
			}
			v, _ := strconv.ParseInt(body[i+1:j], 8, 32)
			if v > 0xff {
				return text.String(), hex.String(), InvalidEscapeSequenceMsg(body[i:j])
			}
			push(int(v))
			i = j
			continue
		}
		if e == 'x' {
			if i+3 >= len(body) || !pyIsHexDigit(body[i+2]) || !pyIsHexDigit(body[i+3]) {
				return text.String(), hex.String(), InvalidEscapeSequenceMsg(`\x`)
			}
			v, _ := strconv.ParseUint(body[i+2:i+4], 16, 8)
			if bytes {
				text.WriteByte(byte(v))
			} else {
				text.WriteRune(rune(v))
			}
			hex.WriteString(body[i+2 : i+4])
			i += 4
			continue
		}
		if bytes && e >= 0x80 {
			return text.String(), hex.String(), PyBytesNonASCIIMsg
		}
		// Anything else — including str's \N{..}, \u and \U, which the
		// surface does not support — is refused.
		r, _ := utf8.DecodeRuneInString(body[i+1:])
		return text.String(), hex.String(), InvalidEscapeSequenceMsg(`\` + string(r))
	}
	return text.String(), hex.String(), ""
}

func pyIsIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func pyIsIdentPart(ch byte) bool {
	return pyIsIdentStart(ch) || (ch >= '0' && ch <= '9')
}

// ---------------------------------------------------------------------------
// Snake-case to camelCase name conversion
// ---------------------------------------------------------------------------

// pySpecialNames maps Python snake_case names to their Rúnar camelCase equivalents.
var pySpecialNames = map[string]string{
	// Strip trailing underscore
	"assert_": "assert",

	// Constructor
	"__init__": "constructor",

	// Crypto builtins
	"check_sig":       "checkSig",
	"check_multi_sig": "checkMultiSig",
	"check_preimage":  "checkPreimage",

	// Post-quantum
	"verify_wots":                "verifyWOTS",
	"verify_wots_plus":           "verifyWOTSPlus",
	"verify_slh_dsa_sha2_128s":  "verifySLHDSA_SHA2_128s",
	"verify_slh_dsa_sha2_128f":  "verifySLHDSA_SHA2_128f",
	"verify_slh_dsa_sha2_192s":  "verifySLHDSA_SHA2_192s",
	"verify_slh_dsa_sha2_192f":  "verifySLHDSA_SHA2_192f",
	"verify_slh_dsa_sha2_256s":  "verifySLHDSA_SHA2_256s",
	"verify_slh_dsa_sha2_256f":  "verifySLHDSA_SHA2_256f",
	"verify_rabin_sig":          "verifyRabinSig",

	// EC builtins
	"ec_add":               "ecAdd",
	"ec_mul":               "ecMul",
	"ec_mul_gen":           "ecMulGen",
	"ec_negate":            "ecNegate",
	"ec_on_curve":          "ecOnCurve",
	"ec_mod_reduce":        "ecModReduce",
	"ec_encode_compressed": "ecEncodeCompressed",
	"ec_make_point":        "ecMakePoint",
	"ec_point_x":           "ecPointX",
	"ec_point_y":           "ecPointY",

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

	// Intrinsics
	"add_output":       "addOutput",
	"add_raw_output":   "addRawOutput",
	"add_data_output":  "addDataOutput",
	"get_state_script": "getStateScript",

	// Intent sub-covenant intrinsics (BSVM Phase 13). The all-caps PKH token
	// does not survive snake -> camel (it comes back as requireOutputP2pkh).
	"require_output_p2pkh": "requireOutputP2PKH",

	// Transaction intrinsics
	"extract_locktime":     "extractLocktime",
	"extract_output_hash":  "extractOutputHash",
	"extract_sequence":     "extractSequence",
	"extract_version":      "extractVersion",

	// Math builtins
	"mul_div":       "mulDiv",
	"percent_of":    "percentOf",
	"reverse_bytes": "reverseBytes",
	"safe_div":      "safediv",
	"safe_mod":      "safemod",

	// Hash builtins
	"sha256":    "sha256",
	"ripemd160": "ripemd160",
	"hash160":   "hash160",
	"hash256":   "hash256",

	// Misc
	"num2bin":  "num2bin",
	"bin2num":  "bin2num",
	"log2":    "log2",
	"div_mod": "divmod",
	// 'to' collapses to the digit '2', which no mechanical rule produces.
	"int_to_str": "int2str",

	// EC constants
	"EC_P": "EC_P",
	"EC_N": "EC_N",
	"EC_G": "EC_G",
}

// pyConvertName converts a Python snake_case name to the Rúnar camelCase equivalent.
func pyConvertName(name string) string {
	// Check special names first
	if mapped, ok := pySpecialNames[name]; ok {
		return mapped
	}

	// If the name doesn't contain underscores, return as-is
	if !strings.Contains(name, "_") {
		return name
	}

	// Check for dunder names
	if strings.HasPrefix(name, "__") && strings.HasSuffix(name, "__") {
		return name
	}

	// Strip trailing underscore (e.g., assert_ -> assert)
	cleaned := strings.TrimRight(name, "_")
	if cleaned != name {
		if mapped, ok := pySpecialNames[cleaned+"_"]; ok {
			return mapped
		}
	}

	// Strip leading single underscore for private methods (Python convention)
	// _helper -> helper, __dunder__ already handled above
	stripped := name
	if strings.HasPrefix(stripped, "_") && !strings.HasPrefix(stripped, "__") {
		stripped = stripped[1:]
	}

	// General snake_case to camelCase conversion
	parts := strings.Split(stripped, "_")
	if len(parts) <= 1 {
		return stripped
	}

	var b strings.Builder
	b.WriteString(parts[0])
	for _, part := range parts[1:] {
		if part == "" {
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------

func (p *pyParser) peek() pyToken {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return pyToken{kind: pyTokEOF}
}

func (p *pyParser) advance() pyToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

// pyTokText is how a kind passed to expect is written in source (F-0944).
var pyTokText = map[pyTokenKind]string{
	pyTokColon:    ":",
	pyTokComma:    ",",
	pyTokDot:      ".",
	pyTokIdent:    "identifier",
	pyTokIndent:   "indent",
	pyTokLBracket: "[",
	pyTokLParen:   "(",
	pyTokNumber:   "number",
	pyTokRBracket: "]",
	pyTokRParen:   ")",
}

func (p *pyParser) expect(kind pyTokenKind) pyToken {
	tok := p.advance()
	if tok.kind != kind {
		p.errors = append(p.errors, lexDiag(expectedTokenMessage(pyTokText[kind], tok.value), p.fileName, tok.line, tok.col))
	}
	return tok
}

func (p *pyParser) expectIdent(value string) pyToken {
	tok := p.advance()
	if tok.kind != pyTokIdent || tok.value != value {
		p.addError(fmt.Sprintf("line %d: expected '%s', got %q", tok.line, value, tok.value))
	}
	return tok
}

func (p *pyParser) check(kind pyTokenKind) bool {
	return p.peek().kind == kind
}

func (p *pyParser) checkIdent(value string) bool {
	tok := p.peek()
	return tok.kind == pyTokIdent && tok.value == value
}

func (p *pyParser) match(kind pyTokenKind) bool {
	if p.check(kind) {
		p.advance()
		return true
	}
	return false
}

func (p *pyParser) matchIdent(value string) bool {
	if p.checkIdent(value) {
		p.advance()
		return true
	}
	return false
}

func (p *pyParser) loc() SourceLocation {
	tok := p.peek()
	return SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}
}

// skipNewlines consumes consecutive NEWLINE tokens.
func (p *pyParser) skipNewlines() {
	for p.check(pyTokNewline) {
		p.advance()
	}
}

// ---------------------------------------------------------------------------
// Type parsing
// ---------------------------------------------------------------------------

func parsePyType(name string) TypeNode {
	switch name {
	case "int":
		return PrimitiveType{Name: "bigint"}
	case "Int":
		return PrimitiveType{Name: "bigint"}
	case "Bigint":
		return PrimitiveType{Name: "bigint"}
	case "bool":
		return PrimitiveType{Name: "boolean"}
	case "Bool":
		return PrimitiveType{Name: "boolean"}
	case "bytes":
		return PrimitiveType{Name: "ByteString"}
	case "ByteString":
		return PrimitiveType{Name: "ByteString"}
	case "PubKey":
		return PrimitiveType{Name: "PubKey"}
	case "Sig":
		return PrimitiveType{Name: "Sig"}
	case "Sha256", "Sha256Digest":
		return PrimitiveType{Name: "Sha256"}
	case "Ripemd160":
		return PrimitiveType{Name: "Ripemd160"}
	case "Addr":
		return PrimitiveType{Name: "Addr"}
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
	case "bigint":
		return PrimitiveType{Name: "bigint"}
	case "boolean":
		return PrimitiveType{Name: "boolean"}
	default:
		if IsPrimitiveType(name) {
			return PrimitiveType{Name: name}
		}
		return CustomType{Name: name}
	}
}

// parsePyTypeAnnotation parses a type annotation after ":".
// Handles: int, bool, bytes, Readonly[T], FixedArray[T, N], etc.
func (p *pyParser) parsePyTypeAnnotation() TypeNode {
	tok := p.peek()
	if tok.kind != pyTokIdent {
		p.addError(fmt.Sprintf("line %d: expected type name, got %q", tok.line, tok.value))
		p.advance()
		return CustomType{Name: "unknown"}
	}

	name := tok.value
	p.advance()

	// Check for Readonly[T]
	if name == "Readonly" {
		if p.match(pyTokLBracket) {
			inner := nested(&p.nest, p.loc(), p.parsePyTypeAnnotation)
			p.expect(pyTokRBracket)
			// Return the inner type — Readonly-ness is handled at the property level
			return inner
		}
		return CustomType{Name: name}
	}

	// Check for FixedArray[T, N]
	if name == "FixedArray" {
		if p.match(pyTokLBracket) {
			elemType := nested(&p.nest, p.loc(), p.parsePyTypeAnnotation)
			p.expect(pyTokComma)
			sizeTok := p.expect(pyTokNumber)
			size, err := strconv.Atoi(sizeTok.value)
			if err != nil || size < 0 {
				p.addError(fmt.Sprintf("line %d: FixedArray size must be a non-negative integer, got %q", sizeTok.line, sizeTok.value))
			}
			p.expect(pyTokRBracket)
			return FixedArrayType{Element: elemType, Length: size}
		}
		return CustomType{Name: name}
	}

	// Generic subscript: SomeType[...]
	if p.check(pyTokLBracket) {
		p.errors = append(p.errors, lexDiag(PyNoTypeArgsMsg, p.fileName, tok.line, tok.col))
		p.advance()
		depth := 1
		for depth > 0 && !p.check(pyTokEOF) {
			if p.check(pyTokLBracket) {
				depth++
			}
			if p.check(pyTokRBracket) {
				depth--
				if depth == 0 {
					p.advance()
					break
				}
			}
			p.advance()
		}
		return parsePyType(name)
	}

	return parsePyType(name)
}

// ---------------------------------------------------------------------------
// Contract parsing
// ---------------------------------------------------------------------------

func (p *pyParser) parseContract() (*ContractNode, error) {
	p.skipNewlines()

	// Skip "from ... import ..." or "import ..." statements
	for p.checkIdent("from") || p.checkIdent("import") {
		for !p.check(pyTokNewline) && !p.check(pyTokEOF) {
			if p.checkIdent("as") && p.pos+1 < len(p.tokens) && pyImportAliasRenames(p.tokens[p.pos-1].value, p.tokens[p.pos+1].value) {
				p.addError(fmt.Sprintf("line %d: %s", p.peek().line, PyImportAliasMsg))
			}
			p.advance()
		}
		p.skipNewlines()
	}

	// class Name(ParentClass):
	if !p.matchIdent("class") {
		return nil, fmt.Errorf("expected 'class' keyword")
	}

	nameTok := p.expect(pyTokIdent)
	contractName := nameTok.value

	// Parse parent class: (SmartContract) or (StatefulSmartContract)
	parentClass := "SmartContract"
	if p.match(pyTokLParen) {
		parentTok := p.expect(pyTokIdent)
		parentClass = parentTok.value
		p.expect(pyTokRParen)
	}

	if parentClass != "SmartContract" && parentClass != "StatefulSmartContract" && parentClass != "UnsafeSmartContract" {
		return nil, fmt.Errorf("unknown parent class: '%s', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract", parentClass)
	}

	p.expect(pyTokColon)
	p.skipNewlines()
	p.expect(pyTokIndent)

	var properties []PropertyNode
	var constructor *MethodNode
	var methods []MethodNode

	for !p.check(pyTokDedent) && !p.check(pyTokEOF) {
		p.skipNewlines()
		if p.check(pyTokDedent) || p.check(pyTokEOF) {
			break
		}

		// Decorators: @public. N-050: a method may carry several (`@public
		// @staticmethod`), so read them all. F-0425: any other one is refused,
		// not dropped: a misspelled `@public` made the method private, so the
		// script lost that spending path.
		if p.check(pyTokAt) {
			var decorators []string
			var decoratorLocs []SourceLocation
			var sighashSpecs []*string
			for p.check(pyTokAt) {
				p.advance()
				decoratorLocs = append(decoratorLocs, p.loc())
				decoratorTok := p.expect(pyTokIdent)
				decorators = append(decorators, decoratorTok.value)
				// N-093: `@public(sighash="FLAGS")` is the native spelling of
				// the `@sighash` directive.
				if decoratorTok.value == "public" && p.check(pyTokLParen) {
					sighashSpecs = append(sighashSpecs, p.parsePublicDecoratorArgs()...)
				}
				p.skipNewlines()
			}
			decorator := decorators[len(decorators)-1]

			// N-093: the constructor is not a spending entry point.
			if len(sighashSpecs) > 0 && p.checkIdent("def") && p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].value == "__init__" {
				errLoc := p.loc()
				p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
				sighashSpecs = nil
			}

			// The next thing should be a def
			if p.checkIdent("def") {
				visibility := "private"
				for _, d := range decorators {
					if d == "public" {
						visibility = "public"
					}
				}
				for _, d := range decorators {
					if d == "staticmethod" || d == "classmethod" {
						// N-050: a class-level function is not a contract method.
						loc := p.loc()
						name := ""
						if p.pos+1 < len(p.tokens) {
							name = p.tokens[p.pos+1].value
						}
						p.errors = append(p.errors, Diagnostic{Message: StaticMethodMsg(name), Severity: SeverityError, Loc: &loc})
						break
					}
				}
				if p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].value == "__init__" {
					// N-303: the TS reference decides "constructor" from the
					// name alone; decorators on __init__ are ignored.
					if constructor != nil {
						loc := p.loc()
						p.errors = append(p.errors, Diagnostic{Message: "duplicate constructor", Severity: SeverityError, Loc: &loc})
					}
					ctor := p.parsePyConstructor(properties)
					constructor = &ctor
					continue
				}
				for i, d := range decorators {
					if d != "public" && d != "staticmethod" && d != "classmethod" {
						p.errors = append(p.errors, Diagnostic{Message: fmt.Sprintf("unsupported decorator @%s (expected @public)", d), Severity: SeverityError, Loc: &decoratorLocs[i]})
					}
				}
				method := p.parsePyMethod(visibility)
				sighashType, sighashErr := resolveNativeSighash(method.Name, visibility == "public", sighashSpecs)
				if sighashErr != "" {
					errLoc := method.SourceLocation
					p.errors = append(p.errors, Diagnostic{Message: sighashErr, Severity: SeverityError, Loc: &errLoc})
				}
				method.SighashType = sighashType
				methods = append(methods, method)
			} else {
				p.addError(fmt.Sprintf("line %d: expected 'def' after @%s decorator", p.peek().line, decorator))
			}
			continue
		}

		// def __init__(self, ...): or def method(self, ...):
		if p.checkIdent("def") {
			// Check if it's __init__
			if p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].value == "__init__" {
				if constructor != nil {
					loc := p.loc()
					p.errors = append(p.errors, Diagnostic{Message: "duplicate constructor", Severity: SeverityError, Loc: &loc})
				}
				ctor := p.parsePyConstructor(properties)
				constructor = &ctor
			} else {
				method := p.parsePyMethod("private")
				methods = append(methods, method)
			}
			continue
		}

		// Check for pass
		if p.matchIdent("pass") {
			p.skipNewlines()
			continue
		}

		// Property: name: Type  or  name: Readonly[Type]
		if p.peek().kind == pyTokIdent && p.isPyPropertyDecl() {
			prop := p.parsePyProperty(parentClass)
			if prop != nil {
				properties = append(properties, *prop)
			}
			continue
		}

		// N-033: any other token is refused, never skipped.
		p.refuseClassBodyToken()
	}

	p.match(pyTokDedent)

	// N-410: nothing but blank lines may follow the class (N-004 did this for
	// .runar.rb); a method or class after it used to be dropped unread.
	p.skipNewlines()
	if trailing := p.peek(); trailing.kind != pyTokEOF {
		p.errors = append(p.errors, lexDiag(UnexpectedTokenAfterClassMsg(pyTokenText(trailing)), p.fileName, trailing.line, trailing.col))
	}

	if constructor == nil {
		// Only non-initialized properties become constructor params
		var uninitProps []PropertyNode
		for _, prop := range properties {
			if prop.Initializer == nil {
				uninitProps = append(uninitProps, prop)
			}
		}
		params := make([]ParamNode, len(uninitProps))
		for i, prop := range uninitProps {
			params[i] = ParamNode{Name: prop.Name, Type: prop.Type}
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
				SourceLocation: SourceLocation{File: p.fileName, Line: 1, Column: 0},
			},
		}
		for _, prop := range uninitProps {
			body = append(body, AssignmentStmt{
				Target:         PropertyAccessExpr{Property: prop.Name},
				Value:          Identifier{Name: prop.Name},
				SourceLocation: SourceLocation{File: p.fileName, Line: 1, Column: 0},
			})
		}
		constructor = &MethodNode{
			Name:       "constructor",
			Params:     params,
			Body:       body,
			Visibility: "public",
			SourceLocation: SourceLocation{
				File: p.fileName, Line: 1, Column: 0,
			},
		}
	}

	// F-0428 (round 2): a loop variable named like a property.
	p.errors = refuseLoopVarProperties(p.errors, p.loopVars, properties)

	return &ContractNode{
		Name:        contractName,
		ParentClass: parentClass,
		Properties:  properties,
		Constructor: *constructor,
		Methods:     methods,
		SourceFile:  p.fileName,
	}, nil
}

// refuseClassBodyToken is N-033: a class-body token that begins no property,
// method, decorator or `pass` is refused at that token (N-004's diagnostic),
// and the rest of its line is skipped.
func (p *pyParser) refuseClassBodyToken() {
	tok := p.advance()
	text := tok.value
	if tok.kind == pyTokIndent {
		text = "INDENT"
	}
	p.errors = append(p.errors, lexDiag(UnexpectedClassBodyTokenMsg(text), p.fileName, tok.line, tok.col))
	for !p.check(pyTokNewline) && !p.check(pyTokDedent) && !p.check(pyTokEOF) {
		p.advance()
	}
}

// isPyPropertyDecl checks if current position is a property declaration: name: Type
func (p *pyParser) isPyPropertyDecl() bool {
	if p.pos+1 >= len(p.tokens) {
		return false
	}
	// name: Type — second token is ':'
	return p.tokens[p.pos+1].kind == pyTokColon
}

// ---------------------------------------------------------------------------
// Property parsing: name: Type or name: Readonly[Type]
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyProperty(parentClass string) *PropertyNode {
	loc := p.loc()

	nameTok := p.expect(pyTokIdent)
	propName := p.idents.declare(nameTok.value, pyConvertName(nameTok.value))

	p.expect(pyTokColon)

	// Check for Readonly[T]. N-093: `EmbedAlways[T]` is the native spelling
	// of the `@embedAlways` directive; the two wrappers compose in either
	// order.
	isReadonly := false
	embedAlways := false
	wrappers := 0
	for p.checkIdent("Readonly") || p.checkIdent("EmbedAlways") {
		if p.advance().value == "Readonly" {
			isReadonly = true
		} else {
			embedAlways = true
		}
		p.expect(pyTokLBracket)
		wrappers++
	}
	// In SmartContract (and UnsafeSmartContract), all properties are
	// automatically readonly.
	if parentClass == "SmartContract" || parentClass == "UnsafeSmartContract" {
		isReadonly = true
	}

	typNode := p.parsePyTypeAnnotation()
	for w := 0; w < wrappers; w++ {
		p.expect(pyTokRBracket)
	}

	// Optional initializer: = value
	var initializer Expression
	if p.match(pyTokAssign) {
		initializer = p.parsePyExpression()
	}

	// F-026: the field declaration ends at its line break.
	p.expectStatementEnd()
	p.skipNewlines()

	return &PropertyNode{
		Name:           propName,
		Type:           typNode,
		Readonly:       isReadonly,
		Initializer:    initializer,
		EmbedAlways:    embedAlways,
		SourceLocation: loc,
	}
}

// parsePublicDecoratorArgs (N-093) parses the argument list of
// `@public(...)`. The only argument is the keyword `sighash=<str>`; each one
// yields its string, and any other argument (positional, another keyword, a
// non-str value) yields nil, which is refused as a malformed spelling.
// Mirrors parsePublicDecoratorArgs in the TS reference (01-parse-python.ts).
func (p *pyParser) parsePublicDecoratorArgs() []*string {
	var specs []*string
	p.expect(pyTokLParen)
	for !p.check(pyTokRParen) && !p.check(pyTokNewline) && !p.check(pyTokEOF) {
		isSighashKw := p.checkIdent("sighash") && p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == pyTokAssign
		if isSighashKw {
			p.advance() // 'sighash'
			p.advance() // '='
		}
		// One argument value: up to the next top-level ',' or ')'.
		first := p.peek()
		count := 0
		depth := 0
		for !p.check(pyTokNewline) && !p.check(pyTokEOF) {
			k := p.peek().kind
			if (k == pyTokComma || k == pyTokRParen) && depth == 0 {
				break
			}
			if k == pyTokLParen || k == pyTokLBracket {
				depth++
			}
			if k == pyTokRParen || k == pyTokRBracket {
				depth--
			}
			p.advance()
			count++
		}
		if isSighashKw && count == 1 && first.kind == pyTokString && !first.isBytes {
			specs = append(specs, nativeSighashSpec(first.value))
		} else {
			specs = append(specs, nil)
		}
		if !p.match(pyTokComma) {
			break
		}
	}
	p.expect(pyTokRParen)
	return specs
}

// ---------------------------------------------------------------------------
// Constructor parsing: def __init__(self, param: Type, ...):
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyConstructor(properties []PropertyNode) MethodNode {
	loc := p.loc()
	p.expectIdent("def")
	p.expectIdent("__init__")

	// N-046: reset local tracking for this method's scope.
	p.declaredLocals = make(map[string]bool)

	params := p.parsePyParams()
	p.setMethodParams(params)

	// Parse optional return type annotation
	if p.match(pyTokArrow) {
		// Skip return type (should be None for __init__)
		p.advance()
	}

	p.expect(pyTokColon)
	body := p.parsePyBlock()

	// Transform: find super().__init__(...) calls and convert to super(...) form.
	// Note: __init__ is converted to "constructor" by pyConvertName during parsing,
	// so we check for both "constructor" and "__init__".
	var constructorBody []Statement

	for _, stmt := range body {
		if es, ok := stmt.(ExpressionStmt); ok {
			if call, ok := es.Expr.(CallExpr); ok {
				// Check for super().__init__(args) pattern
				if me, ok := call.Callee.(MemberExpr); ok && (me.Property == "__init__" || me.Property == "constructor") {
					if superCall, ok := me.Object.(CallExpr); ok {
						if ident, ok := superCall.Callee.(Identifier); ok && ident.Name == "super" {
							// Convert to super(...) call
							constructorBody = append(constructorBody, ExpressionStmt{
								Expr: CallExpr{
									Callee: Identifier{Name: "super"},
									Args:   call.Args,
								},
								SourceLocation: es.SourceLocation,
							})
							continue
						}
					}
				}
			}
		}
		constructorBody = append(constructorBody, stmt)
	}

	return MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           constructorBody,
		Visibility:     "public",
		SourceLocation: loc,
	}
}

// ---------------------------------------------------------------------------
// Method parsing: def method_name(self, param: Type, ...) -> ReturnType:
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyMethod(visibility string) MethodNode {
	loc := p.loc()
	p.expectIdent("def")

	nameTok := p.expect(pyTokIdent)
	name := p.idents.declare(nameTok.value, pyConvertName(nameTok.value))

	// N-046: reset local tracking for this method's scope.
	p.declaredLocals = make(map[string]bool)

	params := p.parsePyParams()
	p.setMethodParams(params)

	// Parse optional return type annotation: -> Type
	var returnType TypeNode
	if p.match(pyTokArrow) {
		// N-331 refuses an unknown name. `None` is Python's spelling of
		// "returns nothing". D12 FE-F4: the declared type is kept on the method.
		rt := p.parsePyTypeAnnotation()
		if ct, ok := rt.(CustomType); !ok || ct.Name != "None" {
			if d := UnknownReturnTypeDiagnostic(rt, nameTok.value, loc, visibility == "public"); d != nil {
				p.errors = append(p.errors, *d)
			}
			returnType = DeclaredReturnType(rt)
		}
	}

	p.expect(pyTokColon)
	body := p.parsePyBlock()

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
// Parameter parsing: (self, param: Type, ...)
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyParams() []ParamNode {
	p.expect(pyTokLParen)
	var params []ParamNode

	for !p.check(pyTokRParen) && !p.check(pyTokEOF) {
		nameTok := p.expect(pyTokIdent)
		paramName := nameTok.value

		// Skip 'self' parameter
		if paramName == "self" {
			if !p.match(pyTokComma) {
				break
			}
			continue
		}

		var typ TypeNode
		if p.match(pyTokColon) {
			typ = p.parsePyTypeAnnotation()
		}

		params = append(params, ParamNode{
			Name: p.idents.declare(paramName, pyConvertName(paramName)),
			Type: typ,
		})

		if !p.match(pyTokComma) {
			break
		}
	}

	p.expect(pyTokRParen)
	return params
}

// ---------------------------------------------------------------------------
// Block parsing (indentation-based)
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyBlock() []Statement {
	p.skipNewlines()
	p.expect(pyTokIndent)

	p.blockDepth++
	defer func() { p.blockDepth-- }()
	var stmts []Statement
	for !p.check(pyTokDedent) && !p.check(pyTokEOF) {
		p.skipNewlines()
		if p.check(pyTokDedent) || p.check(pyTokEOF) {
			break
		}
		stmt := p.parsePyStatement()
		if stmt != nil {
			stmts = append(stmts, stmt)
		}
		p.expectStatementEnd()
	}

	p.match(pyTokDedent)
	return stmts
}

// expectStatementEnd refuses more code on a statement's line (F-026). A
// simple statement ends at its line break; compound statements end on a
// NEWLINE / DEDENT they consumed themselves. Pre-fix, `lim = 0b1010` parsed
// as `lim = 0` plus a second statement `b1010`.
func (p *pyParser) expectStatementEnd() {
	next := p.peek()
	if next.kind == pyTokNewline || next.kind == pyTokDedent || next.kind == pyTokEOF {
		return
	}
	if p.pos > 0 {
		if prev := p.tokens[p.pos-1]; prev.kind == pyTokNewline || prev.kind == pyTokDedent {
			return
		}
	}
	p.errors = append(p.errors, lexDiag(PyStatementLineBreakMsg, p.fileName, next.line, next.col))
	for !p.check(pyTokNewline) && !p.check(pyTokDedent) && !p.check(pyTokEOF) {
		p.advance()
	}
}

// ---------------------------------------------------------------------------
// Statement parsing
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyStatement() Statement {
	return nestedStatement(&p.nest, p.loc(), p.parsePyStatementInner)
}

func (p *pyParser) parsePyStatementInner() Statement {
	loc := p.loc()

	// assert expr or assert_(expr)
	if p.checkIdent("assert") || p.checkIdent("assert_") {
		return p.parsePyAssert(loc)
	}

	// if ... :
	if p.checkIdent("if") {
		return p.parsePyIf(loc)
	}

	// for ... in range(...):
	if p.checkIdent("for") {
		return p.parsePyFor(loc)
	}

	// return ...
	if p.checkIdent("return") {
		return p.parsePyReturn(loc)
	}

	// pass
	if p.matchIdent("pass") {
		p.skipNewlines()
		return nil
	}

	// N-053: a statement must start with a name or a token that can begin an
	// expression; anything else (a stray `elif`, `from`, `@`, an unexpected
	// indent, ...) is refused with the shared diagnostic.
	if tok := p.peek(); (tok.kind == pyTokIdent && pyNonExprKeywords[tok.value]) ||
		(tok.kind != pyTokIdent && !pyExprStartKinds[tok.kind]) {
		p.advance()
		p.errors = append(p.errors, lexDiag(UnsupportedStatementMsg(pyTokenText(tok)), p.fileName, tok.line, tok.col))
		return nil
	}

	// Variable declarations or expression statements
	return p.parsePyExprOrAssignStatement(loc)
}

// pyExprStartKinds are the non-name tokens that can begin an expression
// (N-053, mirrors the TS reference's PY_EXPRESSION_START).
var pyExprStartKinds = map[pyTokenKind]bool{
	pyTokNumber: true, pyTokString: true, pyTokLParen: true, pyTokLBracket: true,
	pyTokMinus: true, pyTokTilde: true, pyTokBang: true,
}

// pyNonExprKeywords are the keywords the TS reference lexes as their own
// tokens and that begin neither a statement form nor an expression (N-053).
var pyNonExprKeywords = map[string]bool{
	"class": true, "def": true, "elif": true, "else": true, "in": true,
	"range": true, "from": true, "import": true,
}

// pyTokenText is a token's source text for a diagnostic.
func pyTokenText(tok pyToken) string {
	switch tok.kind {
	case pyTokIndent:
		return "INDENT"
	case pyTokDedent:
		return "DEDENT"
	case pyTokNewline:
		return "NEWLINE"
	case pyTokEOF:
		return "eof"
	case pyTokAmpAmp:
		return "and"
	case pyTokPipePipe:
		return "or"
	}
	return tok.value
}

func (p *pyParser) parsePyAssert(loc SourceLocation) Statement {
	tok := p.advance() // consume 'assert' or 'assert_'

	if tok.value == "assert_" {
		// assert_(expr) — function-call style
		p.expect(pyTokLParen)
		expr := p.parsePyExpression()
		p.expect(pyTokRParen)
		p.skipNewlines()
		return ExpressionStmt{
			Expr:           CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{expr}},
			SourceLocation: loc,
		}
	}

	// assert expr — keyword style
	if p.check(pyTokLParen) {
		// assert(expr) — also supported
		p.advance()
		expr := p.parsePyExpression()
		p.expect(pyTokRParen)
		p.skipNewlines()
		return ExpressionStmt{
			Expr:           CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{expr}},
			SourceLocation: loc,
		}
	}

	expr := p.parsePyExpression()
	p.skipNewlines()
	return ExpressionStmt{
		Expr:           CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{expr}},
		SourceLocation: loc,
	}
}

func (p *pyParser) parsePyIf(loc SourceLocation) Statement {
	p.expectIdent("if")
	return p.parsePyIfBody(loc)
}

// parsePyIfBody parses the condition, then-block, and optional elif/else chain.
// Factored out so that elif can call it after consuming the "elif" keyword.
func (p *pyParser) parsePyIfBody(loc SourceLocation) Statement {
	condition := p.parsePyExpression()
	p.expect(pyTokColon)

	// N-046: a name first bound inside a branch stays branch-local.
	localsBefore := p.snapshotLocals()
	thenBlock := p.parsePyBlock()
	p.restoreLocals(localsBefore)

	var elseBlock []Statement
	p.skipNewlines()
	if p.checkIdent("elif") {
		elifLoc := p.loc()
		p.advance() // consume 'elif'
		// Recurse using parsePyIfBody which handles the rest identically
		elifStmt := nested(&p.nest, elifLoc, func() Statement { return p.parsePyIfBody(elifLoc) })
		elseBlock = []Statement{elifStmt}
		p.restoreLocals(localsBefore)
	} else if p.matchIdent("else") {
		p.expect(pyTokColon)
		elseBlock = p.parsePyBlock()
		p.restoreLocals(localsBefore)
	}

	return IfStmt{
		Condition:      condition,
		Then:           thenBlock,
		Else:           elseBlock,
		SourceLocation: loc,
	}
}

func (p *pyParser) parsePyFor(loc SourceLocation) Statement {
	p.expectIdent("for")

	varTok := p.expect(pyTokIdent)
	if varTok.value == "self" {
		varLoc := SourceLocation{File: p.fileName, Line: varTok.line, Column: varTok.col}
		p.errors = append(p.errors, Diagnostic{Message: pySelfLoopVariable, Severity: SeverityError, Loc: &varLoc})
	}
	varName := p.idents.declare(varTok.value, pyConvertName(varTok.value))
	// F-0428: Python keeps the loop variable bound after the loop; Rúnar
	// scopes it to the body. A loop variable that names an existing local or
	// parameter would leave reads after the loop on the old value: refuse it.
	if p.declaredLocals[varName] || p.methodParams[varName] {
		varLoc := SourceLocation{File: p.fileName, Line: varTok.line, Column: varTok.col}
		p.errors = append(p.errors, Diagnostic{Message: LoopVariableRebindMsg(varTok.value), Severity: SeverityError, Loc: &varLoc})
	} else {
		p.loopVars = append(p.loopVars, loopVarRef{name: varName, raw: varTok.value, loc: SourceLocation{File: p.fileName, Line: varTok.line, Column: varTok.col}})
	}

	p.expectIdent("in")
	p.expectIdent("range")
	p.expect(pyTokLParen)

	// range(n), range(a, b), or range(a, b, step) with step in {1, -1}.
	//
	// The third argument is what lets the Python surface spell a COUNTDOWN.
	// Until it existed, `range` was the surface's only loop syntax and it
	// could only ascend, so `step = -1` — a shape the ANF loop node has
	// carried since issue #121 and every tier lowers — was unreachable from
	// Python, and no fixture could exercise it across all nine surfaces.
	//
	// Only ±1 is accepted: the ANF loop node synthesizes iteration k as
	// `start + k*step` with a unit step, so `range(0, 10, 2)` has no
	// representation. Refusing it is the same rule the for-header surfaces
	// enforce on `i += 2` (N-061), stated in Python's spelling.
	first := p.parsePyExpression()
	var initExpr Expression
	var limitExpr Expression
	descending := false

	if p.match(pyTokComma) {
		// range(a, b)
		initExpr = first
		limitExpr = p.parsePyExpression()
		if p.match(pyTokComma) {
			stepExpr := p.parsePyExpression()
			step, ok := literalIntValue(stepExpr)
			switch {
			case ok && step.Cmp(big.NewInt(1)) == 0:
				descending = false
			case ok && step.Cmp(big.NewInt(-1)) == 0:
				descending = true
			default:
				p.addError(RangeStepDiagnostic)
			}
		}
	} else {
		// range(n) — init = 0, limit = n
		initExpr = BigIntLiteral{Value: big.NewInt(0)}
		limitExpr = first
	}

	p.expect(pyTokRParen)
	p.expect(pyTokColon)

	// N-046: the loop variable and the body's first bindings are body-local;
	// a rebinding of the loop variable inside the body is an assignment.
	localsBeforeBody := p.snapshotLocals()
	p.restoreLocals(localsBeforeBody)
	p.declaredLocals[varName] = true
	body := p.parsePyBlock()
	p.restoreLocals(localsBeforeBody)

	// Build: for (let varName = initExpr; varName < limitExpr; varName++)
	initStmt := VariableDeclStmt{
		Name:           varName,
		Type:           PrimitiveType{Name: "bigint"},
		Mutable:        true,
		Init:           initExpr,
		SourceLocation: loc,
	}

	// `range` is half-open at BOTH ends: `range(5, 1, -1)` yields 5, 4, 3, 2,
	// so the descending guard is `i > stop`, exactly as `<` is for ascending.
	condOp := "<"
	var updateExpr Expression = IncrementExpr{Operand: Identifier{Name: varName}, Prefix: false}
	if descending {
		condOp = ">"
		updateExpr = DecrementExpr{Operand: Identifier{Name: varName}, Prefix: false}
	}

	condition := BinaryExpr{
		Op:    condOp,
		Left:  Identifier{Name: varName},
		Right: limitExpr,
	}

	update := ExpressionStmt{
		Expr:           updateExpr,
		SourceLocation: loc,
	}

	return ForStmt{
		Init:           initStmt,
		Condition:      condition,
		Update:         update,
		Body:           body,
		SourceLocation: loc,
	}
}

func (p *pyParser) parsePyReturn(loc SourceLocation) Statement {
	p.expectIdent("return")
	var value Expression
	if !p.check(pyTokNewline) && !p.check(pyTokDedent) && !p.check(pyTokEOF) {
		value = p.parsePyExpression()
	}
	p.skipNewlines()
	return ReturnStmt{Value: value, SourceLocation: loc}
}

// parsePyExprOrAssignStatement handles:
// - name: Type = expr  (variable declaration with type)
// - name = expr        (variable declaration or assignment)
// - expr               (expression statement)
// - compound assignments: +=, -=, *=, //=, %=
func (p *pyParser) parsePyExprOrAssignStatement(loc SourceLocation) Statement {
	// Check for variable declaration: name: Type = expr
	if p.peek().kind == pyTokIdent && p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == pyTokColon {
		// Could be a property-like declaration or a variable declaration
		// In a method body, "name: Type = expr" is a typed variable declaration
		nameTok := p.advance()
		varName := p.idents.declare(nameTok.value, pyConvertName(nameTok.value))
		p.expect(pyTokColon) // consume ':'

		typNode := p.parsePyTypeAnnotation()

		var init Expression
		if p.match(pyTokAssign) {
			init = p.parsePyExpression()
		} else {
			// F-0260: a bare annotation `fee: Bigint` binds nothing in
			// Python and is refused (spec/grammar.md requires an
			// initializer); the zero placeholder only keeps the AST
			// well-formed after the error.
			declLoc := loc
			p.errors = append(p.errors, Diagnostic{Message: MissingInitializerMsg(nameTok.value), Severity: SeverityError, Loc: &declLoc})
			init = BigIntLiteral{Value: big.NewInt(0)}
		}
		p.skipNewlines()
		// N-046: rebinding a local of this method is an assignment in Python.
		return p.bindLocal(varName, nameTok.value, typNode, init, loc)
	}

	targetTok := p.peek()
	expr := p.parsePyExpression()
	if expr == nil {
		p.advance()
		p.skipNewlines()
		return nil
	}

	// Check for assignment: name = expr
	if p.match(pyTokAssign) {
		value := p.parsePyExpression()
		p.skipNewlines()
		// If the target is a plain identifier, it's a variable declaration (first assignment)
		// But we can't always tell — emit assignment for now (the validator/ANF handles it)
		if ident, ok := expr.(Identifier); ok {
			if targetTok.kind == pyTokIdent {
				p.idents.declare(targetTok.value, ident.Name)
			}
			// Treat bare "name = expr" as a variable declaration for simple
			// identifiers — or, N-046, an assignment when the method already
			// bound the name (Python is function-scoped).
			rawName := ident.Name
			if targetTok.kind == pyTokIdent {
				rawName = targetTok.value
			}
			return p.bindLocal(ident.Name, rawName, nil, value, loc)
		}
		return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
	}

	// Compound assignments
	compoundOps := map[pyTokenKind]string{
		pyTokPlusEq:    "+",
		pyTokMinusEq:   "-",
		pyTokStarEq:    "*",
		pyTokSlashEq:   "/",
		pyTokPercentEq: "%",
	}
	for kind, binOp := range compoundOps {
		if p.match(kind) {
			right := p.parsePyExpression()
			p.skipNewlines()
			value := BinaryExpr{Op: binOp, Left: expr, Right: right}
			return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
		}
	}

	p.skipNewlines()
	return ExpressionStmt{Expr: expr, SourceLocation: loc}
}

// ---------------------------------------------------------------------------
// Expression parsing (recursive descent with precedence)
// ---------------------------------------------------------------------------

func (p *pyParser) parsePyExpression() Expression {
	return nested(&p.nest, p.loc(), p.parsePyTernary)
}

// Python ternary: value_if_true if condition else value_if_false
// Parsed as: parse lower precedence, then check for postfix "if"
func (p *pyParser) parsePyTernary() Expression {
	expr := p.parsePyOr()

	// Check for "if" keyword (ternary postfix)
	if p.checkIdent("if") {
		p.advance() // consume 'if'
		condition := p.parsePyOr()
		p.expectIdent("else")
		alternate := nested(&p.nest, p.loc(), p.parsePyTernary)
		return TernaryExpr{
			Condition:  condition,
			Consequent: expr,
			Alternate:  alternate,
		}
	}

	return expr
}

func (p *pyParser) parsePyOr() Expression {
	start := p.loc()
	left := p.parsePyAnd()
	for p.match(pyTokPipePipe) {
		right := p.parsePyAnd()
		left = BinaryExpr{Op: "||", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *pyParser) parsePyAnd() Expression {
	start := p.loc()
	left := p.parsePyNot()
	for p.match(pyTokAmpAmp) {
		right := p.parsePyNot()
		left = BinaryExpr{Op: "&&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *pyParser) parsePyNot() Expression {
	opLoc := p.loc()
	if p.match(pyTokBang) {
		operand := nested(&p.nest, p.loc(), p.parsePyNot)
		return UnaryExpr{Op: "!", Operand: operand, SourceLocation: opLoc}
	}
	return p.parsePyBitwiseOr()
}

func (p *pyParser) parsePyBitwiseOr() Expression {
	start := p.loc()
	left := p.parsePyBitwiseXor()
	for p.match(pyTokPipe) {
		right := p.parsePyBitwiseXor()
		left = BinaryExpr{Op: "|", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *pyParser) parsePyBitwiseXor() Expression {
	start := p.loc()
	left := p.parsePyBitwiseAnd()
	for p.match(pyTokCaret) {
		right := p.parsePyBitwiseAnd()
		left = BinaryExpr{Op: "^", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *pyParser) parsePyBitwiseAnd() Expression {
	start := p.loc()
	left := p.parsePyEquality()
	for p.match(pyTokAmp) {
		right := p.parsePyEquality()
		left = BinaryExpr{Op: "&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

// noteRelational and noteEquality are F-0916. Python reads `a == b == c` as
// `a == b and b == c`, with all comparison operators on one level; this parser
// folds left over two levels. A second comparison operator in one
// unparenthesised comparison is refused. Each runs before every token of its
// loop.
func (p *pyParser) noteRelational(first *pyToken) *pyToken {
	t := p.peek()
	switch t.kind {
	case pyTokLt, pyTokLtEq, pyTokGt, pyTokGtEq:
	default:
		p.lastRelational = first
		return first
	}
	if first != nil {
		p.refuseChain(t)
		return first
	}
	return &t
}

func (p *pyParser) noteEquality(count int) int {
	rel := p.lastRelational
	p.lastRelational = nil
	t := p.peek()
	isEq := t.kind == pyTokEqEq || t.kind == pyTokNotEq
	if isEq && (count > 0 || rel != nil) {
		p.refuseChain(t)
	} else if count > 0 && rel != nil {
		p.refuseChain(*rel)
	}
	if isEq {
		count++
	}
	return count
}

func (p *pyParser) refuseChain(t pyToken) {
	p.errors = append(p.errors, lexDiag(pyChainedComparisonMsg, p.fileName, t.line, t.col))
}

func (p *pyParser) parsePyEquality() Expression {
	start := p.loc()
	left := p.parsePyComparison()
	count := 0
	for {
		count = p.noteEquality(count)
		if p.match(pyTokEqEq) {
			right := p.parsePyComparison()
			left = BinaryExpr{Op: "===", Left: left, Right: right, SourceLocation: start} // Map == to ===
		} else if p.match(pyTokNotEq) {
			right := p.parsePyComparison()
			left = BinaryExpr{Op: "!==", Left: left, Right: right, SourceLocation: start} // Map != to !==
		} else {
			break
		}
	}
	return left
}

func (p *pyParser) parsePyComparison() Expression {
	start := p.loc()
	left := p.parsePyShift()
	var first *pyToken
	for {
		first = p.noteRelational(first)
		if p.match(pyTokLt) {
			right := p.parsePyShift()
			left = BinaryExpr{Op: "<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokLtEq) {
			right := p.parsePyShift()
			left = BinaryExpr{Op: "<=", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokGt) {
			right := p.parsePyShift()
			left = BinaryExpr{Op: ">", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokGtEq) {
			right := p.parsePyShift()
			left = BinaryExpr{Op: ">=", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *pyParser) parsePyShift() Expression {
	start := p.loc()
	left := p.parsePyAdditive()
	for {
		if p.match(pyTokLShift) {
			right := p.parsePyAdditive()
			left = BinaryExpr{Op: "<<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokRShift) {
			right := p.parsePyAdditive()
			left = BinaryExpr{Op: ">>", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *pyParser) parsePyAdditive() Expression {
	start := p.loc()
	left := p.parsePyMultiplicative()
	for {
		if p.match(pyTokPlus) {
			right := p.parsePyMultiplicative()
			left = BinaryExpr{Op: "+", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokMinus) {
			right := p.parsePyMultiplicative()
			left = BinaryExpr{Op: "-", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *pyParser) parsePyMultiplicative() Expression {
	start := p.loc()
	left := p.parsePyUnary()
	for {
		if p.match(pyTokStar) {
			right := p.parsePyUnary()
			left = BinaryExpr{Op: "*", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokSlashSlash) {
			// Python // (integer division) maps to / in Rúnar
			right := p.parsePyUnary()
			left = BinaryExpr{Op: "/", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokSlash) {
			right := p.parsePyUnary()
			left = BinaryExpr{Op: "/", Left: left, Right: right, SourceLocation: start}
		} else if p.match(pyTokPercent) {
			right := p.parsePyUnary()
			left = BinaryExpr{Op: "%", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *pyParser) parsePyUnary() Expression {
	opLoc := p.loc()
	if p.match(pyTokMinus) {
		operand := nested(&p.nest, p.loc(), p.parsePyUnary)
		return UnaryExpr{Op: "-", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(pyTokTilde) {
		operand := nested(&p.nest, p.loc(), p.parsePyUnary)
		return UnaryExpr{Op: "~", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(pyTokBang) {
		operand := nested(&p.nest, p.loc(), p.parsePyUnary)
		return UnaryExpr{Op: "!", Operand: operand, SourceLocation: opLoc}
	}
	return p.parsePyPower()
}

// parsePyPower handles ** (right-associative)
func (p *pyParser) parsePyPower() Expression {
	base := p.parsePyPostfix()
	if p.match(pyTokStarStar) {
		exp := nested(&p.nest, p.loc(), p.parsePyUnary) // right-associative
		return CallExpr{Callee: Identifier{Name: "pow"}, Args: []Expression{base, exp}}
	}
	return base
}

func (p *pyParser) parsePyPostfix() Expression {
	expr := p.parsePyPrimary()
	for {
		if p.match(pyTokDot) {
			propTok := p.expect(pyTokIdent)
			propName := pyConvertName(propTok.value)

			// Check if this is a method call: obj.method(...)
			if p.check(pyTokLParen) {
				args := p.parsePyCallArgs()

				// Handle self.add_output(...) etc.
				if ident, ok := expr.(Identifier); ok && ident.Name == "self" {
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
				if ident, ok := expr.(Identifier); ok && ident.Name == "self" {
					expr = PropertyAccessExpr{Property: propName}
				} else {
					expr = MemberExpr{Object: expr, Property: propName}
				}
			}
		} else if p.match(pyTokLBracket) {
			index := p.parsePyExpression()
			p.expect(pyTokRBracket)
			expr = IndexAccessExpr{Object: expr, Index: index}
		} else if p.match(pyTokLParen) {
			// Direct call on expression: expr(...)
			var args []Expression
			for !p.check(pyTokRParen) && !p.check(pyTokEOF) {
				arg := p.parsePyExpression()
				args = append(args, arg)
				if !p.match(pyTokComma) {
					break
				}
			}
			p.expect(pyTokRParen)
			expr = CallExpr{Callee: expr, Args: args}
		} else {
			break
		}
	}
	return expr
}

func (p *pyParser) parsePyPrimary() Expression {
	tok := p.peek()

	switch tok.kind {
	case pyTokNumber:
		p.advance()
		return parsePyNumber(tok.value)
	case pyTokString:
		p.advance()
		return ByteStringLiteral{Value: tok.value, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	case pyTokIdent:
		p.advance()
		name := tok.value

		// Boolean literals
		if name == "True" {
			return BoolLiteral{Value: true}
		}
		if name == "False" {
			return BoolLiteral{Value: false}
		}
		if name == "None" {
			// X-0014: None as a value is refused (it used to read as 0); the
			// zero placeholder only keeps the AST well-formed after the error.
			noneLoc := SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}
			p.errors = append(p.errors, Diagnostic{Message: PyNoneValueMsg, Severity: SeverityError, Loc: &noneLoc})
			return BigIntLiteral{Value: big.NewInt(0)}
		}
		if name == "true" || name == "false" {
			p.errors = append(p.errors, lexDiag(PyLowercaseBoolMsg, p.fileName, tok.line, tok.col))
			return BoolLiteral{Value: name == "true"}
		}
		if name == "self" {
			return Identifier{Name: "self"}
		}
		if name == "super" {
			return Identifier{Name: "super"}
		}

		// bytes.fromhex("dead") pattern
		if name == "bytes" && p.check(pyTokDot) {
			return p.parsePyBytesMethod()
		}

		// Convert name
		converted := pyConvertName(name)

		// Function call
		if p.check(pyTokLParen) {
			args := p.parsePyCallArgs()
			return CallExpr{Callee: Identifier{Name: converted, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}, Args: args}
		}

		return Identifier{Name: converted, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}

	case pyTokLParen:
		p.advance()
		expr := p.parsePyExpression()
		p.expect(pyTokRParen)
		return expr

	case pyTokLBracket:
		// Array literal: [a, b, c]
		return p.parsePyArrayLiteral()

	default:
		p.addError(fmt.Sprintf("line %d: unexpected token %q", tok.line, tok.value))
		p.advance()
		return BigIntLiteral{Value: big.NewInt(0)}
	}
}

// parsePyBytesMethod handles bytes.fromhex("dead") → ByteStringLiteral
func (p *pyParser) parsePyBytesMethod() Expression {
	// We already consumed "bytes" — now expect .fromhex("hexstring")
	p.expect(pyTokDot)
	methodTok := p.expect(pyTokIdent)
	if methodTok.value == "fromhex" {
		p.expect(pyTokLParen)
		strTok := p.peek()
		strLoc := SourceLocation{File: p.fileName, Line: strTok.line, Column: strTok.col}
		// F-0432: only a str literal. A bytes literal used to be taken as
		// hex text (CPython raises TypeError); anything else is refused too.
		if strTok.kind != pyTokString || strTok.isBytes {
			p.errors = append(p.errors, lexDiag(PyFromhexStringLiteralMsg, p.fileName, strTok.line, strTok.col))
			if strTok.kind != pyTokRParen {
				p.advance()
			}
			p.expect(pyTokRParen)
			return ByteStringLiteral{Value: "", SourceLocation: strLoc}
		}
		p.advance()
		p.expect(pyTokRParen)
		return ByteStringLiteral{Value: strTok.value, SourceLocation: strLoc}
	}
	// Unknown bytes method — return as a member call
	if p.check(pyTokLParen) {
		args := p.parsePyCallArgs()
		return CallExpr{
			Callee: MemberExpr{Object: Identifier{Name: "bytes"}, Property: methodTok.value},
			Args:   args,
		}
	}
	return MemberExpr{Object: Identifier{Name: "bytes"}, Property: methodTok.value}
}

// parsePyArrayLiteral handles [a, b, c]
func (p *pyParser) parsePyArrayLiteral() Expression {
	p.expect(pyTokLBracket)
	var elements []Expression
	for !p.check(pyTokRBracket) && !p.check(pyTokEOF) {
		elem := p.parsePyExpression()
		elements = append(elements, elem)
		if !p.match(pyTokComma) {
			break
		}
	}
	p.expect(pyTokRBracket)
	// Emit a dedicated ArrayLiteralExpr so downstream passes (typecheck,
	// ANF-lowering for checkMultiSig) see the same array_literal node shape
	// used by every other format parser.
	return ArrayLiteralExpr{Elements: elements}
}

func (p *pyParser) parsePyCallArgs() []Expression {
	p.expect(pyTokLParen)
	var args []Expression
	for !p.check(pyTokRParen) && !p.check(pyTokEOF) {
		arg := p.parsePyExpression()
		args = append(args, arg)
		if !p.match(pyTokComma) {
			break
		}
	}
	p.expect(pyTokRParen)
	return args
}

func parsePyNumber(s string) Expression {
	bi := new(big.Int)
	if _, ok := bi.SetString(s, 0); !ok {
		return BigIntLiteral{Value: big.NewInt(0)}
	}
	return BigIntLiteral{Value: bi}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Ensure the _ import is used
var _ = unicode.IsUpper

// RangeStepDiagnostic is emitted for a `range` step the unrolled loop model
// cannot represent. Shared verbatim with the other six tiers.
const RangeStepDiagnostic = "range() step must be 1 or -1. The unrolled loop carries only a start value " +
	"and a unit step, so any other step -- range(0, 10, 2), say -- cannot be " +
	"represented and would be discarded."

// literalIntValue returns the integer value of a literal expression.
//
// A negative literal arrives as a unary minus over a positive one, so both
// shapes have to be walked — the same walk anf_lower does, for the same reason
// (N-138).
func literalIntValue(expr Expression) (*big.Int, bool) {
	switch e := expr.(type) {
	case BigIntLiteral:
		return e.Value, e.Value != nil
	case UnaryExpr:
		if e.Op == "-" {
			if inner, ok := literalIntValue(e.Operand); ok {
				return new(big.Int).Neg(inner), true
			}
		}
	}
	return nil, false
}
