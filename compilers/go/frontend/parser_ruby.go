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

// ParseRuby parses a Ruby-syntax Rúnar contract (.runar.rb) and produces
// the standard AST.
func ParseRuby(source []byte, fileName string) *ParseResult {
	// DoS-bound size guard, enforced at every exported parser entry, not
	// just ParseSource. F-177.
	if res := sourceSizeGuardResult(source); res != nil {
		return res
	}
	// X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
	if res := loneCRGuardResult(source); res != nil {
		return res
	}
	return withNestingLimit(func() *ParseResult { return parseRubySurface(source, fileName) })
}

func parseRubySurface(source []byte, fileName string) *ParseResult {
	p := &rbParser{
		fileName: fileName,
	}

	tokens := p.tokenize(string(source))
	p.tokens = tokens
	p.pos = 0

	contract, err := p.parseContract()
	if err != nil {
		return &ParseResult{Errors: []Diagnostic{{Message: err.Error(), Severity: SeverityError}}}
	}
	// N-004: nothing may follow the class's `end`.
	p.skipNewlines()
	if trailing := p.peek(); trailing.kind != rbTokEOF {
		p.errors = append(p.errors, lexDiag(UnexpectedTokenAfterClassMsg(trailing.value), p.fileName, trailing.line, trailing.col))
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

type rbTokenKind int

const (
	rbTokEOF rbTokenKind = iota
	rbTokIdent
	rbTokNumber
	rbTokHexString  // single-quoted string -> hex ByteString
	rbTokString     // double-quoted string
	rbTokSymbol     // :name
	rbTokIvar       // @name
	rbTokLParen     // (
	rbTokRParen     // )
	rbTokLBracket   // [
	rbTokRBracket   // ]
	rbTokComma      // ,
	rbTokDot        // .
	rbTokColon      // :
	rbTokColonColon // ::
	rbTokAssign     // =
	rbTokEqEq       // ==
	rbTokNotEq      // !=
	rbTokLt         // <
	rbTokLtEq       // <=
	rbTokGt         // >
	rbTokGtEq       // >=
	rbTokPlus       // +
	rbTokMinus      // -
	rbTokStar       // *
	rbTokSlash      // /
	rbTokPercent    // %
	rbTokBang       // !
	rbTokTilde      // ~
	rbTokAmp        // &
	rbTokPipe       // |
	rbTokCaret      // ^
	rbTokAmpAmp     // &&
	rbTokPipePipe   // ||
	rbTokPlusEq     // +=
	rbTokMinusEq    // -=
	rbTokStarEq     // *=
	rbTokSlashEq    // /=
	rbTokPercentEq  // %=
	rbTokStarStar   // **
	rbTokLShift     // <<
	rbTokRShift     // >>
	rbTokDotDot     // ..
	rbTokDotDotDot  // ...
	rbTokQuestion   // ?
	rbTokNewline    // logical line end
	// Keywords (stored as distinct token kinds for fast matching)
	rbTokClass
	rbTokDef
	rbTokIf
	rbTokElsif
	rbTokElse
	rbTokUnless
	rbTokFor
	rbTokIn
	rbTokEnd
	rbTokReturn
	rbTokTrue
	rbTokFalse
	rbTokNil
	rbTokAnd    // keyword 'and'
	rbTokOr     // keyword 'or'
	rbTokNot    // keyword 'not'
	rbTokSuper
	rbTokRequire
	rbTokAssert
	rbTokDo
)

type rbToken struct {
	kind  rbTokenKind
	value string
	line  int
	col   int
}

// ---------------------------------------------------------------------------
// Parser struct
// ---------------------------------------------------------------------------

type rbParser struct {
	fileName      string
	tokens        []rbToken
	pos           int
	errors        []Diagnostic
	declaredLocals map[string]bool // track locally declared variables per method scope
	// F-0035: the current method's parameters (AST names), and the
	// statement-list nesting (1 is the method body itself).
	methodParams map[string]bool
	blockDepth   int
	// F-0428 (round 2): every `for` loop variable of the class, checked
	// against the property names once the whole class is parsed.
	loopVars []loopVarRef

	// F-017: declared (spelling, Rúnar name) pairs.
	idents declaredIdents

	// nest is F-213 measure (A): parse nesting.
	nest nestingCounter

	// X-0029: while a command-form assert argument is parsed, the index of
	// its first token (inCmdAssertArg set), and the first keyword `or` /
	// `and` met at parenthesis/bracket depth 0 of it. Ruby binds those looser
	// than a command call (`assert x or y` is `(assert x) or y`), so they
	// never belong to the argument; the keyword is refused after the
	// argument.
	inCmdAssertArg    bool
	cmdAssertArgStart int
	cmdAssertKeyword  *rbToken
	// Bracket depth of tokens [cmdAssertArgStart, cmdAssertScanned): each
	// token is scanned once, so the check stays linear.
	cmdAssertScanned int
	cmdAssertDepth   int

	// X-0030: true while a statement-level expression is parsed (nested
	// parseExpression calls are part of it), and whether the next
	// statement-level expression is an assignment right-hand side.
	kwScanActive bool
	kwStrictNext bool
}

func (p *rbParser) addError(msg string) {
	p.errors = append(p.errors, Diagnostic{Message: msg, Severity: SeverityError})
}

// ---------------------------------------------------------------------------
// Tokeniser
// ---------------------------------------------------------------------------

// rbKeywords maps Ruby keyword strings to token kinds.
var rbKeywords = map[string]rbTokenKind{
	"class":   rbTokClass,
	"def":     rbTokDef,
	"if":      rbTokIf,
	"elsif":   rbTokElsif,
	"else":    rbTokElse,
	"unless":  rbTokUnless,
	"for":     rbTokFor,
	"in":      rbTokIn,
	"end":     rbTokEnd,
	"return":  rbTokReturn,
	"true":    rbTokTrue,
	"false":   rbTokFalse,
	"nil":     rbTokNil,
	"and":     rbTokAnd,
	"or":      rbTokOr,
	"not":     rbTokNot,
	"super":   rbTokSuper,
	"require": rbTokRequire,
	"assert":  rbTokAssert,
	"do":      rbTokDo,
}

func (p *rbParser) tokenize(source string) []rbToken {
	var tokens []rbToken
	lines := strings.Split(source, "\n")
	parenDepth := 0
	// Line number of an open `=begin` embedded document, or 0.
	blockCommentStart := 0

	for lineIdx, rawLine := range lines {
		lineNum := lineIdx + 1

		// Strip trailing \r
		line := strings.TrimRight(rawLine, "\r")

		// F-012: Ruby embedded documents, the Ruby tier's rule (F-018), which is
		// Ruby's own. `=begin` / `=end` open and close a block comment only at
		// column 0 and only as a whole word (followed by whitespace or end of
		// line). Everything from the `=begin` line through the `=end` line is a
		// comment. Before this, a method "commented out" this way compiled as a
		// live spend path and the `end` of `=end` closed the class early.
		if blockCommentStart != 0 {
			if rbIsEmbeddedDocMarker(line, "=end") {
				blockCommentStart = 0
			}
			continue
		}
		if rbIsEmbeddedDocMarker(line, "=begin") {
			blockCommentStart = lineNum
			continue
		}

		// Skip blank lines and comment-only lines
		stripped := strings.TrimLeft(line, " \t")
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}

		pos := len(line) - len(stripped)

		for pos < len(line) {
			ch := line[pos]
			// 0-based column, matching this tier's other format parsers
			// (parser_sol/python/move/gocontract) and the source-map convention
			// (1-based line, 0-based column). These tokenizers were 1-based, which
			// made source maps for this format anchor one char past every token.
			col := pos

			// Whitespace within line
			if ch == ' ' || ch == '\t' {
				pos++
				continue
			}

			// Comment
			if ch == '#' {
				break // rest of line is comment
			}

			// Instance variable: @name
			if ch == '@' {
				pos++
				start := pos
				for pos < len(line) && rbIsIdentPart(line[pos]) {
					pos++
				}
				name := line[start:pos]
				if len(name) > 0 {
					tokens = append(tokens, rbToken{kind: rbTokIvar, value: name, line: lineNum, col: col})
				} else {
					// N-214: a bare `@` was dropped, so `a + @ b` compiled as
					// `a + b`. The TS reference lexes it as its own token and
					// refuses it in the expression; refuse it here with TS's
					// diagnostic.
					p.errors = append(p.errors, lexDiag("Unexpected token in expression: '@'", p.fileName, lineNum, col))
				}
				continue
			}

			// Three-dot range operator
			if ch == '.' && pos+2 < len(line) && line[pos+1] == '.' && line[pos+2] == '.' {
				tokens = append(tokens, rbToken{kind: rbTokDotDotDot, value: "...", line: lineNum, col: col})
				pos += 3
				continue
			}

			// Two-dot range operator
			if ch == '.' && pos+1 < len(line) && line[pos+1] == '.' {
				tokens = append(tokens, rbToken{kind: rbTokDotDot, value: "..", line: lineNum, col: col})
				pos += 2
				continue
			}

			// Two-char operators
			if pos+1 < len(line) {
				two := line[pos : pos+2]
				var twoKind rbTokenKind
				found := true
				switch two {
				case "**":
					twoKind = rbTokStarStar
				case "::":
					twoKind = rbTokColonColon
				case "==":
					twoKind = rbTokEqEq
				case "!=":
					twoKind = rbTokNotEq
				case "<=":
					twoKind = rbTokLtEq
				case ">=":
					twoKind = rbTokGtEq
				case "<<":
					twoKind = rbTokLShift
				case ">>":
					twoKind = rbTokRShift
				case "&&":
					twoKind = rbTokAmpAmp
				case "||":
					twoKind = rbTokPipePipe
				case "+=":
					twoKind = rbTokPlusEq
				case "-=":
					twoKind = rbTokMinusEq
				case "*=":
					twoKind = rbTokStarEq
				case "/=":
					twoKind = rbTokSlashEq
				case "%=":
					twoKind = rbTokPercentEq
				default:
					found = false
				}
				if found {
					tokens = append(tokens, rbToken{kind: twoKind, value: two, line: lineNum, col: col})
					pos += 2
					continue
				}
			}

			// Parentheses (track depth for multi-line expressions)
			if ch == '(' {
				parenDepth++
				tokens = append(tokens, rbToken{kind: rbTokLParen, value: "(", line: lineNum, col: col})
				pos++
				continue
			}
			if ch == ')' {
				if parenDepth > 0 {
					parenDepth--
				}
				tokens = append(tokens, rbToken{kind: rbTokRParen, value: ")", line: lineNum, col: col})
				pos++
				continue
			}
			if ch == '[' {
				parenDepth++
				tokens = append(tokens, rbToken{kind: rbTokLBracket, value: "[", line: lineNum, col: col})
				pos++
				continue
			}
			if ch == ']' {
				if parenDepth > 0 {
					parenDepth--
				}
				tokens = append(tokens, rbToken{kind: rbTokRBracket, value: "]", line: lineNum, col: col})
				pos++
				continue
			}

			// Symbol: :name (but not ::)
			if ch == ':' && pos+1 < len(line) && rbIsIdentStart(line[pos+1]) {
				pos++ // skip ':'
				start := pos
				for pos < len(line) && rbIsIdentPart(line[pos]) {
					pos++
				}
				name := line[start:pos]
				tokens = append(tokens, rbToken{kind: rbTokSymbol, value: name, line: lineNum, col: col})
				continue
			}

			// Single-quoted string literals: hex ByteStrings
			if ch == '\'' {
				pos++
				// N-181: a Builder, not `val += …`, which copied the whole
				// literal per byte (quadratic on a 4 MiB unterminated string).
				// WriteByte keeps the source bytes (UTF-8 intact); WriteRune(rune(b)) re-encoded each byte as Latin-1 (N-436).
				var val strings.Builder
				for pos < len(line) && line[pos] != '\'' {
					if line[pos] == '\\' && pos+1 < len(line) {
						val.WriteByte(line[pos]) // F-0426: an escape keeps its backslash (never read as a hex digit)
						pos++
						val.WriteByte(line[pos])
						pos++
					} else {
						val.WriteByte(line[pos])
						pos++
					}
				}
				if pos < len(line) {
					pos++ // skip closing quote
				} else {
					// F-011: line-based, so reaching the line break means the
					// literal is unterminated; refuse it, never end it silently.
					p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, lineNum, col))
				}
				tokens = append(tokens, rbToken{kind: rbTokHexString, value: val.String(), line: lineNum, col: col})
				continue
			}

			// Double-quoted string literals
			if ch == '"' {
				pos++
				var val strings.Builder
				for pos < len(line) && line[pos] != '"' {
					if line[pos] == '\\' && pos+1 < len(line) {
						val.WriteByte(line[pos]) // F-0426: an escape keeps its backslash (never read as a hex digit)
						pos++
						val.WriteByte(line[pos])
						pos++
					} else {
						val.WriteByte(line[pos])
						pos++
					}
				}
				if pos < len(line) {
					pos++ // skip closing quote
				} else {
					// F-011: line-based, so reaching the line break means the
					// literal is unterminated; refuse it, never end it silently.
					p.errors = append(p.errors, lexDiag(UnterminatedStringLiteralMsg, p.fileName, lineNum, col))
				}
				tokens = append(tokens, rbToken{kind: rbTokString, value: val.String(), line: lineNum, col: col})
				continue
			}

			// Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
			if ch >= '0' && ch <= '9' {
				end := scanNumberEnd(line, pos)
				text := line[pos:end]
				pos = end
				num := "0"
				if lit := parseIntLiteral("rb", text); lit != nil {
					num = lit.Value.String()
				} else {
					p.errors = append(p.errors, lexDiag(invalidIntegerLiteralMsg("rb", text), p.fileName, lineNum, col))
				}
				tokens = append(tokens, rbToken{kind: rbTokNumber, value: num, line: lineNum, col: col})
				continue
			}

			// Identifiers and keywords
			if rbIsIdentStart(ch) {
				start := pos
				for pos < len(line) && rbIsIdentPart(line[pos]) {
					pos++
				}
				// Check for trailing ? or ! (Ruby convention). F-0133: a `!`
				// followed by `=` is the `!=` operator, not part of the name
				// (`x!=y` is `x != y` in Ruby).
				if pos < len(line) && (line[pos] == '?' || (line[pos] == '!' && !(pos+1 < len(line) && line[pos+1] == '='))) {
					pos++
				}
				val := line[start:pos]
				if kw, ok := rbKeywords[val]; ok {
					tokens = append(tokens, rbToken{kind: kw, value: val, line: lineNum, col: col})
				} else {
					tokens = append(tokens, rbToken{kind: rbTokIdent, value: val, line: lineNum, col: col})
				}
				continue
			}

			// Single-character operators and punctuation
			var oneKind rbTokenKind
			oneFound := true
			switch ch {
			case ',':
				oneKind = rbTokComma
			case '.':
				oneKind = rbTokDot
			case ':':
				oneKind = rbTokColon
			case '=':
				oneKind = rbTokAssign
			case '<':
				oneKind = rbTokLt
			case '>':
				oneKind = rbTokGt
			case '+':
				oneKind = rbTokPlus
			case '-':
				oneKind = rbTokMinus
			case '*':
				oneKind = rbTokStar
			case '/':
				oneKind = rbTokSlash
			case '%':
				oneKind = rbTokPercent
			case '!':
				oneKind = rbTokBang
			case '~':
				oneKind = rbTokTilde
			case '&':
				oneKind = rbTokAmp
			case '|':
				oneKind = rbTokPipe
			case '^':
				oneKind = rbTokCaret
			case '?':
				oneKind = rbTokQuestion
			default:
				oneFound = false
			}
			if oneFound {
				tokens = append(tokens, rbToken{kind: oneKind, value: string(ch), line: lineNum, col: col})
				pos++
				continue
			}

			// N-214: an unrecognised character is refused, as the TS reference
			// does, rather than skipped: skipping compiled `a + § b` as `a + b`.
			d, size := unexpectedCharDiag(line, pos, p.fileName, lineNum, col)
			p.errors = append(p.errors, d)
			pos += size
		}

		// Emit NEWLINE at end of significant line (only if not inside parens)
		if parenDepth == 0 {
			tokens = append(tokens, rbToken{kind: rbTokNewline, value: "", line: lineNum, col: len(line) + 1})
		}
	}

	if blockCommentStart != 0 {
		p.errors = append(p.errors, lexDiag(
			fmt.Sprintf("unterminated '=begin' block comment starting at line %d: missing '=end'", blockCommentStart),
			p.fileName, blockCommentStart, 0))
	}

	tokens = append(tokens, rbToken{kind: rbTokEOF, value: "", line: len(lines) + 1, col: 1})
	return tokens
}

// rbIsEmbeddedDocMarker reports whether line starts at column 0 with marker
// (`=begin` or `=end`) as a whole word: followed by whitespace or end of line.
func rbIsEmbeddedDocMarker(line, marker string) bool {
	if !strings.HasPrefix(line, marker) {
		return false
	}
	if len(line) == len(marker) {
		return true
	}
	switch line[len(marker)] {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	}
	return false
}

func rbIsIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func rbIsIdentPart(ch byte) bool {
	return rbIsIdentStart(ch) || (ch >= '0' && ch <= '9')
}

// ---------------------------------------------------------------------------
// Snake-case to camelCase name conversion
// ---------------------------------------------------------------------------

// rbSpecialNames maps Ruby snake_case names to their Rúnar camelCase equivalents.
var rbSpecialNames = map[string]string{
	// Crypto builtins
	"check_sig":       "checkSig",
	"check_multi_sig": "checkMultiSig",
	"check_preimage":  "checkPreimage",

	// Post-quantum
	"verify_wots":               "verifyWOTS",
	"verify_wots_plus":          "verifyWOTSPlus",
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
	"add_output":      "addOutput",
	"add_raw_output":  "addRawOutput",
	"add_data_output": "addDataOutput",
	"get_state_script": "getStateScript",

	// SHA-256 partial verification
	"sha256_compress": "sha256Compress",
	"sha256_finalize": "sha256Finalize",

	// Transaction intrinsics
	"extract_locktime":    "extractLocktime",
	"extract_output_hash": "extractOutputHash",
	"extract_sequence":    "extractSequence",
	"extract_version":     "extractVersion",
	"extract_amount":      "extractAmount",
	"extract_hash_prevouts": "extractHashPrevouts",
	"extract_hash_sequence": "extractHashSequence",
	"extract_outpoint":    "extractOutpoint",
	"extract_script_code": "extractScriptCode",
	"extract_input_index": "extractInputIndex",
	"extract_sig_hash_type": "extractSigHashType",
	"extract_outputs":     "extractOutputs",

	// Math builtins
	"mul_div":       "mulDiv",
	"percent_of":    "percentOf",
	"safe_div":      "safediv",
	"safe_mod":      "safemod",
	"div_mod":       "divmod",
	"reverse_bytes": "reverseBytes",

	// Hash builtins (pass through unchanged)
	"sha256":    "sha256",
	"ripemd160": "ripemd160",
	"hash160":   "hash160",
	"hash256":   "hash256",

	// Misc
	"num2bin": "num2bin",
	"bin2num": "bin2num",
	"log2":   "log2",
	"divmod": "divmod",

	// EC constants
	"EC_P": "EC_P",
	"EC_N": "EC_N",
	"EC_G": "EC_G",
}

// rbConvertName converts a Ruby snake_case name to the Rúnar camelCase equivalent.
func rbConvertName(name string) string {
	// Check special names first
	if mapped, ok := rbSpecialNames[name]; ok {
		return mapped
	}

	// Names that pass through unchanged (no underscores)
	if !strings.Contains(name, "_") {
		return name
	}

	// Strip leading underscores so `_require_owner` becomes `requireOwner` not `RequireOwner`.
	stripped := strings.TrimLeft(name, "_")
	if stripped == "" {
		return name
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
		runes := []rune(part)
		runes[0] = unicode.ToUpper(runes[0])
		b.WriteString(string(runes))
	}
	return b.String()
}

// rbMapType maps Ruby type names to Rúnar AST type names.
func rbMapType(name string) string {
	switch name {
	case "Bigint", "Integer", "Int":
		return "bigint"
	case "Boolean", "Bool":
		return "boolean"
	case "ByteString":
		return "ByteString"
	case "PubKey":
		return "PubKey"
	case "Sig":
		return "Sig"
	case "Addr":
		return "Addr"
	case "Sha256", "Sha256Digest":
		return "Sha256"
	case "Ripemd160":
		return "Ripemd160"
	case "SigHashPreimage":
		return "SigHashPreimage"
	case "RabinSig":
		return "RabinSig"
	case "RabinPubKey":
		return "RabinPubKey"
	case "Point":
		return "Point"
	case "P256Point":
		return "P256Point"
	case "P384Point":
		return "P384Point"
	default:
		return name
	}
}

func rbMakePrimitiveOrCustom(name string) TypeNode {
	if IsPrimitiveType(name) {
		return PrimitiveType{Name: name}
	}
	return CustomType{Name: name}
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------

func (p *rbParser) peek() rbToken {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return rbToken{kind: rbTokEOF}
}

func (p *rbParser) advance() rbToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

// rbTokText is how a kind passed to expect is written in source (F-0944).
var rbTokText = map[rbTokenKind]string{
	rbTokColon:    ":",
	rbTokComma:    ",",
	rbTokDef:      "def",
	rbTokEnd:      "end",
	rbTokIdent:    "identifier",
	rbTokIn:       "in",
	rbTokLParen:   "(",
	rbTokLt:       "<",
	rbTokNumber:   "number",
	rbTokRBracket: "]",
	rbTokRParen:   ")",
}

func (p *rbParser) expect(kind rbTokenKind) rbToken {
	tok := p.advance()
	if tok.kind != kind {
		p.errors = append(p.errors, lexDiag(expectedTokenMessage(rbTokText[kind], tok.value), p.fileName, tok.line, tok.col))
	}
	return tok
}

func (p *rbParser) check(kind rbTokenKind) bool {
	return p.peek().kind == kind
}

func (p *rbParser) checkIdent(value string) bool {
	tok := p.peek()
	return tok.kind == rbTokIdent && tok.value == value
}

func (p *rbParser) match(kind rbTokenKind) bool {
	if p.check(kind) {
		p.advance()
		return true
	}
	return false
}

func (p *rbParser) loc() SourceLocation {
	tok := p.peek()
	return SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}
}

// skipNewlines consumes consecutive NEWLINE tokens.
func (p *rbParser) skipNewlines() {
	for p.check(rbTokNewline) {
		p.advance()
	}
}

// ---------------------------------------------------------------------------
// Type parsing
// ---------------------------------------------------------------------------

// badBooleanPropOption refuses a `readonly:` / `embed_always:` value that is
// not a literal true or false (N-313). Same text in all seven tiers.
func (p *rbParser) badBooleanPropOption(option string) {
	tok := p.peek()
	got := tok.value
	if tok.kind == rbTokNewline || tok.kind == rbTokEOF {
		got = "<end of line>"
	}
	p.addError(fmt.Sprintf("line %d: invalid value '%s' for prop option '%s' (expected true or false)", tok.line, got, option))
}

func (p *rbParser) parseRbType() TypeNode {
	tok := p.advance()
	rawName := tok.value

	// Check for FixedArray[T, N] style generic
	if rawName == "FixedArray" && p.check(rbTokLBracket) {
		p.advance() // '['
		elemType := nested(&p.nest, p.loc(), p.parseRbType)
		p.expect(rbTokComma)
		sizeTok := p.expect(rbTokNumber)
		size, err := strconv.Atoi(sizeTok.value)
		if err != nil || size < 0 {
			p.addError(fmt.Sprintf("line %d: FixedArray size must be a non-negative integer, got %q", sizeTok.line, sizeTok.value))
		}
		p.expect(rbTokRBracket)
		return FixedArrayType{Element: elemType, Length: size}
	}

	mapped := rbMapType(rawName)
	return rbMakePrimitiveOrCustom(mapped)
}

// ---------------------------------------------------------------------------
// Contract parsing
// ---------------------------------------------------------------------------

func (p *rbParser) parseContract() (*ContractNode, error) {
	p.skipNewlines()

	// Skip `require 'runar'` lines
	for p.check(rbTokRequire) {
		// Consume everything until end of line
		for !p.check(rbTokNewline) && !p.check(rbTokEOF) {
			p.advance()
		}
		p.skipNewlines()
	}

	// class Name < Runar::SmartContract
	if !p.check(rbTokClass) {
		return nil, fmt.Errorf("expected 'class' keyword")
	}
	p.advance() // 'class'

	nameTok := p.expect(rbTokIdent)
	contractName := nameTok.value

	// Expect `<`
	p.expect(rbTokLt)

	// Parse parent class: could be `Runar::SmartContract` or just `SmartContract`
	firstPart := p.advance() // ident (either 'Runar' or the class name directly)
	parentClass := firstPart.value
	if p.check(rbTokColonColon) {
		p.advance() // '::'
		classPart := p.advance()
		parentClass = classPart.value
	}

	if parentClass != "SmartContract" && parentClass != "StatefulSmartContract" && parentClass != "UnsafeSmartContract" {
		return nil, fmt.Errorf("unknown parent class: '%s', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract", parentClass)
	}

	p.skipNewlines()

	// Parse class body until `end`
	var properties []PropertyNode
	var constructor *MethodNode
	var methods []MethodNode

	// Pending visibility/param types for the next method
	var pendingVisibility string          // "public" or ""
	var pendingParamTypes map[string]TypeNode
	// N-093: pending `runar_sighash` specs (nil = malformed) for the next def.
	type rbPendingSighash struct {
		spec *string
		loc  SourceLocation
	}
	var pendingSighash []rbPendingSighash
	// F-0429: where the pending `runar_public` / `params` was written. Only a
	// `def` (or another directive) may follow it; anything else refuses it.
	pendingDirective := ""
	var pendingDirectiveLoc SourceLocation
	refuseDanglingDirective := func() {
		if pendingDirective != "" {
			errLoc := pendingDirectiveLoc
			p.errors = append(p.errors, Diagnostic{Message: DanglingRubyMethodDirectiveMsg(pendingDirective), Severity: SeverityError, Loc: &errLoc})
		}
		pendingDirective = ""
		pendingVisibility = ""
		pendingParamTypes = nil
	}

	for !p.check(rbTokEnd) && !p.check(rbTokEOF) {
		p.skipNewlines()
		if p.check(rbTokEnd) || p.check(rbTokEOF) {
			break
		}

		// `prop :name, Type [, readonly: true]`
		if p.checkIdent("prop") {
			refuseDanglingDirective()
			prop := p.parseProp(parentClass)
			if prop != nil {
				properties = append(properties, *prop)
			}
			p.skipNewlines()
			continue
		}

		// N-093: `runar_sighash 'FLAGS'` is the native spelling of the
		// `@sighash` directive; it applies to the next `def`.
		if p.checkIdent("runar_sighash") {
			sighashLoc := p.loc()
			p.advance() // 'runar_sighash'
			arg := p.peek()
			count := 0
			for !p.check(rbTokNewline) && !p.check(rbTokEOF) {
				p.advance()
				count++
			}
			var spec *string
			if count == 1 && (arg.kind == rbTokString || arg.kind == rbTokHexString) {
				spec = nativeSighashSpec(arg.value)
			}
			pendingSighash = append(pendingSighash, rbPendingSighash{spec: spec, loc: sighashLoc})
			p.skipNewlines()
			continue
		}

		// `runar_public [key: Type, ...]`
		if p.checkIdent("runar_public") {
			if pendingDirective == "" {
				pendingDirective, pendingDirectiveLoc = "runar_public", p.loc()
			}
			p.advance() // 'runar_public'
			pendingVisibility = "public"
			pendingParamTypes = p.parseOptionalParamTypes()
			p.skipNewlines()
			continue
		}

		// `params key: Type, ...`
		if p.checkIdent("params") {
			if pendingDirective == "" {
				pendingDirective, pendingDirectiveLoc = "params", p.loc()
			}
			p.advance() // 'params'
			pendingParamTypes = p.parseOptionalParamTypes()
			p.skipNewlines()
			continue
		}

		// Method definition
		if p.check(rbTokDef) {
			method := p.parseMethod(pendingVisibility, pendingParamTypes)
			if method.Name == "constructor" {
				// N-093: the constructor is not a spending entry point.
				for _, ps := range pendingSighash {
					errLoc := ps.loc
					p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
				}
				if constructor != nil {
					loc := method.SourceLocation
					p.errors = append(p.errors, Diagnostic{Message: "duplicate constructor", Severity: SeverityError, Loc: &loc})
				}
				constructor = &method
			} else {
				specs := make([]*string, len(pendingSighash))
				for i, ps := range pendingSighash {
					specs[i] = ps.spec
				}
				sighashType, sighashErr := resolveNativeSighash(method.Name, method.Visibility == "public", specs)
				if sighashErr != "" {
					errLoc := method.SourceLocation
					p.errors = append(p.errors, Diagnostic{Message: sighashErr, Severity: SeverityError, Loc: &errLoc})
				}
				method.SighashType = sighashType
				methods = append(methods, method)
			}
			pendingVisibility = ""
			pendingParamTypes = nil
			pendingDirective = ""
			pendingSighash = nil
			p.skipNewlines()
			continue
		}

		// Ruby's bare visibility markers are no-ops here (visibility comes
		// from `runar_public`); examples/ruby uses them.
		if p.checkIdent("private") || p.checkIdent("public") {
			refuseDanglingDirective()
			p.advance()
			continue
		}

		// N-004: refuse anything else (an indented `=begin` lexes as `=`).
		stray := p.advance()
		p.errors = append(p.errors, lexDiag(UnexpectedClassBodyTokenMsg(stray.value), p.fileName, stray.line, stray.col))
	}

	// F-0429: a `runar_public` / `params` with no `def` after it.
	refuseDanglingDirective()

	// N-093: a `runar_sighash` with no `def` after it annotates nothing.
	for _, ps := range pendingSighash {
		errLoc := ps.loc
		p.errors = append(p.errors, Diagnostic{Message: LostDirectiveMsg("@sighash"), Severity: SeverityError, Loc: &errLoc})
	}

	// N-319: the class `end` is required; EOF here means it is missing.
	if !p.match(rbTokEnd) {
		eofTok := p.peek()
		p.errors = append(p.errors, lexDiag("unterminated class: missing closing 'end'", p.fileName, eofTok.line, eofTok.col))
	}

	// F-0428 (round 2): a loop variable named like a property.
	p.errors = refuseLoopVarProperties(p.errors, p.loopVars, properties)

	// Auto-generate constructor if not provided
	if constructor == nil {
		ctor := p.autoGenerateConstructor(properties)
		constructor = &ctor
	}

	// Back-fill constructor param types from prop declarations.
	// In Ruby, `def initialize(pub_key_hash)` has no type annotations —
	// we infer them from the matching `prop :pub_key_hash, Addr` declarations.
	propTypeMap := make(map[string]TypeNode)
	for _, prop := range properties {
		propTypeMap[prop.Name] = prop.Type
	}
	for i := range constructor.Params {
		if ct, ok := constructor.Params[i].Type.(CustomType); ok && ct.Name == "unknown" {
			if pt, found := propTypeMap[constructor.Params[i].Name]; found {
				constructor.Params[i].Type = pt
			}
		}
	}

	// Convert bare calls to declared methods and intrinsics into this.method() calls.
	// In Ruby, bare calls like `add_output(...)` are equivalent to
	// `self.add_output(...)` / `this.addOutput(...)`.
	methodNames := make(map[string]bool)
	for _, m := range methods {
		methodNames[m.Name] = true
	}
	// Intrinsic methods that must also be rewritten to property_access style.
	methodNames["addOutput"] = true
	methodNames["addRawOutput"] = true
	methodNames["addDataOutput"] = true
	methodNames["getStateScript"] = true
	for i := range methods {
		rewriteBareMethodCallsGo(methods[i].Body, methodNames)
	}

	// Implicit return conversion for private methods.
	//
	// Ruby methods implicitly return the value of their last expression.
	// Private helper methods that return computed values (e.g. a fee
	// calculation) rely on this — without conversion, the calling method
	// would receive no return value and the type checker would reject the
	// call.  We detect ExpressionStmt as the final statement and promote
	// it to a ReturnStmt so the AST has an explicit return node for ANF
	// lowering and type checking to consume.
	for i := range methods {
		// N-511: through the arms of a trailing if/else too, but only in a
		// helper that already returns a value explicitly somewhere, so a void
		// helper ending in an if/else of asserts is left as it was.
		if methods[i].Visibility == "private" {
			promoteTailReturns(methods[i].Body, hasValueReturn(methods[i].Body))
		}
	}

	return &ContractNode{
		Name:        contractName,
		ParentClass: parentClass,
		Properties:  properties,
		Constructor: *constructor,
		Methods:     methods,
		SourceFile:  p.fileName,
	}, nil
}

// parseOptionalParamTypes parses optional key: Type pairs after `runar_public` or `params`.
// Returns nil if there are no pairs (just a bare keyword).
func (p *rbParser) parseOptionalParamTypes() map[string]TypeNode {
	// If the next token is NEWLINE or eof or def, there are no param types
	if p.check(rbTokNewline) || p.check(rbTokEOF) || p.check(rbTokDef) {
		return nil
	}

	paramTypes := make(map[string]TypeNode)

	// Parse key: Type pairs
	for !p.check(rbTokNewline) && !p.check(rbTokEOF) {
		// Expect ident (param name)
		nameTok := p.advance()
		rawName := nameTok.value

		// Expect ':'
		p.expect(rbTokColon)

		// Parse type
		typeNode := p.parseRbType()

		paramTypes[rawName] = typeNode

		// Optional comma
		if !p.match(rbTokComma) {
			break
		}
	}

	if len(paramTypes) == 0 {
		return nil
	}
	return paramTypes
}

// ---------------------------------------------------------------------------
// Property parsing
// ---------------------------------------------------------------------------

func (p *rbParser) parseProp(parentClass string) *PropertyNode {
	loc := p.loc()
	p.advance() // 'prop'

	// Expect symbol :name
	if !p.check(rbTokSymbol) {
		p.addError(fmt.Sprintf("line %d: expected symbol after 'prop', got %q", p.peek().line, p.peek().value))
		// Skip to end of line
		for !p.check(rbTokNewline) && !p.check(rbTokEOF) {
			p.advance()
		}
		return nil
	}

	rawName := p.advance().value // symbol value (without colon)
	p.expect(rbTokComma)

	// Parse type
	typeNode := p.parseRbType()

	// Check for optional trailing options: readonly: true/false, default: <literal>
	// Multiple options are comma-separated and may appear in any order.
	isReadonly := false
	embedAlways := false
	var initializer Expression
	optionError := false
	for p.check(rbTokComma) {
		p.advance() // ','
		if p.checkIdent("embed_always") {
			// N-093: the native spelling of the `@embedAlways` directive.
			p.advance() // 'embed_always'
			p.expect(rbTokColon)
			if p.check(rbTokTrue) {
				p.advance()
				embedAlways = true
			} else if p.check(rbTokFalse) {
				p.advance()
				embedAlways = false
			} else {
				p.badBooleanPropOption("embed_always")
				optionError = true
				break
			}
		} else if p.checkIdent("readonly") {
			p.advance() // 'readonly'
			p.expect(rbTokColon)
			if p.check(rbTokTrue) {
				p.advance()
				isReadonly = true
			} else if p.check(rbTokFalse) {
				p.advance()
				isReadonly = false
			} else {
				p.badBooleanPropOption("readonly")
				optionError = true
				break
			}
		} else if p.checkIdent("default") {
			p.advance() // 'default'
			p.expect(rbTokColon)
			if p.check(rbTokNil) {
				// N-414: `nil` is not a Rúnar literal; refused, never read as 0.
				p.addError(fmt.Sprintf("line %d: prop default 'nil' is not a literal (expected a number, true, false or a hex string)", p.peek().line))
				p.advance() // 'nil'
			} else {
				initializer = p.parseUnary()
			}
		} else {
			// N-301: an unknown option (e.g. a typo of `embed_always`) is
			// refused, never silently dropped. Same text in all seven tiers.
			p.addError(fmt.Sprintf("line %d: unknown prop option '%s' (expected readonly, embed_always or default)", p.peek().line, p.peek().value))
			optionError = true
			break
		}
	}

	// N-413: nothing may follow the type or an option value except `,` (the
	// next option) or end of line, so `default: 1 + 2` is refused rather than
	// silently truncated to its first operand. Same text in all seven tiers.
	if !optionError && !p.check(rbTokNewline) && !p.check(rbTokEOF) {
		p.addError(fmt.Sprintf("line %d: unexpected '%s' in prop declaration (expected ',' or end of line)", p.peek().line, p.peek().value))
	}

	// In stateless contracts (SmartContract and UnsafeSmartContract), all
	// properties are readonly.
	if parentClass == "SmartContract" || parentClass == "UnsafeSmartContract" {
		isReadonly = true
	}

	// Skip rest of line
	for !p.check(rbTokNewline) && !p.check(rbTokEOF) {
		p.advance()
	}

	return &PropertyNode{
		Name:           p.idents.declare(rawName, rbConvertName(rawName)),
		Type:           typeNode,
		Readonly:       isReadonly,
		Initializer:    initializer,
		EmbedAlways:    embedAlways,
		SourceLocation: loc,
	}
}

// ---------------------------------------------------------------------------
// Method parsing
// ---------------------------------------------------------------------------

func (p *rbParser) parseMethod(pendingVisibility string, pendingParamTypes map[string]TypeNode) MethodNode {
	loc := p.loc()
	p.expect(rbTokDef)

	nameTok := p.advance()
	// N-050: `def self.m` / `def Vault.m` declares a singleton (class-level)
	// method, not a contract method.
	if p.check(rbTokDot) {
		p.advance() // '.'
		nameTok = p.advance()
		p.errors = append(p.errors, Diagnostic{Message: StaticMethodMsg(nameTok.value), Severity: SeverityError, Loc: &loc})
	}
	rawName := nameTok.value

	// Reset local variable tracking for this method scope
	p.declaredLocals = make(map[string]bool)

	// Parse parameters (optional parentheses for no-arg methods)
	var params []ParamNode
	if p.check(rbTokLParen) {
		p.advance() // '('
		params = p.parseParams(pendingParamTypes)
		p.expect(rbTokRParen)
	}
	p.methodParams = make(map[string]bool, len(params))
	for _, param := range params {
		p.methodParams[param.Name] = true
	}

	p.skipNewlines()

	// Parse body until 'end'
	body := p.parseStatements()

	p.expect(rbTokEnd)

	// Determine if this is the constructor
	if rawName == "initialize" {
		return MethodNode{
			Name:           "constructor",
			Params:         params,
			Body:           body,
			Visibility:     "public",
			SourceLocation: loc,
		}
	}

	isPublic := pendingVisibility == "public"
	methodName := p.idents.declare(rawName, rbConvertName(rawName))
	// F-0284: the class loop finds the constructor by this name.
	if methodName == "constructor" {
		p.errors = append(p.errors, Diagnostic{Message: MethodNamedConstructorMsg, Severity: SeverityError, Loc: &loc})
	}

	visibility := "private"
	if isPublic {
		visibility = "public"
	}

	return MethodNode{
		Name:           methodName,
		Params:         params,
		Body:           body,
		Visibility:     visibility,
		SourceLocation: loc,
	}
}

func (p *rbParser) parseParams(paramTypes map[string]TypeNode) []ParamNode {
	var params []ParamNode

	for !p.check(rbTokRParen) && !p.check(rbTokEOF) {
		nameTok := p.advance()
		rawName := nameTok.value
		camelName := p.idents.declare(rawName, rbConvertName(rawName))

		// Look up the type from the preceding runar_public/params declaration
		var typeNode TypeNode
		if paramTypes != nil {
			typeNode = paramTypes[rawName]
		}
		if typeNode == nil {
			typeNode = CustomType{Name: "unknown"}
		}

		params = append(params, ParamNode{
			Name: camelName,
			Type: typeNode,
		})

		if !p.match(rbTokComma) {
			break
		}
	}

	return params
}

func (p *rbParser) autoGenerateConstructor(properties []PropertyNode) MethodNode {
	// Properties with initializers do not need constructor parameters.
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
		SourceLocation: SourceLocation{File: p.fileName, Line: 1, Column: 0},
	}

	var body []Statement
	body = append(body, superCall)

	for _, prop := range requiredProps {
		body = append(body, AssignmentStmt{
			Target: PropertyAccessExpr{Property: prop.Name},
			Value:  Identifier{Name: prop.Name},
			SourceLocation: SourceLocation{File: p.fileName, Line: 1, Column: 0},
		})
	}

	return MethodNode{
		Name:           "constructor",
		Params:         params,
		Body:           body,
		Visibility:     "public",
		SourceLocation: SourceLocation{File: p.fileName, Line: 1, Column: 0},
	}
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

// F-0217: Ruby keywords that this parser has no token for. None of them can
// start a statement as a name; a property of that name made `begin` or
// `break` a statement without effect.
var rbReservedStatementWords = map[string]bool{
	"alias": true, "begin": true, "break": true, "case": true, "ensure": true, "module": true, "next": true,
	"redo": true, "rescue": true, "retry": true, "then": true, "undef": true, "until": true, "when": true, "while": true, "yield": true,
}

func (p *rbParser) parseStatements() []Statement {
	var stmts []Statement

	p.blockDepth++
	defer func() { p.blockDepth-- }()

	for !p.check(rbTokEnd) && !p.check(rbTokElsif) &&
		!p.check(rbTokElse) && !p.check(rbTokEOF) {
		p.skipNewlines()
		if p.check(rbTokEnd) || p.check(rbTokElsif) ||
			p.check(rbTokElse) || p.check(rbTokEOF) {
			break
		}

		reported := len(p.errors)
		stmt := p.parseStatement()
		if stmt != nil {
			stmts = append(stmts, stmt)
		}
		// F-0217: a statement ends at its line break or at a block closer. Without
		// this, `x = 0 if false` left the modifier `if` to open a block that a later
		// `end` closed, with the statements between them as its body. Not reported
		// when the statement already was.
		if next := p.peek(); len(p.errors) == reported && next.kind != rbTokNewline && next.kind != rbTokEOF &&
			next.kind != rbTokEnd && next.kind != rbTokElse && next.kind != rbTokElsif {
			p.errors = append(p.errors, lexDiag(UnsupportedStatementMsg(next.value), p.fileName, next.line, next.col))
			for p.peek().kind != rbTokNewline && p.peek().kind != rbTokEOF {
				p.advance()
			}
		}
		p.skipNewlines()
	}

	return stmts
}

func (p *rbParser) parseStatement() Statement {
	return nestedStatement(&p.nest, p.loc(), p.parseStatementInner)
}

func (p *rbParser) parseStatementInner() Statement {
	loc := p.loc()

	// assert statement: assert expr
	if p.check(rbTokAssert) {
		return p.parseAssertStatement(loc)
	}

	// if statement
	if p.check(rbTokIf) {
		return p.parseIfStatement(loc)
	}

	// unless statement
	if p.check(rbTokUnless) {
		return p.parseUnlessStatement(loc)
	}

	// for statement
	if p.check(rbTokFor) {
		return p.parseForStatement(loc)
	}

	// return statement
	if p.check(rbTokReturn) {
		return p.parseReturnStatement(loc)
	}

	// super(args...) — parse as part of constructor
	if p.check(rbTokSuper) {
		return p.parseSuperCall(loc)
	}

	// Instance variable assignment: @var = expr, @var += expr
	if p.check(rbTokIvar) {
		return p.parseIvarStatement(loc)
	}

	// Variable declaration or expression statement starting with ident
	if p.check(rbTokIdent) && !rbReservedStatementWords[p.peek().value] {
		return p.parseIdentStatement(loc)
	}

	// N-053: a token that can begin an expression begins an expression
	// statement (a private helper's last one is its implicit return value);
	// any other token is refused. Skipping it dropped `!` / `(` / literals.
	switch p.peek().kind {
	case rbTokNumber, rbTokString, rbTokHexString, rbTokTrue, rbTokFalse, rbTokNil,
		rbTokLParen, rbTokLBracket, rbTokMinus, rbTokTilde, rbTokBang, rbTokNot:
		return ExpressionStmt{Expr: p.parseExpression(), SourceLocation: loc}
	}
	tok := p.advance()
	p.errors = append(p.errors, lexDiag(UnsupportedStatementMsg(tok.value), p.fileName, tok.line, tok.col))
	return nil
}

func (p *rbParser) parseAssertStatement(loc SourceLocation) Statement {
	p.advance() // 'assert'

	// Support both `assert expr` and `assert(expr)`. A `(` right after
	// `assert` is read as the call's parentheses even when a space separates
	// them, so `assert (x) || y` is refused below. (TS, Rust, Python, Ruby and
	// Java read the spaced form as a Ruby command call over the whole
	// expression; that divergence is recorded under F-0186 and deliberately
	// not closed here: adopting it would make this tier accept
	// `assert (x) or y`, which natively asserts only x.)
	var expr Expression
	if p.check(rbTokLParen) {
		// X-0030: with a space Ruby reads a parenthesised expression.
		p.kwStrictNext = p.parenTouches(p.pos)
		p.advance()
		expr = p.parseExpression()
		p.expect(rbTokRParen)
	} else {
		// X-0029: a command call. A keyword `or` / `and` at depth 0 of its
		// argument is noted while parsing (see noteCmdAssertKeyword) and
		// refused below at that keyword.
		p.inCmdAssertArg = true
		p.cmdAssertArgStart = p.pos
		p.cmdAssertScanned = p.pos
		p.cmdAssertDepth = 0
		p.cmdAssertKeyword = nil
		expr = p.parseExpression()
		p.inCmdAssertArg = false
	}
	keyword := p.cmdAssertKeyword
	p.cmdAssertKeyword = nil

	// Nothing may follow the argument on the same line except a block closer
	// (`end` / `else` / `elsif`): a trailing operator, modifier or statement
	// would otherwise apply to assert's result (or be mis-parsed as a block
	// `if`), never to the asserted condition.
	nextKind := p.peek().kind
	if keyword != nil {
		nextKind = keyword.kind
	}
	switch nextKind {
	case rbTokNewline, rbTokEOF, rbTokEnd, rbTokElse, rbTokElsif:
	default:
		next := p.peek()
		if keyword != nil {
			next = *keyword
		}
		p.errors = append(p.errors, lexDiag(UnsupportedStatementMsg(next.value), p.fileName, next.line, next.col))
		for p.peek().kind != rbTokNewline && p.peek().kind != rbTokEOF {
			p.advance()
		}
	}

	return ExpressionStmt{
		Expr:           CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{expr}},
		SourceLocation: loc,
	}
}

func (p *rbParser) parseIfStatement(loc SourceLocation) Statement {
	p.advance() // 'if'
	condition := p.parseExpression()
	p.match(rbTokNewline)
	p.skipNewlines()

	// Variables declared inside an if/elsif/else branch are scoped to that
	// branch. Snapshot+restore declaredLocals so a sibling branch (or a
	// sibling top-level if-without-else block) can re-declare the same
	// local without it being treated as an assignment to an out-of-scope
	// variable. Mirrors the canonical TS / Python lexical-scope semantics.
	localsBeforeThen := copyStringSet(p.declaredLocals)
	thenBranch := p.parseStatements()
	p.declaredLocals = copyStringSet(localsBeforeThen)

	var elseBranch []Statement

	if p.check(rbTokElsif) {
		elifLoc := p.loc()
		elseBranch = []Statement{nested(&p.nest, elifLoc, func() Statement { return p.parseElsifStatement(elifLoc) })}
		p.declaredLocals = copyStringSet(localsBeforeThen)
	} else if p.check(rbTokElse) {
		p.advance() // 'else'
		p.skipNewlines()
		elseBranch = p.parseStatements()
		p.declaredLocals = copyStringSet(localsBeforeThen)
	}

	p.expect(rbTokEnd)

	return IfStmt{
		Condition:      condition,
		Then:           thenBranch,
		Else:           elseBranch,
		SourceLocation: loc,
	}
}

func (p *rbParser) parseElsifStatement(loc SourceLocation) Statement {
	p.advance() // 'elsif'
	condition := p.parseExpression()
	p.skipNewlines()

	// Same scope discipline as parseIfStatement.
	localsBeforeThen := copyStringSet(p.declaredLocals)
	thenBranch := p.parseStatements()
	p.declaredLocals = copyStringSet(localsBeforeThen)

	var elseBranch []Statement

	if p.check(rbTokElsif) {
		elifLoc := p.loc()
		elseBranch = []Statement{nested(&p.nest, elifLoc, func() Statement { return p.parseElsifStatement(elifLoc) })}
		p.declaredLocals = copyStringSet(localsBeforeThen)
	} else if p.check(rbTokElse) {
		p.advance() // 'else'
		p.skipNewlines()
		elseBranch = p.parseStatements()
		p.declaredLocals = copyStringSet(localsBeforeThen)
	}

	// Note: the outer `end` is consumed by the parent parseIfStatement
	// elsif branches do not consume their own `end`

	return IfStmt{
		Condition:      condition,
		Then:           thenBranch,
		Else:           elseBranch,
		SourceLocation: loc,
	}
}

func (p *rbParser) parseUnlessStatement(loc SourceLocation) Statement {
	p.advance() // 'unless'
	rawCondition := p.parseExpression()
	p.skipNewlines()

	body := p.parseStatements()

	p.expect(rbTokEnd)

	// Unless is if with negated condition
	condition := UnaryExpr{Op: "!", Operand: rawCondition}

	return IfStmt{
		Condition:      condition,
		Then:           body,
		SourceLocation: loc,
	}
}

func (p *rbParser) parseForStatement(loc SourceLocation) Statement {
	p.advance() // 'for'

	iterVar := p.advance() // loop variable
	varName := p.idents.declare(iterVar.value, rbConvertName(iterVar.value))
	// F-0428: Ruby keeps the `for` variable bound after the loop; Rúnar
	// scopes it to the body. A loop variable that names an existing local or
	// parameter would leave reads after the loop on the old value: refuse it.
	if p.declaredLocals[varName] || p.methodParams[varName] {
		varLoc := SourceLocation{File: p.fileName, Line: iterVar.line, Column: iterVar.col}
		p.errors = append(p.errors, Diagnostic{Message: LoopVariableRebindMsg(iterVar.value), Severity: SeverityError, Loc: &varLoc})
	} else {
		p.loopVars = append(p.loopVars, loopVarRef{name: varName, raw: iterVar.value, loc: SourceLocation{File: p.fileName, Line: iterVar.line, Column: iterVar.col}})
	}

	p.expect(rbTokIn)

	// Parse start expression
	startExpr := p.parseExpression()

	// Three loop headers, all of them real Ruby that iterates exactly these
	// values:
	//
	//   for i in 0...n       -> 0, 1, … n-1  (exclusive, ascending)
	//   for i in 0..n        -> 0, 1, … n    (inclusive, ascending)
	//   for i in n.downto(m) -> n, n-1, … m  (inclusive, DESCENDING)
	//
	// `downto` is what lets the Ruby surface spell a countdown. Ruby's range
	// operators only ever ascend — `(5..2)` is empty — so `step = -1` was
	// unreachable from this surface, and no fixture could exercise it across
	// all nine. `Integer#downto` is the language's own countdown verb, it
	// returns an Enumerator, and `for x in enum` is valid Ruby over one.
	//
	// `5.downto(2)` is a postfix method call, so the start-expression parser
	// has already consumed the whole header by the time we get here. Match on
	// the shape it produced rather than on the tokens.
	isExclusive := false
	descending := false
	var endExpr Expression

	if recv, bound, ok := matchDowntoCall(startExpr); ok {
		startExpr = recv
		endExpr = bound
		descending = true
		isExclusive = false // downto's bound is inclusive
	} else {
		// Expect range operator: .. (inclusive) or ... (exclusive)
		if p.check(rbTokDotDotDot) {
			isExclusive = true
			p.advance()
		} else if p.check(rbTokDotDot) {
			isExclusive = false
			p.advance()
		} else {
			p.addError(fmt.Sprintf("line %d: expected range operator '..' or '...', or '.downto(n)', in for loop", p.peek().line))
		}
		endExpr = p.parseExpression()
	}

	// Optional 'do' keyword
	p.match(rbTokDo)
	p.skipNewlines()

	// Snapshot/restore declaredLocals around the loop body so locals declared inside
	// the loop do not leak into the surrounding scope, and pre-declare the
	// loop variable so the body parser sees `i = e` as an ASSIGNMENT to it
	// rather than a shadowing declaration (F-0028: the loop variable is
	// read-only, and a shadow here hid the write from that rule). Mirrors
	// 01-parse-ruby.ts.
	localsBeforeBody := copyStringSet(p.declaredLocals)
	p.declaredLocals[varName] = true
	body := p.parseStatements()
	p.declaredLocals = localsBeforeBody
	p.expect(rbTokEnd)

	// Construct a C-style for loop AST node
	op := "<="
	if isExclusive {
		op = "<"
	}
	var updateExpr Expression = IncrementExpr{Operand: Identifier{Name: varName}, Prefix: false}
	if descending {
		op = ">="
		updateExpr = DecrementExpr{Operand: Identifier{Name: varName}, Prefix: false}
	}

	initStmt := VariableDeclStmt{
		Name:           varName,
		Type:           PrimitiveType{Name: "bigint"},
		Mutable:        true,
		Init:           startExpr,
		SourceLocation: loc,
	}

	condition := BinaryExpr{
		Op:    op,
		Left:  Identifier{Name: varName},
		Right: endExpr,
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

// matchDowntoCall destructures `<receiver>.downto(<bound>)` — the Ruby
// countdown header.
//
// Reports false for every other expression, including `downto` with the wrong
// arity, so a malformed header falls through to the range-operator branch and
// gets that branch's diagnostic rather than silently becoming a loop.
func matchDowntoCall(expr Expression) (Expression, Expression, bool) {
	call, ok := expr.(CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil, nil, false
	}
	member, ok := call.Callee.(MemberExpr)
	if !ok || member.Property != "downto" {
		return nil, nil, false
	}
	return member.Object, call.Args[0], true
}

func (p *rbParser) parseReturnStatement(loc SourceLocation) Statement {
	p.advance() // 'return'
	var value Expression
	if !p.check(rbTokNewline) && !p.check(rbTokEnd) && !p.check(rbTokEOF) {
		value = p.parseStrictExpression()
	}
	return ReturnStmt{Value: value, SourceLocation: loc}
}

func (p *rbParser) parseSuperCall(loc SourceLocation) Statement {
	p.advance() // 'super'
	p.expect(rbTokLParen)
	var args []Expression
	for !p.check(rbTokRParen) && !p.check(rbTokEOF) {
		args = append(args, p.parseStrictExpression())
		if !p.match(rbTokComma) {
			break
		}
	}
	p.expect(rbTokRParen)

	return ExpressionStmt{
		Expr: CallExpr{
			Callee: Identifier{Name: "super"},
			Args:   args,
		},
		SourceLocation: loc,
	}
}

func (p *rbParser) parseIvarStatement(loc SourceLocation) Statement {
	start := p.pos
	ivarTok := p.advance() // ivar token
	rawName := ivarTok.value
	propName := rbConvertName(rawName)
	var target Expression = PropertyAccessExpr{Property: propName}

	// Consume index-access postfixes on the LHS of an assignment, so
	// that `@var[i] = expr` is recognised as an assignment rather than
	// being split into an orphaned index read and a rogue rhs.
	for p.check(rbTokLBracket) {
		p.advance()
		index := p.parseStrictExpression()
		if !p.match(rbTokRBracket) {
			break
		}
		target = IndexAccessExpr{Object: target, Index: index}
	}

	// Simple assignment: @var = expr | @var[i] = expr
	if p.match(rbTokAssign) {
		value := p.parseStrictExpression()
		return AssignmentStmt{Target: target, Value: value, SourceLocation: loc}
	}

	// Compound assignment: @var += expr, etc.
	compoundOps := map[rbTokenKind]string{
		rbTokPlusEq:    "+",
		rbTokMinusEq:   "-",
		rbTokStarEq:    "*",
		rbTokSlashEq:   "/",
		rbTokPercentEq: "%",
	}

	for kind, binOp := range compoundOps {
		if p.match(kind) {
			right := p.parseStrictExpression()
			value := BinaryExpr{Op: binOp, Left: target, Right: right}
			return AssignmentStmt{Target: target, Value: value, SourceLocation: loc}
		}
	}

	// Expression statement (@var on its own line, @var.method(...), or a
	// private helper's implicit return such as `@x + 1`). N-053: re-parse
	// from the ivar as a whole expression; continuing only the postfix chain
	// left `+ 1` behind, and the statement dispatcher skipped it.
	p.pos = start
	return ExpressionStmt{Expr: p.parseExpression(), SourceLocation: loc}
}

func (p *rbParser) parseIdentStatement(loc SourceLocation) Statement {
	nameTok := p.peek()
	rawName := nameTok.value

	// Check for simple name = expr pattern (variable declaration or assignment)
	if p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == rbTokAssign {
		p.advance() // consume ident
		p.advance() // consume '='
		value := p.parseStrictExpression()
		camelName := p.idents.declare(rawName, rbConvertName(rawName))

		if p.declaredLocals[camelName] {
			// Already declared: this is an assignment
			return AssignmentStmt{
				Target:         Identifier{Name: camelName},
				Value:          value,
				SourceLocation: loc,
			}
		}
		// First assignment: variable declaration
		// F-0035: a block-local declaration that shadows a parameter is refused.
		if p.blockDepth > 1 && p.methodParams[camelName] {
			p.errors = append(p.errors, Diagnostic{Message: ParameterRebindInBlockMsg(rawName), Severity: SeverityError, Loc: &loc})
		}
		p.declaredLocals[camelName] = true
		return VariableDeclStmt{
			Name:           camelName,
			Mutable:        true,
			Init:           value,
			SourceLocation: loc,
		}
	}

	// Parse as expression first
	expr := p.parseExpression()

	// Simple assignment (e.g. a.b = expr)
	if p.match(rbTokAssign) {
		value := p.parseStrictExpression()
		return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
	}

	// Compound assignment
	compoundOps := map[rbTokenKind]string{
		rbTokPlusEq:    "+",
		rbTokMinusEq:   "-",
		rbTokStarEq:    "*",
		rbTokSlashEq:   "/",
		rbTokPercentEq: "%",
	}

	for kind, binOp := range compoundOps {
		if p.match(kind) {
			right := p.parseStrictExpression()
			value := BinaryExpr{Op: binOp, Left: expr, Right: right}
			return AssignmentStmt{Target: expr, Value: value, SourceLocation: loc}
		}
	}

	// Expression statement
	return ExpressionStmt{Expr: expr, SourceLocation: loc}
}

// ---------------------------------------------------------------------------
// Expression parsing (precedence climbing)
// ---------------------------------------------------------------------------

func (p *rbParser) parseExpression() Expression {
	if p.kwScanActive {
		return nested(&p.nest, p.loc(), p.parseTernary)
	}
	// X-0030: a statement-level expression; scanned once it is parsed. A
	// command-form assert argument whose depth-0 keyword X-0029 already
	// refuses is left to that one diagnostic.
	start := p.pos
	strict := p.kwStrictNext
	p.kwStrictNext = false
	armed := p.inCmdAssertArg && p.cmdAssertArgStart == start
	p.kwScanActive = true
	expr := nested(&p.nest, p.loc(), p.parseTernary)
	p.kwScanActive = false
	if !(armed && p.cmdAssertKeyword != nil) {
		p.checkKeywordMix(start, p.pos, strict)
	}
	return expr
}

// parseStrictExpression parses an expression that may not hold an `or` /
// `and` at its depth 0 (X-0030): an assignment right-hand side (rule R1 of
// checkKeywordMix), a `return` value, or an argument or index parsed on its
// own (rule R5).
func (p *rbParser) parseStrictExpression() Expression {
	p.kwStrictNext = true
	return p.parseExpression()
}

// rbKwGroup is one parenthesis/bracket group of checkKeywordMix.
type rbKwGroup struct {
	firstKw, andAfterOr, pendingNot, notHit, notAt int
	sawOr, sawSym, strict, sawEq                   bool
}

func newRbKwGroup(strict bool) rbKwGroup {
	return rbKwGroup{strict: strict, firstKw: -1, andAfterOr: -1, pendingNot: -1, notHit: -1, notAt: -1}
}

// parenTouches reports whether token i is a `(` right after token i-1 on the
// same line, as in `f(` and `not(`.
func (p *rbParser) parenTouches(i int) bool {
	if i < 1 || i >= len(p.tokens) || p.tokens[i].kind != rbTokLParen {
		return false
	}
	w := p.tokens[i-1]
	return w.line == p.tokens[i].line && w.col+len(w.value) == p.tokens[i].col
}

// endsOperand reports whether the token at i may follow the `)` of a
// `not(...)` (rule R8 of checkKeywordMix).
func (p *rbParser) endsOperand(i int) bool {
	switch p.tokens[i].kind {
	case rbTokRParen, rbTokRBracket, rbTokComma, rbTokOr, rbTokAnd, rbTokPipePipe, rbTokAmpAmp,
		rbTokQuestion, rbTokColon:
		return true
	}
	return false
}

// notNeedsParens reports whether Ruby refuses the `not` at token i unless a
// `(` touches it (rule R6 of checkKeywordMix).
func (p *rbParser) notNeedsParens(i int) bool {
	switch p.tokens[i-1].kind {
	case rbTokPipePipe, rbTokAmpAmp, rbTokQuestion, rbTokColon, rbTokComma:
		return true
	case rbTokLBracket:
		// After a value the `[` is an index, not an array literal.
		switch p.tokens[i-2].kind {
		case rbTokIdent, rbTokIvar, rbTokNumber, rbTokString, rbTokHexString, rbTokTrue,
			rbTokFalse, rbTokNil, rbTokRParen, rbTokRBracket:
			return false
		}
		return true
	}
	return false
}

// checkKeywordMix (X-0030) refuses a keyword `or` / `and` / `not` wherever
// this parser's reading can differ from Ruby's. Ruby gives `or` / `and`
// equal precedence (left-associative) below `=`, `?:`, `||` and `&&`, and
// `not` an operand that runs up to the next `or` / `and`; this parser reads
// them as `||` / `&&` / `!` at their levels. Scanned over the tokens
// [start, end) of one statement-level expression, per parenthesis/bracket
// group, a `,` starting a new group:
//   - R1 (strict, an assignment right-hand side): an `or` / `and` at depth 0
//     (`x = a or b` is `(x = a) or b` in Ruby);
//   - R2: an `and` to the right of an `or` (`b or d and e` is
//     `(b or d) and e`);
//   - R3: an `or` / `and` beside `||`, `&&` or `?`, reported at the group's
//     first keyword (`b || d and e`, `b or d ? e : f`);
//   - R4: a `not` followed in its group by `||`, `&&` or `?` before the next
//     `or` / `and` (`not b || d` is `not (b || d)`).
//
// And, because Ruby itself gives a SyntaxError:
//   - R5: an `or` / `and` directly in call parentheses (`f(b or d)`; not
//     `f (b or d)`), in `[...]`, or in a `return` value;
//   - R6: a `not` right after `||`, `&&`, `?`, `:`, `,` or the `[` of an array
//     literal, unless `(` touches it (`b || not(d)` is Ruby);
//   - R7: a second `==` / `!=` in one comparison (`b == d == e`).
//
// And, because Ruby reads `not(x) == y` as `(!x) == y`:
//   - R8: a `not` whose `(` touches it, when an operator follows the matching
//     `)`.
//
// The earliest offending token is reported with the X-0029 sentence.
func (p *rbParser) checkKeywordMix(start, end int, strict bool) {
	best := -1
	take := func(i int) {
		if i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	judge := func(g rbKwGroup) {
		if g.strict || g.sawSym {
			take(g.firstKw)
		}
		take(g.andAfterOr)
		take(g.notHit)
	}
	stack := []rbKwGroup{newRbKwGroup(strict)}
	for i := start; i < end && i < len(p.tokens); i++ {
		g := &stack[len(stack)-1]
		switch p.tokens[i].kind {
		case rbTokLParen:
			ng := newRbKwGroup(p.parenTouches(i) && p.tokens[i-1].kind == rbTokIdent)
			if p.parenTouches(i) && p.tokens[i-1].kind == rbTokNot {
				ng.notAt = i - 1
			}
			stack = append(stack, ng)
		case rbTokLBracket:
			stack = append(stack, newRbKwGroup(true))
		case rbTokRParen, rbTokRBracket:
			if len(stack) > 1 {
				judge(*g)
				if i+1 < end && !p.endsOperand(i+1) {
					take(g.notAt)
				}
				stack = stack[:len(stack)-1]
			}
		case rbTokComma:
			judge(*g)
			*g = newRbKwGroup(g.strict)
		case rbTokEqEq, rbTokNotEq:
			if g.sawEq {
				take(i)
			}
			g.sawEq = true
		case rbTokColon:
			g.sawEq = false
		case rbTokOr, rbTokAnd:
			if g.firstKw < 0 {
				g.firstKw = i
			}
			if p.tokens[i].kind == rbTokOr {
				g.sawOr = true
			} else if g.sawOr && g.andAfterOr < 0 {
				g.andAfterOr = i
			}
			g.pendingNot = -1
			g.sawEq = false
		case rbTokNot:
			if g.pendingNot < 0 {
				g.pendingNot = i
			}
			if p.notNeedsParens(i) && !p.parenTouches(i+1) {
				take(i)
			}
		case rbTokPipePipe, rbTokAmpAmp, rbTokQuestion:
			g.sawSym = true
			g.sawEq = false
			if g.pendingNot >= 0 && g.notHit < 0 {
				g.notHit = g.pendingNot
			}
		}
	}
	for len(stack) > 0 {
		g := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		judge(g)
	}
	if best >= 0 {
		t := p.tokens[best]
		p.errors = append(p.errors, lexDiag(UnsupportedStatementMsg(t.value), p.fileName, t.line, t.col))
	}
}

// Ruby ternary: condition ? consequent : alternate
func (p *rbParser) parseTernary() Expression {
	expr := p.parseOr()

	if p.match(rbTokQuestion) {
		consequent := p.parseExpression()
		p.expect(rbTokColon)
		alternate := p.parseExpression()
		return TernaryExpr{
			Condition:  expr,
			Consequent: consequent,
			Alternate:  alternate,
		}
	}

	return expr
}

func (p *rbParser) parseOr() Expression {
	start := p.loc()
	left := p.parseAnd()
	for {
		if p.check(rbTokOr) {
			p.noteCmdAssertKeyword()
		}
		if !p.match(rbTokOr) && !p.match(rbTokPipePipe) {
			break
		}
		right := p.parseAnd()
		left = BinaryExpr{Op: "||", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

// noteCmdAssertKeyword records (X-0029) the keyword `or` / `and` at the
// current token when it sits at depth 0 of a command-form assert argument.
func (p *rbParser) noteCmdAssertKeyword() {
	if !p.inCmdAssertArg || p.cmdAssertKeyword != nil {
		return
	}
	for ; p.cmdAssertScanned < p.pos && p.cmdAssertScanned < len(p.tokens); p.cmdAssertScanned++ {
		switch p.tokens[p.cmdAssertScanned].kind {
		case rbTokLParen, rbTokLBracket:
			p.cmdAssertDepth++
		case rbTokRParen, rbTokRBracket:
			p.cmdAssertDepth--
		}
	}
	if p.cmdAssertDepth == 0 {
		tok := p.peek()
		p.cmdAssertKeyword = &tok
	}
}

func (p *rbParser) parseAnd() Expression {
	start := p.loc()
	left := p.parseNot()
	for {
		if p.check(rbTokAnd) {
			p.noteCmdAssertKeyword()
		}
		if !p.match(rbTokAnd) && !p.match(rbTokAmpAmp) {
			break
		}
		right := p.parseNot()
		left = BinaryExpr{Op: "&&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *rbParser) parseNot() Expression {
	opLoc := p.loc()
	// F-0133: only the keyword `not` binds below `==`/`<`. `!` binds tighter
	// than every binary operator (`!a == b` is `(!a) == b` in Ruby), so it is
	// parsed in parseUnary.
	if p.match(rbTokNot) {
		operand := nested(&p.nest, p.loc(), p.parseNot)
		return UnaryExpr{Op: "!", Operand: operand, SourceLocation: opLoc}
	}
	return p.parseBitwiseOr()
}

// refusePrecedence is F-0296: it refuses expr at the operator the parser is on.
func (p *rbParser) refusePrecedence(expr string) {
	tok := p.peek()
	p.errors = append(p.errors, lexDiag(hostPrecedenceMsg(".runar.rb", "Ruby", expr), p.fileName, tok.line, tok.col))
}

func (p *rbParser) parseBitwiseOr() Expression {
	start := p.loc()
	left := p.parseBitwiseXor()
	for p.match(rbTokPipe) {
		right := p.parseBitwiseXor()
		left = BinaryExpr{Op: "|", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *rbParser) parseBitwiseXor() Expression {
	start := p.loc()
	at := p.pos
	left := p.parseBitwiseAnd()
	// F-0296: Ruby gives `|` and `^` one level, so `a | b ^ c` is `(a | b) ^ c`
	// there and `a | (b ^ c)` here. Refused; `a ^ b | c` reads the same in both.
	if p.tokens[at-1].kind == rbTokPipe && p.check(rbTokCaret) {
		p.refusePrecedence("a | b ^ c")
	}
	for p.match(rbTokCaret) {
		right := p.parseBitwiseAnd()
		left = BinaryExpr{Op: "^", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *rbParser) parseBitwiseAnd() Expression {
	start := p.loc()
	left := p.parseEquality()
	for p.match(rbTokAmp) {
		right := p.parseEquality()
		left = BinaryExpr{Op: "&", Left: left, Right: right, SourceLocation: start}
	}
	return left
}

func (p *rbParser) parseEquality() Expression {
	start := p.loc()
	left := p.parseComparison()
	for {
		if p.match(rbTokEqEq) {
			right := p.parseComparison()
			left = BinaryExpr{Op: "===", Left: left, Right: right, SourceLocation: start} // Map == to ===
		} else if p.match(rbTokNotEq) {
			right := p.parseComparison()
			left = BinaryExpr{Op: "!==", Left: left, Right: right, SourceLocation: start} // Map != to !==
		} else {
			break
		}
	}
	return left
}

func (p *rbParser) parseComparison() Expression {
	start := p.loc()
	left := p.parseShift()
	for {
		if p.match(rbTokLt) {
			right := p.parseShift()
			left = BinaryExpr{Op: "<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokLtEq) {
			right := p.parseShift()
			left = BinaryExpr{Op: "<=", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokGt) {
			right := p.parseShift()
			left = BinaryExpr{Op: ">", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokGtEq) {
			right := p.parseShift()
			left = BinaryExpr{Op: ">=", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *rbParser) parseShift() Expression {
	start := p.loc()
	left := p.parseAdditive()
	for {
		if p.match(rbTokLShift) {
			right := p.parseAdditive()
			left = BinaryExpr{Op: "<<", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokRShift) {
			right := p.parseAdditive()
			left = BinaryExpr{Op: ">>", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *rbParser) parseAdditive() Expression {
	start := p.loc()
	left := p.parseMultiplicative()
	for {
		if p.match(rbTokPlus) {
			right := p.parseMultiplicative()
			left = BinaryExpr{Op: "+", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokMinus) {
			right := p.parseMultiplicative()
			left = BinaryExpr{Op: "-", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *rbParser) parseMultiplicative() Expression {
	start := p.loc()
	left := p.parseUnary()
	for {
		if p.match(rbTokStar) {
			right := p.parseUnary()
			left = BinaryExpr{Op: "*", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokSlash) {
			right := p.parseUnary()
			left = BinaryExpr{Op: "/", Left: left, Right: right, SourceLocation: start}
		} else if p.match(rbTokPercent) {
			right := p.parseUnary()
			left = BinaryExpr{Op: "%", Left: left, Right: right, SourceLocation: start}
		} else {
			break
		}
	}
	return left
}

func (p *rbParser) parseUnary() Expression {
	opLoc := p.loc()
	if p.match(rbTokMinus) {
		operand := nested(&p.nest, p.loc(), p.parseUnary)
		return UnaryExpr{Op: "-", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(rbTokTilde) {
		operand := nested(&p.nest, p.loc(), p.parseUnary)
		return UnaryExpr{Op: "~", Operand: operand, SourceLocation: opLoc}
	}
	if p.match(rbTokBang) {
		operand := nested(&p.nest, p.loc(), p.parseUnary)
		return UnaryExpr{Op: "!", Operand: operand, SourceLocation: opLoc}
	}
	return p.parsePower()
}

// parsePower handles ** (right-associative, maps to pow() call)
func (p *rbParser) parsePower() Expression {
	at := p.pos
	base := p.parsePostfix()
	// F-0296: Ruby binds `~` tighter than `**`; this parser does not.
	if p.tokens[at-1].kind == rbTokTilde && p.check(rbTokStarStar) {
		p.refusePrecedence("~a ** b")
	}
	if p.match(rbTokStarStar) {
		exp := nested(&p.nest, p.loc(), p.parsePower) // right-recursive for right-associativity
		return CallExpr{Callee: Identifier{Name: "pow"}, Args: []Expression{base, exp}}
	}
	return base
}

func (p *rbParser) parsePostfix() Expression {
	expr := p.parsePrimary()
	return p.parsePostfixFrom(expr)
}

// parsePostfixFrom parses postfix operations (method calls, property access, indexing) from a given expression.
func (p *rbParser) parsePostfixFrom(expr Expression) Expression {
	for {
		// Method call or property access: expr.name or expr.name(...)
		if p.match(rbTokDot) {
			propTok := p.advance()
			propName := rbConvertName(propTok.value)

			// Check if it is a method call
			if p.check(rbTokLParen) {
				args := p.parseCallArgs()
				expr = CallExpr{
					Callee: MemberExpr{Object: expr, Property: propName},
					Args:   args,
				}
			} else {
				// Property access
				expr = MemberExpr{Object: expr, Property: propName}
			}
			continue
		}

		// Function call: expr(...)
		if p.check(rbTokLParen) {
			args := p.parseCallArgs()
			expr = CallExpr{Callee: expr, Args: args}
			continue
		}

		// Index access: expr[index]
		if p.match(rbTokLBracket) {
			index := p.parseExpression()
			p.expect(rbTokRBracket)
			expr = IndexAccessExpr{Object: expr, Index: index}
			continue
		}

		break
	}

	return expr
}

func (p *rbParser) parsePrimary() Expression {
	tok := p.peek()

	// Number literal
	if tok.kind == rbTokNumber {
		p.advance()
		return p.parseRbNumber(tok.value)
	}

	// Boolean literals
	if tok.kind == rbTokTrue {
		p.advance()
		return BoolLiteral{Value: true}
	}
	if tok.kind == rbTokFalse {
		p.advance()
		return BoolLiteral{Value: false}
	}

	// Hex string literal (single-quoted)
	if tok.kind == rbTokHexString {
		p.advance()
		return ByteStringLiteral{Value: tok.value, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	}

	// String literal (double-quoted)
	if tok.kind == rbTokString {
		p.advance()
		return ByteStringLiteral{Value: tok.value, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	}

	// N-416: `nil` is not a Rúnar value; refused, never read as 0.
	if tok.kind == rbTokNil {
		p.addError(fmt.Sprintf("line %d: 'nil' is not a Rúnar value (use a number, true, false or a hex string)", tok.line))
		p.advance()
		return BigIntLiteral{Value: big.NewInt(0)}
	}

	// Instance variable: @var -> property access
	if tok.kind == rbTokIvar {
		p.advance()
		propName := rbConvertName(tok.value)
		return PropertyAccessExpr{Property: propName}
	}

	// Parenthesised expression
	if tok.kind == rbTokLParen {
		p.advance()
		expr := p.parseExpression()
		p.expect(rbTokRParen)
		return expr
	}

	// Array literal: [elem, ...]
	if tok.kind == rbTokLBracket {
		p.advance()
		var elements []Expression
		for !p.check(rbTokRBracket) && !p.check(rbTokEOF) {
			elements = append(elements, p.parseExpression())
			if !p.match(rbTokComma) {
				break
			}
		}
		p.expect(rbTokRBracket)
		return ArrayLiteralExpr{Elements: elements}
	}

	// super keyword
	if tok.kind == rbTokSuper {
		p.advance()
		return Identifier{Name: "super"}
	}

	// assert as identifier (for assert in expressions)
	if tok.kind == rbTokAssert {
		p.advance()
		return Identifier{Name: "assert"}
	}

	// Identifier or function call
	if tok.kind == rbTokIdent {
		p.advance()
		rawName := tok.value
		name := rbConvertName(rawName)

		// Function call
		if p.check(rbTokLParen) {
			args := p.parseCallArgs()
			return CallExpr{Callee: Identifier{Name: name, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}, Args: args}
		}

		return Identifier{Name: name, SourceLocation: SourceLocation{File: p.fileName, Line: tok.line, Column: tok.col}}
	}

	p.addError(fmt.Sprintf("line %d: unexpected token %q", tok.line, tok.value))
	p.advance()
	return BigIntLiteral{Value: big.NewInt(0)}
}

func (p *rbParser) parseCallArgs() []Expression {
	p.expect(rbTokLParen)
	var args []Expression
	for !p.check(rbTokRParen) && !p.check(rbTokEOF) {
		arg := p.parseExpression()
		args = append(args, arg)
		if !p.match(rbTokComma) {
			break
		}
	}
	p.expect(rbTokRParen)
	return args
}

func (p *rbParser) parseRbNumber(s string) Expression {
	bi := new(big.Int)
	if _, ok := bi.SetString(s, 0); !ok {
		p.addError(fmt.Sprintf("line %d: invalid number literal %q", p.peek().line, s))
		return BigIntLiteral{Value: big.NewInt(0)}
	}
	return BigIntLiteral{Value: bi}
}

// Ensure the unicode import is used
var _ = unicode.ToUpper

// rewriteBareMethodCallsGo converts bare function calls to declared contract methods
// into this.method() calls (PropertyAccessExpr as callee).
func rewriteBareMethodCallsGo(stmts []Statement, methodNames map[string]bool) {
	for i := range stmts {
		rewriteStmtGo(&stmts[i], methodNames)
	}
}

func rewriteExprGo(expr Expression, methodNames map[string]bool) Expression {
	switch e := expr.(type) {
	case CallExpr:
		for i := range e.Args {
			e.Args[i] = rewriteExprGo(e.Args[i], methodNames)
		}
		if ident, ok := e.Callee.(Identifier); ok {
			if methodNames[ident.Name] {
				e.Callee = PropertyAccessExpr{Property: ident.Name}
			}
		} else {
			e.Callee = rewriteExprGo(e.Callee, methodNames)
		}
		return e
	case BinaryExpr:
		e.Left = rewriteExprGo(e.Left, methodNames)
		e.Right = rewriteExprGo(e.Right, methodNames)
		return e
	case UnaryExpr:
		e.Operand = rewriteExprGo(e.Operand, methodNames)
		return e
	case TernaryExpr:
		e.Condition = rewriteExprGo(e.Condition, methodNames)
		e.Consequent = rewriteExprGo(e.Consequent, methodNames)
		e.Alternate = rewriteExprGo(e.Alternate, methodNames)
		return e
	}
	return expr
}

func rewriteStmtGo(stmt *Statement, methodNames map[string]bool) {
	switch s := (*stmt).(type) {
	case ExpressionStmt:
		s.Expr = rewriteExprGo(s.Expr, methodNames)
		*stmt = s
	case VariableDeclStmt:
		s.Init = rewriteExprGo(s.Init, methodNames)
		*stmt = s
	case AssignmentStmt:
		s.Value = rewriteExprGo(s.Value, methodNames)
		*stmt = s
	case ReturnStmt:
		if s.Value != nil {
			val := rewriteExprGo(s.Value, methodNames)
			s.Value = val
			*stmt = s
		}
	case IfStmt:
		s.Condition = rewriteExprGo(s.Condition, methodNames)
		rewriteBareMethodCallsGo(s.Then, methodNames)
		rewriteBareMethodCallsGo(s.Else, methodNames)
		*stmt = s
	case ForStmt:
		rewriteBareMethodCallsGo(s.Body, methodNames)
		*stmt = s
	}
}
