package runar

// Signed-broadcast wire protocol for overlay apps. Byte-compatible with the
// TypeScript reference implementation in `packages/runar-sdk/src/envelope.ts`.
//
// Three primitives:
//   - CanonicalJSON: RFC 8785 / JCS serialization (sorted keys, no whitespace,
//     ES Number.prototype.toString equivalents). Must produce byte-identical
//     output to every other Runar SDK tier for the same input.
//   - SignEnvelope: bind data + nonce + expiresAt into a canonical-JSON
//     payload, sha256 it, and sign the digest via a caller-supplied callback.
//   - VerifyEnvelope: six-reason rejection ladder mirroring the TS impl.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// ---------------------------------------------------------------------------
// CanonicalJSON
// ---------------------------------------------------------------------------

// CanonicalJSON serializes value to RFC 8785 / JCS canonical JSON. Sorted
// object keys (UTF-16 code-unit order), no whitespace, ES-style number
// formatting. Returns an error for unsupported inputs (NaN, +Inf, -Inf,
// channels, functions, circular references).
// MaxWireNesting bounds the nesting CanonicalJSON will EMIT: the number of
// containers enclosing a value, 1-based, outermost = 1. 100 is accepted, 101
// is rejected.
//
// It is deliberately the same number VerifyEnvelope enforces on the parse side
// (MaxEnvelopePayloadDepth) — if emit allowed more than parse, this tier could
// produce a legal, correctly-signed envelope another tier is physically unable
// to read, which is the cross-tier signature break from the other direction.
// It is NOT the compilers' MaxIRNesting (512): that bound serves the --ir
// loader, which reads a trusted local file rather than unauthenticated wire
// input. R-260.
const MaxWireNesting = 100

// CanonicalJSON's byte guards reuse the envelope caps rather than restating
// the numbers, so emit and parse cannot drift apart: a single string field is
// bounded by MaxEnvelopeFieldBytes (4 MiB) and the finished document by
// MaxEnvelopePayloadBytes (16 MiB).

// CanonicalJSON returns the RFC 8785 text of value. An integer outside
// -(2^53-1)..2^53-1 is an error: pass a larger value as a string (F-0056).
func CanonicalJSON(value any) (string, error) {
	var out []byte
	out, err := canonicalAppend(out, value, make(map[uintptr]bool), 1)
	if err != nil {
		return "", err
	}
	// G3: total output guard, on the finished buffer.
	if len(out) > MaxEnvelopePayloadBytes {
		return "", fmt.Errorf("canonical JSON: output exceeds %d bytes (actual %d)", MaxEnvelopePayloadBytes, len(out))
	}
	text := string(out)
	if hasUnsafeIntegerToken(text) {
		return "", fmt.Errorf("canonical JSON: an integer outside -(2^53-1)..2^53-1 is not allowed on the wire; pass it as a string")
	}
	return text, nil
}

// maxSafeIntegerDigits is 2^53-1.
const maxSafeIntegerDigits = "9007199254740991"

// hasUnsafeIntegerToken reports whether JSON text holds an integer token outside
// -(2^53-1)..2^53-1 (I-JSON, RFC 7493 section 2.2). An integer token is an
// optional '-' and digits, with no fraction and no exponent; digits inside a
// string do not count. The text must be valid JSON. F-0056.
func hasUnsafeIntegerToken(text string) bool {
	n := len(text)
	for i := 0; i < n; {
		c := text[i]
		if c == '"' {
			i++
			for i < n && text[i] != '"' {
				if text[i] == '\\' {
					i++
				}
				i++
			}
			i++
			continue
		}
		if c != '-' && (c < '0' || c > '9') {
			i++
			continue
		}
		if c == '-' {
			i++
		}
		start := i
		for i < n && text[i] >= '0' && text[i] <= '9' {
			i++
		}
		end := i
		for i < n && strings.IndexByte("0123456789+-.eE", text[i]) >= 0 {
			i++
		}
		if i > end {
			continue // a fraction or an exponent: not an integer token
		}
		digits := text[start:end]
		if len(digits) > len(maxSafeIntegerDigits) ||
			(len(digits) == len(maxSafeIntegerDigits) && digits > maxSafeIntegerDigits) {
			return true
		}
	}
	return false
}

// canonicalAppend serialises value. depth is the 1-based nesting level of the
// container being written (outermost = 1); scalars ignore it.
func canonicalAppend(out []byte, value any, seen map[uintptr]bool, depth int) ([]byte, error) {
	if value == nil {
		return append(out, "null"...), nil
	}
	switch v := value.(type) {
	case bool:
		if v {
			return append(out, "true"...), nil
		}
		return append(out, "false"...), nil
	case string:
		return appendJSONString(out, v)
	case int:
		return strconv.AppendInt(out, int64(v), 10), nil
	case int8:
		return strconv.AppendInt(out, int64(v), 10), nil
	case int16:
		return strconv.AppendInt(out, int64(v), 10), nil
	case int32:
		return strconv.AppendInt(out, int64(v), 10), nil
	case int64:
		return strconv.AppendInt(out, v, 10), nil
	case uint:
		return strconv.AppendUint(out, uint64(v), 10), nil
	case uint8:
		return strconv.AppendUint(out, uint64(v), 10), nil
	case uint16:
		return strconv.AppendUint(out, uint64(v), 10), nil
	case uint32:
		return strconv.AppendUint(out, uint64(v), 10), nil
	case uint64:
		return strconv.AppendUint(out, v, 10), nil
	case float32:
		return appendFloat(out, float64(v))
	case float64:
		return appendFloat(out, v)
	case json.Number:
		return appendJSONNumber(out, v)
	case []any:
		// G1: depth guard on entry to the container, before iterating children.
		if depth > MaxWireNesting {
			return nil, fmt.Errorf("canonical JSON: nesting exceeds %d", MaxWireNesting)
		}
		out = append(out, '[')
		for i, e := range v {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			out, err = canonicalAppend(out, e, seen, depth+1)
			if err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	case map[string]any:
		// G1: depth guard on entry to the container, before iterating children.
		if depth > MaxWireNesting {
			return nil, fmt.Errorf("canonical JSON: nesting exceeds %d", MaxWireNesting)
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return utf16Less(keys[i], keys[j])
		})
		out = append(out, '{')
		first := true
		for _, k := range keys {
			elem, ok := v[k]
			if !ok {
				continue
			}
			// ES JSON.stringify omits keys whose value is undefined; we
			// don't have undefined in Go, so emit nil as null (per JSON spec).
			if !first {
				out = append(out, ',')
			}
			first = false
			var err error
			out, err = appendJSONString(out, k)
			if err != nil {
				return nil, err
			}
			out = append(out, ':')
			out, err = canonicalAppend(out, elem, seen, depth+1)
			if err != nil {
				return nil, err
			}
		}
		return append(out, '}'), nil
	}
	return nil, fmt.Errorf("canonical JSON: unsupported type %T", value)
}

// jsonNumberToken is the RFC 8259 §6 number grammar. json.Number is a plain
// string type, so a caller can hand CanonicalJSON any text in one; only a real
// number token may reach the signed bytes.
var jsonNumberToken = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// appendJSONNumber canonicalises a json.Number (what encoding/json yields under
// UseNumber, e.g. for VerifyEnvelopeResult.Data). F-0041: it used to be
// appended verbatim, so "1.50" / "1e3" / "-0" / "1.0" kept their source
// spelling where the TS reference (JSON.parse + JSON.stringify) and every other
// tier emit the ECMA-262 form, and a non-number string was spliced in raw.
//
//   - not a number token: refused.
//   - a token with a fraction or exponent: parsed as a double and emitted
//     through appendFloat, exactly like a float64 leaf (+-Inf on overflow is
//     refused; underflow to zero emits 0).
//   - an integer token: its digits are emitted exactly, as Go's int64/uint64
//     arms do, with "-0" written "0". CanonicalJSON refuses the document when
//     such an integer lies outside -(2^53-1)..2^53-1 (F-0056).
func appendJSONNumber(out []byte, n json.Number) ([]byte, error) {
	s := string(n)
	if !jsonNumberToken.MatchString(s) {
		return nil, fmt.Errorf("canonical JSON: json.Number %q is not a JSON number", s)
	}
	if strings.ContainsAny(s, ".eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil && !math.IsInf(f, 0) {
			return nil, fmt.Errorf("canonical JSON: json.Number %q: %v", s, err)
		}
		return appendFloat(out, f)
	}
	if s == "-0" {
		return append(out, '0'), nil
	}
	return append(out, s...), nil
}

// appendFloat formats f matching ES Number.prototype.toString. Rejects NaN/Inf.
// Integer-valued floats within safe-integer range serialize without a decimal point
// (e.g. 42 not 42.0), matching the JS spec.
func appendFloat(out []byte, f float64) ([]byte, error) {
	if f != f { // NaN
		return nil, fmt.Errorf("canonical JSON: NaN not supported")
	}
	// F-0041: the finite doubles in (1e308, MaxFloat64] are ordinary numbers
	// (ECMA-262 prints them, e.g. 1.7976931348623157e+308); only +-Inf is
	// refused, as in every other tier.
	if math.IsInf(f, 0) {
		return nil, fmt.Errorf("canonical JSON: Infinity not supported")
	}
	if f == 0 {
		return append(out, '0'), nil
	}
	if f == float64(int64(f)) && f >= -9007199254740992 && f <= 9007199254740992 {
		return strconv.AppendInt(out, int64(f), 10), nil
	}
	// ECMA-262 §6.1.6.1.13 Number::toString. strconv.FormatFloat 'g' diverges
	// from JS for the 1e21 transition and emits "1e+21" with implicit lowercase
	// while ES emits "1e+21" plus or "1e-300" without an extra .0 — and a few
	// other edge cases. Re-derive (digits, k) from Go's shortest-roundtrip
	// surface form and re-emit per the spec rules (audit D5).
	return appendEcma262Double(out, f), nil
}

// appendEcma262Double formats a finite, non-zero, positive-or-negative double
// per ECMA-262 §6.1.6.1.13 Number::toString. Output is byte-identical to JS
// `String(x)` / `JSON.stringify(x)` for any finite x. Mirrors the TS reference
// in packages/runar-ir-schema/src/canonical-json.ts (via JSON.stringify) and
// the Rust/Python/Zig/Ruby/Java ports of the same algorithm.
func appendEcma262Double(out []byte, x float64) []byte {
	if x < 0 {
		out = append(out, '-')
		return appendEcma262Double(out, -x)
	}
	// Go's 'g'/-1 prints the shortest round-trip decimal string (Ryu-style).
	// For values like 1e21 it emits "1e+21"; for 1.5e10 it emits "1.5e+10";
	// for 0.5 it emits "0.5". We re-derive (digits, k) from the formatted
	// string and re-emit per the ECMA rules so the output is independent of
	// Go's chosen surface form.
	s := strconv.FormatFloat(x, 'g', -1, 64)
	// Split into mantissa and explicit exponent.
	ePos := -1
	for i := 0; i < len(s); i++ {
		if s[i] == 'e' || s[i] == 'E' {
			ePos = i
			break
		}
	}
	mantissa := s
	expPart := 0
	if ePos >= 0 {
		mantissa = s[:ePos]
		e, err := strconv.Atoi(s[ePos+1:])
		if err == nil {
			expPart = e
		}
	}
	// Split mantissa into integer and fractional parts.
	intPart := mantissa
	fracPart := ""
	for i := 0; i < len(mantissa); i++ {
		if mantissa[i] == '.' {
			intPart = mantissa[:i]
			fracPart = mantissa[i+1:]
			break
		}
	}
	// Collect digits, strip leading and trailing zeros to land on the
	// significant digit string. leading_zeros shift k down; trailing zeros
	// are absorbed into k via the int-part length.
	rawDigits := intPart + fracPart
	leadingZeros := 0
	for leadingZeros < len(rawDigits) && rawDigits[leadingZeros] == '0' {
		leadingZeros++
	}
	trimmed := rawDigits[leadingZeros:]
	end := len(trimmed)
	for end > 0 && trimmed[end-1] == '0' {
		end--
	}
	digits := trimmed[:end]
	if len(digits) == 0 {
		return append(out, '0')
	}
	k := len(intPart) - leadingZeros + expPart
	sLen := len(digits)
	// ECMA-262 §6.1.6.1.13.
	if k >= sLen && k <= 21 {
		out = append(out, digits...)
		for i := 0; i < k-sLen; i++ {
			out = append(out, '0')
		}
		return out
	}
	if k > 0 && k <= 21 {
		out = append(out, digits[:k]...)
		out = append(out, '.')
		out = append(out, digits[k:]...)
		return out
	}
	if k > -6 && k <= 0 {
		out = append(out, '0', '.')
		for i := 0; i < -k; i++ {
			out = append(out, '0')
		}
		out = append(out, digits...)
		return out
	}
	// Scientific notation.
	exp := k - 1
	if sLen == 1 {
		out = append(out, digits...)
	} else {
		out = append(out, digits[0])
		out = append(out, '.')
		out = append(out, digits[1:]...)
	}
	if exp < 0 {
		out = append(out, 'e', '-')
		out = strconv.AppendInt(out, int64(-exp), 10)
	} else {
		out = append(out, 'e', '+')
		out = strconv.AppendInt(out, int64(exp), 10)
	}
	return out
}

// utf16Less compares two strings by UTF-16 code-unit order, matching
// JavaScript's default Array.prototype.sort() lexicographic comparison.
func utf16Less(a, b string) bool {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	n := len(au)
	if len(bu) < n {
		n = len(bu)
	}
	for i := 0; i < n; i++ {
		if au[i] != bu[i] {
			return au[i] < bu[i]
		}
	}
	return len(au) < len(bu)
}

// appendJSONString escapes s per ES JSON.stringify rules. Note: ES does NOT
// escape U+002F '/' by default in modern engines, and DOES \u-escape
// U+0000–U+001F. Backslash and quote are escaped with their short forms.
//
// Returns an error if s contains a lone surrogate (U+D800..U+DFFF) — RFC
// 8785 §3.2.2.2 / audit D6 requires rejection. Go's `for ... range` over
// strings silently folds invalid UTF-8 to utf8.RuneError (U+FFFD), so we
// walk the bytes manually to detect the surrogate pattern verbatim
// regardless of how the caller constructed the string.
func appendJSONString(out []byte, s string) ([]byte, error) {
	// G2: string-byte guard on the RAW input, before escaping, so the bound is
	// about the caller's data rather than about how much the escaper inflated
	// it. Object KEYS route through here too, so an oversized key is rejected
	// the same way an oversized value is.
	if len(s) > MaxEnvelopeFieldBytes {
		return nil, fmt.Errorf("canonical JSON: string exceeds %d bytes (actual %d)", MaxEnvelopeFieldBytes, len(s))
	}
	out = append(out, '"')
	i := 0
	for i < len(s) {
		// Detect the 3-byte UTF-8-encoded-surrogate pattern
		// (0xED, 0xA0..0xBF, 0x80..0xBF) and reject — that range is
		// reserved for paired surrogates in UTF-16 and is illegal as
		// scalar UTF-8.
		if i+2 < len(s) && s[i] == 0xED && s[i+1] >= 0xA0 && s[i+1] <= 0xBF &&
			s[i+2] >= 0x80 && s[i+2] <= 0xBF {
			cp := (uint32(s[i]&0x0F) << 12) | (uint32(s[i+1]&0x3F) << 6) | uint32(s[i+2]&0x3F)
			return nil, fmt.Errorf("canonical JSON: lone surrogate U+%04X in string", cp)
		}
		r, size := decodeRune(s[i:])
		// decodeRune returns utf8.RuneError for malformed sequences; treat
		// any such case as a hard rejection rather than silently folding
		// to U+FFFD (which is exactly what the audit D6 vector catches).
		// F-0247: a real U+FFFD (EF BF BD) decodes with size 3; size 1 is
		// always a malformed sequence, whatever its lead byte. (A 0xEF lead
		// used to be exempt, so EF 41 was signed as U+FFFD 'A'.)
		if r == 0xFFFD && size == 1 {
			return nil, fmt.Errorf("canonical JSON: malformed UTF-8 at byte %d", i)
		}
		switch r {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if r < 0x20 {
				out = append(out, '\\', 'u')
				const hexd = "0123456789abcdef"
				out = append(out, '0', '0', hexd[(r>>4)&0xf], hexd[r&0xf])
			} else if r < 0x80 {
				out = append(out, byte(r))
			} else {
				// UTF-8 encoding for the rune
				var buf [4]byte
				n := utf8EncodeRune(buf[:], r)
				out = append(out, buf[:n]...)
			}
		}
		i += size
	}
	return append(out, '"'), nil
}

// decodeRune is a minimal UTF-8 decoder that preserves illegal-sequence
// signalling — deliberately not utf8.DecodeRuneInString, so that the
// CESU-8 / WTF-8 surrogate range above can be caught before falling back
// here. Returns (rune, byteSize). For invalid sequences returns
// (0xFFFD, 1) so the caller can advance and report.
func decodeRune(s string) (rune, int) {
	if len(s) == 0 {
		return 0xFFFD, 0
	}
	b0 := s[0]
	if b0 < 0x80 {
		return rune(b0), 1
	}
	if b0 < 0xC2 {
		return 0xFFFD, 1
	}
	if b0 < 0xE0 {
		if len(s) < 2 || s[1]&0xC0 != 0x80 {
			return 0xFFFD, 1
		}
		return rune(b0&0x1F)<<6 | rune(s[1]&0x3F), 2
	}
	// F-0247: the second byte's range is restricted after E0 (no overlong
	// form below U+0800), F0 (none below U+10000) and F4 (nothing above
	// U+10FFFF), and F5..FF never lead (Unicode table 3-7). Without these an
	// overlong sequence decoded and was re-encoded, so E0 80 AF signed as "/".
	if b0 < 0xF0 {
		if len(s) < 3 || s[1]&0xC0 != 0x80 || s[2]&0xC0 != 0x80 || (b0 == 0xE0 && s[1] < 0xA0) {
			return 0xFFFD, 1
		}
		return rune(b0&0x0F)<<12 | rune(s[1]&0x3F)<<6 | rune(s[2]&0x3F), 3
	}
	if b0 < 0xF5 {
		if len(s) < 4 || s[1]&0xC0 != 0x80 || s[2]&0xC0 != 0x80 || s[3]&0xC0 != 0x80 ||
			(b0 == 0xF0 && s[1] < 0x90) || (b0 == 0xF4 && s[1] > 0x8F) {
			return 0xFFFD, 1
		}
		return rune(b0&0x07)<<18 | rune(s[1]&0x3F)<<12 | rune(s[2]&0x3F)<<6 | rune(s[3]&0x3F), 4
	}
	return 0xFFFD, 1
}

func utf8EncodeRune(p []byte, r rune) int {
	switch {
	case r < 0x80:
		p[0] = byte(r)
		return 1
	case r < 0x800:
		p[0] = 0xC0 | byte(r>>6)
		p[1] = 0x80 | byte(r&0x3F)
		return 2
	case r < 0x10000:
		p[0] = 0xE0 | byte(r>>12)
		p[1] = 0x80 | byte((r>>6)&0x3F)
		p[2] = 0x80 | byte(r&0x3F)
		return 3
	default:
		p[0] = 0xF0 | byte(r>>18)
		p[1] = 0x80 | byte((r>>12)&0x3F)
		p[2] = 0x80 | byte((r>>6)&0x3F)
		p[3] = 0x80 | byte(r&0x3F)
		return 4
	}
}

// ---------------------------------------------------------------------------
// Envelope types
// ---------------------------------------------------------------------------

// SignedEnvelope is the wire format for a signed broadcast payload.
type SignedEnvelope struct {
	// Payload is the canonical JSON of {...data, nonce, expiresAt}.
	Payload string `json:"payload"`
	// Sig is the DER-hex of the ECDSA signature over sha256(Payload).
	Sig string `json:"sig"`
	// Pubkey is the 66-char hex of the signer's compressed secp256k1 pubkey.
	Pubkey string `json:"pubkey"`
	// Nonce is the wall-clock millisecond timestamp at signing.
	Nonce int64 `json:"nonce"`
	// ExpiresAt is Nonce + TtlMs.
	ExpiresAt int64 `json:"expiresAt"`
}

// UnmarshalJSON decodes an envelope from wire text. R3-OUTER-DUPKEY: the
// default struct decode kept the LAST of two equal members and matched member
// names case-insensitively, so {"sig":<bogus>,...,"sig":<valid>} or a trailing
// "Payload" member decided which bytes were verified, in this tier alone. A
// duplicate member (compared after unescaping, as in the payload) is refused
// as bad-json, and only the exact lower-camel member names are fields; any
// other member is ignored, as Rust's serde decode does.
func (e *SignedEnvelope) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	// The text is well-formed JSON here, so the token walk can only report a
	// genuine duplicate.
	if payloadHasDuplicateKey(string(data)) {
		return fmt.Errorf("SignedEnvelope: duplicate key in envelope object (%s)", ReasonBadJSON)
	}
	var out SignedEnvelope
	for name, dst := range map[string]any{
		"payload":   &out.Payload,
		"sig":       &out.Sig,
		"pubkey":    &out.Pubkey,
		"nonce":     &out.Nonce,
		"expiresAt": &out.ExpiresAt,
	} {
		raw, ok := members[name]
		if !ok {
			continue
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("SignedEnvelope: %s: %w", name, err)
		}
	}
	*e = out
	return nil
}

// EnvelopeSigner is the minimal surface needed by SignEnvelope. Implementers
// receive a 32-byte sha256 digest and return a DER-encoded ECDSA signature.
type EnvelopeSigner interface {
	// SignHash signs digest (raw ECDSA, no re-hashing) and returns DER bytes.
	SignHash(digest []byte) ([]byte, error)
	// PublicKey returns the 66-char hex of the compressed secp256k1 pubkey.
	PublicKey() (string, error)
}

// SignEnvelopeOpts captures the input to SignEnvelope.
type SignEnvelopeOpts struct {
	Data   map[string]any
	Signer EnvelopeSigner
	// TtlMs is the lifetime in milliseconds. Defaults to 30_000 when zero.
	TtlMs int64
	// NowMs is the timestamp to embed as nonce. Defaults to time.Now() when
	// zero. Exposed for deterministic testing.
	NowMs int64
}

// SignEnvelope produces a signed envelope around data.
func SignEnvelope(opts SignEnvelopeOpts) (SignedEnvelope, error) {
	ttl := opts.TtlMs
	if ttl == 0 {
		ttl = 30_000
	}
	nonce := opts.NowMs
	if nonce == 0 {
		nonce = time.Now().UnixMilli()
	}
	expiresAt := nonce + ttl

	merged := make(map[string]any, len(opts.Data)+2)
	for k, v := range opts.Data {
		merged[k] = v
	}
	merged["nonce"] = nonce
	merged["expiresAt"] = expiresAt

	payload, err := CanonicalJSON(merged)
	if err != nil {
		return SignedEnvelope{}, fmt.Errorf("canonical json: %w", err)
	}

	digest := sha256.Sum256([]byte(payload))
	sigBytes, err := opts.Signer.SignHash(digest[:])
	if err != nil {
		return SignedEnvelope{}, fmt.Errorf("sign: %w", err)
	}
	pubkey, err := opts.Signer.PublicKey()
	if err != nil {
		return SignedEnvelope{}, fmt.Errorf("pubkey: %w", err)
	}

	return SignedEnvelope{
		Payload:   payload,
		Sig:       hex.EncodeToString(sigBytes),
		Pubkey:    pubkey,
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	}, nil
}

// VerifyEnvelopeReason enumerates the ordered rejection causes.
type VerifyEnvelopeReason string

const (
	ReasonMissingFields   VerifyEnvelopeReason = "missing-fields"
	ReasonExpired         VerifyEnvelopeReason = "expired"
	ReasonBadJSON         VerifyEnvelopeReason = "bad-json"
	ReasonEnvelopeMismatch VerifyEnvelopeReason = "envelope-mismatch"
	ReasonBadSig          VerifyEnvelopeReason = "bad-sig"
	ReasonPubkeyNotAllowed VerifyEnvelopeReason = "pubkey-not-allowed"
	// ReasonTooLarge mirrors the TS 'too-large' reason. Returned BEFORE
	// any JSON parse / ECDSA verify work when an envelope string field
	// exceeds its InputLimits cap (DoS-bound).
	ReasonTooLarge VerifyEnvelopeReason = "too-large"
)

// Envelope DoS-bound caps. Mirror InputLimits.{MAX_IR_BYTES, MAX_STRING_BYTES}
// from the TS schema package. Public so callers and tests can reference
// them directly.
const (
	MaxEnvelopePayloadBytes = MaxScriptBytes * 4 // 16 MiB — matches MAX_IR_BYTES
	MaxEnvelopeFieldBytes   = MaxScriptBytes     // 4 MiB — matches MAX_STRING_BYTES
)

// Maximum payload nesting VerifyEnvelope will parse: the number of containers
// enclosing a value, 1-based, outermost = 1. 100 is accepted, 101 is rejected.
// R-260.
//
// Without an explicit bound the limit was whatever each tier's stock JSON library
// imposed, and those differ. Measured on ONE envelope, payload
// {"deep":<N-deep array>,...}: ruby flipped to bad-json at total depth 101
// (JSON.parse default max_nesting: 100) and rust at 128 (serde_json
// RECURSION_LIMIT); ts, go, python and zig accepted every depth probed (zig's
// iterative scanner took 100001 without complaint); and java threw
// StackOverflowError straight OUT of verify -- its hand-written parser is
// recursive with no cap and verify catches Exception, not Error -- at ~5000 deep
// on a default JVM stack and ~1000 deep under -Xss512k, i.e. a contract escape on
// unauthenticated input whose threshold was a JVM launch flag rather than a
// protocol property.
//
// 100 is Ruby's native JSON.parse default EXACTLY and sits 27 below rust's 127,
// so no tier has to hand-roll or reconfigure its parser to stay inside it. It is
// also far above what the wire needs: the deepest of the 209 checked-in
// conformance artifacts is depth 15 and conformance/sdk-envelope/fixtures.json
// tops out at 6. The number is deliberately the SAME as canonicalJson's emit-side
// bound: if parse were the smaller of the two, a tier could emit a legal,
// correctly-signed envelope that another tier is physically unable to parse.
//
// The guard runs on the payload TEXT, immediately before the stock parser, and is
// a flat non-recursive bracket scan so the guard itself cannot overflow.
const MaxEnvelopePayloadDepth = 100

// Does the payload text nest deeper than MaxEnvelopePayloadDepth?
//
// Counts the maximum number of simultaneously-open {/[ containers, skipping
// anything inside a JSON string (so a value of "[[[[..." is not nesting). The
// scan is FLAT -- no recursion -- which is the point: a guard that recursed
// would overflow on exactly the input it exists to reject. It bails out the
// instant the bound is passed, so a 200 KB bracket bomb costs a few hundred
// bytes of scanning.
//
// This does not validate JSON; malformed input still falls through to the real
// parser and its own bad-json rejection.
func payloadExceedsMaxDepth(payload string) bool {
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > MaxEnvelopePayloadDepth {
				return true
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// VerifyEnvelopeOpts captures the input to VerifyEnvelope.
type VerifyEnvelopeOpts struct {
	Envelope SignedEnvelope
	// ExpectedKeys is the optional pubkey allowlist (66-char hex). NIL means
	// the caller supplied no allowlist and the check is skipped; a non-nil
	// slice is used AS GIVEN, so an EMPTY slice allows nobody and every
	// envelope is rejected with ReasonPubkeyNotAllowed.
	//
	// GK-BUG-008: this used to read `len(ExpectedKeys) > 0`, so an empty
	// slice silently meant "allow everyone" — the six other tiers treat a
	// present-but-empty allowlist as deny-all.
	ExpectedKeys []string
	// ClockSkewMs is the allowed wall-clock skew in ms when checking
	// expiresAt. NIL means the caller supplied nothing and the 5_000 ms
	// default applies; a non-nil pointer is used AS GIVEN, so an explicit
	// 0 means zero tolerance.
	//
	// R-261: this was an int64 documented as "defaults to 5_000 when zero",
	// which made Go the only tier unable to express strict expiry — a caller
	// asking for 0 silently got a five-second replay window, while the other
	// six tiers honoured the explicit 0. Use Int64Ptr to supply a value.
	ClockSkewMs *int64
	// NowMs overrides the wall clock used to check expiry. NIL means the
	// caller supplied nothing and time.Now() is used; a non-nil pointer is
	// used AS GIVEN, so an explicit 0 means the Unix epoch — under which
	// nothing has expired yet — rather than "fall back to the wall clock".
	// Same R-261 zero-value-sentinel defect as ClockSkewMs.
	NowMs *int64
}

// Int64Ptr returns a pointer to v. VerifyEnvelopeOpts.ClockSkewMs and .NowMs
// are pointers so that an explicit zero is distinguishable from "not
// supplied"; Go has no literal address-of for constants, so callers need this.
func Int64Ptr(v int64) *int64 { return &v }

// VerifyEnvelopeResult mirrors the TypeScript shape. Data is populated
// when JSON parsing succeeded, so callers can apply app-specific checks
// even on later-stage rejections.
type VerifyEnvelopeResult struct {
	OK     bool
	Reason VerifyEnvelopeReason
	Data   map[string]any
}

// VerifyEnvelope mirrors the six-reason rejection ladder of the TS impl.
func VerifyEnvelope(opts VerifyEnvelopeOpts) VerifyEnvelopeResult {
	env := opts.Envelope
	clockSkew := int64(5_000)
	if opts.ClockSkewMs != nil {
		clockSkew = *opts.ClockSkewMs
	}
	now := time.Now().UnixMilli()
	if opts.NowMs != nil {
		now = *opts.NowMs
	}

	// 0. DoS-bound size guard. Reject envelopes whose string fields exceed
	//    their InputLimits cap BEFORE running JSON parse, hashing, or
	//    ECDSA verify — those operations are linear in input size and a
	//    pathological 100 MB payload would otherwise pin the goroutine.
	//    Mirrors the TS 'too-large' rejection at sdk/envelope.ts:104.
	if len(env.Payload) > MaxEnvelopePayloadBytes {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonTooLarge}
	}
	if len(env.Sig) > MaxEnvelopeFieldBytes {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonTooLarge}
	}
	if len(env.Pubkey) > MaxEnvelopeFieldBytes {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonTooLarge}
	}

	// 1. Field presence + types.
	if env.Payload == "" || env.Sig == "" || env.Pubkey == "" || env.Nonce == 0 || env.ExpiresAt == 0 {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonMissingFields}
	}

	// 2. Expiry.
	if env.ExpiresAt < now-clockSkew {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonExpired}
	}

	// 3. Parse payload.
	//
	// R-115: an unpaired surrogate makes the payload ill-formed Unicode, and
	// the seven tiers' JSON parsers disagree about it. Decide it here, on the
	// TEXT — `encoding/json` accepts `\ud800` and rewrites it to U+FFFD, so a
	// post-parse check in this tier can never see it. See
	// sdk_envelope_lone_surrogate.go.
	if payloadHasLoneSurrogate(env.Payload) {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadJSON}
	}
	// R3-GO-UTF8: the payload must be well-formed UTF-8. encoding/json folds
	// every invalid sequence to U+FFFD, so a signed payload carrying 0xFF, an
	// overlong or a truncated sequence verified ok here while Zig's std.json
	// refuses it, and two keys differing only in invalid bytes collided in the
	// duplicate-key walk below. Fixture invalid_utf8_vectors.
	if !utf8.ValidString(env.Payload) {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadJSON}
	}
	// R-260: bound nesting on the TEXT, before the stock parser, so the answer
	// does not depend on encoding/json's recursion behaviour. Same bound and
	// same reason in all seven tiers.
	if payloadExceedsMaxDepth(env.Payload) {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadJSON}
	}
	var parsed map[string]any
	dec := json.NewDecoder(stringReader(env.Payload))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil || parsed == nil {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadJSON}
	}
	// The payload must be exactly ONE JSON value. Decode reads the first and
	// leaves the rest unread, so "{...}{}" or "{...} 1" verified ok in this
	// tier alone (fixture vectors tj1..tj3); every other tier's parser
	// refuses text after the value.
	if _, err := dec.Token(); err != io.EOF {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadJSON}
	}
	// R2-DUPKEY: a duplicate key is bad-json, decided here with every other
	// parse failure (after expired, before envelope-mismatch).
	if payloadHasDuplicateKey(env.Payload) {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadJSON}
	}

	// 4. Inner-payload nonce/expiresAt must match outer fields. F-0056: no
	// integer anywhere in the payload may lie outside -(2^53-1)..2^53-1, where
	// TypeScript reads a rounded value and the other tiers the exact one.
	innerNonce, innerExpiresAt, ok := readNonceExpiresAt(parsed)
	if !ok || hasUnsafeIntegerToken(env.Payload) || innerNonce != env.Nonce || innerExpiresAt != env.ExpiresAt {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonEnvelopeMismatch, Data: parsed}
	}

	// 5. ECDSA verify.
	digest := sha256.Sum256([]byte(env.Payload))
	sigBytes, err := hex.DecodeString(env.Sig)
	if err != nil {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadSig, Data: parsed}
	}
	pkBytes, err := hex.DecodeString(env.Pubkey)
	if err != nil {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadSig, Data: parsed}
	}
	pubKey, err := ec.ParsePubKey(pkBytes)
	if err != nil {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadSig, Data: parsed}
	}
	// F-242: one signature, one byte string — strict DER before parsing.
	if !isStrictDERSignature(sigBytes) {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadSig, Data: parsed}
	}
	sig, err := ec.FromDER(sigBytes)
	if err != nil {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadSig, Data: parsed}
	}
	if !sig.Verify(digest[:], pubKey) {
		return VerifyEnvelopeResult{OK: false, Reason: ReasonBadSig, Data: parsed}
	}

	// 6. Allowlist.
	if opts.ExpectedKeys != nil {
		found := false
		for _, k := range opts.ExpectedKeys {
			if k == env.Pubkey {
				found = true
				break
			}
		}
		if !found {
			return VerifyEnvelopeResult{OK: false, Reason: ReasonPubkeyNotAllowed, Data: parsed}
		}
	}

	return VerifyEnvelopeResult{OK: true, Data: parsed}
}

// payloadHasDuplicateKey reports whether any object in payload carries the
// same key twice. R2-DUPKEY: encoding/json keeps the LAST of two equal keys,
// so a payload {"nonce":1,"nonce":<outer>} verified ok here while a
// keep-first tier said envelope-mismatch. It walks the decoder's token
// stream, which hands object keys over already unescaped ("a" and "\u0061"
// are one key, as is a surrogate-pair escape and the raw code point). One key
// set per open object: the same key in sibling or nested objects is fine.
// Runs only on a payload Decode has already accepted, under the depth guard,
// so any token error here is unreachable and is treated as malformed.
func payloadHasDuplicateKey(payload string) bool {
	type frame struct {
		keys      map[string]struct{} // nil for an array
		expectKey bool
	}
	dec := json.NewDecoder(stringReader(payload))
	dec.UseNumber()
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, &frame{keys: map[string]struct{}{}, expectKey: true})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			default: // '}' or ']' closes a value of the parent
				stack = stack[:len(stack)-1]
			}
		case string:
			if top != nil && top.keys != nil && top.expectKey {
				if _, dup := top.keys[v]; dup {
					return true
				}
				top.keys[v] = struct{}{}
				top.expectKey = false
				continue
			}
		}
		// A complete value ended: the enclosing object now wants a key.
		if len(stack) > 0 && stack[len(stack)-1].keys != nil {
			stack[len(stack)-1].expectKey = true
		}
	}
}

// readNonceExpiresAt extracts nonce + expiresAt from a parsed payload that
// used json.Number (json.NewDecoder().UseNumber()) to preserve precision.
func readNonceExpiresAt(parsed map[string]any) (int64, int64, bool) {
	nonceRaw, ok1 := parsed["nonce"]
	expiresAtRaw, ok2 := parsed["expiresAt"]
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	nonce, ok1 := envelopeToInt64(nonceRaw)
	expiresAt, ok2 := envelopeToInt64(expiresAtRaw)
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return nonce, expiresAt, true
}

func envelopeToInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	}
	return 0, false
}

// stringReader avoids importing strings just for one Reader.
type stringReaderImpl struct {
	s   string
	pos int
}

func stringReader(s string) *stringReaderImpl { return &stringReaderImpl{s: s} }

func (r *stringReaderImpl) Read(p []byte) (int, error) {
	if r.pos >= len(r.s) {
		return 0, io.EOF
	}
	n := copy(p, r.s[r.pos:])
	r.pos += n
	return n, nil
}
