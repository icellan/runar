package codegen

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// ---------------------------------------------------------------------------
// Opcode table — complete BSV opcode set
// ---------------------------------------------------------------------------

var opcodes = map[string]byte{
	"OP_0":                   0x00,
	"OP_FALSE":               0x00,
	"OP_PUSHDATA1":           0x4c,
	"OP_PUSHDATA2":           0x4d,
	"OP_PUSHDATA4":           0x4e,
	"OP_1NEGATE":             0x4f,
	"OP_1":                   0x51,
	"OP_TRUE":                0x51,
	"OP_2":                   0x52,
	"OP_3":                   0x53,
	"OP_4":                   0x54,
	"OP_5":                   0x55,
	"OP_6":                   0x56,
	"OP_7":                   0x57,
	"OP_8":                   0x58,
	"OP_9":                   0x59,
	"OP_10":                  0x5a,
	"OP_11":                  0x5b,
	"OP_12":                  0x5c,
	"OP_13":                  0x5d,
	"OP_14":                  0x5e,
	"OP_15":                  0x5f,
	"OP_16":                  0x60,
	"OP_NOP":                 0x61,
	"OP_IF":                  0x63,
	"OP_NOTIF":               0x64,
	"OP_ELSE":                0x67,
	"OP_ENDIF":               0x68,
	"OP_VERIFY":              0x69,
	"OP_RETURN":              0x6a,
	"OP_TOALTSTACK":          0x6b,
	"OP_FROMALTSTACK":        0x6c,
	"OP_2DROP":               0x6d,
	"OP_2DUP":                0x6e,
	"OP_3DUP":                0x6f,
	"OP_2OVER":               0x70,
	"OP_2ROT":                0x71,
	"OP_2SWAP":               0x72,
	"OP_IFDUP":               0x73,
	"OP_DEPTH":               0x74,
	"OP_DROP":                0x75,
	"OP_DUP":                 0x76,
	"OP_NIP":                 0x77,
	"OP_OVER":                0x78,
	"OP_PICK":                0x79,
	"OP_ROLL":                0x7a,
	"OP_ROT":                 0x7b,
	"OP_SWAP":                0x7c,
	"OP_TUCK":                0x7d,
	"OP_CAT":                 0x7e,
	"OP_SPLIT":               0x7f,
	"OP_NUM2BIN":             0x80,
	"OP_BIN2NUM":             0x81,
	"OP_SIZE":                0x82,
	"OP_INVERT":              0x83,
	"OP_AND":                 0x84,
	"OP_OR":                  0x85,
	"OP_XOR":                 0x86,
	"OP_EQUAL":               0x87,
	"OP_EQUALVERIFY":         0x88,
	"OP_1ADD":                0x8b,
	"OP_1SUB":                0x8c,
	"OP_2MUL":                0x8d, // Chronicle: multiply by 2
	"OP_2DIV":                0x8e, // Chronicle: divide by 2
	"OP_NEGATE":              0x8f,
	"OP_ABS":                 0x90,
	"OP_NOT":                 0x91,
	"OP_0NOTEQUAL":           0x92,
	"OP_ADD":                 0x93,
	"OP_SUB":                 0x94,
	"OP_MUL":                 0x95,
	"OP_DIV":                 0x96,
	"OP_MOD":                 0x97,
	"OP_LSHIFT":              0x98,
	"OP_RSHIFT":              0x99,
	"OP_BOOLAND":             0x9a,
	"OP_BOOLOR":              0x9b,
	"OP_NUMEQUAL":            0x9c,
	"OP_NUMEQUALVERIFY":      0x9d,
	"OP_NUMNOTEQUAL":         0x9e,
	"OP_LESSTHAN":            0x9f,
	"OP_GREATERTHAN":         0xa0,
	"OP_LESSTHANOREQUAL":     0xa1,
	"OP_GREATERTHANOREQUAL":  0xa2,
	"OP_MIN":                 0xa3,
	"OP_MAX":                 0xa4,
	"OP_WITHIN":              0xa5,
	"OP_RIPEMD160":           0xa6,
	"OP_SHA1":                0xa7,
	"OP_SHA256":              0xa8,
	"OP_HASH160":             0xa9,
	"OP_HASH256":             0xaa,
	"OP_CODESEPARATOR":       0xab,
	"OP_CHECKSIG":            0xac,
	"OP_CHECKSIGVERIFY":      0xad,
	"OP_CHECKMULTISIG":       0xae,
	"OP_CHECKMULTISIGVERIFY": 0xaf,
	"OP_SUBSTR":              0xb3, // Chronicle: substring
	"OP_LEFT":                0xb4, // Chronicle: left N chars
	"OP_RIGHT":               0xb5, // Chronicle: right N chars
	"OP_LSHIFTNUM":           0xb6, // Chronicle: numeric left-shift
	"OP_RSHIFTNUM":           0xb7, // Chronicle: numeric right-shift
}

// ---------------------------------------------------------------------------
// ConstructorSlot
// ---------------------------------------------------------------------------

// ConstructorSlot records the byte offset of a constructor parameter placeholder
// in the emitted script. The SDK uses these offsets to splice in real values at
// deployment time.
type ConstructorSlot struct {
	ParamIndex int `json:"paramIndex"`
	ByteOffset int `json:"byteOffset"`
}

// CodeSepIndexSlot records the byte offset of a codeSepIndex placeholder
// (OP_0) in the emitted script. The SDK replaces it with the adjusted
// codeSeparatorIndex at deployment time.
type CodeSepIndexSlot struct {
	ByteOffset   int `json:"byteOffset"`
	CodeSepIndex int `json:"codeSepIndex"`
}

// CodePartLenSlot (N-051) records a `verify_code_part_len` length field whose
// value is only known at deploy time: a readonly constructor arg of variable
// width is baked into the code part. The SDK overwrites the 4 bytes at
// ByteOffset with the deployed code-part length, little-endian.
type CodePartLenSlot struct {
	// ByteOffset is the offset, in the TEMPLATE script, of the first of the 4
	// little-endian length bytes (the byte after the `04` push opcode).
	ByteOffset int `json:"byteOffset"`
}

// ---------------------------------------------------------------------------
// SourceMapping
// ---------------------------------------------------------------------------

// SourceMapping records the relationship between an emitted opcode and its
// original source location (opcode index -> source file:line:column).
type SourceMapping struct {
	OpcodeIndex int    `json:"opcodeIndex"`
	SourceFile  string `json:"sourceFile"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
}

// ---------------------------------------------------------------------------
// RawScriptSpan
// ---------------------------------------------------------------------------

// RawScriptSpan records a byte range produced by a raw_script ANF node. The
// bytes are emitted verbatim by emitRawBytes; the static analyzer reads these
// spans so it can skip the contents (which are opaque, peephole-barrier-
// protected, and not guaranteed to form a well-formed opcode stream).
type RawScriptSpan struct {
	Offset   int `json:"offset"`
	Length   int `json:"length"`
	InArity  int `json:"inArity"`
	OutArity int `json:"outArity"`
}

// ---------------------------------------------------------------------------
// EmitResult
// ---------------------------------------------------------------------------

// EmitResult holds the outputs of the emission pass.
type EmitResult struct {
	ScriptHex            string
	ScriptAsm            string
	ConstructorSlots     []ConstructorSlot
	CodeSepIndexSlots    []CodeSepIndexSlot
	CodePartLenSlots     []CodePartLenSlot
	CodeSeparatorIndex   int   // -1 if no OP_CODESEPARATOR was emitted
	CodeSeparatorIndices []int // per-method byte offsets
	SourceMap            []SourceMapping
	RawScriptSpans       []RawScriptSpan // byte ranges produced by raw_script ANF nodes
}

// ---------------------------------------------------------------------------
// Emit context
// ---------------------------------------------------------------------------

type emitContext struct {
	hexParts             []string
	asmParts             []string
	byteLength           int
	constructorSlots     []ConstructorSlot
	codeSepIndexSlots    []CodeSepIndexSlot
	codeSeparatorIndex   int
	codeSeparatorIndices []int
	opcodeIndex          int
	sourceMap            []SourceMapping
	pendingSourceLoc     *ir.SourceLocation
	rawScriptSpans       []RawScriptSpan
	// R-095 — verify_code_part_len length fields awaiting back-patch.
	codePartLenFixups []codePartLenFixup
	// N-051 — pin length fields the SDK patches at deploy time.
	codePartLenSlots []CodePartLenSlot
}

// codePartLenFixup records one fixed-width length field reserved by
// verify_code_part_len, to be filled in once the whole script exists.
type codePartLenFixup struct {
	valueByteOffset int
	asmIndex        int
	delta           int
}

func newEmitContext() *emitContext {
	return &emitContext{codeSeparatorIndex: -1}
}

// setSourceLoc sets the source location to attach to the next emitted opcode(s).
func (ctx *emitContext) setSourceLoc(loc *ir.SourceLocation) {
	ctx.pendingSourceLoc = loc
}

// recordSourceMapping records a source mapping if a pending source location is set.
func (ctx *emitContext) recordSourceMapping() {
	if ctx.pendingSourceLoc != nil {
		ctx.sourceMap = append(ctx.sourceMap, SourceMapping{
			OpcodeIndex: ctx.opcodeIndex,
			SourceFile:  ctx.pendingSourceLoc.File,
			Line:        ctx.pendingSourceLoc.Line,
			Column:      ctx.pendingSourceLoc.Column,
		})
	}
}

// nextOpcodeIndex increments the opcode index counter.
func (ctx *emitContext) nextOpcodeIndex() {
	ctx.opcodeIndex++
}

func (ctx *emitContext) appendHex(h string) {
	ctx.hexParts = append(ctx.hexParts, h)
	ctx.byteLength += len(h) / 2
}

func (ctx *emitContext) appendAsm(a string) {
	ctx.asmParts = append(ctx.asmParts, a)
}

func (ctx *emitContext) emitOpcode(name string) error {
	b, ok := opcodes[name]
	if !ok {
		return fmt.Errorf("unknown opcode: %s", name)
	}
	if name == "OP_CODESEPARATOR" {
		ctx.codeSeparatorIndex = ctx.byteLength
		ctx.codeSeparatorIndices = append(ctx.codeSeparatorIndices, ctx.byteLength)
	}
	ctx.recordSourceMapping()
	ctx.appendHex(fmt.Sprintf("%02x", b))
	ctx.appendAsm(name)
	ctx.nextOpcodeIndex()
	return nil
}

func (ctx *emitContext) emitPush(value PushValue) {
	h, a := encodePushValue(value)
	ctx.recordSourceMapping()
	ctx.appendHex(h)
	ctx.appendAsm(a)
	ctx.nextOpcodeIndex()
}

func (ctx *emitContext) emitPlaceholder(paramIndex int) {
	byteOffset := ctx.byteLength
	ctx.recordSourceMapping()
	ctx.appendHex("00") // OP_0 placeholder byte
	ctx.appendAsm("OP_0")
	ctx.nextOpcodeIndex()
	ctx.constructorSlots = append(ctx.constructorSlots, ConstructorSlot{
		ParamIndex: paramIndex,
		ByteOffset: byteOffset,
	})
}

// countOpcodes returns the number of script opcodes in a raw byte span, a push
// with its data counting as one. This is the parse every script interpreter
// does, so it is what the source map's opcodeIndex has to agree with (F-0197).
// The span may be any bytes: a push whose length or data runs past the end of
// the span counts as one opcode and takes the rest of it.
func countOpcodes(b []byte) int {
	count := 0
	for i := uint64(0); i < uint64(len(b)); count++ {
		op := b[i]
		i++
		lenBytes := uint64(0) // OP_PUSHDATA1/2/4: little-endian length bytes
		switch {
		case op >= 0x01 && op <= 0x4b:
			i += uint64(op)
		case op == 0x4c:
			lenBytes = 1
		case op == 0x4d:
			lenBytes = 2
		case op == 0x4e:
			lenBytes = 4
		}
		dataLen := uint64(0)
		for k := uint64(0); k < lenBytes && i+k < uint64(len(b)); k++ {
			dataLen |= uint64(b[i+k]) << (8 * k)
		}
		i += lenBytes + dataLen
	}
	return count
}

// emitRawBytes writes a verbatim byte span emitted by a raw_bytes StackOp.
//
// No re-encoding takes place — the bytes go out as supplied. The ASM column
// shows `<raw N bytes>` so the human-readable disassembly is honest about the
// opacity. A RawScriptSpan capturing the span's offset, length, and declared
// stack-effect arities is recorded so the static analyzer can treat the span
// as one opaque stack-effect step.
//
// The source map gets one entry for the span, at its first opcode; the opcode
// index then moves past every opcode in the span (F-0197).
func (ctx *emitContext) emitRawBytes(bytes []byte, inArity, outArity int) {
	if len(bytes) == 0 {
		return
	}
	offset := ctx.byteLength
	ctx.recordSourceMapping()
	ctx.appendHex(hex.EncodeToString(bytes))
	ctx.appendAsm(fmt.Sprintf("<raw %d bytes>", len(bytes)))
	ctx.opcodeIndex += countOpcodes(bytes)
	ctx.rawScriptSpans = append(ctx.rawScriptSpans, RawScriptSpan{
		Offset:   offset,
		Length:   len(bytes),
		InArity:  inArity,
		OutArity: outArity,
	})
}

// codeSepIndexGrowth is the deploy-time byte growth contributed by the
// codeSepIndex placeholders.
//
// Each is a 1-byte OP_0 in the template that the SDK replaces with a push of
// the adjusted separator index. Post-R-010 that index is always 1 (N-032: the
// separator sits at offset 1 and no constructor slot precedes it), which bakes
// as the single opcode byte OP_1 — zero growth. The guard is not decoration:
// if the separator ever moves, the pin's arithmetic goes silently wrong and
// every honest spend of a variable-length-state contract becomes unspendable.
func (ctx *emitContext) codeSepIndexGrowth() (int, error) {
	for _, slot := range ctx.codeSepIndexSlots {
		if slot.CodeSepIndex != 1 {
			return 0, fmt.Errorf(
				"emit: codeSepIndex placeholder resolves to %d, not 1; the verify_code_part_len "+
					"pin assumes the post-R-010 layout (a single OP_CODESEPARATOR at offset 1, so "+
					"the placeholder bakes as OP_1 and adds no bytes)", slot.CodeSepIndex)
		}
	}
	return 0, nil
}

// applyCodePartLenFixups resolves every verify_code_part_len length field
// (R-095). Runs once the whole script has been emitted, because the value each
// field carries is the DEPLOYED length of the very script it sits in:
//
//	deployedCodeLen = emitted template length
//	                + growth of the constructor-arg placeholders (delta)
//	                + growth of the codeSepIndex placeholders (0)
//
// Idempotent: it overwrites a fixed-width field rather than splicing, so the
// script's length never changes.
func (ctx *emitContext) applyCodePartLenFixups() error {
	if len(ctx.codePartLenFixups) == 0 {
		return nil
	}
	codeSepGrowth, err := ctx.codeSepIndexGrowth()
	if err != nil {
		return err
	}
	hex := strings.Join(ctx.hexParts, "")
	for _, fixup := range ctx.codePartLenFixups {
		deployedLen := ctx.byteLength + fixup.delta + codeSepGrowth
		if deployedLen < 0 || deployedLen > 0x7fffffff {
			return fmt.Errorf("emit: code part length %d does not fit the 4-byte pin field", deployedLen)
		}
		le := ""
		for i := 0; i < 4; i++ {
			le += fmt.Sprintf("%02x", (deployedLen>>(8*i))&0xff)
		}
		start := fixup.valueByteOffset * 2
		hex = hex[:start] + le + hex[start+8:]
		if fixup.asmIndex >= 0 && fixup.asmIndex < len(ctx.asmParts) {
			ctx.asmParts[fixup.asmIndex] = "<" + le + ">"
		}
	}
	ctx.hexParts = []string{hex}
	return nil
}

func (ctx *emitContext) getHex() string {
	if err := ctx.applyCodePartLenFixups(); err != nil {
		panic(err)
	}
	return strings.Join(ctx.hexParts, "")
}

func (ctx *emitContext) getAsm() string {
	if err := ctx.applyCodePartLenFixups(); err != nil {
		panic(err)
	}
	return strings.Join(ctx.asmParts, " ")
}

// ---------------------------------------------------------------------------
// Script number encoding
// ---------------------------------------------------------------------------

// encodeScriptNumber encodes an integer as a Bitcoin Script number
// (little-endian, sign-magnitude with sign bit in MSB).
func encodeScriptNumber(n *big.Int) []byte {
	if n.Sign() == 0 {
		return []byte{}
	}

	negative := n.Sign() < 0
	abs := new(big.Int).Abs(n)

	var bytes []byte
	for abs.Sign() > 0 {
		b := new(big.Int).And(abs, big.NewInt(0xff))
		bytes = append(bytes, byte(b.Int64()))
		abs.Rsh(abs, 8)
	}

	lastByte := bytes[len(bytes)-1]
	if lastByte&0x80 != 0 {
		if negative {
			bytes = append(bytes, 0x80)
		} else {
			bytes = append(bytes, 0x00)
		}
	} else if negative {
		bytes[len(bytes)-1] = lastByte | 0x80
	}

	return bytes
}

// ---------------------------------------------------------------------------
// Push data encoding
// ---------------------------------------------------------------------------

// encodePushData encodes raw bytes as a Bitcoin Script push-data operation.
func encodePushData(data []byte) []byte {
	length := len(data)

	if length == 0 {
		return []byte{0x00} // OP_0
	}

	// MINIMALDATA: single-byte values 1-16 must use OP_1..OP_16, 0x81 must use OP_1NEGATE.
	// Note: 0x00 is NOT converted to OP_0 because OP_0 pushes empty [] not [0x00].
	if length == 1 {
		b := data[0]
		if b >= 1 && b <= 16 {
			return []byte{0x50 + b} // OP_1 through OP_16
		}
		if b == 0x81 {
			return []byte{0x4f} // OP_1NEGATE
		}
	}

	if length >= 1 && length <= 75 {
		result := make([]byte, 1+length)
		result[0] = byte(length)
		copy(result[1:], data)
		return result
	}

	if length >= 76 && length <= 255 {
		result := make([]byte, 2+length)
		result[0] = 0x4c // OP_PUSHDATA1
		result[1] = byte(length)
		copy(result[2:], data)
		return result
	}

	if length >= 256 && length <= 65535 {
		result := make([]byte, 3+length)
		result[0] = 0x4d // OP_PUSHDATA2
		result[1] = byte(length & 0xff)
		result[2] = byte((length >> 8) & 0xff)
		copy(result[3:], data)
		return result
	}

	// OP_PUSHDATA4
	result := make([]byte, 5+length)
	result[0] = 0x4e
	result[1] = byte(length & 0xff)
	result[2] = byte((length >> 8) & 0xff)
	result[3] = byte((length >> 16) & 0xff)
	result[4] = byte((length >> 24) & 0xff)
	copy(result[5:], data)
	return result
}

// decodePushData is the inverse of encodePushData. SDKs emit OP_PUSHDATA4
// (0x4e) for payloads ≥ 65536 bytes; a decoder that only understands
// direct / PUSHDATA1 / PUSHDATA2 treats 0x4e as length 78 (R-168).
func decodePushData(data []byte, offset int) (payload []byte, next int, err error) {
	if offset >= len(data) {
		return nil, 0, fmt.Errorf("decodePushData: truncated opcode")
	}
	opcode := data[offset]
	if opcode <= 75 {
		end := offset + 1 + int(opcode)
		if end > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated %d-byte push", opcode)
		}
		return data[offset+1 : end], end, nil
	}
	if opcode == 0x4c {
		if offset+2 > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated OP_PUSHDATA1 length")
		}
		n := int(data[offset+1])
		end := offset + 2 + n
		if end > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated OP_PUSHDATA1 payload")
		}
		return data[offset+2 : end], end, nil
	}
	if opcode == 0x4d {
		if offset+3 > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated OP_PUSHDATA2 length")
		}
		n := int(data[offset+1]) | int(data[offset+2])<<8
		end := offset + 3 + n
		if end > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated OP_PUSHDATA2 payload")
		}
		return data[offset+3 : end], end, nil
	}
	if opcode == 0x4e {
		if offset+5 > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated OP_PUSHDATA4 length")
		}
		n := int(data[offset+1]) | int(data[offset+2])<<8 | int(data[offset+3])<<16 | int(data[offset+4])<<24
		end := offset + 5 + n
		if end > len(data) {
			return nil, 0, fmt.Errorf("decodePushData: truncated OP_PUSHDATA4 payload")
		}
		return data[offset+5 : end], end, nil
	}
	return nil, 0, fmt.Errorf("decodePushData: byte 0x%02x is not a push opcode", opcode)
}

// encodePushValue converts a PushValue to hex and asm strings.
func encodePushValue(value PushValue) (hexStr string, asmStr string) {
	switch value.Kind {
	case "bool":
		if value.Bool {
			return "51", "OP_TRUE"
		}
		return "00", "OP_FALSE"

	case "bigint":
		return encodePushBigInt(value.BigInt)

	case "bytes":
		encoded := encodePushData(value.Bytes)
		h := hex.EncodeToString(encoded)
		if len(value.Bytes) == 0 {
			return h, "OP_0"
		}
		return h, fmt.Sprintf("<%s>", hex.EncodeToString(value.Bytes))

	default:
		// R-174: this used to return ("00", "OP_0") — a ZERO. An unrecognised
		// or unset Kind was emitted as false/empty with no error, producing
		// valid script that computes something else, which is the one failure
		// mode nothing downstream can notice.
		//
		// Fails closed now, like the sibling switch in emitStackOp
		// ("unknown stack op: %s") and like HasSideEffect / collectValueRefs in
		// frontend/, whose comments give the same reason: a silent
		// fall-through lets a newly-added variant change the emitted program
		// without anyone seeing it.
		//
		// Unreachable from today's code — every in-repo PushValue sets a Kind
		// — which is exactly the state in which a fail-open default survives
		// review. It is one zero-valued struct away from being live.
		panic(fmt.Sprintf("unknown push kind %q: refusing to emit a silent OP_0 for it", value.Kind))
	}
}

// EncodePushBigInt encodes a big.Int as a push operation, using small-integer
// opcodes (OP_0..OP_16, OP_1NEGATE) where possible.
// Exported for testing and for the frontend asm() array-body encoder.
func EncodePushBigInt(n *big.Int) (hexStr string, asmStr string) {
	return encodePushBigInt(n)
}

// EncodePushBytesHex encodes raw bytes as a Bitcoin Script push-data operation
// and returns the result as a hex string. Exported for the frontend asm()
// array-body encoder (push('<hex>') elements).
func EncodePushBytesHex(data []byte) string {
	return hex.EncodeToString(encodePushData(data))
}

// OpcodeByte returns the single-byte encoding of a named BSV opcode (e.g.
// "OP_DUP"). The second return value is false if the name is unknown.
// Exported for the frontend asm() array-body encoder.
func OpcodeByte(name string) (byte, bool) {
	b, ok := opcodes[name]
	return b, ok
}

func encodePushBigInt(n *big.Int) (hexStr string, asmStr string) {
	if n.Sign() == 0 {
		return "00", "OP_0"
	}

	if n.Cmp(big.NewInt(-1)) == 0 {
		return "4f", "OP_1NEGATE"
	}

	if n.Sign() > 0 && n.Cmp(big.NewInt(16)) <= 0 {
		opcode := 0x50 + int(n.Int64())
		return fmt.Sprintf("%02x", opcode), fmt.Sprintf("OP_%d", n.Int64())
	}

	numBytes := encodeScriptNumber(n)
	encoded := encodePushData(numBytes)
	return hex.EncodeToString(encoded), fmt.Sprintf("<%s>", hex.EncodeToString(numBytes))
}

// ---------------------------------------------------------------------------
// Emit a single StackOp
// ---------------------------------------------------------------------------

func emitStackOp(op *StackOp, ctx *emitContext) error {
	// Propagate source location from StackOp to the emit context
	if op.SourceLoc != nil {
		ctx.setSourceLoc(op.SourceLoc)
	}
	defer ctx.setSourceLoc(nil)

	switch op.Op {
	case "push":
		ctx.emitPush(op.Value)
	case "dup":
		return ctx.emitOpcode("OP_DUP")
	case "swap":
		return ctx.emitOpcode("OP_SWAP")
	case "roll":
		return ctx.emitOpcode("OP_ROLL")
	case "pick":
		return ctx.emitOpcode("OP_PICK")
	case "drop":
		return ctx.emitOpcode("OP_DROP")
	case "nip":
		return ctx.emitOpcode("OP_NIP")
	case "over":
		return ctx.emitOpcode("OP_OVER")
	case "rot":
		return ctx.emitOpcode("OP_ROT")
	case "tuck":
		return ctx.emitOpcode("OP_TUCK")
	case "opcode":
		return ctx.emitOpcode(op.Code)
	case "if":
		return emitIf(op.Then, op.Else, ctx)
	case "placeholder":
		ctx.emitPlaceholder(op.ParamIndex)
	case "raw_bytes":
		// Opaque opcode-byte span from a raw_script ANF node. Written
		// verbatim with no re-encoding; the declared arities are recorded
		// into the artifact's rawScriptSpans so the analyzer can treat the
		// span as one opaque stack-effect step.
		ctx.emitRawBytes(op.RawBytes, op.InArity, op.OutArity)
	case "verify_code_part_len":
		// R-095: pin SIZE(_codePart) against the code part's own deployed byte
		// length.
		//
		//   OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY
		//
		// LL LL LL LL is a FIXED-WIDTH little-endian field, not a minimal
		// Script number push: the value being patched IS the length of the
		// script that contains it, so a width that varied with the value would
		// be self-referential. OP_BIN2NUM normalises it back to a minimal
		// Script number so the comparison is numeric.
		//
		// N-051 — the comparison is ALWAYS an equality. It used to degrade to
		// OP_GREATERTHANOREQUAL when a variable-width readonly arg made the
		// deployed length unknown here, and a lower bound lets a spender claim
		// a TRUNCATED _codePart that ends at any 0x6a byte inside the baked
		// value, planting attacker-chosen code in the continuation. When the
		// length is not exact at compile time the field is recorded as a
		// codePartLenSlots entry and the SDK writes the real deployed code-part
		// length into it. The template keeps the compile-time lower bound, so
		// an SDK that does not patch produces a contract whose honest spends
		// fail (funds stuck), never one that accepts a truncated code part.
		if err := ctx.emitOpcode("OP_DUP"); err != nil {
			return err
		}
		// +1 skips the single-byte push header the 4-byte data push carries.
		valueByteOffset := ctx.byteLength + 1
		asmIndex := len(ctx.asmParts)
		ctx.emitPush(PushValue{Kind: "bytes", Bytes: make([]byte, 4)})
		if err := ctx.emitOpcode("OP_BIN2NUM"); err != nil {
			return err
		}
		if err := ctx.emitOpcode("OP_NUMEQUAL"); err != nil {
			return err
		}
		if err := ctx.emitOpcode("OP_VERIFY"); err != nil {
			return err
		}
		ctx.codePartLenFixups = append(ctx.codePartLenFixups, codePartLenFixup{
			valueByteOffset: valueByteOffset,
			asmIndex:        asmIndex,
			delta:           op.CodePartLenDelta,
		})
		if !op.CodePartLenExact {
			ctx.codePartLenSlots = append(ctx.codePartLenSlots, CodePartLenSlot{ByteOffset: valueByteOffset})
		}
	case "push_codesep_index":
		// Emit an OP_0 placeholder that the SDK will replace with the adjusted
		// codeSeparatorIndex at runtime.
		codeSepIdx := ctx.codeSeparatorIndex
		if codeSepIdx < 0 {
			codeSepIdx = 0
		}
		byteOff := ctx.byteLength
		ctx.recordSourceMapping()
		ctx.appendHex("00") // OP_0 placeholder
		ctx.appendAsm("OP_0")
		ctx.nextOpcodeIndex()
		ctx.codeSepIndexSlots = append(ctx.codeSepIndexSlots, CodeSepIndexSlot{
			ByteOffset:   byteOff,
			CodeSepIndex: codeSepIdx,
		})
	default:
		return fmt.Errorf("unknown stack op: %s", op.Op)
	}
	return nil
}

// emitIf emits an OP_IF / OP_ELSE / OP_ENDIF structure.
func emitIf(thenOps []StackOp, elseOps []StackOp, ctx *emitContext) error {
	if err := ctx.emitOpcode("OP_IF"); err != nil {
		return err
	}

	for i := range thenOps {
		if err := emitStackOp(&thenOps[i], ctx); err != nil {
			return err
		}
	}

	if len(elseOps) > 0 {
		if err := ctx.emitOpcode("OP_ELSE"); err != nil {
			return err
		}
		for i := range elseOps {
			if err := emitStackOp(&elseOps[i], ctx); err != nil {
				return err
			}
		}
	}

	return ctx.emitOpcode("OP_ENDIF")
}

// ---------------------------------------------------------------------------
// Peephole optimization
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// Emit converts a slice of StackMethods into Bitcoin Script hex and ASM.
// For contracts with multiple public methods, it generates a method dispatch
// preamble using OP_IF/OP_ELSE chains.
// Note: peephole optimization (VERIFY combinations, SWAP elimination) is
// handled by OptimizeStackOps in optimizer.go, which runs before Emit.
//
// Emit's fail-closed panics (an unknown push Kind, an applyCodePartLenFixups
// failure surfaced through getHex/getAsm) are converted to an error here, as
// LowerToStack does for pass 5, so callers such as CompileFromProgram never
// crash with a Go stack trace (F-0327).
func Emit(methods []StackMethod) (result *EmitResult, err error) {
	defer recoverEmitPanic(&result, &err)
	ctx := newEmitContext()

	// Filter to public methods (exclude constructor)
	var publicMethods []StackMethod
	for _, m := range methods {
		if m.Name != "constructor" {
			publicMethods = append(publicMethods, m)
		}
	}

	if len(publicMethods) == 0 {
		return &EmitResult{ScriptHex: "", ScriptAsm: "", ConstructorSlots: nil, CodeSeparatorIndex: -1}, nil
	}

	// R-010 / CL-BUG-091: a contract that authenticates a `_codePart` witness
	// gets ONE OP_CODESEPARATOR, and it goes at offset 1 of the locking script,
	// behind a single OP_NOP. Contracts with no `_codePart` keep the pre-R-010
	// per-method separators (emitted by lowerCheckPreimage) instead.
	//
	// The separator used to be emitted per method, at the method's entry, which
	// kept the preimage small but hid the dispatch preamble and every preceding
	// method body from scriptCode — and those hidden bytes are exactly the ones
	// the spender-supplied `_codePart` witness claims to reproduce. With the
	// separator near the front, scriptCode == lockingScript[2:], so the script
	// can pin `_codePart` byte for byte (see emitCodePartAuthentication in
	// stack.go).
	//
	// Offset 1, not 0: implementations that store "index of the last executed
	// OP_CODESEPARATOR" in a zero-initialised field cannot tell "separator at
	// offset 0" from "no separator seen" and fall back to the whole script. The
	// BSV go-sdk interpreter does exactly this (thread.subScript:
	// `if t.lastCodeSep > 0 { skip = t.lastCodeSep + 1 }`), while Bitcoin
	// Core's pbegincodehash is a true position. Offset 1 keeps every
	// implementation on the same side of that guard, and costs one byte.
	needsCodeSep := false
	for _, m := range publicMethods {
		if m.NeedsCodeSeparator {
			needsCodeSep = true
			break
		}
	}
	if needsCodeSep {
		if err := ctx.emitOpcode("OP_NOP"); err != nil {
			return nil, err
		}
		if err := ctx.emitOpcode("OP_CODESEPARATOR"); err != nil {
			return nil, err
		}
	}

	if len(publicMethods) == 1 {
		// Single public method — no dispatch needed
		for i := range publicMethods[0].Ops {
			if err := emitStackOp(&publicMethods[0].Ops[i], ctx); err != nil {
				return nil, err
			}
		}
	} else {
		// Multiple public methods — emit dispatch table
		if err := emitMethodDispatch(publicMethods, ctx); err != nil {
			return nil, err
		}
	}

	return &EmitResult{
		ScriptHex:            ctx.getHex(),
		ScriptAsm:            ctx.getAsm(),
		ConstructorSlots:     ctx.constructorSlots,
		CodeSepIndexSlots:    ctx.codeSepIndexSlots,
		CodePartLenSlots:     ctx.codePartLenSlots,
		CodeSeparatorIndex:   ctx.codeSeparatorIndex,
		CodeSeparatorIndices: ctx.codeSeparatorIndices,
		SourceMap:            ctx.sourceMap,
		RawScriptSpans:       ctx.rawScriptSpans,
	}, nil
}

// recoverEmitPanic turns a panic raised while emitting into an error and
// drops any partial result.
func recoverEmitPanic(result **EmitResult, err *error) {
	if r := recover(); r != nil {
		*result = nil
		*err = fmt.Errorf("emit failed: %v", r)
	}
}

// emitMethodDispatch emits a method selector preamble for multi-method contracts.
func emitMethodDispatch(methods []StackMethod, ctx *emitContext) error {
	for i, method := range methods {
		isLast := i == len(methods)-1

		if !isLast {
			if err := ctx.emitOpcode("OP_DUP"); err != nil {
				return err
			}
			ctx.emitPush(bigIntPush(int64(i)))
			if err := ctx.emitOpcode("OP_NUMEQUAL"); err != nil {
				return err
			}
			if err := ctx.emitOpcode("OP_IF"); err != nil {
				return err
			}
			if err := ctx.emitOpcode("OP_DROP"); err != nil {
				return err
			}
		} else {
			// Last method — verify the index matches (fail-closed for invalid selectors)
			ctx.emitPush(bigIntPush(int64(i)))
			if err := ctx.emitOpcode("OP_NUMEQUALVERIFY"); err != nil {
				return err
			}
		}

		for j := range method.Ops {
			if err := emitStackOp(&method.Ops[j], ctx); err != nil {
				return err
			}
		}

		if !isLast {
			if err := ctx.emitOpcode("OP_ELSE"); err != nil {
				return err
			}
		}
	}

	// Close all nested OP_IF/OP_ELSE blocks
	for i := 0; i < len(methods)-1; i++ {
		if err := ctx.emitOpcode("OP_ENDIF"); err != nil {
			return err
		}
	}

	return nil
}

// EmitMethod emits a single method's ops. Useful for testing.
func EmitMethod(method *StackMethod) (result *EmitResult, err error) {
	defer recoverEmitPanic(&result, &err)
	ctx := newEmitContext()
	for i := range method.Ops {
		if err := emitStackOp(&method.Ops[i], ctx); err != nil {
			return nil, err
		}
	}
	return &EmitResult{
		ScriptHex:            ctx.getHex(),
		ScriptAsm:            ctx.getAsm(),
		ConstructorSlots:     ctx.constructorSlots,
		CodeSepIndexSlots:    ctx.codeSepIndexSlots,
		CodePartLenSlots:     ctx.codePartLenSlots,
		CodeSeparatorIndex:   ctx.codeSeparatorIndex,
		CodeSeparatorIndices: ctx.codeSeparatorIndices,
		SourceMap:            ctx.sourceMap,
		RawScriptSpans:       ctx.rawScriptSpans,
	}, nil
}
