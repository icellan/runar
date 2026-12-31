//! Pass 6: Emit -- converts Stack IR to Bitcoin Script bytes (hex string).
//!
//! Walks the StackOp list and encodes each operation as one or more Bitcoin
//! Script opcodes, producing both a hex-encoded script and a human-readable
//! ASM representation.

use num_bigint::BigInt;
use serde::{Deserialize, Serialize};

use super::opcodes::opcode_byte;
use super::stack::{PushValue, StackMethod, StackOp};

// ---------------------------------------------------------------------------
// ConstructorSlot
// ---------------------------------------------------------------------------

/// Records the byte offset of a constructor parameter placeholder in the
/// emitted script. The SDK uses these offsets to splice in real values at
/// deployment time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstructorSlot {
    #[serde(rename = "paramIndex")]
    pub param_index: usize,
    #[serde(rename = "byteOffset")]
    pub byte_offset: usize,
}

/// Records the byte offset of a codeSepIndex placeholder (OP_0) in the
/// emitted script. The SDK replaces it with the adjusted codeSeparatorIndex
/// at deployment time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeSepIndexSlot {
    #[serde(rename = "byteOffset")]
    pub byte_offset: usize,
    #[serde(rename = "codeSepIndex")]
    pub code_sep_index: usize,
}

/// N-051 — a `verify_code_part_len` length field whose value is only known at
/// deploy time (a readonly constructor arg of variable width is baked into the
/// code part). The SDK overwrites the 4 bytes at `byte_offset` with the
/// deployed code-part length, little-endian.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodePartLenSlot {
    /// Byte offset, in the TEMPLATE script, of the first of the 4
    /// little-endian length bytes (the byte after the `04` push opcode).
    #[serde(rename = "byteOffset")]
    pub byte_offset: usize,
}

// ---------------------------------------------------------------------------
// RawScriptSpan
// ---------------------------------------------------------------------------

/// Records a byte range produced by a `raw_script` ANF node. The bytes are
/// emitted verbatim by `emit_raw_bytes`; the static analyzer reads these spans
/// so it can skip the contents (which are opaque, peephole-barrier-protected,
/// and not guaranteed to form a well-formed opcode stream).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawScriptSpan {
    pub offset: usize,
    pub length: usize,
    #[serde(rename = "inArity")]
    pub in_arity: usize,
    #[serde(rename = "outArity")]
    pub out_arity: usize,
}

// ---------------------------------------------------------------------------
// SourceMapping
// ---------------------------------------------------------------------------

/// Maps an emitted opcode to a source location.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMapping {
    #[serde(rename = "opcodeIndex")]
    pub opcode_index: usize,
    #[serde(rename = "sourceFile")]
    pub source_file: String,
    pub line: usize,
    pub column: usize,
}

// ---------------------------------------------------------------------------
// EmitResult
// ---------------------------------------------------------------------------

/// The output of the emission pass.
#[derive(Debug, Clone)]
pub struct EmitResult {
    pub script_hex: String,
    pub script_asm: String,
    pub constructor_slots: Vec<ConstructorSlot>,
    pub code_sep_index_slots: Vec<CodeSepIndexSlot>,
    /// N-051 — `verify_code_part_len` length fields the SDK patches at deploy
    /// time with the deployed code-part length. Empty when every pin is exact
    /// at compile time.
    pub code_part_len_slots: Vec<CodePartLenSlot>,
    pub code_separator_index: i64,
    pub code_separator_indices: Vec<usize>,
    /// Source mappings (opcode index to source location).
    pub source_map: Vec<SourceMapping>,
    /// Byte ranges produced by `raw_script` ANF nodes.
    pub raw_script_spans: Vec<RawScriptSpan>,
}

/// Number of script opcodes in a raw byte span, a push with its data counting
/// as one. This is the parse every script interpreter does, so it is what the
/// source map's opcode index has to agree with (F-0197). The span may be any
/// bytes: a push whose length or data runs past the end of the span counts as
/// one opcode and takes the rest of it.
fn count_opcodes(bytes: &[u8]) -> usize {
    let mut count = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let op = bytes[i];
        i += 1;
        count += 1;
        // OP_PUSHDATA1/2/4: a 1/2/4-byte little-endian length, then the data.
        let len_bytes = match op {
            0x01..=0x4b => {
                i += op as usize;
                continue;
            }
            0x4c => 1,
            0x4d => 2,
            0x4e => 4,
            _ => continue,
        };
        let data_len = bytes[i..].iter().take(len_bytes).rev().fold(0usize, |n, b| (n << 8) | *b as usize);
        i = i.saturating_add(len_bytes).saturating_add(data_len);
    }
    count
}

// ---------------------------------------------------------------------------
// Emit context
// ---------------------------------------------------------------------------

struct EmitContext {
    hex_parts: Vec<String>,
    asm_parts: Vec<String>,
    byte_length: usize,
    constructor_slots: Vec<ConstructorSlot>,
    code_sep_index_slots: Vec<CodeSepIndexSlot>,
    /// N-051 — pin length fields the SDK patches at deploy time.
    code_part_len_slots: Vec<CodePartLenSlot>,
    code_separator_index: i64,
    code_separator_indices: Vec<usize>,
    opcode_index: usize,
    source_map: Vec<SourceMapping>,
    /// Pending source location to attach to the next emitted opcode.
    pending_source_loc: Option<crate::ir::SourceLocation>,
    raw_script_spans: Vec<RawScriptSpan>,
    /// R-095 — `verify_code_part_len` length fields awaiting back-patch.
    code_part_len_fixups: Vec<CodePartLenFixup>,
}

/// One fixed-width length field reserved by `VerifyCodePartLen`, to be filled
/// in once the whole script exists.
#[derive(Debug, Clone)]
struct CodePartLenFixup {
    value_byte_offset: usize,
    asm_index: usize,
    delta: i64,
}

impl EmitContext {
    fn new() -> Self {
        EmitContext {
            hex_parts: Vec::new(),
            asm_parts: Vec::new(),
            byte_length: 0,
            constructor_slots: Vec::new(),
            code_sep_index_slots: Vec::new(),
            code_part_len_slots: Vec::new(),
            code_separator_index: -1,
            code_separator_indices: Vec::new(),
            opcode_index: 0,
            source_map: Vec::new(),
            pending_source_loc: None,
            raw_script_spans: Vec::new(),
            code_part_len_fixups: Vec::new(),
        }
    }

    fn append_hex(&mut self, hex: &str) {
        self.byte_length += hex.len() / 2;
        self.hex_parts.push(hex.to_string());
    }

    /// Record a source mapping if a pending source location is set.
    ///
    /// The frontend tracks columns 1-based (that's what compiler diagnostics
    /// print, e.g. `file:line:column`), but the emitted source map uses the
    /// cross-tier convention of **1-based line, 0-based column** — the same
    /// one the TypeScript reference tier emits and that
    /// `conformance/source-map/independent-oracle.ts` verifies by indexing
    /// `lineText[column]`. Convert here, at the source-map emission point, so
    /// diagnostics keep their conventional 1-based columns.
    ///
    /// `saturating_sub` both clamps at 0 (never underflows a `usize`) and
    /// leaves an untracked `line == 0 && column == 0` location as 0/0.
    fn record_source_mapping(&mut self) {
        if let Some(ref loc) = self.pending_source_loc {
            self.source_map.push(SourceMapping {
                opcode_index: self.opcode_index,
                source_file: loc.file.clone(),
                line: loc.line,
                column: loc.column.saturating_sub(1),
            });
        }
    }

    fn emit_opcode(&mut self, name: &str) -> Result<(), String> {
        let byte = opcode_byte(name)
            .ok_or_else(|| format!("unknown opcode: {}", name))?;
        if name == "OP_CODESEPARATOR" {
            self.code_separator_index = self.byte_length as i64;
            self.code_separator_indices.push(self.byte_length);
        }
        self.record_source_mapping();
        self.append_hex(&format!("{:02x}", byte));
        self.asm_parts.push(name.to_string());
        self.opcode_index += 1;
        Ok(())
    }

    fn emit_push(&mut self, value: &PushValue) {
        let (h, a) = encode_push_value(value);
        self.record_source_mapping();
        self.append_hex(&h);
        self.asm_parts.push(a);
        self.opcode_index += 1;
    }

    fn emit_placeholder(&mut self, param_index: usize, _param_name: &str) {
        let byte_offset = self.byte_length;
        self.record_source_mapping();
        self.append_hex("00"); // OP_0 placeholder byte
        self.asm_parts.push("OP_0".to_string());
        self.opcode_index += 1;
        self.constructor_slots.push(ConstructorSlot {
            param_index,
            byte_offset,
        });
    }

    /// Write a verbatim byte span emitted by a `raw_bytes` StackOp.
    ///
    /// No re-encoding takes place — the bytes go out as supplied. The ASM
    /// column shows `<raw N bytes>` so the human-readable disassembly is honest
    /// about the opacity. A `RawScriptSpan` capturing the span's offset,
    /// length, and declared stack-effect arities is recorded so the static
    /// analyzer can treat the span as one opaque stack-effect step.
    ///
    /// The source map gets one entry for the span, at its first opcode; the
    /// opcode index then moves past every opcode in the span (F-0197).
    fn emit_raw_bytes(&mut self, bytes: &[u8], in_arity: usize, out_arity: usize) {
        if bytes.is_empty() {
            return;
        }
        let offset = self.byte_length;
        self.record_source_mapping();
        self.append_hex(&hex::encode(bytes));
        self.asm_parts.push(format!("<raw {} bytes>", bytes.len()));
        self.opcode_index += count_opcodes(bytes);
        self.raw_script_spans.push(RawScriptSpan {
            offset,
            length: bytes.len(),
            in_arity,
            out_arity,
        });
    }

    /// R-095 — emit the 9-byte `SIZE(_codePart)` pin and register its length
    /// field for back-patching.
    ///
    /// ```text
    /// OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY
    /// ```
    ///
    /// `LL LL LL LL` is a fixed-width little-endian field, not a minimal Script
    /// number push: the value being patched IS the length of the script that
    /// contains it, so a width that varied with the value would be
    /// self-referential. `OP_BIN2NUM` normalises the fixed-width field back to a
    /// minimal Script number so the comparison is numeric.
    ///
    /// `exact` is known here (the stack lowerer resolved it once every method
    /// had been lowered), so only the four length bytes need patching.
    ///
    /// N-051 — the comparison is ALWAYS an equality. It used to degrade to
    /// OP_GREATERTHANOREQUAL when a variable-width readonly arg made the
    /// deployed length unknown here, and a lower bound lets a spender claim a
    /// TRUNCATED `_codePart` that ends at any 0x6a byte inside the baked value
    /// (the continuation's `rest[0] == 0x6a` check is then satisfied by the
    /// script's own bytes), planting attacker-chosen code in the continuation.
    /// When the length is not exact at compile time, the field is recorded as a
    /// `codePartLenSlots` entry and the SDK writes the real deployed code-part
    /// length into it at deploy time. The template keeps the compile-time lower
    /// bound, so an SDK that does not patch produces a contract whose honest
    /// spends fail (funds stuck), never one that accepts a truncated code part.
    fn emit_verify_code_part_len(&mut self, delta: i64, exact: bool) -> Result<(), String> {
        self.emit_opcode("OP_DUP")?;
        // +1 skips the single-byte push header the 4-byte data push carries.
        let value_byte_offset = self.byte_length + 1;
        let asm_index = self.asm_parts.len();
        self.emit_push(&PushValue::Bytes(vec![0u8; 4]));
        self.emit_opcode("OP_BIN2NUM")?;
        self.emit_opcode("OP_NUMEQUAL")?;
        self.emit_opcode("OP_VERIFY")?;
        self.code_part_len_fixups.push(CodePartLenFixup {
            value_byte_offset,
            asm_index,
            delta,
        });
        if !exact {
            self.code_part_len_slots.push(CodePartLenSlot { byte_offset: value_byte_offset });
        }
        Ok(())
    }

    /// Deploy-time byte growth contributed by the codeSepIndex placeholders.
    ///
    /// Each is a 1-byte OP_0 in the template that the SDK replaces with a push
    /// of the adjusted separator index. Post-R-010 that index is always 1 (the
    /// separator sits at offset 1 and no constructor slot precedes it), which
    /// bakes as the single opcode byte OP_1 — zero growth. The guard is not
    /// decoration: if the separator ever moves, the pin's arithmetic goes
    /// silently wrong and every honest spend of a variable-length-state
    /// contract becomes unspendable, so fail loudly instead.
    fn code_sep_index_growth(&self) -> Result<i64, String> {
        for slot in &self.code_sep_index_slots {
            if slot.code_sep_index != 1 {
                return Err(format!(
                    "emit: codeSepIndex placeholder resolves to {}, not 1; the \
                     verify_code_part_len pin assumes the post-R-010 layout (a single \
                     OP_CODESEPARATOR at offset 1, so the placeholder bakes as OP_1 and \
                     adds no bytes). Recompute the placeholder growth before moving the \
                     separator.",
                    slot.code_sep_index
                ));
            }
        }
        Ok(0)
    }

    /// R-095 — resolve every `verify_code_part_len` length field.
    ///
    /// Runs once the whole script has been emitted, because the value each
    /// field carries is the DEPLOYED length of the very script it sits in:
    ///
    /// ```text
    /// deployedCodeLen = emitted template length
    ///                 + growth of the constructor-arg placeholders (`delta`)
    ///                 + growth of the codeSepIndex placeholders (0)
    /// ```
    ///
    /// Idempotent: it overwrites a fixed-width field rather than splicing, so
    /// the script's length never changes and re-running produces the same bytes.
    fn apply_code_part_len_fixups(&mut self) -> Result<(), String> {
        if self.code_part_len_fixups.is_empty() {
            return Ok(());
        }
        let code_sep_growth = self.code_sep_index_growth()?;
        let mut hex = self.hex_parts.join("");
        let fixups = self.code_part_len_fixups.clone();
        for fixup in &fixups {
            let deployed_len = self.byte_length as i64 + fixup.delta + code_sep_growth;
            if deployed_len < 0 || deployed_len > 0x7fff_ffff {
                return Err(format!(
                    "emit: code part length {} does not fit the 4-byte pin field",
                    deployed_len
                ));
            }
            let mut le = String::new();
            for i in 0..4 {
                le.push_str(&format!("{:02x}", (deployed_len >> (8 * i)) & 0xff));
            }
            let start = fixup.value_byte_offset * 2;
            hex = format!("{}{}{}", &hex[..start], le, &hex[start + 8..]);
            if fixup.asm_index < self.asm_parts.len() {
                self.asm_parts[fixup.asm_index] = format!("<{}>", le);
            }
        }
        self.hex_parts = vec![hex];
        Ok(())
    }

    fn get_hex(&mut self) -> Result<String, String> {
        self.apply_code_part_len_fixups()?;
        Ok(self.hex_parts.join(""))
    }

    fn get_asm(&mut self) -> Result<String, String> {
        self.apply_code_part_len_fixups()?;
        Ok(self.asm_parts.join(" "))
    }
}

// ---------------------------------------------------------------------------
// Script number encoding
// ---------------------------------------------------------------------------

/// Encode a `BigInt` as a Bitcoin Script number (little-endian,
/// sign-magnitude with the sign bit in the MSB).
///
/// Widened from `i128` so 256-bit constants (e.g. the secp256k1 group
/// order in schnorr-zkp's s-bound assert) survive without truncation.
/// Mirrors `compilers/go/codegen/emit.go::encodeScriptNumber`.
pub fn encode_script_number(n: &num_bigint::BigInt) -> Vec<u8> {
    use num_bigint::Sign;
    if n.sign() == Sign::NoSign {
        return Vec::new();
    }

    let negative = n.sign() == Sign::Minus;
    let mut bytes = n.magnitude().to_bytes_le(); // little-endian byte representation of |n|

    let last_byte = *bytes.last().unwrap();
    if last_byte & 0x80 != 0 {
        bytes.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        let len = bytes.len();
        bytes[len - 1] = last_byte | 0x80;
    }

    bytes
}

// ---------------------------------------------------------------------------
// Push data encoding
// ---------------------------------------------------------------------------

/// Encode raw bytes as a Bitcoin Script push-data operation.
pub fn encode_push_data(data: &[u8]) -> Vec<u8> {
    let len = data.len();

    if len == 0 {
        return vec![0x00]; // OP_0
    }

    // MINIMALDATA: single-byte values 1-16 must use OP_1..OP_16, 0x81 must use OP_1NEGATE.
    // Note: 0x00 is NOT converted to OP_0 because OP_0 pushes empty [] not [0x00].
    if len == 1 {
        let b = data[0];
        if b >= 1 && b <= 16 {
            return vec![0x50 + b]; // OP_1 through OP_16
        }
        if b == 0x81 {
            return vec![0x4f]; // OP_1NEGATE
        }
    }

    if len <= 75 {
        let mut result = vec![len as u8];
        result.extend_from_slice(data);
        return result;
    }

    if len <= 255 {
        let mut result = vec![0x4c, len as u8]; // OP_PUSHDATA1
        result.extend_from_slice(data);
        return result;
    }

    if len <= 65535 {
        let mut result = vec![0x4d, (len & 0xff) as u8, ((len >> 8) & 0xff) as u8]; // OP_PUSHDATA2
        result.extend_from_slice(data);
        return result;
    }

    // OP_PUSHDATA4
    let mut result = vec![
        0x4e,
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        ((len >> 24) & 0xff) as u8,
    ];
    result.extend_from_slice(data);
    result
}

/// Inverse of [`encode_push_data`]. SDKs emit OP_PUSHDATA4 (`0x4e`) for
/// payloads ≥ 65536 bytes (R-168).
pub fn decode_push_data(bytes: &[u8], offset: usize) -> Result<(Vec<u8>, usize), String> {
    if offset >= bytes.len() {
        return Err("decode_push_data: truncated opcode".into());
    }
    let opcode = bytes[offset];
    if opcode <= 75 {
        let end = offset + 1 + opcode as usize;
        if end > bytes.len() {
            return Err(format!("decode_push_data: truncated {opcode}-byte push"));
        }
        return Ok((bytes[offset + 1..end].to_vec(), end));
    }
    if opcode == 0x4c {
        if offset + 2 > bytes.len() {
            return Err("decode_push_data: truncated OP_PUSHDATA1 length".into());
        }
        let n = bytes[offset + 1] as usize;
        let end = offset + 2 + n;
        if end > bytes.len() {
            return Err("decode_push_data: truncated OP_PUSHDATA1 payload".into());
        }
        return Ok((bytes[offset + 2..end].to_vec(), end));
    }
    if opcode == 0x4d {
        if offset + 3 > bytes.len() {
            return Err("decode_push_data: truncated OP_PUSHDATA2 length".into());
        }
        let n = bytes[offset + 1] as usize | (bytes[offset + 2] as usize) << 8;
        let end = offset + 3 + n;
        if end > bytes.len() {
            return Err("decode_push_data: truncated OP_PUSHDATA2 payload".into());
        }
        return Ok((bytes[offset + 3..end].to_vec(), end));
    }
    if opcode == 0x4e {
        if offset + 5 > bytes.len() {
            return Err("decode_push_data: truncated OP_PUSHDATA4 length".into());
        }
        let n = bytes[offset + 1] as usize
            | (bytes[offset + 2] as usize) << 8
            | (bytes[offset + 3] as usize) << 16
            | (bytes[offset + 4] as usize) << 24;
        let end = offset + 5 + n;
        if end > bytes.len() {
            return Err("decode_push_data: truncated OP_PUSHDATA4 payload".into());
        }
        return Ok((bytes[offset + 5..end].to_vec(), end));
    }
    Err(format!(
        "decode_push_data: byte 0x{opcode:02x} is not a push opcode"
    ))
}

/// Encode a push value to hex and asm strings.
fn encode_push_value(value: &PushValue) -> (String, String) {
    match value {
        PushValue::Bool(b) => {
            if *b {
                ("51".to_string(), "OP_TRUE".to_string())
            } else {
                ("00".to_string(), "OP_FALSE".to_string())
            }
        }
        PushValue::Int(n) => encode_push_int(n),
        PushValue::Bytes(bytes) => {
            let encoded = encode_push_data(bytes);
            let h = hex::encode(&encoded);
            if bytes.is_empty() {
                (h, "OP_0".to_string())
            } else {
                (h, format!("<{}>", hex::encode(bytes)))
            }
        }
    }
}

/// Encode an integer push, using small-integer opcodes where possible.
pub fn encode_push_int(n: &num_bigint::BigInt) -> (String, String) {
    use num_bigint::Sign;
    use num_traits::ToPrimitive;

    if n.sign() == Sign::NoSign {
        return ("00".to_string(), "OP_0".to_string());
    }

    // Check for OP_1NEGATE / OP_1..OP_16 — these all fit in i8 so a cheap
    // to_i64() guard suffices before falling through to general encoding.
    if let Some(small) = n.to_i64() {
        if small == -1 {
            return ("4f".to_string(), "OP_1NEGATE".to_string());
        }
        if (1..=16).contains(&small) {
            let opcode = 0x50 + small as u8;
            return (format!("{:02x}", opcode), format!("OP_{}", small));
        }
    }

    let num_bytes = encode_script_number(n);
    let encoded = encode_push_data(&num_bytes);
    (hex::encode(&encoded), format!("<{}>", hex::encode(&num_bytes)))
}

// ---------------------------------------------------------------------------
// Emit a single StackOp
// ---------------------------------------------------------------------------

fn emit_stack_op(op: &StackOp, ctx: &mut EmitContext) -> Result<(), String> {
    emit_ops(std::slice::from_ref(op), ctx)
}

/// Emit `root` in order, descending into if-op arms on an explicit stack.
///
/// N-264: this used to recurse (`emit_stack_op` -> `emit_if` ->
/// `emit_stack_op`), one level per nested if-op. Private methods are inlined,
/// so a chain of D helpers each calling the next under K nested ifs nests D*K
/// if-ops, too deep for a thread stack. Same opcodes in the same order, and
/// the first error stops the emission, as before.
///
/// N-222: an arm op's location comes from its if-op's `then_locs` /
/// `else_locs`, with the TS reference's bookkeeping (`06-emit.ts` `emitOps`):
/// an op's location is set before it when it has one, cleared after it, and
/// an if-op's OP_ELSE / OP_ENDIF are emitted under whatever location its last
/// arm op left. The caller sets the location of `root`'s ops. This used to
/// leave the if-op's location pending across both arms, so every opcode under
/// an `if` was attributed to the `if` statement.
fn emit_ops(root: &[StackOp], ctx: &mut EmitContext) -> Result<(), String> {
    type Loc = Option<crate::ir::SourceLocation>;
    // Each frame: the remaining ops of a list with their locations, and — for
    // an if-op's then-arm — the else-arm still to emit (`None` for the root
    // and for an else-arm).
    struct Frame<'o> {
        ops: std::slice::Iter<'o, StackOp>,
        locs: &'o [Loc],
        next: usize,
        arm: Option<Option<(&'o [StackOp], &'o [Loc])>>,
    }
    let mut stack: Vec<Frame<'_>> = vec![Frame { ops: root.iter(), locs: &[], next: 0, arm: None }];
    while let Some(frame) = stack.last_mut() {
        if let Some(op) = frame.ops.next() {
            let i = frame.next;
            frame.next += 1;
            if frame.arm.is_some() {
                if let Some(Some(loc)) = frame.locs.get(i) {
                    ctx.pending_source_loc = Some(loc.clone());
                }
            }
            if let StackOp::If { then_ops, else_ops, then_locs, else_locs } = op {
                ctx.emit_opcode("OP_IF")?;
                let locs: &[Loc] = if then_locs.len() == then_ops.len() { then_locs } else { &[] };
                let else_locs: &[Loc] = if else_locs.len() == else_ops.len() { else_locs } else { &[] };
                stack.push(Frame {
                    ops: then_ops.iter(),
                    locs,
                    next: 0,
                    arm: Some(Some((&else_ops[..], else_locs))),
                });
            } else {
                emit_leaf_op(op, ctx)?;
                ctx.pending_source_loc = None;
            }
            continue;
        }
        let arm = frame.arm;
        stack.pop();
        match arm {
            // The root list.
            None => {}
            // A then-arm, followed by its else-arm when that is non-empty.
            Some(Some((else_ops, else_locs))) if !else_ops.is_empty() => {
                ctx.emit_opcode("OP_ELSE")?;
                stack.push(Frame { ops: else_ops.iter(), locs: else_locs, next: 0, arm: Some(None) });
            }
            // The if-op is done: clear its location like any other op's.
            Some(_) => {
                ctx.emit_opcode("OP_ENDIF")?;
                ctx.pending_source_loc = None;
            }
        }
    }
    Ok(())
}

/// Emit one op that is not an if-op.
fn emit_leaf_op(op: &StackOp, ctx: &mut EmitContext) -> Result<(), String> {
    match op {
        StackOp::Push(value) => {
            ctx.emit_push(value);
            Ok(())
        }
        StackOp::Dup => ctx.emit_opcode("OP_DUP"),
        StackOp::Swap => ctx.emit_opcode("OP_SWAP"),
        StackOp::Roll { .. } => ctx.emit_opcode("OP_ROLL"),
        StackOp::Pick { .. } => ctx.emit_opcode("OP_PICK"),
        StackOp::Drop => ctx.emit_opcode("OP_DROP"),
        StackOp::Nip => ctx.emit_opcode("OP_NIP"),
        StackOp::Over => ctx.emit_opcode("OP_OVER"),
        StackOp::Rot => ctx.emit_opcode("OP_ROT"),
        StackOp::Tuck => ctx.emit_opcode("OP_TUCK"),
        StackOp::Opcode(code) => ctx.emit_opcode(code),
        StackOp::If { .. } => unreachable!("emit_ops emits if-ops"),
        StackOp::Placeholder {
            param_index,
            param_name,
        } => {
            ctx.emit_placeholder(*param_index, param_name);
            Ok(())
        }
        StackOp::RawBytes {
            bytes,
            in_arity,
            out_arity,
        } => {
            // Opaque opcode-byte span from a raw_script ANF node. Written
            // verbatim with no re-encoding; the declared arities are recorded
            // into the artifact's rawScriptSpans so the analyzer can treat the
            // span as one opaque stack-effect step.
            ctx.emit_raw_bytes(bytes, *in_arity, *out_arity);
            Ok(())
        }
        StackOp::VerifyCodePartLen { delta, exact } => {
            // R-095: pin SIZE(_codePart) against the code part's own deployed
            // byte length. Fixed-width field, back-patched after the whole
            // script exists.
            ctx.emit_verify_code_part_len(*delta, *exact)
        }
        StackOp::PushCodeSepIndex => {
            // Emit an OP_0 placeholder that the SDK will replace with the
            // adjusted codeSeparatorIndex at runtime.
            let code_sep_idx = if ctx.code_separator_index < 0 {
                0i64
            } else {
                ctx.code_separator_index
            };
            let byte_offset = ctx.byte_length;
            ctx.record_source_mapping();
            ctx.append_hex("00"); // OP_0 placeholder
            ctx.asm_parts.push("OP_0".to_string());
            ctx.opcode_index += 1;
            ctx.code_sep_index_slots.push(CodeSepIndexSlot {
                byte_offset,
                code_sep_index: code_sep_idx as usize,
            });
            Ok(())
        }
    }
}


// ---------------------------------------------------------------------------
// Peephole optimization
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Emit a slice of StackMethods as Bitcoin Script hex and ASM.
///
/// For contracts with multiple public methods, generates a method dispatch
/// preamble using OP_IF/OP_ELSE chains.
///
/// Note: peephole optimization (VERIFY combinations, SWAP elimination) is
/// handled by `optimize_stack_ops` in optimizer.rs, which runs before emit.
pub fn emit(methods: &[StackMethod]) -> Result<EmitResult, String> {
    let mut ctx = EmitContext::new();

    // Filter to public methods (exclude constructor). N-264: by reference —
    // cloning a method deep-copied its op tree, recursively, once per nested
    // if-op (D*K deep for a chain of D inlined helpers under K ifs each).
    let public_methods: Vec<&StackMethod> = methods
        .iter()
        .filter(|m| m.name != "constructor")
        .collect();

    if public_methods.is_empty() {
        return Ok(EmitResult {
            script_hex: String::new(),
            script_asm: String::new(),
            constructor_slots: Vec::new(),
            code_sep_index_slots: Vec::new(),
            code_part_len_slots: Vec::new(),
            code_separator_index: -1,
            code_separator_indices: Vec::new(),
            source_map: Vec::new(),
            raw_script_spans: Vec::new(),
        });
    }

    // R-010 / CL-BUG-091: a contract that authenticates a `_codePart` witness
    // gets ONE OP_CODESEPARATOR, at offset 1 of the locking script, behind a
    // single OP_NOP. Contracts with no `_codePart` keep the pre-R-010
    // per-method separators (emitted by lower_check_preimage) instead. Emitting it per method (at the method's entry) hid the dispatch
    // preamble and every preceding method body from scriptCode — exactly the
    // bytes the spender-supplied `_codePart` witness claims to reproduce.
    //
    // Offset 1, not 0: implementations that store "index of the last executed
    // OP_CODESEPARATOR" in a zero-initialised field cannot tell "separator at
    // offset 0" from "no separator seen" and fall back to the whole script (the
    // BSV go-sdk interpreter does exactly this). Offset 1 keeps every
    // implementation on the same side of that guard, and costs one byte.
    if public_methods.iter().any(|m| m.needs_code_separator) {
        ctx.emit_opcode("OP_NOP")?;
        ctx.emit_opcode("OP_CODESEPARATOR")?;
    }

    if public_methods.len() == 1 {
        let m = public_methods[0];
        for (idx, op) in m.ops.iter().enumerate() {
            ctx.pending_source_loc = m.source_locs.get(idx).cloned().flatten();
            emit_stack_op(op, &mut ctx)?;
        }
    } else {
        let refs: Vec<&StackMethod> = public_methods.clone();
        emit_method_dispatch(&refs, &mut ctx)?;
    }

    let script_hex = ctx.get_hex()?;
    let script_asm = ctx.get_asm()?;
    Ok(EmitResult {
        script_hex,
        script_asm,
        constructor_slots: ctx.constructor_slots,
        code_sep_index_slots: ctx.code_sep_index_slots,
        code_part_len_slots: ctx.code_part_len_slots,
        code_separator_index: ctx.code_separator_index,
        code_separator_indices: ctx.code_separator_indices,
        source_map: ctx.source_map,
        raw_script_spans: ctx.raw_script_spans,
    })
}

fn emit_method_dispatch(
    methods: &[&StackMethod],
    ctx: &mut EmitContext,
) -> Result<(), String> {
    for (i, method) in methods.iter().enumerate() {
        let is_last = i == methods.len() - 1;

        if !is_last {
            ctx.emit_opcode("OP_DUP")?;
            ctx.emit_push(&PushValue::Int(BigInt::from(i as i128)));
            ctx.emit_opcode("OP_NUMEQUAL")?;
            ctx.emit_opcode("OP_IF")?;
            ctx.emit_opcode("OP_DROP")?;
        } else {
            // Last method — verify the index matches (fail-closed for invalid selectors)
            ctx.emit_push(&PushValue::Int(BigInt::from(i as i128)));
            ctx.emit_opcode("OP_NUMEQUALVERIFY")?;
        }

        for (idx, op) in method.ops.iter().enumerate() {
            ctx.pending_source_loc = method.source_locs.get(idx).cloned().flatten();
            emit_stack_op(op, ctx)?;
        }
        // F-211: the dispatch opcodes that follow belong to no statement of
        // this method (TS clears after every op in `emitStackOp`).
        ctx.pending_source_loc = None;

        if !is_last {
            ctx.emit_opcode("OP_ELSE")?;
        }
    }

    // Close nested OP_IF/OP_ELSE blocks
    for _ in 0..methods.len() - 1 {
        ctx.emit_opcode("OP_ENDIF")?;
    }

    Ok(())
}

/// Emit a single method's ops. Useful for testing.
pub fn emit_method(method: &StackMethod) -> Result<EmitResult, String> {
    let mut ctx = EmitContext::new();
    for (idx, op) in method.ops.iter().enumerate() {
        ctx.pending_source_loc = method.source_locs.get(idx).cloned().flatten();
        emit_stack_op(op, &mut ctx)?;
    }
    let script_hex = ctx.get_hex()?;
    let script_asm = ctx.get_asm()?;
    Ok(EmitResult {
        script_hex,
        script_asm,
        constructor_slots: ctx.constructor_slots,
        code_sep_index_slots: ctx.code_sep_index_slots,
        code_part_len_slots: ctx.code_part_len_slots,
        code_separator_index: ctx.code_separator_index,
        code_separator_indices: ctx.code_separator_indices,
        source_map: ctx.source_map,
        raw_script_spans: ctx.raw_script_spans,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_emit_placeholder_produces_constructor_slot() {
        let method = StackMethod {
            name: "unlock".to_string(),
            ops: vec![StackOp::Placeholder {
                param_index: 0,
                param_name: "pubKeyHash".to_string(),
            }],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(
            result.constructor_slots.len(),
            1,
            "should produce exactly one constructor slot"
        );
        assert_eq!(result.constructor_slots[0].param_index, 0);
        assert_eq!(result.constructor_slots[0].byte_offset, 0);
    }

    #[test]
    fn test_multiple_placeholders_produce_distinct_byte_offsets() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![
                StackOp::Placeholder {
                    param_index: 0,
                    param_name: "a".to_string(),
                },
                StackOp::Placeholder {
                    param_index: 1,
                    param_name: "b".to_string(),
                },
            ],
            max_stack_depth: 2,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(
            result.constructor_slots.len(),
            2,
            "should produce two constructor slots"
        );

        // First placeholder at byte 0
        assert_eq!(result.constructor_slots[0].param_index, 0);
        assert_eq!(result.constructor_slots[0].byte_offset, 0);

        // Second placeholder at byte 1 (after the first OP_0 byte)
        assert_eq!(result.constructor_slots[1].param_index, 1);
        assert_eq!(result.constructor_slots[1].byte_offset, 1);

        // Byte offsets should be distinct
        assert_ne!(
            result.constructor_slots[0].byte_offset,
            result.constructor_slots[1].byte_offset
        );
    }

    #[test]
    fn test_placeholder_byte_offset_position_is_op_0() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![
                StackOp::Push(PushValue::Int(BigInt::from(42))), // some bytes before
                StackOp::Placeholder {
                    param_index: 0,
                    param_name: "x".to_string(),
                },
            ],
            max_stack_depth: 2,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(result.constructor_slots.len(), 1);

        let slot = &result.constructor_slots[0];
        let hex = &result.script_hex;

        // The byte at the placeholder offset should be "00" (OP_0)
        let byte_hex = &hex[slot.byte_offset * 2..slot.byte_offset * 2 + 2];
        assert_eq!(
            byte_hex, "00",
            "expected OP_0 at placeholder byte offset {}, got '{}' in hex '{}'",
            slot.byte_offset, byte_hex, hex
        );
    }

    #[test]
    fn test_emit_single_method_produces_hex_and_asm() {
        use super::super::optimizer::optimize_stack_ops;

        let method = StackMethod {
            name: "check".to_string(),
            ops: vec![
                StackOp::Push(PushValue::Int(BigInt::from(42))),
                StackOp::Opcode("OP_NUMEQUAL".to_string()),
                StackOp::Opcode("OP_VERIFY".to_string()),
            ],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        // Apply peephole optimization before emit (as the compiler pipeline does)
        let optimized_method = StackMethod {
            name: method.name.clone(),
            ops: optimize_stack_ops(&method.ops),
            max_stack_depth: method.max_stack_depth,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit(&[optimized_method]).expect("emit should succeed");
        assert!(!result.script_hex.is_empty(), "hex should not be empty");
        assert!(!result.script_asm.is_empty(), "asm should not be empty");
        assert!(
            result.script_asm.contains("OP_NUMEQUALVERIFY"),
            "standalone peephole optimizer should combine OP_NUMEQUAL + OP_VERIFY into OP_NUMEQUALVERIFY, got: {}",
            result.script_asm
        );
    }

    #[test]
    fn test_emit_empty_methods_produces_empty_output() {
        let result = emit(&[]).expect("emit with no methods should succeed");
        assert!(
            result.script_hex.is_empty(),
            "empty methods should produce empty hex"
        );
        assert!(
            result.constructor_slots.is_empty(),
            "empty methods should produce no constructor slots"
        );
    }

    #[test]
    fn test_emit_push_bool_values() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![
                StackOp::Push(PushValue::Bool(true)),
                StackOp::Push(PushValue::Bool(false)),
            ],
            max_stack_depth: 2,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        // OP_TRUE = 0x51, OP_FALSE = 0x00
        assert!(
            result.script_hex.starts_with("51"),
            "true should emit 0x51, got: {}",
            result.script_hex
        );
        assert!(
            result.script_hex.ends_with("00"),
            "false should emit 0x00, got: {}",
            result.script_hex
        );
        assert!(result.script_asm.contains("OP_TRUE"));
        assert!(result.script_asm.contains("OP_FALSE"));
    }

    // -----------------------------------------------------------------------
    // Test: byte offset accounts for push-data (placeholder after push has offset > 1)
    // -----------------------------------------------------------------------

    #[test]
    fn test_byte_offset_with_push_data() {
        // Push the number 17 — encoded as 0x01 0x11 (2 bytes: length prefix + value)
        // Then a placeholder at offset 2
        let method = StackMethod {
            name: "check".to_string(),
            ops: vec![
                StackOp::Push(PushValue::Int(BigInt::from(17))), // 2 bytes: 01 11
                StackOp::Placeholder {
                    param_index: 0,
                    param_name: "x".to_string(),
                },
                StackOp::Opcode("OP_ADD".to_string()),
            ],
            max_stack_depth: 2,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(
            result.constructor_slots.len(),
            1,
            "expected 1 constructor slot"
        );

        let slot = &result.constructor_slots[0];
        // Push 17 takes 2 bytes (0x01 length prefix + 0x11 value), so placeholder is at offset 2
        assert_eq!(
            slot.byte_offset, 2,
            "expected byteOffset=2 (after push 17 = 2 bytes), got {}",
            slot.byte_offset
        );
    }

    // -----------------------------------------------------------------------
    // Test: simple opcode sequence produces correct hex
    // -----------------------------------------------------------------------

    #[test]
    fn test_simple_sequence_hex() {
        let method = StackMethod {
            name: "check".to_string(),
            ops: vec![
                StackOp::Opcode("OP_DUP".to_string()),
                StackOp::Opcode("OP_HASH160".to_string()),
            ],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        // OP_DUP = 0x76, OP_HASH160 = 0xa9
        assert_eq!(
            result.script_hex, "76a9",
            "expected hex '76a9' for DUP+HASH160, got: {}",
            result.script_hex
        );
    }

    // -----------------------------------------------------------------------
    // Test: CHECKSIG + VERIFY becomes CHECKSIGVERIFY via peephole optimization
    // -----------------------------------------------------------------------

    #[test]
    fn test_peephole_optimization_applied() {
        use super::super::optimizer::optimize_stack_ops;

        let ops = vec![
            StackOp::Opcode("OP_CHECKSIG".to_string()),
            StackOp::Opcode("OP_VERIFY".to_string()),
            StackOp::Opcode("OP_1".to_string()),
        ];

        let optimized_ops = optimize_stack_ops(&ops);
        let method = StackMethod {
            name: "check".to_string(),
            ops: optimized_ops,
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");

        // After peephole: CHECKSIG + VERIFY -> CHECKSIGVERIFY (0xad), then OP_1 (0x51)
        assert_eq!(
            result.script_hex, "ad51",
            "expected 'ad51' (CHECKSIGVERIFY + OP_1) after peephole, got: {}",
            result.script_hex
        );
        assert!(
            result.script_asm.contains("OP_CHECKSIGVERIFY"),
            "expected OP_CHECKSIGVERIFY in ASM, got: {}",
            result.script_asm
        );
    }

    // -----------------------------------------------------------------------
    // Test: multi-method contract emits OP_IF / OP_ELSE / OP_ENDIF
    // -----------------------------------------------------------------------

    #[test]
    fn test_multi_method_dispatch_produces_if_else() {
        use super::super::stack::lower_to_stack;
        use crate::ir::{ANFBinding, ANFMethod, ANFParam, ANFProgram, ANFValue};

        let program = ANFProgram {
            contract_name: "Multi".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![
                ANFMethod {
                    name: "constructor".to_string(),
                    params: vec![],
                    body: vec![],
                    is_public: false,
                    sighash_type: None,
                },
                ANFMethod {
                    name: "m1".to_string(),
                    params: vec![ANFParam {
                        name: "x".to_string(),
                        param_type: "bigint".to_string(),
                    }],
                    body: vec![
                        ANFBinding {
                            name: "t0".to_string(),
                            value: ANFValue::LoadParam { name: "x".to_string() },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t1".to_string(),
                            value: ANFValue::LoadConst {
                                value: serde_json::Value::Number(serde_json::Number::from(1)),
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t2".to_string(),
                            value: ANFValue::BinOp {
                                op: "===".to_string(),
                                left: "t0".to_string(),
                                right: "t1".to_string(),
                                result_type: None,
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t3".to_string(),
                            value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                            source_loc: None,
                        },
                    ],
                    is_public: true,
                    sighash_type: None,
                },
                ANFMethod {
                    name: "m2".to_string(),
                    params: vec![ANFParam {
                        name: "y".to_string(),
                        param_type: "bigint".to_string(),
                    }],
                    body: vec![
                        ANFBinding {
                            name: "t0".to_string(),
                            value: ANFValue::LoadParam { name: "y".to_string() },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t1".to_string(),
                            value: ANFValue::LoadConst {
                                value: serde_json::Value::Number(serde_json::Number::from(2)),
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t2".to_string(),
                            value: ANFValue::BinOp {
                                op: "===".to_string(),
                                left: "t0".to_string(),
                                right: "t1".to_string(),
                                result_type: None,
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t3".to_string(),
                            value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                            source_loc: None,
                        },
                    ],
                    is_public: true,
                    sighash_type: None,
                },
            ],
        };

        let methods = lower_to_stack(&program).expect("lower_to_stack should succeed");

        // Apply peephole optimization as the compiler pipeline does
        use super::super::optimizer::optimize_stack_ops;
        let optimized: Vec<StackMethod> = methods
            .iter()
            .map(|m| StackMethod {
                name: m.name.clone(),
                ops: optimize_stack_ops(&m.ops),
                max_stack_depth: m.max_stack_depth,
                source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
            })
            .collect();

        let result = emit(&optimized).expect("emit should succeed");

        // Multi-method dispatch should emit OP_IF / OP_ELSE / OP_ENDIF
        assert!(
            result.script_asm.contains("OP_IF"),
            "expected OP_IF in multi-method dispatch, got: {}",
            result.script_asm
        );
        assert!(
            result.script_asm.contains("OP_ELSE"),
            "expected OP_ELSE in multi-method dispatch, got: {}",
            result.script_asm
        );
        assert!(
            result.script_asm.contains("OP_ENDIF"),
            "expected OP_ENDIF in multi-method dispatch, got: {}",
            result.script_asm
        );
    }

    // -----------------------------------------------------------------------
    // Test: byte offset accounts for preceding single-byte opcodes
    // Mirrors Go TestEmit_ByteOffsetAccountsForPrecedingOpcodes
    // -----------------------------------------------------------------------

    #[test]
    fn test_byte_offset_accounts_for_preceding_opcodes() {
        // OP_DUP (1 byte: 0x76) + OP_HASH160 (1 byte: 0xa9) before Placeholder
        // => placeholder should be at byte offset 2
        let method = StackMethod {
            name: "check".to_string(),
            ops: vec![
                StackOp::Opcode("OP_DUP".to_string()),       // 1 byte
                StackOp::Opcode("OP_HASH160".to_string()),   // 1 byte
                StackOp::Placeholder {
                    param_index: 0,
                    param_name: "pubKeyHash".to_string(),
                },
                StackOp::Opcode("OP_EQUALVERIFY".to_string()),
                StackOp::Opcode("OP_CHECKSIG".to_string()),
            ],
            max_stack_depth: 2,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };

        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(result.constructor_slots.len(), 1, "expected 1 constructor slot");

        let slot = &result.constructor_slots[0];
        // OP_DUP (1 byte) + OP_HASH160 (1 byte) = 2 bytes before placeholder
        assert_eq!(
            slot.byte_offset, 2,
            "expected byteOffset=2 (after OP_DUP + OP_HASH160), got {}",
            slot.byte_offset
        );
    }

    // -----------------------------------------------------------------------
    // Test: full P2PKH pipeline produces non-empty script and constructor slots
    // Mirrors Go TestEmit_FullP2PKH
    // -----------------------------------------------------------------------

    #[test]
    fn test_full_p2pkh() {
        use super::super::stack::lower_to_stack;
        use crate::ir::{ANFBinding, ANFMethod, ANFParam, ANFProgram, ANFProperty, ANFValue};

        let program = ANFProgram {
            contract_name: "P2PKH".to_string(),
            parent_class: String::new(),
            properties: vec![ANFProperty {
                name: "pubKeyHash".to_string(),
                prop_type: "Addr".to_string(),
                readonly: true,
                initial_value: None,
                synthetic_array_chain: None,
            }],
            methods: vec![ANFMethod {
                name: "unlock".to_string(),
                params: vec![
                    ANFParam { name: "sig".to_string(), param_type: "Sig".to_string() },
                    ANFParam { name: "pubKey".to_string(), param_type: "PubKey".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "pubKey".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "hash160".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadProp { name: "pubKeyHash".to_string(), preserve: false },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::BinOp {
                            op: "===".to_string(),
                            left: "t1".to_string(),
                            right: "t2".to_string(),
                            result_type: Some("bytes".to_string()),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::Assert { value: "t3".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t5".to_string(),
                        value: ANFValue::LoadParam { name: "sig".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t6".to_string(),
                        value: ANFValue::LoadParam { name: "pubKey".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t7".to_string(),
                        value: ANFValue::Call {
                            func: "checkSig".to_string(),
                            args: vec!["t5".to_string(), "t6".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t8".to_string(),
                        value: ANFValue::Assert { value: "t7".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let stack_methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let result = emit(&stack_methods).expect("emit should succeed");

        assert!(
            !result.script_hex.is_empty(),
            "P2PKH should produce non-empty script hex"
        );
        assert!(
            !result.constructor_slots.is_empty(),
            "P2PKH should have at least one constructor slot for pubKeyHash"
        );
    }

    // -----------------------------------------------------------------------
    // M10: integers 17+ use push prefix (not OP_17 opcode)
    // -----------------------------------------------------------------------

    #[test]
    fn test_m10_integer_17_uses_push_prefix_not_op17() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![StackOp::Push(PushValue::Int(BigInt::from(17)))],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };
        let result = emit_method(&method).expect("emit should succeed");
        // OP_17 would be 0x61. A push-data encoded 17 would be "0111" (length 1, value 0x11).
        assert!(
            !result.script_hex.starts_with("61"),
            "17 should NOT be encoded as OP_17 (0x61); OP_1..OP_16 are for 1–16 only. got: {}",
            result.script_hex
        );
        // Should use push-data prefix: 01 followed by the value byte 11
        assert!(
            result.script_hex.contains("11"),
            "17 (0x11) should appear in the script hex; got: {}",
            result.script_hex
        );
    }

    // -----------------------------------------------------------------------
    // M12: 256-byte data → OP_PUSHDATA2
    // 256-byte array → hex starts with "4d0001"
    // -----------------------------------------------------------------------

    #[test]
    fn test_m12_256_byte_data_uses_pushdata2() {
        let data = vec![0xabu8; 256];
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![StackOp::Push(PushValue::Bytes(data))],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };
        let result = emit_method(&method).expect("emit should succeed");
        // OP_PUSHDATA2 = 0x4d, followed by length in 2 bytes LE: 256 = 0x0001 LE = 00 01
        assert!(
            result.script_hex.starts_with("4d0001"),
            "256-byte push should use OP_PUSHDATA2 prefix '4d0001', got: {}",
            &result.script_hex[..result.script_hex.len().min(12)]
        );
    }

    // -----------------------------------------------------------------------
    // M19: sha256 contract has OP_SHA256 in ASM
    // -----------------------------------------------------------------------

    #[test]
    fn test_m19_sha256_contract_has_op_sha256_in_asm() {
        use super::super::stack::lower_to_stack;
        use crate::ir::{ANFBinding, ANFMethod, ANFParam, ANFProgram, ANFValue};

        let program = ANFProgram {
            contract_name: "Sha256Test".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![ANFParam {
                    name: "data".to_string(),
                    param_type: "ByteString".to_string(),
                }],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "data".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "sha256".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::Assert { value: "t1".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let stack_methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let result = emit(&stack_methods).expect("emit should succeed");
        assert!(
            result.script_asm.contains("OP_SHA256"),
            "sha256() call should produce OP_SHA256 in ASM; got: {}",
            result.script_asm
        );
    }

    // -----------------------------------------------------------------------
    // M21: OP_DUP encodes 0x76
    // -----------------------------------------------------------------------

    #[test]
    fn test_m21_op_dup_encodes_0x76() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![StackOp::Dup],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };
        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(
            result.script_hex, "76",
            "OP_DUP should encode as 0x76; got: {}",
            result.script_hex
        );
    }

    // -----------------------------------------------------------------------
    // M22: OP_SWAP encodes 0x7c
    // -----------------------------------------------------------------------

    #[test]
    fn test_m22_op_swap_encodes_0x7c() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![StackOp::Swap],
            max_stack_depth: 2,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };
        let result = emit_method(&method).expect("emit should succeed");
        assert_eq!(
            result.script_hex, "7c",
            "OP_SWAP should encode as 0x7c; got: {}",
            result.script_hex
        );
    }

    // -----------------------------------------------------------------------
    // M24: if without else → no OP_ELSE
    // -----------------------------------------------------------------------

    #[test]
    fn test_m24_if_without_else_no_op_else() {
        let method = StackMethod {
            name: "test".to_string(),
            ops: vec![StackOp::If {
                then_ops: vec![StackOp::Opcode("OP_DROP".to_string())],
                else_ops: vec![],
                then_locs: Vec::new(),
                else_locs: Vec::new(),
            }],
            max_stack_depth: 1,
            source_locs: vec![],
                uses_code_part: false,
                needs_code_separator: false,
        };
        let result = emit_method(&method).expect("emit should succeed");
        assert!(
            !result.script_asm.contains("OP_ELSE"),
            "if with empty else branch should NOT contain OP_ELSE; got asm: {}",
            result.script_asm
        );
        assert!(
            result.script_asm.contains("OP_IF"),
            "should still contain OP_IF; got asm: {}",
            result.script_asm
        );
    }

    // -----------------------------------------------------------------------
    // M25: single method → no dispatch (no OP_IF for method selection)
    // -----------------------------------------------------------------------

    #[test]
    fn test_m25_single_method_no_dispatch() {
        use super::super::stack::lower_to_stack;
        use crate::ir::{ANFBinding, ANFMethod, ANFParam, ANFProgram, ANFProperty, ANFValue};

        // A program with a single public method (plus constructor) — no method dispatch needed
        let program = ANFProgram {
            contract_name: "Single".to_string(),
            parent_class: String::new(),
            properties: vec![ANFProperty {
                name: "x".to_string(),
                prop_type: "bigint".to_string(),
                readonly: true,
                initial_value: None,
                synthetic_array_chain: None,
            }],
            methods: vec![
                ANFMethod {
                    name: "constructor".to_string(),
                    params: vec![ANFParam {
                        name: "x".to_string(),
                        param_type: "bigint".to_string(),
                    }],
                    body: vec![],
                    is_public: false,
                    sighash_type: None,
                },
                ANFMethod {
                    name: "check".to_string(),
                    params: vec![ANFParam {
                        name: "v".to_string(),
                        param_type: "bigint".to_string(),
                    }],
                    body: vec![
                        ANFBinding {
                            name: "t0".to_string(),
                            value: ANFValue::LoadParam { name: "v".to_string() },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t1".to_string(),
                            value: ANFValue::LoadProp { name: "x".to_string(), preserve: false },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t2".to_string(),
                            value: ANFValue::BinOp {
                                op: "===".to_string(),
                                left: "t0".to_string(),
                                right: "t1".to_string(),
                                result_type: None,
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t3".to_string(),
                            value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                            source_loc: None,
                        },
                    ],
                    is_public: true,
                    sighash_type: None,
                },
            ],
        };

        let stack_methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let result = emit(&stack_methods).expect("emit should succeed");

        // With a single public method, there should be no OP_IF method dispatch
        // (the dispatch table is only needed for 2+ public methods)
        assert!(
            !result.script_asm.contains("OP_IF"),
            "single public method should NOT produce OP_IF dispatch; got asm: {}",
            result.script_asm
        );
    }

    // -------------------------------------------------------------------------
    // encode_script_number: Bitcoin Script sign-magnitude boundary values
    // -------------------------------------------------------------------------

    #[test]
    fn test_encode_script_number_boundaries() {
        // (value, expected_hex_of_raw_bytes)
        // Zero returns an empty Vec (the push layer maps that to OP_0 = 0x00),
        // so its expected hex is the empty string.
        let cases: &[(i128, &str)] = &[
            (0, ""),
            (1, "01"),
            (-1, "81"),
            (127, "7f"),
            (-127, "ff"),
            (128, "8000"),
            (-128, "8080"),
            (32767, "ff7f"),
            (32768, "008000"),
            (2147483647, "ffffff7f"),
            (2147483648, "0000008000"),
        ];

        for &(val, expected_hex) in cases {
            let raw = encode_script_number(&BigInt::from(val as i128));
            let got_hex = hex::encode(&raw);
            assert_eq!(
                got_hex, expected_hex,
                "encode_script_number({}) = {:?} (hex: {:?}), want {:?}",
                val, raw, got_hex, expected_hex
            );
        }
    }

    // -------------------------------------------------------------------------
    // encode_push_data: boundary values
    // -------------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Test: raw_script ANF JSON round-trip — load, lower, emit; the emitted hex
    // must contain the input bytes verbatim, and a RawScriptSpan must be
    // recorded. Mirrors Go's TestEmit_RawScriptRoundTrip.
    // -----------------------------------------------------------------------

    #[test]
    fn test_emit_raw_script_round_trip() {
        use super::super::stack::{lower_to_stack, StackOp};
        use crate::ir::loader::load_ir_from_str;

        // A minimal UnsafeSmartContract `unlock` method whose body is a single
        // raw_script binding (the ANF shape produced by `asm({...})`). Bytes
        // "5152935987" = OP_1 OP_2 OP_ADD OP_3 OP_EQUAL — an arbitrary opaque
        // span the emitter must write verbatim.
        const RAW_HEX: &str = "5152935987";
        let ir_json = format!(
            r#"{{
                "contractName": "Anyone",
                "properties": [],
                "methods": [
                    {{
                        "name": "unlock",
                        "params": [],
                        "isPublic": true,
                        "body": [
                            {{ "name": "t0", "value": {{ "kind": "raw_script", "bytes": "{}", "in_arity": 0, "out_arity": 1 }} }}
                        ]
                    }}
                ]
            }}"#,
            RAW_HEX
        );

        let program = load_ir_from_str(&ir_json).expect("load_ir_from_str should succeed");

        // Round-trip the loaded IR: in_arity 0 must survive.
        match &program.methods[0].body[0].value {
            crate::ir::ANFValue::RawScript { bytes, in_arity, out_arity } => {
                assert_eq!(bytes, RAW_HEX, "loaded raw_script bytes");
                assert_eq!(*in_arity, 0, "loaded raw_script in_arity");
                assert_eq!(*out_arity, 1, "loaded raw_script out_arity");
            }
            other => panic!("expected RawScript binding, got {:?}", other),
        }

        let methods = lower_to_stack(&program).expect("lower_to_stack should succeed");

        // The lowered method must contain exactly one raw_bytes op carrying the
        // decoded bytes.
        let mut raw_ops = 0;
        for m in &methods {
            for op in &m.ops {
                if let StackOp::RawBytes { bytes, in_arity, out_arity } = op {
                    raw_ops += 1;
                    assert_eq!(hex::encode(bytes), RAW_HEX, "raw_bytes op bytes");
                    assert_eq!(*in_arity, 0, "raw_bytes op in_arity");
                    assert_eq!(*out_arity, 1, "raw_bytes op out_arity");
                }
            }
        }
        assert_eq!(raw_ops, 1, "expected exactly 1 raw_bytes op");

        let result = emit(&methods).expect("emit should succeed");

        // The emitted hex must equal the input bytes verbatim (single-method
        // contract, no dispatch preamble).
        assert_eq!(result.script_hex, RAW_HEX, "emitted hex must be verbatim");

        // A RawScriptSpan covering the whole span must be recorded.
        assert_eq!(result.raw_script_spans.len(), 1, "expected 1 RawScriptSpan");
        let span = &result.raw_script_spans[0];
        assert_eq!(span.offset, 0, "span offset");
        assert_eq!(span.length, RAW_HEX.len() / 2, "span length");
        assert_eq!(span.in_arity, 0, "span in_arity");
        assert_eq!(span.out_arity, 1, "span out_arity");
    }

    #[test]
    fn test_encode_push_data_boundaries() {
        // (data_len, expected_prefix_hex)
        let cases: &[(usize, &str)] = &[
            // 75 bytes: direct push — single length byte 0x4b = 75
            (75, "4b"),
            // 76 bytes: OP_PUSHDATA1 (0x4c) + length byte 0x4c = 76
            (76, "4c4c"),
            // 255 bytes: OP_PUSHDATA1 (0x4c) + length byte 0xff = 255
            (255, "4cff"),
            // 256 bytes: OP_PUSHDATA2 (0x4d) + 2-byte LE length 0x0001 = 256
            (256, "4d0001"),
        ];

        for &(data_len, want_prefix) in cases {
            let data = vec![0xabu8; data_len];
            let encoded = encode_push_data(&data);
            let got = hex::encode(&encoded);
            assert!(
                got.starts_with(want_prefix),
                "encode_push_data({} bytes) hex prefix = {:?}, want prefix {:?} (full hex starts: {})",
                data_len,
                &got[..got.len().min(20)],
                want_prefix,
                &got[..got.len().min(12)],
            );
        }
    }

    #[test]
    fn test_decode_push_data_pushdata4_roundtrip() {
        let payload = vec![0x5au8; 65536];
        let encoded = encode_push_data(&payload);
        assert_eq!(encoded[0], 0x4e, "encode must use OP_PUSHDATA4");
        let (got, next) = decode_push_data(&encoded, 0).expect("decode");
        assert_eq!(next, encoded.len());
        assert_eq!(got, payload);
    }

    // -----------------------------------------------------------------------
    // Exact-byte goldens (T-10 from
    // audits/cross-language-completeness-20260514.md §5.2).
    //
    // The inline emit tests above check opcode-presence (`assert!(hex.contains("ac"))`)
    // or length, not byte sequences — byte correctness rests on the cross-tier
    // golden harness. These tests pin the exact hex for three representative
    // contracts under fold-OFF, matching the checked-in conformance goldens
    // (e.g. `conformance/tests/basic-p2pkh/expected-script.hex` = "76a90088ac")
    // and the TS peer assertions in `06-emit.test.ts` describe block
    // "exact-byte goldens (T-10)". A drift in any pre-emit pass surfaces here
    // as a localized regression instead of an opaque cross-tier mismatch.
    // -----------------------------------------------------------------------

    fn compile_to_fold_off_hex(source: &str, file_name: &str) -> String {
        let opts = crate::CompileOptions {
            disable_constant_folding: true,
            ..Default::default()
        };
        let artifact = crate::compile_from_source_str_with_options(source, Some(file_name), &opts)
            .expect("compile should succeed");
        artifact.script
    }

    #[test]
    fn test_p2pkh_exact_byte_golden() {
        // Canonical P2PKH locking script (fold-OFF). The 0x00 byte is the
        // OP_0 placeholder for the constructor `pubKeyHash` slot — the SDK
        // splices the real 20-byte address in at deploy time. Matches
        // conformance/tests/basic-p2pkh/expected-script.hex byte-for-byte.
        let source = r#"
            import { SmartContract, assert, PubKey, Sig, Addr, hash160, checkSig } from 'runar-lang';
            class P2PKH extends SmartContract {
              readonly pubKeyHash: Addr;
              constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
              public unlock(sig: Sig, pubKey: PubKey) {
                assert(hash160(pubKey) === this.pubKeyHash);
                assert(checkSig(sig, pubKey));
              }
            }
        "#;
        let hex = compile_to_fold_off_hex(source, "P2PKH.runar.ts");
        assert_eq!(hex, "76a90088ac");
    }

    #[test]
    fn test_minimal_checksig_exact_byte_golden() {
        // Smallest signature-gated contract. Emits OP_0 (placeholder for
        // `owner: PubKey`) + OP_CHECKSIG = "00ac".
        let source = r#"
            import { SmartContract, assert, checkSig, PubKey, Sig } from 'runar-lang';
            class Owned extends SmartContract {
              readonly owner: PubKey;
              constructor(owner: PubKey) { super(owner); this.owner = owner; }
              public unlock(sig: Sig): void {
                assert(checkSig(sig, this.owner));
              }
            }
        "#;
        let hex = compile_to_fold_off_hex(source, "Owned.runar.ts");
        assert_eq!(hex, "00ac");
    }

    #[test]
    fn test_stateful_counter_exact_byte_golden() {
        // Stateful contract with implicit txPreimage + state-continuation +
        // change-output plumbing. The asserted hex covers the R-010 script
        // prologue (OP_NOP OP_CODESEPARATOR — `61ab` — at offsets 0 and 1, one
        // separator for the whole locking script rather than one per method)
        // and the `_codePart` authentication it enables, the BIP-143 generator
        // pubkey
        // (0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798),
        // the GAP-302 sighash-type pin (OP_SIZE 4 OP_SUB OP_SPLIT OP_NIP
        // OP_BIN2NUM <0x41> OP_NUMEQUALVERIFY, right after checkPreimage), and
        // the addOutput serialization path. Cross-checked against the TS peer
        // test in `06-emit.test.ts` (exact-byte goldens describe block).
        let source = r#"
            import { StatefulSmartContract, assert } from 'runar-lang';
            class Counter extends StatefulSmartContract {
              count: bigint;
              constructor(count: bigint) { super(count); this.count = count; }
              public increment(): void {
                this.count = this.count + 1n;
                this.addOutput(1000n, this.count);
              }
            }
        "#;
        // NOTE (BUG-100): the checkPreimage tail is now a fixed opaque raw_bytes
        // blob (the long `517f7b7b7c7e`-heavy region), so OP_CHECKSIG lives INSIDE
        // that blob rather than as a discrete tail opcode, and the stateful
        // unlocking script no longer carries the `_opPushTxSig` witness push.
        //
        // NOTE (#116): the change-output segment is now gated behind a runtime
        // `_changeAmount != 0` guard (the `00787c9c9163 ... 67007b7577687e`
        // OP_IF/ELSE/ENDIF wrapper around the `1976a914..88ac` P2PKH change
        // output), so an exact-cover call (change 0) validates. These bytes are
        // byte-identical to the post-#116 TS reference.
        let hex = compile_to_fold_off_hex(source, "Counter.runar.ts");
        // #180 / #213 (PR B): re-pinned to the TS reference; the `_changePKH`
        // entry width gate (`52 79 82 01 14 9d 75`) follows the `61ab` prologue.
        let expected = concat!(
            "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f",
            "517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e",
            "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e",
            "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba0",
            "48afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d949593",
            "7782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82",
            "927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f",
            "82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e",
            "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e",
            "7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b",
            "16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503",
            "508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f63",
            "75677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c",
            "7f82599d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c",
            "947f758258947f758258947f7781768b7702e803785679016a7e7c58807e827602fd009f6352",
            "80517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe",
            "7c7e675980587f7501ff7c7e6868687c7e7c58807c7e547a547a00787c9c9163041976a9147b",
            "7e0288ac7e7c58807c7e67007b7577687eaa7b820128947f7701207f75877777",
        );
        assert_eq!(hex, expected);
    }

    // F-0197: the source map's opcode index counted a whole raw byte span (the
    // checkPreimage binding block, an asm() body) as one opcode, while every
    // consumer counts script opcodes, so every later mapping pointed too early.
    //
    // What this proves: the op after a raw span gets the index of the opcode it is
    // in the script, for pushes of every encoding and for truncated bodies. The
    // same table is in all seven tiers.
    // What it does not prove: the other tiers, or the line/column of a mapping.
    #[test]
    fn f0197_raw_span_advances_opcode_index_per_opcode() {
        let loc = |line| Some(crate::ir::SourceLocation { file: "C.runar.ts".to_string(), line, column: 1 });
        for (span, count) in [
            ("51", 1usize),
            ("515293", 3usize),
            ("004f75", 3usize),
            ("0351525375", 2usize), // direct push whose data looks like opcodes
            ("4c02515175", 2usize),
            ("4d0200515175", 2usize),
            ("4e02000000515175", 2usize),
            ("055151", 1usize), // truncated pushes run to the end of the span
            ("514c", 2usize),
            ("4d01", 1usize),
            ("4dffff51", 1usize),
            ("4e0000", 1usize),
            ("4effffffff51", 1usize),
        ] {
            let method = StackMethod {
                name: "m".to_string(),
                ops: vec![
                    StackOp::RawBytes { bytes: hex::decode(span).unwrap(), in_arity: 0, out_arity: 0 },
                    StackOp::Opcode("OP_ADD".to_string()),
                ],
                max_stack_depth: 0,
                source_locs: vec![loc(1), loc(2)],
                uses_code_part: false,
                needs_code_separator: false,
            };
            let result = emit_method(&method).expect("emit");
            assert_eq!(result.script_hex, format!("{span}93"));
            // One mapping for the whole span, at its first opcode.
            let got: Vec<_> = result.source_map.iter().map(|m| (m.opcode_index, m.line)).collect();
            assert_eq!(got, [(0, 1), (count, 2)], "{span}");
        }
    }
}
