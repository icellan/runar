/**
 * Pass 6: Emit — converts Stack IR to Bitcoin Script bytes (hex string).
 *
 * Walks the StackOp list and encodes each operation as one or more Bitcoin
 * Script opcodes, producing both a hex-encoded script and a human-readable
 * ASM representation.
 */

import type {
  StackProgram,
  StackMethod,
  StackOp,
} from '../ir/index.js';
import type { SourceMapping } from '../ir/index.js';
import {
  byteToHex,
  bytesToHex,
  encodeScriptNumber,
  encodePushData,
  encodePushBigIntHex,
} from './push-encoding.js';

// ---------------------------------------------------------------------------
// Opcode table
// ---------------------------------------------------------------------------

export const OPCODES: Record<string, number> = {
  'OP_0': 0x00,
  'OP_FALSE': 0x00,
  'OP_PUSHDATA1': 0x4c,
  'OP_PUSHDATA2': 0x4d,
  'OP_PUSHDATA4': 0x4e,
  'OP_1NEGATE': 0x4f,
  'OP_1': 0x51,
  'OP_TRUE': 0x51,
  'OP_2': 0x52,
  'OP_3': 0x53,
  'OP_4': 0x54,
  'OP_5': 0x55,
  'OP_6': 0x56,
  'OP_7': 0x57,
  'OP_8': 0x58,
  'OP_9': 0x59,
  'OP_10': 0x5a,
  'OP_11': 0x5b,
  'OP_12': 0x5c,
  'OP_13': 0x5d,
  'OP_14': 0x5e,
  'OP_15': 0x5f,
  'OP_16': 0x60,
  'OP_NOP': 0x61,
  'OP_IF': 0x63,
  'OP_NOTIF': 0x64,
  'OP_ELSE': 0x67,
  'OP_ENDIF': 0x68,
  'OP_VERIFY': 0x69,
  'OP_RETURN': 0x6a,
  'OP_TOALTSTACK': 0x6b,
  'OP_FROMALTSTACK': 0x6c,
  'OP_2DROP': 0x6d,
  'OP_2DUP': 0x6e,
  'OP_3DUP': 0x6f,
  'OP_2OVER': 0x70,
  'OP_2ROT': 0x71,
  'OP_2SWAP': 0x72,
  'OP_IFDUP': 0x73,
  'OP_DEPTH': 0x74,
  'OP_DROP': 0x75,
  'OP_DUP': 0x76,
  'OP_NIP': 0x77,
  'OP_OVER': 0x78,
  'OP_PICK': 0x79,
  'OP_ROLL': 0x7a,
  'OP_ROT': 0x7b,
  'OP_SWAP': 0x7c,
  'OP_TUCK': 0x7d,
  'OP_CAT': 0x7e,
  'OP_SPLIT': 0x7f,
  'OP_NUM2BIN': 0x80,
  'OP_BIN2NUM': 0x81,
  'OP_SIZE': 0x82,
  'OP_AND': 0x84,
  'OP_OR': 0x85,
  'OP_XOR': 0x86,
  'OP_EQUAL': 0x87,
  'OP_EQUALVERIFY': 0x88,
  'OP_1ADD': 0x8b,
  'OP_1SUB': 0x8c,
  'OP_2MUL': 0x8d, // Chronicle: multiply by 2
  'OP_2DIV': 0x8e, // Chronicle: divide by 2
  'OP_NEGATE': 0x8f,
  'OP_ABS': 0x90,
  'OP_NOT': 0x91,
  'OP_0NOTEQUAL': 0x92,
  'OP_ADD': 0x93,
  'OP_SUB': 0x94,
  'OP_MUL': 0x95,
  'OP_DIV': 0x96,
  'OP_MOD': 0x97,
  'OP_LSHIFT': 0x98,
  'OP_RSHIFT': 0x99,
  'OP_BOOLAND': 0x9a,
  'OP_BOOLOR': 0x9b,
  'OP_NUMEQUAL': 0x9c,
  'OP_NUMEQUALVERIFY': 0x9d,
  'OP_NUMNOTEQUAL': 0x9e,
  'OP_LESSTHAN': 0x9f,
  'OP_GREATERTHAN': 0xa0,
  'OP_LESSTHANOREQUAL': 0xa1,
  'OP_GREATERTHANOREQUAL': 0xa2,
  'OP_MIN': 0xa3,
  'OP_MAX': 0xa4,
  'OP_WITHIN': 0xa5,
  'OP_RIPEMD160': 0xa6,
  'OP_SHA1': 0xa7,
  'OP_SHA256': 0xa8,
  'OP_HASH160': 0xa9,
  'OP_HASH256': 0xaa,
  'OP_CODESEPARATOR': 0xab,
  'OP_CHECKSIG': 0xac,
  'OP_CHECKSIGVERIFY': 0xad,
  'OP_CHECKMULTISIG': 0xae,
  'OP_CHECKMULTISIGVERIFY': 0xaf,
  'OP_SUBSTR': 0xb3, // Chronicle: substring
  'OP_LEFT': 0xb4,   // Chronicle: left N chars
  'OP_RIGHT': 0xb5,  // Chronicle: right N chars
  'OP_LSHIFTNUM': 0xb6, // Chronicle: numeric left-shift
  'OP_RSHIFTNUM': 0xb7, // Chronicle: numeric right-shift
  'OP_INVERT': 0x83,
};

// ---------------------------------------------------------------------------
// Reverse lookup: opcode byte → name (for disassembly / ASM output)
// ---------------------------------------------------------------------------

const OPCODE_NAMES: Map<number, string> = new Map();
// Populate with preferred names (avoid aliases like OP_FALSE/OP_TRUE)
for (const [name, byte] of Object.entries(OPCODES)) {
  // Skip aliases — prefer the numeric name for OP_0/OP_1
  if (name === 'OP_FALSE' || name === 'OP_TRUE') continue;
  if (!OPCODE_NAMES.has(byte)) {
    OPCODE_NAMES.set(byte, name);
  }
}

// ---------------------------------------------------------------------------
// Emit result
// ---------------------------------------------------------------------------

export interface ConstructorSlot {
  paramIndex: number;
  byteOffset: number;
}

export interface CodeSepIndexSlot {
  /** Byte offset of the OP_0 placeholder in the template script */
  byteOffset: number;
  /** The template-relative codeSeparatorIndex value this placeholder represents */
  codeSepIndex: number;
}

/**
 * N-051 — a `verify_code_part_len` length field whose value is only known at
 * deploy time (a readonly constructor arg of variable width is baked into the
 * code part). The SDK overwrites the 4 bytes at `byteOffset` with the deployed
 * code-part length, little-endian.
 */
export interface CodePartLenSlot {
  /** Byte offset, in the TEMPLATE script, of the first of the 4 little-endian
   *  length bytes (the byte after the `04` push opcode). */
  byteOffset: number;
}

/**
 * Byte range produced by a `raw_script` ANF node. The bytes are emitted
 * verbatim by `emitRawBytes`; the static analyzer reads these spans so it
 * can skip the contents (which are opaque, peephole-barrier-protected,
 * and not guaranteed to form a well-formed opcode stream).
 */
export interface RawScriptSpan {
  offset: number;
  length: number;
  inArity: number;
  outArity: number;
}

export interface EmitResult {
  /** Hex-encoded Bitcoin Script */
  scriptHex: string;
  /** Human-readable ASM representation */
  scriptAsm: string;
  /** Source mappings (opcode index → source location) */
  sourceMap: SourceMapping[];
  /** Byte offsets of constructor parameter placeholders */
  constructorSlots: ConstructorSlot[];
  /** Byte offsets of codeSepIndex placeholders in the script (OP_0 placeholders
   *  that the SDK must replace with the adjusted codeSeparatorIndex). */
  codeSepIndexSlots: CodeSepIndexSlot[];
  /** N-051 — `verify_code_part_len` length fields the SDK patches at deploy
   *  time with the deployed code-part length. Absent when every pin is exact
   *  at compile time. */
  codePartLenSlots?: CodePartLenSlot[];
  /** Byte offset of OP_CODESEPARATOR in the script (undefined if not present).
   *  For multi-method contracts, this is the LAST separator's offset. */
  codeSeparatorIndex?: number;
  /** Per-method OP_CODESEPARATOR byte offsets, in method emission order.
   *  Index 0 = first public method, index 1 = second, etc. */
  codeSeparatorIndices?: number[];
  /** Byte ranges produced by raw_script ANF nodes (opaque to the analyzer). */
  rawScriptSpans?: RawScriptSpan[];
}

// ---------------------------------------------------------------------------
// Push-value encoding (re-exported from push-encoding.ts via local wrapper)
// ---------------------------------------------------------------------------

/**
 * Encode a push value (bigint, boolean, or Uint8Array) as Bitcoin Script
 * bytes plus a human-readable ASM disassembly tag.
 *
 * Uses the shared low-level encoders in `push-encoding.ts` so the array-
 * form `asm({ body: [OP_DUP, push(...)] })` parser can produce byte-
 * identical output to a hand-written hex string body.
 */
function encodePushValue(value: Uint8Array | bigint | boolean): { hex: string; asm: string } {
  if (typeof value === 'boolean') {
    if (value) {
      return { hex: '51', asm: 'OP_TRUE' };
    }
    return { hex: '00', asm: 'OP_FALSE' };
  }

  if (typeof value === 'bigint') {
    return encodePushBigInt(value);
  }

  // Uint8Array — raw data
  if (value.length === 0) {
    return { hex: '00', asm: 'OP_0' };
  }
  // MINIMALDATA: single-byte values 1-16 must use OP_1..OP_16, 0x81 must use OP_1NEGATE.
  // Note: 0x00 is NOT converted to OP_0 because OP_0 pushes empty [] not [0x00].
  if (value.length === 1) {
    const b = value[0]!;
    if (b >= 1 && b <= 16) return { hex: byteToHex(0x50 + b), asm: `OP_${b}` };
    if (b === 0x81) return { hex: '4f', asm: 'OP_1NEGATE' };
  }
  const encoded = encodePushData(value);
  const hex = bytesToHex(encoded);
  return { hex, asm: `<${bytesToHex(value)}>` };
}

/**
 * Encode a bigint push, using small integer opcodes where possible.
 *
 * Returns a `{ hex, asm }` tuple — the hex bytes come from the shared
 * `encodePushBigIntHex` helper so the emit pass and the array-form
 * parser both produce the same bytes for the same bigint.
 */
function encodePushBigInt(n: bigint): { hex: string; asm: string } {
  if (n === 0n) {
    return { hex: '00', asm: 'OP_0' };
  }
  if (n === -1n) {
    return { hex: '4f', asm: 'OP_1NEGATE' };
  }
  if (n >= 1n && n <= 16n) {
    return { hex: encodePushBigIntHex(n), asm: `OP_${n}` };
  }
  const numBytes = encodeScriptNumber(n);
  return { hex: encodePushBigIntHex(n), asm: `<${bytesToHex(numBytes)}>` };
}

/**
 * Number of script opcodes in a raw byte span, a push with its data counting
 * as one. This is the parse every script interpreter does, so it is what the
 * source map's `opcodeIndex` has to agree with (F-0197). The span may be any
 * bytes: a push whose length or data runs past the end of the span counts as
 * one opcode and takes the rest of it.
 */
function countOpcodes(bytes: Uint8Array): number {
  let count = 0;
  for (let i = 0; i < bytes.length; count++) {
    const op = bytes[i++]!;
    if (op >= 0x01 && op <= 0x4b) {
      i += op;
      continue;
    }
    // OP_PUSHDATA1/2/4: a 1/2/4-byte little-endian length, then the data.
    const lenBytes = op === 0x4c ? 1 : op === 0x4d ? 2 : op === 0x4e ? 4 : 0;
    let len = 0;
    for (let k = 0; k < lenBytes; k++) len += (bytes[i + k] ?? 0) * 256 ** k;
    i += lenBytes + len;
  }
  return count;
}

// ---------------------------------------------------------------------------
// Emit context — accumulates hex and ASM output
// ---------------------------------------------------------------------------

class EmitContext {
  private hexParts: string[] = [];
  private asmParts: string[] = [];
  private opcodeIndex = 0;
  private byteLength = 0;
  readonly sourceMap: SourceMapping[] = [];
  readonly constructorSlots: ConstructorSlot[] = [];
  readonly codeSepIndexSlots: CodeSepIndexSlot[] = [];
  /** N-051 — pin length fields the SDK patches at deploy time. */
  readonly codePartLenSlots: CodePartLenSlot[] = [];
  /** R-095 — `verify_code_part_len` length fields awaiting back-patch. */
  private readonly codePartLenFixups: {
    valueByteOffset: number;
    asmIndex: number;
    delta: number;
  }[] = [];
  /** Byte offset of the last OP_CODESEPARATOR (undefined if none emitted) */
  codeSeparatorIndex?: number;
  /** Per-method OP_CODESEPARATOR byte offsets (in method emission order) */
  readonly codeSeparatorIndices: number[] = [];
  /** Byte ranges produced by raw_bytes StackOps (asm({...}) calls). */
  readonly rawScriptSpans: RawScriptSpan[] = [];

  appendHex(hex: string): void {
    this.hexParts.push(hex);
    this.byteLength += hex.length / 2;
  }

  appendAsm(asm: string): void {
    this.asmParts.push(asm);
  }

  nextOpcodeIndex(): number {
    return this.opcodeIndex++;
  }

  private pendingSourceLoc: { file: string; line: number; column: number } | undefined;

  /** Set source location to attach to the next emitted opcode(s). */
  setSourceLoc(loc: { file: string; line: number; column: number } | undefined): void {
    this.pendingSourceLoc = loc;
  }

  private recordSourceMapping(): void {
    if (this.pendingSourceLoc) {
      this.sourceMap.push({
        opcodeIndex: this.opcodeIndex,
        sourceFile: this.pendingSourceLoc.file,
        line: this.pendingSourceLoc.line,
        column: this.pendingSourceLoc.column,
      });
    }
  }

  emitOpcode(name: string): void {
    const byte = OPCODES[name];
    if (byte === undefined) {
      throw new Error(`Unknown opcode: ${name}`);
    }
    if (name === 'OP_CODESEPARATOR') {
      this.codeSeparatorIndex = this.byteLength;
      this.codeSeparatorIndices.push(this.byteLength);
    }
    this.recordSourceMapping();
    this.appendHex(byteToHex(byte));
    this.appendAsm(name);
    this.nextOpcodeIndex();
  }

  emitPush(value: Uint8Array | bigint | boolean): void {
    const { hex, asm } = encodePushValue(value);
    this.recordSourceMapping();
    this.appendHex(hex);
    this.appendAsm(asm);
    this.nextOpcodeIndex();
  }

  emitPlaceholder(paramIndex: number, _paramName: string): void {
    const byteOffset = this.byteLength;
    this.recordSourceMapping();
    this.appendHex('00'); // OP_0 placeholder byte
    this.appendAsm('OP_0');
    this.nextOpcodeIndex();
    this.constructorSlots.push({ paramIndex, byteOffset });
  }

  /**
   * R-095 — emit the 9-byte `SIZE(_codePart)` pin and register its length
   * field for back-patching.
   *
   *     OP_DUP <04 LL LL LL LL> OP_BIN2NUM (OP_NUMEQUAL|OP_GREATERTHANOREQUAL) OP_VERIFY
   *
   * `LL LL LL LL` is a fixed-width little-endian field, not a minimal Script
   * number push: the value being patched IS the length of the script that
   * contains it, so a width that varied with the value would be
   * self-referential. `OP_BIN2NUM` normalises the fixed-width field back to a
   * minimal Script number so the comparison is numeric.
   *
   * `exact` is known here (the stack lowerer resolved it once every method had
   * been lowered), so only the four length bytes need patching.
   *
   * N-051 — the comparison is ALWAYS an equality. It used to degrade to
   * OP_GREATERTHANOREQUAL when a variable-width readonly arg made the deployed
   * length unknown here, and a lower bound lets a spender claim a TRUNCATED
   * `_codePart` that ends at any 0x6a byte inside the baked value (clause 8b's
   * `rest[0] == 0x6a` is then satisfied by the script's own bytes), planting
   * attacker-chosen code in the continuation. When the length is not exact at
   * compile time, the field is recorded as a `codePartLenSlots` entry and the
   * SDK writes the real deployed code-part length into it at deploy time. The
   * template keeps the compile-time lower bound, so an SDK that does not patch
   * produces a contract whose honest spends fail (funds stuck), never one that
   * accepts a truncated code part.
   */
  emitVerifyCodePartLen(delta: number, exact: boolean): void {
    this.emitOpcode('OP_DUP');
    // +1 skips the single-byte push header the 4-byte data push carries.
    const valueByteOffset = this.byteLength + 1;
    const asmIndex = this.asmParts.length;
    this.emitPush(new Uint8Array(4));
    this.emitOpcode('OP_BIN2NUM');
    this.emitOpcode('OP_NUMEQUAL');
    this.emitOpcode('OP_VERIFY');
    this.codePartLenFixups.push({ valueByteOffset, asmIndex, delta });
    if (!exact) this.codePartLenSlots.push({ byteOffset: valueByteOffset });
  }

  /**
   * Deploy-time byte growth contributed by the codeSepIndex placeholders.
   *
   * Each is a 1-byte OP_0 in the template that the SDK replaces with a push of
   * the adjusted separator index. Post-R-010 that index is always 1 (see
   * N-032: the separator sits at offset 1 and no constructor slot precedes
   * it), which bakes as the single opcode byte OP_1 — zero growth. The guard
   * is not decoration: if the separator ever moves, the pin's arithmetic goes
   * silently wrong and every honest spend of a variable-length-state contract
   * becomes unspendable, so fail loudly instead.
   */
  private codeSepIndexGrowth(): number {
    let growth = 0;
    for (const slot of this.codeSepIndexSlots) {
      if (slot.codeSepIndex !== 1) {
        throw new Error(
          `emit: codeSepIndex placeholder resolves to ${slot.codeSepIndex}, not 1. ` +
            `The verify_code_part_len pin assumes the post-R-010 layout (a single ` +
            `OP_CODESEPARATOR at offset 1, so the placeholder bakes as OP_1 and adds ` +
            `no bytes). Recompute the placeholder growth before moving the separator.`,
        );
      }
    }
    return growth;
  }

  emitCodeSepIndexPlaceholder(): void {
    const byteOffset = this.byteLength;
    const codeSepIndex = this.codeSeparatorIndex ?? 0;
    this.recordSourceMapping();
    this.appendHex('00'); // OP_0 placeholder byte
    this.appendAsm('OP_0');
    this.nextOpcodeIndex();
    this.codeSepIndexSlots.push({ byteOffset, codeSepIndex });
  }

  /**
   * Write a verbatim byte span emitted by a raw_bytes StackOp.
   *
   * No re-encoding takes place — the bytes go out as supplied. ASM column
   * shows `<raw N bytes>` so the human-readable disassembly is honest about
   * the opacity. Source-map gets a single entry for the whole span, at its
   * first opcode; the opcode index then moves past every opcode in the span
   * (F-0197).
   *
   * Records a `RawScriptSpan` capturing the span's offset, length, and the
   * declared stack-effect arities so the static analyzer can treat the
   * span as one opaque stack-effect step.
   */
  emitRawBytes(bytes: Uint8Array, inArity: number, outArity: number): void {
    if (bytes.length === 0) return;
    const offset = this.byteLength;
    this.recordSourceMapping();
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i]!.toString(16).padStart(2, '0');
    }
    this.appendHex(hex);
    this.appendAsm(`<raw ${bytes.length} bytes>`);
    this.opcodeIndex += countOpcodes(bytes);
    this.rawScriptSpans.push({
      offset,
      length: bytes.length,
      inArity,
      outArity,
    });
  }

  /**
   * R-095 — resolve every `verify_code_part_len` length field.
   *
   * Runs once the whole script has been emitted, because the value each field
   * carries is the DEPLOYED length of the very script it sits in:
   *
   *     deployedCodeLen = emitted template length
   *                     + growth of the constructor-arg placeholders (`delta`)
   *                     + growth of the codeSepIndex placeholders (0)
   *
   * Idempotent: it overwrites a fixed-width field rather than splicing, so the
   * script's length never changes and re-running produces the same bytes.
   */
  private applyCodePartLenFixups(): void {
    if (this.codePartLenFixups.length === 0) return;
    const codeSepGrowth = this.codeSepIndexGrowth();
    let hex = this.hexParts.join('');
    for (const fixup of this.codePartLenFixups) {
      const deployedLen = this.byteLength + fixup.delta + codeSepGrowth;
      if (deployedLen < 0 || deployedLen > 0x7fffffff) {
        throw new Error(`emit: code part length ${deployedLen} does not fit the 4-byte pin field`);
      }
      let le = '';
      for (let i = 0; i < 4; i++) {
        le += byteToHex((deployedLen >>> (8 * i)) & 0xff);
      }
      const start = fixup.valueByteOffset * 2;
      hex = hex.slice(0, start) + le + hex.slice(start + 8);
      this.asmParts[fixup.asmIndex] = `<${le}>`;
    }
    this.hexParts = [hex];
  }

  getHex(): string {
    this.applyCodePartLenFixups();
    return this.hexParts.join('');
  }

  getAsm(): string {
    this.applyCodePartLenFixups();
    return this.asmParts.join(' ');
  }
}

// ---------------------------------------------------------------------------
// Emit a single StackOp
// ---------------------------------------------------------------------------

function emitStackOp(op: StackOp, ctx: EmitContext): void {
  emitOps([op], ctx);
}

/** Where an arm of an if-op being emitted by `emitOps` came from. */
interface EmitFrame {
  ops: StackOp[];
  next: number;
  /** 'then' / 'else': an if-op's arm, closed by OP_ELSE / OP_ENDIF. */
  arm: 'root' | 'then' | 'else';
  /** For a 'then' arm: the if-op's else arm, emitted after it. */
  elseOps?: StackOp[];
}

/**
 * Emit `root` in order, descending into if-op arms on an explicit stack.
 *
 * N-264: this used to recurse (`emitStackOp` -> `emitIf` -> `emitStackOp`),
 * one level per nested if-op. Private methods are inlined, so a chain of D
 * helpers each calling the next under K nested ifs nests D*K if-ops, and the
 * recursion overflowed the JS stack at D=127 x 120. Each op is emitted in the
 * same order with the same source-location bookkeeping as before: an op's
 * location is set before it, cleared after it, and an if-op's OP_ELSE /
 * OP_ENDIF are emitted under whatever location its last arm op left.
 */
function emitOps(root: StackOp[], ctx: EmitContext): void {
  const stack: EmitFrame[] = [{ ops: root, next: 0, arm: 'root' }];
  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;
    if (frame.next < frame.ops.length) {
      const op = frame.ops[frame.next++]!;
      // Propagate source location from StackOp to the emit context
      const loc = (op as { sourceLoc?: { file: string; line: number; column: number } }).sourceLoc;
      if (loc) {
        ctx.setSourceLoc(loc);
      }
      if (op.op === 'if') {
        // Emit an if/else/endif structure: the arms follow on the stack.
        ctx.emitOpcode('OP_IF');
        stack.push({ ops: op.then, next: 0, arm: 'then', elseOps: op.else });
        continue;
      }
      emitLeafOp(op, ctx);
      // Clear after emitting so the location doesn't leak to the next op
      ctx.setSourceLoc(undefined);
      continue;
    }
    stack.pop();
    if (frame.arm === 'root') continue;
    if (frame.arm === 'then' && frame.elseOps && frame.elseOps.length > 0) {
      ctx.emitOpcode('OP_ELSE');
      stack.push({ ops: frame.elseOps, next: 0, arm: 'else' });
      continue;
    }
    ctx.emitOpcode('OP_ENDIF');
    // The if-op is done: clear its location like any other op's.
    ctx.setSourceLoc(undefined);
  }
}

/** Emit one op that is not an if-op. */
function emitLeafOp(op: Exclude<StackOp, { op: 'if' }>, ctx: EmitContext): void {
  switch (op.op) {
    case 'push':
      ctx.emitPush(op.value);
      break;

    case 'dup':
      ctx.emitOpcode('OP_DUP');
      break;

    case 'swap':
      ctx.emitOpcode('OP_SWAP');
      break;

    case 'roll':
      ctx.emitOpcode('OP_ROLL');
      break;

    case 'pick':
      ctx.emitOpcode('OP_PICK');
      break;

    case 'drop':
      ctx.emitOpcode('OP_DROP');
      break;

    case 'nip':
      ctx.emitOpcode('OP_NIP');
      break;

    case 'over':
      ctx.emitOpcode('OP_OVER');
      break;

    case 'rot':
      ctx.emitOpcode('OP_ROT');
      break;

    case 'tuck':
      ctx.emitOpcode('OP_TUCK');
      break;

    case 'opcode':
      ctx.emitOpcode(op.code);
      break;

    case 'placeholder':
      ctx.emitPlaceholder(op.paramIndex, op.paramName);
      break;

    case 'verify_code_part_len':
      // R-095: pin SIZE(_codePart) against the code part's own deployed byte
      // length. Fixed-width field, back-patched after the whole script exists.
      ctx.emitVerifyCodePartLen(op.delta, op.exact);
      break;

    case 'push_codesep_index':
      // Emit an OP_0 placeholder that the SDK will replace with the adjusted
      // codeSeparatorIndex at runtime. The adjustment accounts for constructor
      // arg substitution which can shift byte offsets in the script.
      ctx.emitCodeSepIndexPlaceholder();
      break;

    case 'raw_bytes':
      // Opaque opcode-byte span from a raw_script ANF node. Written verbatim,
      // no re-encoding. The peephole optimizer treats this op as a hard
      // barrier so its bytes never get rewritten. The in/out arity declared
      // on the StackOp is recorded into the artifact's rawScriptSpans so the
      // analyzer can carry stack-effect across the span without walking it.
      ctx.emitRawBytes(op.bytes, op.in_arity, op.out_arity);
      break;
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Emit a StackProgram as Bitcoin Script hex and ASM.
 *
 * For contracts with multiple public methods, the emitter generates a
 * method dispatch preamble that checks a function selector (the first
 * argument pushed by the spending transaction) and branches to the
 * corresponding method body.
 */
export function emit(program: StackProgram): EmitResult {
  const ctx = new EmitContext();

  const publicMethods = program.methods.filter(m => m.name !== 'constructor');

  if (publicMethods.length === 0) {
    // Only constructor — emit nothing (no spending paths)
    return {
      scriptHex: '',
      scriptAsm: '',
      sourceMap: [],
      constructorSlots: [],
      codeSepIndexSlots: [],
    };
  }

  // R-010 / CL-BUG-091: a contract that authenticates a `_codePart` witness
  // gets ONE OP_CODESEPARATOR, and it goes near the front of the locking
  // script.
  //
  // The gate is `_codePart`, not "verifies a preimage": widening `scriptCode`
  // for a contract that never touches `_codePart` buys no security and moves
  // any user `checkSig` to the far side of the separator, which the SDK's
  // stateless signing path (which signs over the FULL script) does not expect.
  //
  // The separator used to be emitted per method, at the method's entry, which
  // kept the preimage small but hid the dispatch preamble and every preceding
  // method body from `scriptCode` — and those hidden bytes are exactly the
  // ones the spender-supplied `_codePart` witness claims to reproduce. With
  // the separator at the start of the script, `scriptCode` covers everything
  // after it (`lockingScript[2:]` with the layout below), so the script can
  // pin `_codePart` byte for byte (see `emitCodePartAuthentication` in
  // 05-stack-lower.ts).
  //
  // The separator sits at offset 1, behind a single OP_NOP, NOT at offset 0.
  // Offset 0 is a booby trap: implementations that store "index of the last
  // executed OP_CODESEPARATOR" in a zero-initialised field cannot distinguish
  // "separator at offset 0" from "no separator seen", and fall back to the
  // whole script. The BSV go-sdk interpreter does exactly this
  // (`thread.subScript`: `if t.lastCodeSep > 0 { skip = t.lastCodeSep + 1 }`),
  // while Bitcoin Core's `pbegincodehash` is a true position and yields
  // `script[1:]`. Emitting at offset 1 keeps every implementation on the same
  // side of that guard, and costs one byte.
  if (publicMethods.some(m => m.needsCodeSeparator)) {
    ctx.emitOpcode('OP_NOP');
    ctx.emitOpcode('OP_CODESEPARATOR');
  }

  if (publicMethods.length === 1) {
    // Single public method — no dispatch needed, emit its ops directly.
    const method = publicMethods[0]!;
    for (const op of method.ops) {
      emitStackOp(op, ctx);
    }
  } else {
    // Multiple public methods — emit a dispatch table.
    // The last scriptSig argument is the method index (0, 1, 2...).
    // We use a chain of OP_IF / OP_ELSE to select the right method.
    emitMethodDispatch(publicMethods, ctx);
  }

  return {
    scriptHex: ctx.getHex(),
    scriptAsm: ctx.getAsm(),
    sourceMap: ctx.sourceMap,
    constructorSlots: ctx.constructorSlots,
    codeSepIndexSlots: ctx.codeSepIndexSlots,
    codePartLenSlots: ctx.codePartLenSlots.length > 0 ? ctx.codePartLenSlots : undefined,
    codeSeparatorIndex: ctx.codeSeparatorIndex,
    codeSeparatorIndices: ctx.codeSeparatorIndices.length > 0 ? ctx.codeSeparatorIndices : undefined,
    rawScriptSpans: ctx.rawScriptSpans.length > 0 ? ctx.rawScriptSpans : undefined,
  };
}

/**
 * Emit method dispatch for multiple public methods.
 *
 * The spending transaction pushes the method index as the topmost
 * scriptSig element. We compare against each index and branch.
 *
 * Pattern:
 *   <methodIdx> OP_0 OP_NUMEQUAL OP_IF <method0_ops> OP_ELSE
 *               OP_1 OP_NUMEQUAL OP_IF <method1_ops> OP_ELSE ...
 */
function emitMethodDispatch(methods: StackMethod[], ctx: EmitContext): void {
  for (let i = 0; i < methods.length; i++) {
    const method = methods[i]!;
    const isLast = i === methods.length - 1;

    if (!isLast) {
      // Duplicate the method index for comparison
      ctx.emitOpcode('OP_DUP');
      ctx.emitPush(BigInt(i));
      ctx.emitOpcode('OP_NUMEQUAL');
      ctx.emitOpcode('OP_IF');
      // Drop the method index since we matched
      ctx.emitOpcode('OP_DROP');
    } else {
      // Last method — verify the index matches (fail-closed for invalid selectors)
      ctx.emitPush(BigInt(i));
      ctx.emitOpcode('OP_NUMEQUALVERIFY');
    }

    for (const op of method.ops) {
      emitStackOp(op, ctx);
    }

    if (!isLast) {
      ctx.emitOpcode('OP_ELSE');
    }
  }

  // Close all the nested OP_IF/OP_ELSE blocks
  for (let i = 0; i < methods.length - 1; i++) {
    ctx.emitOpcode('OP_ENDIF');
  }
}

/**
 * Emit a single method's ops and return the result.
 * Useful for testing individual methods.
 */
export function emitMethod(method: StackMethod): EmitResult {
  const ctx = new EmitContext();
  for (const op of method.ops) {
    emitStackOp(op, ctx);
  }
  return {
    scriptHex: ctx.getHex(),
    scriptAsm: ctx.getAsm(),
    sourceMap: ctx.sourceMap,
    constructorSlots: ctx.constructorSlots,
    codeSepIndexSlots: ctx.codeSepIndexSlots,
    codePartLenSlots: ctx.codePartLenSlots.length > 0 ? ctx.codePartLenSlots : undefined,
    rawScriptSpans: ctx.rawScriptSpans.length > 0 ? ctx.rawScriptSpans : undefined,
  };
}
