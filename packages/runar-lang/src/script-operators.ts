// ---------------------------------------------------------------------------
// Script semantics for the operators of a contract that runs as plain
// TypeScript (F-0199)
// ---------------------------------------------------------------------------
// The compiler lowers `<< >> & | ^ ~` to opcodes that work on the operand's
// script-number BYTES: `5n & 256n` is 0n in JavaScript and aborts on chain.
// JavaScript cannot overload operators, so the Vite plugin in `./vitest.ts`
// rewrites the operators in contract classes into calls to `scriptOperators`,
// and the contract base classes refuse a class that was not rewritten.
// ---------------------------------------------------------------------------

export function encodeScriptNumber(n: bigint): number[] {
  if (n === 0n) return [];
  const negative = n < 0n;
  let abs = negative ? -n : n;
  const bytes: number[] = [];
  while (abs > 0n) {
    bytes.push(Number(abs & 0xffn));
    abs >>= 8n;
  }
  if (bytes[bytes.length - 1]! & 0x80) {
    bytes.push(negative ? 0x80 : 0x00);
  } else if (negative) {
    bytes[bytes.length - 1]! |= 0x80;
  }
  return bytes;
}

export function decodeScriptNumber(bytes: number[] | Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  const last = bytes[bytes.length - 1]!;
  const negative = (last & 0x80) !== 0;
  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]!);
  }
  if (negative) {
    const signBit = 1n << BigInt(bytes.length * 8 - 1);
    result = -(result ^ signBit);
  }
  return result;
}

const toHex = (bytes: number[]) => bytes.map((b) => b.toString(16).padStart(2, '0')).join('');

/**
 * What an operator left on the stack when its bytes are not a minimal script
 * number, e.g. `1n >> 1n`, the byte 00. Another byte operator, `num2bin` and
 * `pack` take it. Reading it as a number throws, as the script fails there.
 */
export class RawNumber {
  constructor(readonly bytes: readonly number[]) {}

  [Symbol.toPrimitive](): never {
    throw new Error(
      `non-minimally encoded script number ${toHex([...this.bytes])}: ` +
        'the script fails when it reads this value as a number',
    );
  }
}

/** The number OP_NUM2BIN and OP_BIN2NUM (`pack`) take: they accept a raw item. */
export function num2binOperand(value: unknown): bigint {
  return value instanceof RawNumber ? decodeScriptNumber([...value.bytes]) : (value as bigint);
}

type Item = bigint | RawNumber;

const isItem = (v: unknown): v is Item => typeof v === 'bigint' || v instanceof RawNumber;
const bytesOf = (v: Item) => (typeof v === 'bigint' ? encodeScriptNumber(v) : [...v.bytes]);

function toItem(bytes: number[]): Item {
  const n = decodeScriptNumber(bytes);
  return toHex(encodeScriptNumber(n)) === toHex(bytes) ? n : new RawNumber(bytes);
}

function numberOf(v: unknown): bigint {
  if (typeof v === 'bigint') return v;
  if (v instanceof RawNumber) return v[Symbol.toPrimitive]();
  throw new Error(`a Rúnar integer is a bigint, not ${typeof v}`);
}

function hexBytes(hex: string): number[] {
  if (!/^([0-9a-fA-F]{2})*$/.test(hex)) throw new Error('a ByteString operand must be hex');
  return (hex.match(/../g) ?? []).map((b) => parseInt(b, 16));
}

function bitwise(op: string, a: number[], b: number[]): number[] {
  if (a.length !== b.length) {
    throw new Error(`${op}: operands of ${a.length} and ${b.length} bytes; the opcode needs equal lengths`);
  }
  return a.map((x, i) => (op === '&' ? x & b[i]! : op === '|' ? x | b[i]! : x ^ b[i]!));
}

// OP_LSHIFT / OP_RSHIFT: the bytes are one big-endian bit string that keeps its
// length.
function shift(op: string, bytes: number[], count: bigint): number[] {
  if (count < 0n) throw new Error(`${op}: negative shift count`);
  const width = BigInt(bytes.length * 8);
  if (count >= width) return bytes.map(() => 0);
  let bits = bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
  bits = op === '<<' ? (bits << count) & ((1n << width) - 1n) : bits >> count;
  return bytes.map((_, i) => Number((bits >> (width - 8n * BigInt(i + 1))) & 0xffn));
}

function binary(op: string, a: unknown, b: unknown): unknown {
  switch (op) {
    case '===':
    case '==':
      return isItem(a) && isItem(b) ? numberOf(a) === numberOf(b) : a === b;
    case '!==':
    case '!=':
      return !binary('===', a, b);
  }
  if (typeof a === 'string' && typeof b === 'string') {
    if (op === '+') return a + b;
    if (op === '&' || op === '|' || op === '^') return toHex(bitwise(op, hexBytes(a), hexBytes(b)));
  }
  switch (op) {
    case '&':
    case '|':
    case '^':
      if (isItem(a) && isItem(b)) return toItem(bitwise(op, bytesOf(a), bytesOf(b)));
      break;
    case '<<':
    case '>>':
      if (isItem(a)) return toItem(shift(op, bytesOf(a), numberOf(b)));
      break;
    case '+':
      return numberOf(a) + numberOf(b);
    case '-':
      return numberOf(a) - numberOf(b);
    case '*':
      return numberOf(a) * numberOf(b);
    case '/':
      return numberOf(a) / numberOf(b);
    case '%':
      return numberOf(a) % numberOf(b);
    case '<':
      return numberOf(a) < numberOf(b);
    case '<=':
      return numberOf(a) <= numberOf(b);
    case '>':
      return numberOf(a) > numberOf(b);
    case '>=':
      return numberOf(a) >= numberOf(b);
  }
  throw new Error(`operator ${op} has no Script counterpart for ${typeof a} and ${typeof b}`);
}

function unary(op: string, a: unknown): unknown {
  if (op === '-') return -numberOf(a);
  const invert = (bytes: number[]) => bytes.map((b) => ~b & 0xff);
  if (typeof a === 'string') return toHex(invert(hexBytes(a)));
  if (isItem(a)) return toItem(invert(bytesOf(a)));
  throw new Error(`operator ${op} has no Script counterpart for ${typeof a}`);
}

/**
 * `data[i]`: the unsigned value of one byte of a ByteString, which is a hex
 * string here. The script fails when there is no byte at `i` (F-1420). Anything
 * else, a FixedArray included, keeps JavaScript's element.
 */
function index(object: any, key: unknown): unknown {
  if (typeof object !== 'string' || !(isItem(key) || typeof key === 'number')) return object[key as never];
  const i = typeof key === 'number' ? BigInt(key) : numberOf(key);
  const bytes = hexBytes(object);
  if (i < 0n || i >= BigInt(bytes.length)) {
    throw new Error(`index ${i} is outside a ByteString of ${bytes.length} bytes`);
  }
  return BigInt(bytes[Number(i)]!);
}

// ---------------------------------------------------------------------------
// Contract classes
// ---------------------------------------------------------------------------

const rewritten = new WeakSet<object>();
const running = new WeakSet<object>();

/** State reaches the next spend as plain numbers, whatever its bytes were. */
function settle(holder: Record<string, unknown>): void {
  for (const key of Object.keys(holder)) {
    const v = holder[key];
    if (v instanceof RawNumber) holder[key] = num2binOperand(v);
    else if (Array.isArray(v)) settle(v as unknown as Record<string, unknown>);
  }
}

/** The rewritten source calls this in a static block of every contract class. */
function contract(cls: { prototype: object }): void {
  rewritten.add(cls);
  for (const name of Object.getOwnPropertyNames(cls.prototype)) {
    const d = Object.getOwnPropertyDescriptor(cls.prototype, name)!;
    if (name === 'constructor' || typeof d.value !== 'function') continue;
    const method = d.value as (...args: unknown[]) => unknown;
    d.value = function (this: Record<string, unknown>, ...args: unknown[]) {
      if (running.has(this)) return method.apply(this, args);
      running.add(this);
      try {
        return method.apply(this, args);
      } finally {
        running.delete(this);
        settle(this);
      }
    };
    Object.defineProperty(cls.prototype, name, d);
  }
}

/** Called by the contract base classes: a contract never runs on JavaScript's operators. */
export function requireScriptOperators(cls: { name: string }): void {
  if (rewritten.has(cls)) return;
  throw new Error(
    `${cls.name} runs with JavaScript's operators, which differ from the compiled script. ` +
      "Add scriptOperators() from 'runar-lang/vitest' to the plugins of your Vitest or Vite config, " +
      'or use TestContract from runar-testing, which runs the compiled script',
  );
}

/** What the rewritten source calls. Not for contract authors. */
export const scriptOperators = {
  binary,
  unary,
  index,
  contract,
  /** An argument a builtin reads as a number. */
  number: (a: unknown): unknown => (a instanceof RawNumber ? numberOf(a) : a),
  /** The value of `x++`: the first argument, after the second one assigned. */
  before: (value: unknown, _assigned: unknown): unknown => value,
};
