import { describe, it, expect } from 'vitest';
import { stackDelta } from '../passes/stack-op-effects.js';
import type { StackOp } from '../ir/stack-ir.js';

// F-0623 (CL-BUG-378) — `stackDelta` scored every raw byte span as +1 and the
// code-part length check as -1. `raw_bytes` declares its own arity, and
// `verify_code_part_len` (OP_DUP <len> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY) leaves
// the stack as it was.

const raw = (in_arity: number, out_arity: number): StackOp => ({ op: 'raw_bytes', bytes: new Uint8Array([0x61]), in_arity, out_arity });

describe('F-0623: stackDelta', () => {
  it.each([[1, 1, 0], [0, 1, 1], [2, 0, -2], [0, 2, 2]])('raw_bytes %i -> %i is %i', (i, o, delta) => {
    expect(stackDelta([raw(i, o)])).toBe(delta);
  });

  it('verify_code_part_len is 0', () => {
    expect(stackDelta([{ op: 'verify_code_part_len', delta: 0, exact: true }])).toBe(0);
  });
});
