import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { ScriptVM, decodeScriptNumber, hexToBytes, bytesToHex } from '../vm/index.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Node's digest, the reference the engine's hash opcodes are checked against. */
const sha = (algorithm: 'sha256' | 'ripemd160', data: Buffer): Buffer =>
  createHash(algorithm).update(data).digest();

function stackTopNum(hex: string): bigint {
  const vm = new ScriptVM();
  const result = vm.executeHex(hex);
  // F-0378: an aborted script leaves whatever was on the stack at the abort.
  // Reading that as an answer lets an emitter that dies with a truthy item on
  // top pass an "accepts" test, so an evaluation error is a hard failure here.
  if (result.error !== undefined) throw new Error(`script aborted: ${result.error}`);
  if (result.stack.length === 0) {
    throw new Error(`Stack is empty after executing: ${hex}`);
  }
  return decodeScriptNumber(result.stack[result.stack.length - 1]!);
}

// ---------------------------------------------------------------------------
// OP_ADD: OP_1 OP_1 OP_ADD = 0x51 0x51 0x93
// ---------------------------------------------------------------------------

describe('ScriptVM: arithmetic', () => {
  it('OP_1 OP_1 OP_ADD yields 2', () => {
    // OP_1 = 0x51, OP_ADD = 0x93
    const result = stackTopNum('515193');
    expect(result).toBe(2n);
  });

  it('OP_2 OP_3 OP_ADD yields 5', () => {
    // OP_2 = 0x52, OP_3 = 0x53, OP_ADD = 0x93
    const result = stackTopNum('525393');
    expect(result).toBe(5n);
  });

  it('OP_1 OP_1 OP_SUB yields 0', () => {
    // OP_SUB = 0x94
    const result = stackTopNum('515194');
    expect(result).toBe(0n);
  });

  it('OP_3 OP_2 OP_MUL yields 6', () => {
    // OP_MUL = 0x95
    const result = stackTopNum('535295');
    expect(result).toBe(6n);
  });
});

// ---------------------------------------------------------------------------
// OP_DUP OP_HASH160
// ---------------------------------------------------------------------------

describe('ScriptVM: DUP HASH160 pattern', () => {
  it('OP_DUP OP_HASH160 leaves two items on stack', () => {
    // Push 1 byte of data (0x01 = push 1 byte, 0xab = data), then OP_DUP (0x76), OP_HASH160 (0xa9)
    const vm = new ScriptVM();
    const result = vm.executeHex('01ab76a9');
    expect(result.stack.length).toBe(2);
    // First item is the original data
    expect(bytesToHex(result.stack[0]!)).toBe('ab');
    // Second item is the hash160 of 0xab (20 bytes)
    expect(result.stack[1]!.length).toBe(20);
  });
});

// ---------------------------------------------------------------------------
// OP_IF / OP_ELSE / OP_ENDIF
// ---------------------------------------------------------------------------

describe('ScriptVM: OP_IF / OP_ELSE / OP_ENDIF', () => {
  it('takes true branch when OP_1 is on stack', () => {
    // OP_1 OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF
    // 0x51 0x63 0x51 0x67 0x00 0x68
    const vm = new ScriptVM();
    const result = vm.executeHex('516351670068');
    expect(result.success).toBe(true);
    expect(decodeScriptNumber(result.stack[result.stack.length - 1]!)).toBe(1n);
  });

  it('takes false branch when OP_0 is on stack', () => {
    // OP_0 OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF
    // 0x00 0x63 0x51 0x67 0x00 0x68
    const vm = new ScriptVM();
    const result = vm.executeHex('006351670068');
    expect(result.success).toBe(false); // OP_0 is falsy
    expect(decodeScriptNumber(result.stack[result.stack.length - 1]!)).toBe(0n);
  });
});

// ---------------------------------------------------------------------------
// OP_EQUAL
// ---------------------------------------------------------------------------

describe('ScriptVM: OP_EQUAL', () => {
  it('returns true for matching byte strings', () => {
    // Push 2 bytes "aabb", push 2 bytes "aabb", OP_EQUAL
    // 02aabb 02aabb 87
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb02aabb87');
    expect(result.success).toBe(true);
  });

  it('returns false for non-matching byte strings', () => {
    // Push 2 bytes "aabb", push 2 bytes "ccdd", OP_EQUAL
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb02ccdd87');
    expect(result.success).toBe(false);
  });

  it('returns true for matching numbers (OP_1 OP_1 OP_EQUAL)', () => {
    // OP_1 OP_1 OP_EQUAL: 51 51 87
    const vm = new ScriptVM();
    const result = vm.executeHex('515187');
    expect(result.success).toBe(true);
  });

  it('returns false for non-matching numbers (OP_1 OP_2 OP_EQUAL)', () => {
    const vm = new ScriptVM();
    const result = vm.executeHex('515287');
    expect(result.success).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// OP_VERIFY
// ---------------------------------------------------------------------------

describe('ScriptVM: OP_VERIFY', () => {
  it('succeeds on truthy value', () => {
    // OP_1 OP_VERIFY OP_1 (push something truthy back for overall success)
    // 0x51 0x69 0x51
    const vm = new ScriptVM();
    const result = vm.executeHex('516951');
    expect(result.success).toBe(true);
    expect(result.error).toBeUndefined();
  });

  it('fails on falsy value', () => {
    // OP_0 OP_VERIFY
    // 0x00 0x69
    const vm = new ScriptVM();
    const result = vm.executeHex('0069');
    expect(result.success).toBe(false);
    // Wording comes from the upstream @bsv/sdk engine, not from this repo.
    expect(result.error).toContain('OP_VERIFY');
  });
});

// ---------------------------------------------------------------------------
// OP_CAT (BSV re-enabled opcode)
// ---------------------------------------------------------------------------

describe('ScriptVM: OP_CAT', () => {
  it('concatenates two byte strings', () => {
    // Push "aa" (1 byte), push "bb" (1 byte), OP_CAT (0x7e)
    // 01aa 01bb 7e
    const vm = new ScriptVM();
    const result = vm.executeHex('01aa01bb7e');
    expect(result.stack.length).toBe(1);
    expect(bytesToHex(result.stack[0]!)).toBe('aabb');
  });

  it('concatenates multi-byte strings', () => {
    // Push "aabb" (2 bytes), push "ccdd" (2 bytes), OP_CAT
    // 02aabb 02ccdd 7e
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb02ccdd7e');
    expect(bytesToHex(result.stack[0]!)).toBe('aabbccdd');
  });

  it('concatenating with empty produces same value', () => {
    // Push "aabb", push empty (OP_0), OP_CAT
    // 02aabb 00 7e
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb007e');
    expect(bytesToHex(result.stack[0]!)).toBe('aabb');
  });
});

// ---------------------------------------------------------------------------
// OP_SPLIT (BSV re-enabled opcode)
// ---------------------------------------------------------------------------

describe('ScriptVM: OP_SPLIT', () => {
  it('splits a byte string at position 1', () => {
    // Push "aabbcc" (3 bytes), push 1 (OP_1), OP_SPLIT (0x7f)
    // 03aabbcc 51 7f
    const vm = new ScriptVM();
    const result = vm.executeHex('03aabbcc517f');
    expect(result.stack.length).toBe(2);
    expect(bytesToHex(result.stack[0]!)).toBe('aa');
    expect(bytesToHex(result.stack[1]!)).toBe('bbcc');
  });

  it('splits at position 0 yields empty left', () => {
    // Push "aabb", push OP_0, OP_SPLIT
    // 02aabb 00 7f
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb007f');
    expect(result.stack.length).toBe(2);
    expect(bytesToHex(result.stack[0]!)).toBe('');
    expect(bytesToHex(result.stack[1]!)).toBe('aabb');
  });

  it('splits at end yields empty right', () => {
    // Push "aabb" (2 bytes), push 2 (OP_2), OP_SPLIT
    // 02aabb 52 7f
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb527f');
    expect(result.stack.length).toBe(2);
    expect(bytesToHex(result.stack[0]!)).toBe('aabb');
    expect(bytesToHex(result.stack[1]!)).toBe('');
  });

  it('errors on out-of-range position', () => {
    // Push "aabb" (2 bytes), push 3 (OP_3), OP_SPLIT
    const vm = new ScriptVM();
    const result = vm.executeHex('02aabb537f');
    expect(result.success).toBe(false);
    expect(result.error).toContain('OP_SPLIT');
  });
});

// ---------------------------------------------------------------------------
// Stack overflow detection
// ---------------------------------------------------------------------------

describe('ScriptVM: stack overflow', () => {
  it('detects stack overflow when maxStackSize is exceeded', () => {
    const vm = new ScriptVM({ maxStackSize: 5 });
    // Push 6 items: OP_1 OP_1 OP_1 OP_1 OP_1 OP_1
    const result = vm.executeHex('515151515151');
    expect(result.success).toBe(false);
    expect(result.error).toContain('Stack size limit exceeded');
  });

  it('does not overflow when within limits', () => {
    const vm = new ScriptVM({ maxStackSize: 10 });
    // Push 5 items: OP_1 OP_1 OP_1 OP_1 OP_1
    const result = vm.executeHex('5151515151');
    expect(result.stack.length).toBe(5);
  });
});

// ---------------------------------------------------------------------------
// Max ops limit
// ---------------------------------------------------------------------------

describe('ScriptVM: max ops limit', () => {
  it('errors when operation limit is exceeded', () => {
    const vm = new ScriptVM({ maxOps: 3 });
    // OP_1 OP_DUP OP_DUP OP_DUP OP_DUP (4 non-push ops: 4 DUPs)
    // OP_1 is a push, not counted. OP_DUP = 0x76
    const result = vm.executeHex('5176767676');
    expect(result.success).toBe(false);
    expect(result.error).toContain('Operation limit exceeded');
  });

  it('succeeds when within ops limit', () => {
    const vm = new ScriptVM({ maxOps: 5 });
    // OP_1 OP_DUP OP_DUP (2 non-push ops)
    const result = vm.executeHex('517676');
    expect(result.success).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// executeScript and execute (unlocking + locking)
// ---------------------------------------------------------------------------

describe('ScriptVM: executeScript vs executeHex', () => {
  it('executeScript works with raw bytes', () => {
    const vm = new ScriptVM();
    const script = hexToBytes('515193'); // OP_1 OP_1 OP_ADD
    const result = vm.executeScript(script);
    expect(decodeScriptNumber(result.stack[result.stack.length - 1]!)).toBe(2n);
  });

  it('execute combines unlocking and locking scripts', () => {
    const vm = new ScriptVM();
    // Unlocking: push OP_1
    const unlocking = hexToBytes('51'); // OP_1
    // Locking: OP_1 OP_EQUAL
    const locking = hexToBytes('5187'); // OP_1 OP_EQUAL
    const result = vm.execute(unlocking, locking);
    expect(result.success).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Behaviours the previous hand-rolled VM got wrong. Pinned so a regression is
// caught rather than silently re-introduced.
// ---------------------------------------------------------------------------

describe('ScriptVM: post-Genesis BSV behaviours', () => {
  it('OP_RETURN terminates the script instead of failing it', () => {
    // Legacy VM: threw "OP_RETURN encountered", i.e. reported FAILURE for every
    // script that reached an OP_RETURN — including the `codePart OP_RETURN
    // <state>` shape of a deployed stateful contract.
    const result = new ScriptVM().executeHex('516a'); // OP_1 OP_RETURN
    expect(result.error).toBeUndefined();
    expect(result.success).toBe(true);
  });

  it('OP_RETURN still fails when the stack top is falsy', () => {
    expect(new ScriptVM().executeHex('006a').success).toBe(false);
  });

  it('accepts the BSV NOP range above OP_CHECKMULTISIGVERIFY', () => {
    // Legacy VM's opcode table stopped at 0xaf, so 0xb0..0xb9 were all
    // "Unknown or disabled opcode" — it rejected valid BSV scripts.
    expect(new ScriptVM().executeHex('51b0b9').success).toBe(true); // OP_1 OP_NOP1 OP_NOP10
    // From 0xba up the bytes are undefined, not NOPs: node v1.2.0 returns
    // SCRIPT_ERR_BAD_OPCODE, and @bsv/sdk Spend matches it since 2.0.10.
    expect(new ScriptVM().executeHex('51ba').success).toBe(false); // OP_1 0xba
  });

  it('executes BSV string opcodes (OP_SPLIT peer OP_LEFT, 0xb4)', () => {
    // push 'aabbcc', OP_2, OP_LEFT -> 'aabb'
    const r = new ScriptVM().executeHex('03aabbcc52b4');
    expect(r.success).toBe(true);
    expect(bytesToHex(r.stack[0]!)).toBe('aabb');
  });

  // OP_RIGHT for 0 < n < size. @bsv/sdk 2.0.0-2.0.9 `Spend` computed it as
  // `buf.slice(size - len, len)` (the wrong bytes, usually empty), and ScriptVM
  // used to refuse that case rather than report a wrong answer. Every
  // @bsv/sdk the package accepts (from 2.0.10) returns the last n bytes, so
  // ScriptVM now evaluates it through `Spend` like any other opcode.
  //
  // What this proves: ScriptVM returns the last n bytes for 0 < n < size in
  // both one-shot and step() execution, and n = 0, n = size and OP_RIGHT in a
  // dead OP_IF branch behave as before. What it does not prove: OP_RIGHT on an
  // SDK below the 2.0.10 floor (it would compute the wrong bytes). The same
  // n = 2 vector also runs through `ScriptExecutionContract` in the OP_RIGHT
  // case of f290-opcode-golden-coverage.test.ts.
  describe('OP_RIGHT (0xb5)', () => {
    it('returns the last n bytes for 0 < n < size', () => {
      // push 'aabbccddee' (5 bytes), OP_2, OP_RIGHT -> 'ddee'
      const r = new ScriptVM().executeHex('05aabbccddee52b5');
      expect(r.error).toBeUndefined();
      expect(r.success).toBe(true);
      expect(r.stack.length).toBe(1);
      expect(bytesToHex(r.stack[0]!)).toBe('ddee'); // last 2 bytes of aabbccddee
    });

    it('executes n = 0', () => {
      const r = new ScriptVM().executeHex('05aabbccddee00b5');
      expect(r.error).toBeUndefined();
      expect(r.stack.length).toBe(1);
      expect(bytesToHex(r.stack[0]!)).toBe('');
    });

    it('executes n = size', () => {
      const r = new ScriptVM().executeHex('05aabbccddee55b5');
      expect(r.error).toBeUndefined();
      expect(bytesToHex(r.stack[0]!)).toBe('aabbccddee');
    });

    it('skips OP_RIGHT inside a dead (not-taken) OP_IF branch', () => {
      // push 'aabbccddee', OP_2, OP_0, OP_IF, OP_RIGHT, OP_ENDIF, OP_2DROP, OP_1.
      // OP_0 OP_IF enters the false branch, so Spend.step() never evaluates
      // OP_RIGHT (its own isScriptExecuting = !ifStack.includes(false) gate).
      const r = new ScriptVM().executeHex('05aabbccddee520063b5686d51');
      expect(r.error).toBeUndefined();
      expect(r.success).toBe(true);
    });

    it('step() also returns the last n bytes (runar debug uses step mode)', () => {
      const vm = new ScriptVM();
      vm.load(new Uint8Array(0), hexToBytes('05aabbccddee52b5'));
      let lastStep: ReturnType<typeof vm.step> = null;
      for (;;) {
        const s = vm.step();
        if (s === null) break;
        lastStep = s;
      }
      expect(lastStep?.error).toBeUndefined();
      expect(lastStep?.opcode).toBe('OP_RIGHT');
      expect(lastStep?.mainStack.map(bytesToHex)).toEqual(['ddee']); // last 2 bytes of aabbccddee
      expect(vm.isSuccess).toBe(true);
    });
  });
});

// ---------------------------------------------------------------------------
// flags.strictEncoding — turns the upstream engine's consensus encoding rules
// back on. Without a test the option would be indistinguishable from a no-op.
// ---------------------------------------------------------------------------

describe('ScriptVM: flags.strictEncoding', () => {
  // 0x01 0x01 is a 1-byte data push of 0x01; the minimal encoding is OP_1 (0x51).
  const NON_MINIMAL_PUSH_OF_1 = '0101';

  it('relaxed (default) accepts a non-minimally-encoded push', () => {
    const result = new ScriptVM().executeHex(NON_MINIMAL_PUSH_OF_1);
    expect(result.success).toBe(true);
    expect(bytesToHex(result.stack[0]!)).toBe('01');
  });

  it('strictEncoding rejects a non-minimally-encoded push', () => {
    const vm = new ScriptVM({ flags: { strictEncoding: true } });
    const result = vm.executeHex(NON_MINIMAL_PUSH_OF_1);
    expect(result.success).toBe(false);
    expect(result.error).toContain('minimally-encoded');
  });

  it('strictEncoding rejects a non-minimally-encoded script number operand', () => {
    // push 0x0100 (non-minimal 1) then OP_1 OP_ADD
    const vm = new ScriptVM({ flags: { strictEncoding: true } });
    const result = vm.executeHex('02010051' + '93');
    expect(result.success).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Crypto operations
// ---------------------------------------------------------------------------

describe('ScriptVM: crypto operations', () => {
  it('OP_SHA256 produces 32-byte hash', () => {
    // Push 1 byte "ab", OP_SHA256 (0xa8)
    const vm = new ScriptVM();
    const result = vm.executeHex('01aba8');
    expect(result.stack.length).toBe(1);
    expect(result.stack[0]!.length).toBe(32);
    expect(bytesToHex(result.stack[0]!)).toBe(sha('sha256', Buffer.from([0xab])).toString('hex'));
  });

  it('OP_HASH160 produces 20-byte hash', () => {
    // Push 1 byte "ab", OP_HASH160 (0xa9)
    const vm = new ScriptVM();
    const result = vm.executeHex('01aba9');
    expect(result.stack.length).toBe(1);
    expect(result.stack[0]!.length).toBe(20);
    expect(bytesToHex(result.stack[0]!)).toBe(sha('ripemd160', sha('sha256', Buffer.from([0xab]))).toString('hex'));
  });

  it('OP_HASH256 produces 32-byte hash', () => {
    // Push 1 byte "ab", OP_HASH256 (0xaa)
    const vm = new ScriptVM();
    const result = vm.executeHex('01abaa');
    expect(result.stack.length).toBe(1);
    expect(result.stack[0]!.length).toBe(32);
    expect(bytesToHex(result.stack[0]!)).toBe(sha('sha256', sha('sha256', Buffer.from([0xab]))).toString('hex'));
  });
});
