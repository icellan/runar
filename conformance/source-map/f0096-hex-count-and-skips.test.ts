import { describe, it, expect } from 'vitest';
import { approximateOpcodeCount, decideOpcodeCount, decideSkipAction } from './run.js';

// F-0096 (CL-BUG-198, AG-BUG-060 sub-item 4): three fail-open paths in
// `conformance/source-map/run.ts`, the live per-tier source-map runner.
//
//   (1) The `--hex` compile that supplies the opcode count for the structural
//       check had its error ignored: `hexRes.hex ? count : MAX_SAFE_INTEGER`.
//       A tier whose `--hex` compile failed (or printed nothing) got an
//       unbounded opcode count, so `mappings.length <= opcodeCount` and
//       `opcodeIndex < opcodeCount` could never fail and the row printed OK.
//   (2) OP_PUSHDATA4 (0x4e) read its four-byte length BIG-endian, while the
//       OP_PUSHDATA2 arm above it (and Bitcoin Script) is little-endian. A
//       one-byte PUSHDATA4 payload (`4e 01000000`) was read as 0x01000000 and
//       swallowed the rest of the script, under-counting opcodes.
//   (3) An unavailable tier or a fixture missing a tier's source file was a
//       SKIP row and the run still exited 0. CI's step greps for SKIP rows,
//       but the runner itself did not fail closed under CI; it now follows the
//       repo's `decideMissingCompilerAction` convention (fail under CI or
//       RUNAR_CONFORMANCE_STRICT, warn locally).
//
// What this proves: the pure decisions `main()` routes through: the opcode
// counter reads PUSHDATA4 little-endian and unsigned; a failed or empty
// `--hex` compile is a failure, never a count; skipped pairs fail the run
// under CI.
// What it does not prove: that every tier's `--hex` output is correct, or
// anything about the source maps themselves (the golden, structural, anchor
// and shape checks are covered elsewhere). The `main()` wiring is exercised
// by running run.ts itself, not by this file.

describe('F-0096: approximateOpcodeCount reads OP_PUSHDATA4 little-endian', () => {
  it('counts a PUSHDATA4 with a 1-byte payload followed by OP_1 as two opcodes', () => {
    expect(approximateOpcodeCount('4e01000000' + '00' + '51')).toBe(2);
  });

  it('counts a PUSHDATA4 with a 3-byte little-endian length as one opcode', () => {
    expect(approximateOpcodeCount('4e03000000' + 'aabbcc')).toBe(1);
    expect(approximateOpcodeCount('4e03000000' + 'aabbcc' + '51' + '87')).toBe(3);
  });

  it('terminates on a high-bit PUSHDATA4 length (unsigned, never negative)', () => {
    expect(approximateOpcodeCount('4e000000ff' + '51')).toBe(1);
    expect(approximateOpcodeCount('4effffffff')).toBe(1);
  });

  it('control: PUSHDATA1 and PUSHDATA2 are unchanged', () => {
    expect(approximateOpcodeCount('4c02' + 'aabb' + '51')).toBe(2);
    expect(approximateOpcodeCount('4d0200' + 'aabb' + '51')).toBe(2);
  });
});

describe('F-0096: a failed --hex compile fails the pair', () => {
  it('a non-zero exit with stderr is a failure, not an unbounded count', () => {
    const d = decideOpcodeCount({ hex: '', err: 'compile error: boom' });
    expect(d.ok).toBe(false);
  });

  it('a non-zero exit with EMPTY stderr (timeout, missing binary) is a failure', () => {
    expect(decideOpcodeCount({ hex: '', err: '' }).ok).toBe(false);
    expect(decideOpcodeCount({ hex: '5151', err: '' }).ok).toBe(false);
  });

  it('a zero exit that printed no hex is a failure', () => {
    expect(decideOpcodeCount({ hex: '' }).ok).toBe(false);
  });

  it('a clean compile yields the opcode count', () => {
    expect(decideOpcodeCount({ hex: '76a988ac' })).toEqual({ ok: true, count: 4 });
  });
});

describe('F-0096: skipped (fixture, tier) pairs fail the run under CI', () => {
  it('no skips is ok everywhere', () => {
    expect(decideSkipAction([], { CI: 'true' })).toBe('ok');
    expect(decideSkipAction([], {})).toBe('ok');
  });

  it('a skip fails under CI (any CI value the shared predicate accepts) or strict mode', () => {
    expect(decideSkipAction(['basic-p2pkh/java'], { CI: 'true' })).toBe('fail');
    expect(decideSkipAction(['basic-p2pkh/java'], { CI: '1' })).toBe('fail');
    expect(decideSkipAction(['basic-p2pkh/java'], { GITHUB_ACTIONS: 'true' })).toBe('fail');
    expect(decideSkipAction(['basic-p2pkh/java'], { RUNAR_CONFORMANCE_STRICT: '1' })).toBe('fail');
  });

  it('a skip only warns on a local, non-strict run', () => {
    expect(decideSkipAction(['basic-p2pkh/java'], {})).toBe('warn');
    expect(decideSkipAction(['basic-p2pkh/java'], { CI: 'false' })).toBe('warn');
  });
});
