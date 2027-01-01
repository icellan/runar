import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { analyzeScript, analyzeStackLinear, getStackEffect, parseScript } from '../analyzer/index.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const CONFORMANCE_DIR = resolve(
  import.meta.dirname ?? __dirname,
  '../../../../conformance/tests',
);

function readGoldenHex(testName: string): string | null {
  const hexPath = join(CONFORMANCE_DIR, testName, 'expected-script.hex');
  if (!existsSync(hexPath)) return null;
  return readFileSync(hexPath, 'utf-8').trim();
}

// ---------------------------------------------------------------------------
// 1. Golden file tests — all conformance scripts should produce no errors
// ---------------------------------------------------------------------------

describe('Analyzer: conformance golden files', () => {
  // Dynamically discover all conformance test directories that ship a golden
  // hex file. Fixtures whose `source.json` declares a tier-only allowlist (e.g.
  // Go-only EVM/STARK primitives) intentionally have no `expected-script.hex`,
  // so they're filtered out at discovery time rather than silently skipped at
  // assertion time. Filtering here keeps the test-skip inventory invariant
  // (docs/test-skips.md) intact.
  const testDirs = existsSync(CONFORMANCE_DIR)
    ? readdirSync(CONFORMANCE_DIR, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .filter((name) => readGoldenHex(name) !== null)
    : [];

  it.each(testDirs)('%s — no errors', (testName) => {
    const hex = readGoldenHex(testName);
    // Existence guaranteed by the discovery-time filter above; assert
    // defensively so a regression that drops the filter is loud, not silent.
    expect(hex, `${testName} missing expected-script.hex`).not.toBeNull();

    const result = analyzeScript(hex!);
    const errors = result.findings.filter((f) => f.severity === 'error');

    // Compiler-generated scripts should have no errors
    expect(errors).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 2. Known-good scripts
// ---------------------------------------------------------------------------

describe('Analyzer: known-good scripts', () => {
  it('P2PKH (76a90088ac) — no errors', () => {
    // OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG
    const result = analyzeScript('76a90088ac');
    const errors = result.findings.filter((f) => f.severity === 'error');
    expect(errors).toEqual([]);

    // Should have exactly one linear path
    expect(result.paths.length).toBeGreaterThanOrEqual(1);
    // Path should have a checksig
    expect(result.paths.some((p) => p.hasCheckSig)).toBe(true);
  });

  it('if-else script — no errors', () => {
    // From conformance: 007c637c0093677c00946800a0
    const result = analyzeScript('007c637c0093677c00946800a0');
    const errors = result.findings.filter((f) => f.severity === 'error');
    expect(errors).toEqual([]);
    // Should have 2 paths (IF true, IF false)
    expect(result.paths.length).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// 3. Crafted bad scripts
// ---------------------------------------------------------------------------

describe('Analyzer: crafted bad scripts', () => {
  it('empty script — INVALID_TERMINAL_STACK', () => {
    const result = analyzeScript('');
    expect(result.findings.some((f) => f.code === 'INVALID_TERMINAL_STACK')).toBe(true);
  });

  it('OP_RETURN followed by OP_1 — UNREACHABLE_AFTER_RETURN', () => {
    // OP_RETURN (6a) then OP_1 (51)
    const result = analyzeScript('6a51');
    expect(result.findings.some((f) => f.code === 'UNREACHABLE_AFTER_RETURN')).toBe(true);
  });

  it('OP_ADD with known stack — STACK_UNDERFLOW', () => {
    // OP_ADD (93) requires 2 items. With explicit initialDepth=1,
    // we know there's only 1 item so OP_ADD causes underflow.
    const ops = parseScript('93');
    const result = analyzeStackLinear(ops, 1);
    expect(result.findings.some((f) => f.code === 'STACK_UNDERFLOW')).toBe(true);
  });

  it('unbalanced IF/ENDIF — OP_ENDIF without IF', () => {
    // OP_ENDIF (68) without matching OP_IF
    const result = analyzeScript('68');
    expect(result.findings.some((f) => f.code === 'UNBALANCED_IF_ENDIF')).toBe(true);
  });

  it('unbalanced IF/ENDIF — OP_IF without ENDIF', () => {
    // OP_1 (51) OP_IF (63) OP_1 (51) — no ENDIF
    const result = analyzeScript('516351');
    expect(result.findings.some((f) => f.code === 'UNBALANCED_IF_ENDIF')).toBe(true);
  });

  it('script with no OP_CHECKSIG — NO_SIG_CHECK warning', () => {
    // OP_1 OP_1 OP_ADD — no signature check
    const result = analyzeScript('515193');
    expect(
      result.findings.some(
        (f) => f.code === 'NO_SIG_CHECK' && f.severity === 'warning',
      ),
    ).toBe(true);
  });

  it('OP_CHECKSIG followed by OP_DROP — CHECKSIG_RESULT_DROPPED', () => {
    // OP_0 OP_0 OP_CHECKSIG OP_DROP
    const result = analyzeScript('0000ac75');
    expect(
      result.findings.some(
        (f) => f.code === 'CHECKSIG_RESULT_DROPPED' && f.severity === 'warning',
      ),
    ).toBe(true);
  });

  // F-234: OP_2DROP pops the CHECKSIG result as surely as OP_DROP does, so
  // `OP_CHECKSIG OP_2DROP OP_1` used to verify clean. Proves the immediate
  // OP_2DROP form is flagged with the spec §5.1 message and that OP_NIP (which
  // removes the item BELOW the result) is not. Does not prove that longer
  // discard sequences (OP_SWAP OP_NIP, OP_TOALTSTACK, ...) are caught: the rule
  // only looks at the next opcode.
  it('OP_CHECKSIG / OP_CHECKMULTISIG followed by OP_2DROP — CHECKSIG_RESULT_DROPPED (F-234)', () => {
    // OP_0 OP_0 OP_CHECKSIG OP_2DROP OP_1
    const r1 = analyzeScript('0000ac6d51');
    expect(r1.findings.filter((f) => f.code === 'CHECKSIG_RESULT_DROPPED')).toEqual([
      {
        severity: 'warning',
        code: 'CHECKSIG_RESULT_DROPPED',
        message: 'OP_CHECKSIG result is dropped by OP_2DROP — signature check has no effect',
        offset: 2,
        opcode: 'OP_CHECKSIG',
      },
    ]);
    // OP_0 OP_0 OP_0 OP_CHECKMULTISIG OP_2DROP OP_1
    const r2 = analyzeScript('000000ae6d51');
    expect(
      r2.findings.filter((f) => f.code === 'CHECKSIG_RESULT_DROPPED').map((f) => f.message),
    ).toEqual(['OP_CHECKMULTISIG result is dropped by OP_2DROP — signature check has no effect']);
    // OP_0 OP_0 OP_CHECKSIG OP_NIP — the result survives on top; not flagged.
    const r3 = analyzeScript('0000ac77');
    expect(r3.findings.some((f) => f.code === 'CHECKSIG_RESULT_DROPPED')).toBe(false);
  });

  it('OP_PUSHDATA1 for 2-byte data — INEFFICIENT_PUSH', () => {
    // OP_PUSHDATA1 (4c) length=2 (02) data=aabb
    // Direct push 0x02 would be more efficient
    const result = analyzeScript('4c02aabb');
    expect(
      result.findings.some(
        (f) => f.code === 'INEFFICIENT_PUSH' && f.severity === 'info',
      ),
    ).toBe(true);
  });

  it('OP_ELSE without IF — UNBALANCED_IF_ENDIF', () => {
    // OP_ELSE (67) without matching IF
    const result = analyzeScript('67');
    expect(result.findings.some((f) => f.code === 'UNBALANCED_IF_ENDIF')).toBe(true);
  });

  it('lone OP_1 — UNCONDITIONALLY_SUCCEEDS', () => {
    // OP_1 (51) — script leaves a truthy constant on the stack with no checks
    const result = analyzeScript('51');
    expect(
      result.findings.some(
        (f) => f.code === 'UNCONDITIONALLY_SUCCEEDS' && f.severity === 'warning',
      ),
    ).toBe(true);
  });

  it('arithmetic-only script — UNCONDITIONALLY_SUCCEEDS', () => {
    // OP_1 OP_1 OP_ADD (515193) — no verify/sig check anywhere
    const result = analyzeScript('515193');
    expect(
      result.findings.some((f) => f.code === 'UNCONDITIONALLY_SUCCEEDS'),
    ).toBe(true);
  });

  it('P2PKH — no UNCONDITIONALLY_SUCCEEDS', () => {
    // Standard P2PKH has OP_CHECKSIG — should not be flagged
    const result = analyzeScript('76a90088ac');
    expect(
      result.findings.some((f) => f.code === 'UNCONDITIONALLY_SUCCEEDS'),
    ).toBe(false);
  });

  it('IF/ELSE with unequal deltas — INCONSISTENT_BRANCH_DEPTH', () => {
    // OP_1 OP_IF OP_1 OP_ELSE OP_1 OP_1 OP_ENDIF OP_ADD
    // THEN pushes 1, ELSE pushes 2 — deltas differ.
    const result = analyzeScript('51635167515168 93'.replace(/ /g, ''));
    expect(
      result.findings.some(
        (f) => f.code === 'INCONSISTENT_BRANCH_DEPTH' && f.severity === 'warning',
      ),
    ).toBe(true);
  });

  it('IF without ELSE with non-zero body delta — INCONSISTENT_BRANCH_DEPTH', () => {
    // OP_1 OP_IF OP_1 OP_ENDIF — body pushes 1 with no ELSE counterpart
    const result = analyzeScript('51635168');
    expect(
      result.findings.some((f) => f.code === 'INCONSISTENT_BRANCH_DEPTH'),
    ).toBe(true);
  });

  it('IF/ELSE with equal deltas — no INCONSISTENT_BRANCH_DEPTH', () => {
    // OP_1 OP_IF OP_2 OP_ELSE OP_3 OP_ENDIF — both branches push exactly 1
    const result = analyzeScript('5163526753 68'.replace(/ /g, ''));
    expect(
      result.findings.some((f) => f.code === 'INCONSISTENT_BRANCH_DEPTH'),
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 4. Summary structure
// ---------------------------------------------------------------------------

describe('Analyzer: summary', () => {
  it('includes correct script size', () => {
    const result = analyzeScript('76a90088ac');
    expect(result.scriptSize).toBe(5);
    expect(result.summary.scriptSizeBytes).toBe(5);
  });

  it('reports path counts correctly', () => {
    // OP_0 OP_SWAP OP_IF OP_SWAP OP_0 OP_ADD OP_ELSE OP_SWAP OP_0 OP_SUB OP_ENDIF OP_GREATERTHAN
    // 007c637c0093677c00946800a0
    const result = analyzeScript('007c637c0093677c00946800a0');
    expect(result.summary.totalPaths).toBe(2);
    expect(result.summary.reachablePaths).toBe(2);
  });

  it('handles whitespace in hex input', () => {
    const result = analyzeScript('76 a9 00 88 ac');
    expect(result.scriptSize).toBe(5);
    const errors = result.findings.filter((f) => f.severity === 'error');
    expect(errors).toEqual([]);
  });

  it('handles uppercase hex', () => {
    const result = analyzeScript('76A90088AC');
    expect(result.scriptSize).toBe(5);
    const errors = result.findings.filter((f) => f.severity === 'error');
    expect(errors).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 4b. Path truncation
// ---------------------------------------------------------------------------

describe('Analyzer: path truncation', () => {
  it('emits PATHS_TRUNCATED warning when paths exceed MAX_PATHS=256', () => {
    // Construct a script with 9 sequential OP_IF/OP_ENDIF pairs.
    // 2^9 = 512 > 256 (MAX_PATHS), so path enumeration must truncate and
    // emit a single PATHS_TRUNCATED finding.
    // Each branch: OP_1 (51) OP_IF (63) OP_ENDIF (68) = "516368"
    const branchHex = '516368'.repeat(9);
    const result = analyzeScript(branchHex);

    const truncation = result.findings.filter(
      (f) => f.code === 'PATHS_TRUNCATED' && f.severity === 'warning',
    );
    expect(truncation.length).toBe(1);
    expect(truncation[0]!.message).toMatch(/truncated/i);
    // Only MAX_PATHS paths should be enumerated.
    expect(result.paths.length).toBe(256);
  });

  it('does not emit PATHS_TRUNCATED for a script with <= 8 branches', () => {
    // 8 branches: 2^8 = 256 exactly == MAX_PATHS, no truncation.
    const branchHex = '516368'.repeat(8);
    const result = analyzeScript(branchHex);
    const truncation = result.findings.filter((f) => f.code === 'PATHS_TRUNCATED');
    expect(truncation).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 5. Edge cases
// ---------------------------------------------------------------------------

describe('Analyzer: edge cases', () => {
  it('single OP_RETURN', () => {
    const result = analyzeScript('6a');
    // OP_RETURN alone: no unreachable code after it
    const unreachable = result.findings.filter(
      (f) => f.code === 'UNREACHABLE_AFTER_RETURN',
    );
    expect(unreachable).toEqual([]);
  });

  it('nested IF/ELSE/ENDIF', () => {
    // OP_1 OP_IF OP_1 OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF OP_ENDIF
    const balanced = analyzeScript('516351635167006868');
    expect(balanced.findings.filter((f) => f.severity === 'error')).toEqual([]);
    // The same script with one OP_ENDIF too many is an error.
    const extra = analyzeScript('51635163516700686868');
    expect(extra.findings.filter((f) => f.severity === 'error')).not.toEqual([]);
  });

  it('single OP_CHECKSIG', () => {
    // OP_0 OP_0 OP_CHECKSIG
    const result = analyzeScript('0000ac');
    const errors = result.findings.filter((f) => f.severity === 'error');
    expect(errors).toEqual([]);
    expect(result.paths.some((p) => p.hasCheckSig)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 6. Chronicle opcodes (F-131)
// ---------------------------------------------------------------------------

describe('Analyzer: Chronicle opcodes carry their real names and stack effects', () => {
  // Proves: the seven Chronicle opcodes the compiler emits (06-emit.ts) are
  // named per spec §4.1 and modelled with the (pops, pushes) the @bsv/sdk
  // interpreter (Spend.ts) gives them, both in the per-opcode lookup and in
  // the observable report (underflow message, stackDepthAtEnd, maxStackDepth).
  // Does not prove: anything about runtime semantics (the analyzer is static),
  // and it does not re-derive the arities from the interpreter at test time.
  const CHRONICLE: Array<[byte: string, name: string, pops: number, pushes: number]> = [
    ['8d', 'OP_2MUL', 1, 1],
    ['8e', 'OP_2DIV', 1, 1],
    ['b3', 'OP_SUBSTR', 3, 1],
    ['b4', 'OP_LEFT', 2, 1],
    ['b5', 'OP_RIGHT', 2, 1],
    ['b6', 'OP_LSHIFTNUM', 2, 1],
    ['b7', 'OP_RSHIFTNUM', 2, 1],
  ];

  it.each(CHRONICLE)('0x%s is %s with effect (%i, %i)', (byte, name, pops, pushes) => {
    const [op] = parseScript(byte);
    expect(op!.name).toBe(name);
    expect(getStackEffect(op!)).toEqual([pops, pushes]);
  });

  it.each(CHRONICLE)('0x%s (%s) underflows a known-empty stack', (byte, name, pops) => {
    // OP_DROP empties a stack of known depth 1, then the opcode needs `pops` items.
    const result = analyzeStackLinear(parseScript(`75${byte}`), 1);
    const underflow = result.findings.find((f) => f.code === 'STACK_UNDERFLOW');
    expect(underflow?.message).toBe(`${name} requires ${pops} stack item(s) but only 0 available`);
  });

  it.each(CHRONICLE)('0x%s (%s) consumes its operands in the report', (byte, _name, pops, pushes) => {
    // `pops` pushes of OP_1 followed by the opcode leave exactly `pushes` items.
    const result = analyzeScript('51'.repeat(pops) + byte);
    expect(result.paths[0]!.stackDepthAtEnd).toBe(pushes);
    expect(result.summary.maxStackDepth).toBe(pushes);
  });

  it('a genuinely unknown byte keeps the OP_UNKNOWN name and (0, 0) effect', () => {
    const [op] = parseScript('b8');
    expect(op!.name).toBe('OP_UNKNOWN(0xb8)');
    expect(getStackEffect(op!)).toEqual([0, 0]);
  });
});
