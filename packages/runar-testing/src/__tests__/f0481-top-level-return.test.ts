/**
 * F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
 * executed, but the analyzers matched OP_IF/OP_ENDIF and looked for OP_CHECKSIG
 * in it. A data byte 0x63 gave a false UNBALANCED_IF_ENDIF and lost every path;
 * a data byte 0xac hid a missing signature check.
 *
 * Proves: control flow and signature opcodes after a top-level OP_RETURN do not
 * count, the unreachable opcodes are still reported, and an OP_RETURN inside an
 * OP_IF does not end the script.
 */
import { describe, expect, it } from 'vitest';
import { analyzeScript } from '../analyzer/index.js';

const codes = (hex: string) => analyzeScript(hex).findings.map((f) => f.code);

describe('F-0481: bytes after a top-level OP_RETURN are data', () => {
  it.each(['51ac6a63', '6a68', '6a67', '51635168ac6a6363'])('%s is balanced', (hex) => {
    expect(codes(hex)).not.toContain('UNBALANCED_IF_ENDIF');
  });

  it('a branch in the data adds no path', () => {
    expect(analyzeScript('516a635168').paths.map((p) => p.description)).toEqual(['linear (no branches)']);
  });

  it('a CHECKSIG in the data is not a signature check, and is still unreachable', () => {
    const r = analyzeScript('516aac');
    expect(r.paths[0]!.hasCheckSig).toBe(false);
    expect(r.findings.map((f) => f.code)).toContain('NO_SIG_CHECK');
    expect(r.findings.find((f) => f.code === 'UNREACHABLE_AFTER_RETURN')).toMatchObject({ offset: 2, opcode: 'OP_CHECKSIG' });
  });

  it('OP_RETURN inside an OP_IF does not end the script', () => {
    expect(codes('636a63')).toContain('UNBALANCED_IF_ENDIF');
    expect(analyzeScript('636a68ac').paths[0]!.hasCheckSig).toBe(true);
  });
});
