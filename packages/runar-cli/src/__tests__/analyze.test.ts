// ---------------------------------------------------------------------------
// Tests for runar-cli/commands/analyze.ts
// ---------------------------------------------------------------------------

import { describe, it, expect, vi, beforeAll, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

describe('analyzeCommand', () => {
  let analyzeCommand: typeof import('../commands/analyze.js').analyzeCommand;

  beforeAll(async () => {
    // Pre-warm the dynamic imports so the first real test doesn't pay the
    // ~1-5s cold-import cost inside its own timeout budget.
    const mod = await import('../commands/analyze.js');
    analyzeCommand = mod.analyzeCommand;
  }, 60_000);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('is a function', () => {
    expect(typeof analyzeCommand).toBe('function');
  });

  it('happy path: analyzes a P2PKH hex string without errors', async () => {
    const mod = await import('../commands/analyze.js');
    analyzeCommand = mod.analyzeCommand;

    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    // Standard P2PKH: OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG
    await analyzeCommand('76a90088ac', { severity: 'info' });

    // Should not flag any errors, exit code should not be set to 1.
    expect(process.exitCode).toBe(0);
    const logCalls = consoleSpy.mock.calls.map(c => c[0]);
    expect(logCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('Script Analysis'),
    )).toBe(true);

    consoleSpy.mockRestore();
    consoleErrSpy.mockRestore();
    process.exitCode = prevExitCode;
  });

  it('error path: unreadable / malformed input hex surfaces error', async () => {
    const mod = await import('../commands/analyze.js');
    analyzeCommand = mod.analyzeCommand;

    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    // Artifact JSON that does NOT contain a "script" field: the resolver
    // should throw, the command should catch it and set exitCode to 1.
    const tmpFile = path.join(os.tmpdir(), `runar-analyze-bad-${Date.now()}.json`);
    fs.writeFileSync(tmpFile, JSON.stringify({ unrelated: 'value' }));
    try {
      await analyzeCommand(tmpFile, { severity: 'info' });
    } finally {
      fs.unlinkSync(tmpFile);
    }

    expect(process.exitCode).toBe(1);
    const errCalls = consoleErrSpy.mock.calls.map(c => c[0]);
    expect(errCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('Error'),
    )).toBe(true);

    consoleSpy.mockRestore();
    consoleErrSpy.mockRestore();
    process.exitCode = prevExitCode;
  });

  it('json mode emits JSON-shaped output', async () => {
    const mod = await import('../commands/analyze.js');
    analyzeCommand = mod.analyzeCommand;

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    await analyzeCommand('76a90088ac', { json: true, severity: 'info' });

    const logCalls = logSpy.mock.calls.map(c => c[0]);
    const jsonLine = logCalls.find(
      (msg: unknown) => typeof msg === 'string' && msg.trim().startsWith('{'),
    );
    expect(jsonLine).toBeDefined();

    logSpy.mockRestore();
    process.exitCode = prevExitCode;
  });
  // F-0650 (CL-BUG-443)
  async function runCapture(input: string, options: Record<string, unknown>) {
    const mod = await import('../commands/analyze.js');
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prev = process.exitCode;
    process.exitCode = 0;
    try {
      await mod.analyzeCommand(input, options);
      return {
        out: logSpy.mock.calls.map((c) => String(c[0])).join('\n'),
        err: errSpy.mock.calls.map((c) => String(c[0])).join('\n'),
        exitCode: process.exitCode,
      };
    } finally {
      process.exitCode = prev;
      logSpy.mockRestore();
      errSpy.mockRestore();
    }
  }

  it('F-0650: a missing file path is reported as not found, not parsed as hex', async () => {
    for (const p of ['missing.json', '/nonexistent/dir/script.hex', 'missing.hex']) {
      const r = await runCapture(p, {});
      expect(r.err).toContain('not found');
      expect(r.err).not.toContain('Invalid hex');
      expect(r.exitCode).toBe(1);
    }
  });

  it('F-0650: an unrecognised --severity is refused instead of hiding every finding', async () => {
    // 5152 = OP_1 OP_2: leaves a warning-level finding (no signature check).
    const r = await runCapture('5152', { severity: 'warn' });
    expect(r.err).toContain('--severity');
    expect(r.err).toContain('warn');
    expect(r.out).not.toContain('No issues found.');
    expect(r.exitCode).toBe(1);
  });

  it('F-0650: --json honours --severity', async () => {
    const all = JSON.parse((await runCapture('5152', { json: true, severity: 'info' })).out);
    expect(all.findings.length).toBeGreaterThan(0);
    const errorsOnly = JSON.parse((await runCapture('5152', { json: true, severity: 'error' })).out);
    expect(errorsOnly.findings.every((f: { severity: string }) => f.severity === 'error')).toBe(true);
    expect(errorsOnly.findings.length).toBeLessThan(all.findings.length);
  });

  it('F-0650: a truncated OP_PUSHDATA4 returns promptly (no OOM)', async () => {
    // 4e fbffffff: PUSHDATA4 declaring ~4 GiB with no payload. Regression guard
    // for the DYN-2 parser defect (F-0078); the analyzer treats a truncated
    // push gracefully, so no exit-code claim is made here.
    const t0 = Date.now();
    const r = await runCapture('4efbffffff', {});
    expect(Date.now() - t0).toBeLessThan(5000);
    expect(r.out).toContain('Script Analysis');
  });
});
