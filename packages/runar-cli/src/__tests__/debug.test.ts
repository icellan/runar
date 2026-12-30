// ---------------------------------------------------------------------------
// Tests for runar-cli/commands/debug.ts
//
// The debug command runs a REPL over stdin. The debugCommand tests cover the
// early argument / artifact validation paths that can be exercised without
// entering the REPL; the F-221 block drives the REPL via a bin.ts subprocess.
// ---------------------------------------------------------------------------

import { describe, it, expect, vi, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

describe('debugCommand', () => {
  let debugCommand: typeof import('../commands/debug.js').debugCommand;

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('is a function', async () => {
    const mod = await import('../commands/debug.js');
    debugCommand = mod.debugCommand;
    expect(typeof debugCommand).toBe('function');
  });

  it('error path: missing artifact file sets exitCode=1', async () => {
    const mod = await import('../commands/debug.js');
    debugCommand = mod.debugCommand;

    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    const fake = path.join(os.tmpdir(), `runar-debug-nonexistent-${Date.now()}.json`);
    await debugCommand(fake, {});

    expect(process.exitCode).toBe(1);
    const errCalls = consoleErrSpy.mock.calls.map(c => c[0]);
    expect(errCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('artifact not found'),
    )).toBe(true);

    consoleErrSpy.mockRestore();
    process.exitCode = prevExitCode;
  });

  it('error path: malformed artifact JSON sets exitCode=1', async () => {
    const mod = await import('../commands/debug.js');
    debugCommand = mod.debugCommand;

    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    const tmp = path.join(os.tmpdir(), `runar-debug-bad-${Date.now()}.json`);
    fs.writeFileSync(tmp, '{not valid json');
    try {
      await debugCommand(tmp, {});
    } finally {
      fs.unlinkSync(tmp);
    }

    expect(process.exitCode).toBe(1);
    const errCalls = consoleErrSpy.mock.calls.map(c => c[0]);
    expect(errCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('failed to parse artifact'),
    )).toBe(true);

    consoleErrSpy.mockRestore();
    process.exitCode = prevExitCode;
  });

  it('error path: artifact missing compiled script sets exitCode=1', async () => {
    const mod = await import('../commands/debug.js');
    debugCommand = mod.debugCommand;

    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    // Valid JSON, but no `script` field.
    const tmp = path.join(os.tmpdir(), `runar-debug-noscript-${Date.now()}.json`);
    fs.writeFileSync(
      tmp,
      JSON.stringify({
        contractName: 'Empty',
        asm: '',
        abi: { constructor: { params: [] }, methods: [] },
      }),
    );
    try {
      await debugCommand(tmp, {});
    } finally {
      fs.unlinkSync(tmp);
    }

    expect(process.exitCode).toBe(1);
    const errCalls = consoleErrSpy.mock.calls.map(c => c[0]);
    expect(errCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('no compiled script'),
    )).toBe(true);

    consoleErrSpy.mockRestore();
    consoleLogSpy.mockRestore();
    process.exitCode = prevExitCode;
  });
});

// ---------------------------------------------------------------------------
// F-221: the exit status of a debug session must reflect the script verdict.
//
// Proves: driving the real CLI (bin.ts) as a subprocess with `c` on stdin
// and then EOF, a script that runs to a failing verdict (OP_0 → falsy top
// of stack) exits non-zero while still printing "Script failed.", and the
// passing control (OP_1) still exits 0 — so the check cannot be satisfied
// by failing every session.
// Does NOT prove: anything about a session quit before the script reaches
// a verdict (that stays exit 0 — no verdict was produced), nor anything
// about the correctness of the underlying ScriptVM.
// ---------------------------------------------------------------------------
describe('debug exit status (F-221)', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.resolve(HERE, '../../../..');
  const CLI = path.join(ROOT, 'packages/runar-cli/src/bin.ts');

  function loader(): string {
    for (const p of [
      path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
      path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
    ]) {
      if (fs.existsSync(p)) return pathToFileURL(p).href;
    }
    throw new Error('no tsx loader');
  }

  function runDebug(scriptHex: string): { status: number | null; out: string } {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-debug-exit-'));
    const artifact = path.join(dir, 'a.json');
    fs.writeFileSync(artifact, JSON.stringify({
      contractName: 'T',
      script: scriptHex,
      asm: '',
      abi: { constructor: { params: [] }, methods: [] },
    }));
    try {
      const res = spawnSync(process.execPath, ['--import', loader(), CLI, 'debug', artifact], {
        cwd: ROOT,
        input: 'c\n',
        encoding: 'utf-8',
        timeout: 120_000,
      });
      return { status: res.status, out: `${res.stdout ?? ''}${res.stderr ?? ''}` };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('a falsy script (OP_0) exits non-zero and reports the failure', () => {
    const { status, out } = runDebug('00');
    expect(out).toContain('Script failed.');
    expect(status).not.toBe(0);
  }, 150_000);

  it('a truthy script (OP_1) still exits 0', () => {
    const { status, out } = runDebug('51');
    expect(out).toContain('Script completed successfully.');
    expect(status).toBe(0);
  }, 150_000);
});

// ---------------------------------------------------------------------------
// GK-BUG-014: source mapping counted unlocking-script opcodes.
//
// `debug` incremented one counter on every vm.step(), unlocking steps
// included, and resolved it against the source map, whose `opcodeIndex` is a
// LOCKING-script opcode index. Any non-empty unlock (the default whenever a
// method has args or a selector) shifted every printed source line, every
// file:line breakpoint, `next` and `info` by the number of unlocking opcodes.
//
// Proves: with a one-opcode unlock, the unlocking step prints no source line,
// the first locking step prints the line mapped to locking opcode 0, and a
// file:line breakpoint fires on the opcode that line maps to.
// Does not prove: anything about the ScriptVM itself or source-map emission.
// ---------------------------------------------------------------------------
describe('debug source mapping is locking-indexed (GK-BUG-014)', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.resolve(HERE, '../../../..');
  const CLI = path.join(ROOT, 'packages/runar-cli/src/bin.ts');

  function loader(): string {
    for (const p of [
      path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
      path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
    ]) {
      if (fs.existsSync(p)) return pathToFileURL(p).href;
    }
    throw new Error('no tsx loader');
  }

  // Locking: OP_2 OP_3 OP_ADD OP_5 OP_EQUAL; opcode i maps to source line i+1.
  const LOCKING = '5253935587';
  const SOURCE = ['L1 push two', 'L2 push three', 'L3 add', 'L4 push five', 'L5 equal'].join('\n');

  function run(input: string, extra: string[] = [], locking = LOCKING, source = SOURCE): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-debug-map-'));
    fs.writeFileSync(path.join(dir, 'c.ts'), source);
    const artifact = path.join(dir, 'a.json');
    const n = source.split('\n').length;
    fs.writeFileSync(artifact, JSON.stringify({
      contractName: 'T',
      script: locking,
      asm: '',
      abi: { constructor: { params: [] }, methods: [] },
      sourceMap: {
        mappings: Array.from({ length: n }, (_, i) => ({ opcodeIndex: i, sourceFile: 'c.ts', line: i + 1, column: 0 })),
      },
    }));
    try {
      const res = spawnSync(
        process.execPath,
        ['--import', loader(), CLI, 'debug', artifact, '--unlock', '51', ...extra],
        { cwd: ROOT, input, encoding: 'utf-8', timeout: 120_000 },
      );
      return `${res.stdout ?? ''}${res.stderr ?? ''}`;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  /** The source line printed right after the step line for `opcode`, or null. */
  function lineAfter(out: string, opcode: RegExp): string | null {
    const lines = out.split('\n');
    const i = lines.findIndex((l) => opcode.test(l));
    if (i < 0) throw new Error(`no step line matching ${opcode} in:\n${out}`);
    const next = lines[i + 1] ?? '';
    return /c\.ts:\d+/.test(next) ? next.trim() : null;
  }

  it('the unlocking step has no source line; locking opcode 0 maps to line 1', () => {
    const out = run('s\ns\nq\n');
    expect(lineAfter(out, /UNL \[0000\] (OP_1|OP_TRUE)\b/), out).toBeNull();
    expect(lineAfter(out, /\[0000\] OP_2\b/), out).toMatch(/^c\.ts:1\s+L1 push two$/);
  }, 150_000);

  it('a file:line breakpoint stops on the opcode that line maps to', () => {
    const out = run('c\nq\n', ['--break', 'c.ts:3']);
    const lines = out.split('\n');
    const hit = lines.findIndex((l) => l.includes('Hit breakpoint 1'));
    expect(hit, out).toBeGreaterThan(-1);
    expect(lines[hit + 1], out).toMatch(/OP_ADD/);
    expect(lines[hit + 2]?.trim(), out).toMatch(/^c\.ts:3\s+L3 add$/);
  }, 150_000);

  it('opcodes in an untaken branch still advance the locking index', () => {
    // OP_0 OP_IF OP_2 OP_ELSE OP_3 OP_ENDIF: OP_2 is never executed, but the
    // source map still counts it, so OP_3 is locking opcode 4 (line 5).
    const src = ['B1 push zero', 'B2 if', 'B3 push two', 'B4 else', 'B5 push three', 'B6 endif'].join('\n');
    const out = run('c\nq\n', ['--break', 'c.ts:5'], '006352675368', src);
    const lines = out.split('\n');
    const hit = lines.findIndex((l) => l.includes('Hit breakpoint 1'));
    expect(hit, out).toBeGreaterThan(-1);
    expect(lines[hit + 1], out).toMatch(/OP_3/);
    expect(lines[hit + 2]?.trim(), out).toMatch(/^c\.ts:5\s+B5 push three$/);
  }, 150_000);
});

// ---------------------------------------------------------------------------
// F-0652 (CL-BUG-447): `continue` stepped first and then compared the executed
// opcode against the breakpoints, so a breakpointed opcode had already run (and
// consumed its inputs) by the time the debugger stopped.
//
// Proves: with --break 2 on OP_2 OP_3 OP_ADD OP_5 OP_EQUAL (no unlock), `c`
// stops BEFORE OP_ADD, the main stack still holds the two operands [2, 3] (not
// the sum 5), the stop line names the pending OP_ADD, and a second `c` runs
// past the breakpoint to completion.
// Does not prove: stepping (`s`/`n`) behaviour, which never consulted breakpoints.
// ---------------------------------------------------------------------------
describe('debug breakpoints stop before the opcode executes (F-0652)', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.resolve(HERE, '../../../..');
  const CLI = path.join(ROOT, 'packages/runar-cli/src/bin.ts');

  function loader(): string {
    for (const p of [
      path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
      path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
    ]) {
      if (fs.existsSync(p)) return pathToFileURL(p).href;
    }
    throw new Error('no tsx loader');
  }

  function run(input: string, bp: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-debug-bp-'));
    const artifact = path.join(dir, 'a.json');
    fs.writeFileSync(artifact, JSON.stringify({
      contractName: 'T',
      script: '5253935587',
      asm: '',
      abi: { constructor: { params: [] }, methods: [] },
    }));
    try {
      const res = spawnSync(
        process.execPath,
        ['--import', loader(), CLI, 'debug', artifact, '--break', bp],
        { cwd: ROOT, input, encoding: 'utf-8', timeout: 120_000 },
      );
      return `${res.stdout ?? ''}${res.stderr ?? ''}`;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('stops before the breakpointed opcode: operands still on the stack', () => {
    const out = run('c\nst\nq\n', '2');
    const lines = out.split('\n');
    const hit = lines.findIndex((l) => l.includes('Hit breakpoint 1'));
    expect(hit, out).toBeGreaterThan(-1);
    expect(lines[hit + 1], out).toMatch(/OP_ADD/);
    expect(out).toContain('Main stack (2 items, top first):');
    expect(out).toMatch(/\[1\] 03\b.*\n\s+\[0\] 02\b/);
    expect(out).not.toMatch(/\[0\] 05/);
  }, 150_000);

  it('a second continue runs past the breakpoint to completion', () => {
    const out = run('c\nc\nq\n', '2');
    expect(out.match(/Hit breakpoint 1/g)?.length, out).toBe(1);
    expect(out).toContain('Script completed successfully.');
  }, 150_000);

  it('a restarted session hits the breakpoint it last stopped at again', () => {
    // `run` restarts execution, so the "already stopped here" memory of
    // `continue` must be cleared with it.
    const out = run('c\nr\nc\nq\n', '2');
    expect(out.match(/Hit breakpoint 1/g)?.length, out).toBe(2);
    expect(out).toContain('Restarted.');
  }, 150_000);

  it('a breakpoint on locking opcode 0 is hit before anything runs', () => {
    const out = run('c\nst\nq\n', '0');
    expect(out).toContain('Hit breakpoint 1');
    expect(out).toContain('Main stack (empty)');
  }, 150_000);
});

// ---------------------------------------------------------------------------
// F-0078: the opcode counter in `debug` read the OP_PUSHDATA4 length with a
// signed `b3 << 24`, so a length >= 0x80000000 came out negative and the
// cursor moved backwards: `4e ff ff ff ff` was counted as 2 opcodes (a
// phantom one read from the length bytes) and `4e fb ff ff ff` put the cursor
// back at 0 and spun forever before the session even started.
//
// Proves: the counter reads the length unsigned, so both scripts count as one
// opcode and the session reaches a verdict (the ScriptVM rejects the
// malformed push) instead of hanging.
// Does not prove: anything about the ScriptVM's own push parsing.
// ---------------------------------------------------------------------------
describe('debug opcode count reads OP_PUSHDATA4 length unsigned (F-0078)', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.resolve(HERE, '../../../..');
  const CLI = path.join(ROOT, 'packages/runar-cli/src/bin.ts');
  const WALL_CAP_MS = 30_000;

  function loader(): string {
    for (const p of [
      path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
      path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
    ]) {
      if (fs.existsSync(p)) return pathToFileURL(p).href;
    }
    throw new Error('no tsx loader');
  }

  function runDebug(scriptHex: string): { error?: Error; status: number | null; out: string } {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-debug-pd4-'));
    const artifact = path.join(dir, 'a.json');
    fs.writeFileSync(artifact, JSON.stringify({
      contractName: 'T',
      script: scriptHex,
      asm: '',
      abi: { constructor: { params: [] }, methods: [] },
    }));
    try {
      const res = spawnSync(process.execPath, ['--import', loader(), CLI, 'debug', artifact], {
        cwd: ROOT,
        input: 'c\n',
        encoding: 'utf-8',
        timeout: WALL_CAP_MS,
      });
      return { error: res.error, status: res.status, out: `${res.stdout ?? ''}${res.stderr ?? ''}` };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it.each([
    ['4effffffff'],
    ['4efbffffff'],
  ])('%s counts as one opcode and the session ends with a verdict', (scriptHex) => {
    const { error, status, out } = runDebug(scriptHex);
    expect(error, `killed after ${WALL_CAP_MS} ms (hang)`).toBeUndefined();
    expect(out).toContain('(5 bytes, 1 opcodes)');
    expect(out).toContain('Script failed.');
    expect(status).not.toBe(0);
  }, WALL_CAP_MS + 10_000);
});

// ---------------------------------------------------------------------------
// F-0197: the compiler counted a whole raw byte span (the checkPreimage binding
// block, an asm() body) as one opcode in the source map, so every mapping after
// it pointed too early: a breakpoint on a statement fired inside the preimage
// check that runs before it.
//
// Proves: on artifacts written by the real compiler, a file:line breakpoint
// after a multi-opcode asm() body stops on the opcodes of that line, and one on
// the statement after a checkPreimage binding block does not stop inside it.
// Does not prove: the maps of the other six compilers (each has an F-0197 test).
// ---------------------------------------------------------------------------
describe('debug maps source lines after a raw span (F-0197)', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.resolve(HERE, '../../../..');
  const CLI = path.join(ROOT, 'packages/runar-cli/src/bin.ts');

  function loader(): string {
    for (const p of [
      path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
      path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
    ]) {
      if (fs.existsSync(p)) return pathToFileURL(p).href;
    }
    throw new Error('no tsx loader');
  }

  /** Compile `file` with the real CLI, then debug it with one breakpoint and one `continue`. */
  function breakAt(file: string, source: string, line: number, unlock: string) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-debug-raw-'));
    try {
      fs.writeFileSync(path.join(dir, file), source);
      const cli = (args: string[], input = '') => spawnSync(process.execPath, ['--import', loader(), CLI, ...args], {
        cwd: ROOT, input, encoding: 'utf-8', timeout: 120_000,
      });
      const compiled = cli(['compile', path.join(dir, file), '-o', dir]);
      const artifactPath = path.join(dir, file.replace(/\.runar\.ts$/, '.runar.json'));
      expect(fs.existsSync(artifactPath), `${compiled.stdout}${compiled.stderr}`).toBe(true);
      const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf-8'));
      const mapped = artifact.sourceMap.mappings.find((m: { line: number }) => m.line === line);
      const res = cli(['debug', artifactPath, '--unlock', unlock, '--break', `${mapped.sourceFile}:${line}`], 'c\nq\n');
      const lines = `${res.stdout ?? ''}${res.stderr ?? ''}`.split('\n');
      const hit = lines.findIndex((l) => l.includes('Hit breakpoint 1'));
      return { out: lines.join('\n'), artifact, stop: hit < 0 ? null : lines[hit + 1]! };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('a breakpoint after an asm() body stops on the opcodes of its line', () => {
    const source = [
      "import { UnsafeSmartContract, asm, assert } from 'runar-lang';",
      'class AfterAsm extends UnsafeSmartContract {',
      '  constructor() { super(); }',
      '  public unlock(x: bigint) {',
      "    asm({ body: '0351525375515275', in_arity: 0, out_arity: 1 });",
      '    assert(x > 5n);',
      "    asm({ body: '51', in_arity: 0, out_arity: 1 });",
      '  }',
      '}',
    ].join('\n');
    const { out, artifact, stop } = breakAt('AfterAsm.runar.ts', source, 6, '57');
    // The asm() body is bytes 0 to 7; the first opcode of line 6 is byte 8.
    expect(artifact.rawScriptSpans[0]).toMatchObject({ offset: 0, length: 8 });
    expect(stop, out).toMatch(/\[0008\]/);
  }, 150_000);

  it('a breakpoint after the preimage check does not stop inside it', () => {
    const source = fs.readFileSync(path.join(ROOT, 'examples/ts/stateful-counter/Counter.runar.ts'), 'utf-8');
    const line = source.split('\n').findIndex((l) => l.includes('this.count++;')) + 1;
    // Selector 0 (increment) over dummy arguments: the binding block runs and
    // then fails on its last opcode, before any opcode of `this.count++`.
    const { out, artifact, stop } = breakAt('Counter.runar.ts', source, line, '51'.repeat(6) + '00');
    const span = artifact.rawScriptSpans[0];
    expect(out).toContain('Breakpoint 1');
    expect(stop, out).toBeNull();
    const failedAt = /ERR \[([0-9a-f]+)\] OP_CHECKSIGVERIFY/.exec(out);
    expect(failedAt, out).not.toBeNull();
    expect(parseInt(failedAt![1]!, 16)).toBe(span.offset + span.length - 1);
  }, 150_000);
});
