/**
 * F-1748: `runar codegen` generated and wrote one wrapper at a time, so an
 * artifact with no ABI ended the command with an uncaught TypeError after the
 * wrappers before it had been written.
 *
 * Proves: when any input is unusable (no ABI, not JSON, missing), nothing is
 * written, exitCode is 1 and the message is one line that names the file; two
 * usable inputs still write two wrappers.
 * Does not prove: that every malformed artifact is recognised, only that a
 * generator error is reported this way. No Ruby or Java generator is added.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { codegenCommand } from '../commands/codegen.js';

const artifact = (contractName: string) => JSON.stringify({
  version: 'runar-v1.0.0-rc.1',
  compilerVersion: '1.0.0-rc.1',
  contractName,
  abi: { constructor: { params: [] }, methods: [{ name: 'spend', params: [], isPublic: true }] },
  script: '51',
  asm: 'OP_1',
  buildTimestamp: '2023-11-14T22:13:20Z',
});

describe('F-1748: codegen writes every wrapper or none', () => {
  let dir: string;
  let out: string;
  let errors: string[];
  const exitCode = process.exitCode;
  const input = (name: string, content: string) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, content);
    return p;
  };

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f1748-'));
    out = path.join(dir, 'out');
    errors = [];
    process.exitCode = 0;
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation((m) => { errors.push(String(m)); });
  });
  afterEach(() => {
    process.exitCode = exitCode;
    vi.restoreAllMocks();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  for (const lang of ['ts', 'go', 'rust', 'python', 'zig']) {
    it(`${lang}: two usable artifacts give two wrappers (control)`, async () => {
      await codegenCommand([input('A.json', artifact('Alpha')), input('B.json', artifact('Beta'))], { lang, output: out });
      expect(errors).toEqual([]);
      expect(process.exitCode).toBe(0);
      expect(fs.readdirSync(out)).toHaveLength(2);
    });

    for (const [label, content] of [['an artifact with no ABI', '{"contractName":"Bogus"}'], ['a JSON null', 'null'], ['a non-JSON file', 'nope']] as const) {
      it(`${lang}: ${label} after a usable one writes nothing`, async () => {
        const bogus = input('Bogus.json', content);
        await codegenCommand([input('A.json', artifact('Alpha')), bogus], { lang, output: out });
        expect(process.exitCode).toBe(1);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toContain(bogus);
        expect(errors[0]).not.toContain('\n');
        expect(fs.existsSync(out)).toBe(false);
      });
    }
  }
});
