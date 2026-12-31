/**
 * F-0478: `runar init <name>` wrote its files with no look at what was already
 * there, so running it on an existing project replaced its package.json,
 * README.md and other files.
 *
 * Proves: for each language, `init` on a directory that holds anything (or on
 * a path that is a file) sets exitCode 1 and changes nothing there; a new
 * directory and an existing empty one are still scaffolded.
 * Does not prove: anything about two `init` runs racing each other.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { initCommand } from '../commands/init.js';

const LANGS = ['ts', 'zig', 'go', 'rust', 'python', 'ruby'] as const;

describe('F-0478: runar init never overwrites', () => {
  let root: string;
  const cwd = process.cwd();
  const exitCode = process.exitCode;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'f0478-'));
    process.chdir(root);
    process.exitCode = 0;
    vi.spyOn(console, 'log').mockImplementation(() => {});
  });
  afterEach(() => {
    process.chdir(cwd);
    process.exitCode = exitCode;
    vi.restoreAllMocks();
    fs.rmSync(root, { recursive: true, force: true });
  });

  for (const lang of LANGS) {
    it(`${lang}: a non-empty directory is refused and left as it was`, async () => {
      const err = vi.spyOn(console, 'error').mockImplementation(() => {});
      fs.mkdirSync('existing');
      fs.writeFileSync('existing/package.json', '{"mine":true}');
      fs.writeFileSync('existing/.gitignore', 'mine\n');

      await initCommand('existing', { lang });

      expect(process.exitCode).toBe(1);
      expect(String(err.mock.calls[0]?.[0])).toMatch(/not empty/);
      expect(fs.readdirSync('existing').sort()).toEqual(['.gitignore', 'package.json']);
      expect(fs.readFileSync('existing/package.json', 'utf8')).toBe('{"mine":true}');
      expect(fs.readFileSync('existing/.gitignore', 'utf8')).toBe('mine\n');
    });

    it(`${lang}: an existing empty directory is scaffolded (control)`, async () => {
      fs.mkdirSync('empty');
      await initCommand('empty', { lang });
      expect(process.exitCode).toBe(0);
      expect(fs.readdirSync('empty')).toContain('.gitignore');
    });
  }

  it('a path that is a file is refused', async () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => {});
    fs.writeFileSync('taken', 'x');
    await initCommand('taken', { lang: 'ts' });
    expect(process.exitCode).toBe(1);
    expect(String(err.mock.calls[0]?.[0])).toMatch(/not a directory/);
    expect(fs.readFileSync('taken', 'utf8')).toBe('x');
  });
});
