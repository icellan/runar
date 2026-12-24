/**
 * F-0805 (CX-BUG-013): the conformance runner's `splitCmd` split every find*
 * command string on whitespace. The strings embed absolute filesystem paths
 * (the binary, the Cargo manifest, the Ruby script, the Java jar), so a
 * checkout under a directory with a space in its name was split into a wrong
 * executable and wrong arguments.
 *
 * find* helpers now pass embedded paths through `quoteArg` (quotes only when
 * the path has whitespace or a double quote, so ordinary paths are emitted
 * bare, as before) and `splitCmd` reads the quotes back.
 *
 * Proves: quoteArg/splitCmd round-trip paths with spaces, quotes and
 * backslashes; bare strings split as before; a command assembled the way the
 * find* helpers assemble it, with the script under a directory containing a
 * space, runs with its full executable and file argument intact when spawned
 * from the split result.
 * Does not prove: the discovery functions themselves pick up a relocated
 * checkout (their search roots are fixed from the runner's own location, and a
 * pre-built binary in the usual place would shadow any test fixture).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { quoteArg, splitCmd } from '../runner.js';

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

describe('F-0805: splitCmd / quoteArg', () => {
  it('splits bare multi-token phrases on whitespace, as before', () => {
    expect(splitCmd('go run .')).toEqual({ cmd: 'go', args: ['run', '.'] });
    expect(splitCmd('cargo run --release --manifest-path /a/Cargo.toml --')).toEqual({
      cmd: 'cargo',
      args: ['run', '--release', '--manifest-path', '/a/Cargo.toml', '--'],
    });
    expect(splitCmd('/usr/local/bin/runar-go')).toEqual({ cmd: '/usr/local/bin/runar-go', args: [] });
    expect(splitCmd('')).toEqual({ cmd: '', args: [] });
    expect(splitCmd('   ')).toEqual({ cmd: '', args: [] });
  });

  it('emits a path without whitespace or quotes bare', () => {
    expect(quoteArg('/a/b/runar-go')).toBe('/a/b/runar-go');
    expect(quoteArg('C:\\repo\\runar-go.exe')).toBe('C:\\repo\\runar-go.exe');
    expect(splitCmd(`ruby ${quoteArg('C:\\repo\\runar-compiler-ruby')}`).args).toEqual(['C:\\repo\\runar-compiler-ruby']);
  });

  it.each([
    '/Users/a b/my checkout/compilers/go/runar-go',
    '/tmp/with  two  spaces/x.jar',
    '/tmp/tab\tdir/x',
    '/tmp/quote"d dir/x',
    'C:\\Program Files\\runar\\runar-go.exe',
    '/tmp/back\\slash dir/x',
  ])('round-trips %j as a single argument', (path) => {
    const q = quoteArg(path);
    expect(splitCmd(q)).toEqual({ cmd: path, args: [] });
    expect(splitCmd(`java -jar ${q}`)).toEqual({ cmd: 'java', args: ['-jar', path] });
    expect(splitCmd(`cargo run --manifest-path ${q} -- --x`).args).toEqual(['run', '--manifest-path', path, '--', '--x']);
  });

  it('keeps an empty quoted token', () => {
    expect(splitCmd('tool "" next').args).toEqual(['', 'next']);
  });

  it('runs a command whose script lives under a directory with a space, with intact arguments', () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), 'f0805-')));
    made.push(base);
    const dir = join(base, 'my checkout', 'compilers ruby');
    mkdirSync(dir, { recursive: true });
    const script = join(dir, 'runar-compiler.sh');
    writeFileSync(script, '#!/bin/sh\nprintf "[%s]" "$@"\n');
    chmodSync(script, 0o755);

    // Assembled exactly as findRubyBinary / findJavaBinary assemble theirs.
    const found = `bash ${quoteArg(script)}`;
    const { cmd, args } = splitCmd(found);
    const r = spawnSync(cmd, [...args, '--source', 'a file.ts'], { encoding: 'utf8' });
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe('[--source][a file.ts]');
  });
});
