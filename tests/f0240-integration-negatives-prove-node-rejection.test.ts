/**
 * F-0240: a regtest negative must prove that the NODE refused the spend, and
 * why. "The call returned some error" is not that proof: it also holds when the
 * SDK refuses to build the transaction, when the node is unreachable, and when
 * the node accepted the attack but a later step failed.
 *
 * Every tier has a helper that reads what each broadcast came to and pins the
 * node's reason (Ruby: `expect_node_rejected`). Four negatives in
 * integration/ruby/spec/state_covenant_spec.rb still used a bare
 * `raise_error(RuntimeError)`.
 *
 * Proves: statically, that no Ruby integration spec asserts a failure without
 * naming its reason.
 *
 * Does NOT prove: that the node rejects any of these spends. The regtest jobs
 * do that. The scan is textual and reads only files directly in the directory.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function sources(dir: string, file: RegExp): { name: string; text: string }[] {
  return readdirSync(join(ROOT, dir))
    .filter((f) => file.test(f))
    .sort()
    .map((f) => ({ name: `${dir}/${f}`, text: readFileSync(join(ROOT, dir, f), 'utf8') }));
}

/** `raise_error` sites with no message pattern, as `name:line`. */
function bareRaiseErrors(name: string, text: string): string[] {
  const out: string[] = [];
  text.split('\n').forEach((line, i) => {
    const code = line.replace(/^\s*#.*$/, '');
    const m = /\braise_error\b(?:\(([^)]*)\))?/.exec(code);
    if (m && !/["'/]/.test(m[1] ?? '')) out.push(`${name}:${i + 1}`);
  });
  return out;
}

describe('F-0240: Ruby integration negatives name the reason they fail for', () => {
  it('the scanner flags a bare raise_error and accepts one with a message', () => {
    expect(bareRaiseErrors('x', 'end.to raise_error(RuntimeError)')).toEqual(['x:1']);
    expect(bareRaiseErrors('x', 'end.to raise_error')).toEqual(['x:1']);
    expect(bareRaiseErrors('x', 'end.to raise_error(RuntimeError, /division by zero/)')).toEqual([]);
    expect(bareRaiseErrors('x', '# was raise_error(RuntimeError)')).toEqual([]);
  });

  it('no spec uses a bare raise_error', () => {
    const files = sources('integration/ruby/spec', /_spec\.rb$/);
    expect(files.length).toBeGreaterThan(0);
    expect(files.flatMap((f) => bareRaiseErrors(f.name, f.text))).toEqual([]);
  });

  it('the StateCovenant spec keeps its four node-rejection assertions', () => {
    const spec = readFileSync(join(ROOT, 'integration/ruby/spec/state_covenant_spec.rb'), 'utf8');
    expect(spec.match(/expect_node_rejected\(provider\) do/g) ?? []).toHaveLength(4);
  });
});
