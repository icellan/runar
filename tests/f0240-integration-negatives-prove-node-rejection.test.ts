/**
 * F-0240: a regtest negative must prove that the NODE refused the spend, and
 * why. "The call returned some error" is not that proof: it also holds when the
 * SDK refuses to build the transaction, when the node is unreachable, and when
 * the node accepted the attack but a later step failed.
 *
 * Every tier has a helper that reads what each broadcast came to and pins the
 * node's reason (Ruby: `expect_node_rejected`, Go: `CheckNodeRejected`). Four
 * negatives in integration/ruby/spec/state_covenant_spec.rb still used a bare
 * `raise_error(RuntimeError)`, and the wrong-signature negatives in
 * integration/go/p256_wallet_test.go and p384_wallet_test.go stopped at
 * `callErr == nil` (F-0237).
 *
 * Proves: statically, that no Ruby integration spec asserts a failure without
 * naming its reason, and that every Go integration function which fails the
 * test when a contract call succeeds also classifies the error.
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

  // F-0259 replaced the plain node-rejection assertions named here with the
  // stricter pair: the node refuses the bad input, then accepts the good one.
  it('the StateCovenant spec keeps its four node-rejection assertions', () => {
    const spec = readFileSync(join(ROOT, 'integration/ruby/spec/state_covenant_spec.rb'), 'utf8');
    expect(spec.match(/expect_only_change_rejected\(\s*provider, bad:/g) ?? []).toHaveLength(4);
  });
});

/**
 * Go functions that call a contract, fail the test when that call returns no
 * error, and never classify the error, as `name:function`. An error is
 * classified by CheckNodeRejected, or, for a call the SDK itself must refuse
 * (TestMathDemo_DivideByZero_Rejected), by requiring that nothing was
 * broadcast. One classification
 * per function is enough for this scan, so a second unclassified negative in
 * the same function is not seen.
 */
function unclassifiedNegatives(name: string, text: string): string[] {
  const out: string[] = [];
  for (const chunk of text.split(/^(?=func )/m)) {
    const fn = /^func (?:\([^)]*\) )?(\w+)/.exec(chunk)?.[1];
    if (!fn) continue;
    const body = chunk.replace(/^\s*\/\/.*$/gm, '');
    const spends = /\.(?:Call|FinalizeCall|CallWithWitness)\(/.test(body);
    const wantsError = /\b\w*[eE]rr == nil \{\s*t\.(?:Fatal|Error)/.test(body);
    const classified =
      /\bCheckNodeRejected\(/.test(body) || /\.BroadcastAttempts != before \{\s*t\.Fatal/.test(body);
    if (spends && wantsError && !classified) out.push(`${name}:${fn}`);
  }
  return out;
}

describe('F-0237: Go integration negatives classify the rejection', () => {
  const negative = (tail: string) =>
    `func TestX(t *testing.T) {\n\t_, _, callErr := c.Call("spend", nil, p, s, nil)\n\tif callErr == nil {\n\t\tt.Fatal("accepted")\n\t}\n${tail}}\n`;

  it('the scanner flags an unclassified negative and accepts a classified one', () => {
    expect(unclassifiedNegatives('x', negative(''))).toEqual(['x:TestX']);
    expect(unclassifiedNegatives('x', negative('\t// CheckNodeRejected(...)\n'))).toEqual(['x:TestX']);
    expect(
      unclassifiedNegatives('x', negative('\tif bad := helpers.CheckNodeRejected(p, before, callErr, r); bad != nil {}\n')),
    ).toEqual([]);
    expect(
      unclassifiedNegatives('x', negative('\tif p.BroadcastAttempts != before {\n\t\tt.Fatalf("reached the node")\n\t}\n')),
    ).toEqual([]);
  });

  it('no Go integration test leaves a negative unclassified', () => {
    const files = sources('integration/go', /_test\.go$/);
    expect(files.length).toBeGreaterThan(0);
    expect(files.flatMap((f) => unclassifiedNegatives(f.name, f.text))).toEqual([]);
  });

  for (const curve of ['p256', 'p384']) {
    it(`${curve}_wallet_test.go pins the script-verify refusal of a wrong signature`, () => {
      const src = readFileSync(join(ROOT, `integration/go/${curve}_wallet_test.go`), 'utf8');
      expect(src).toContain('helpers.AssertOnlyChangeRejected(t, provider, badSigHex, goodSigHex, ');
    });
  }
});
