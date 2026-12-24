/**
 * F-1175 (CL-DOC-124): packages/runar-go/README.md claims that disagree with
 * the Go package.
 *
 *   - `ComputeNewStateAndDataOutputs` returns five values (state, data outputs,
 *     raw outputs, ordered outputs, error), not three;
 *   - "Four functions panic" is false (the package has many more panic sites,
 *     and the README itself named more below the table);
 *   - the Go webapp playground returns an ANF IR view as well as hex and ASM;
 *   - integration/go/helpers/compiler.go is not "the canonical invocation":
 *     compiler.CompileFromSource is, and the helper delegates to it;
 *   - the Extract* list omitted three accessors and called every value fixed,
 *     but ExtractOutputHash reads the preimage.
 *
 * Proves: the README no longer carries those statements, the documented
 * ComputeNewStateAndDataOutputs signature has the same arity as the Go source,
 * and the README names compiler.CompileFromSource. Does not prove the rest of
 * the README (the Quick Start and API-reference entries named in the finding's
 * coverage-closure notes are NOT covered here).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const readme = readFileSync(join(ROOT, 'packages/runar-go/README.md'), 'utf8');
const interp = readFileSync(join(ROOT, 'packages/runar-go/anf_interpreter.go'), 'utf8');

/** Count top-level comma-separated results of a Go func's return list. */
function goReturnArity(src: string, fn: string): number {
  const i = src.indexOf(`func ${fn}(`);
  expect(i, `func ${fn} in source`).toBeGreaterThan(-1);
  const close = src.indexOf('\n)', i); // end of the parameter list
  const open = src.indexOf('(', close + 1);
  const end = src.indexOf(') {', open);
  return src.slice(open + 1, end).split(',').length;
}

describe('runar-go README', () => {
  it('documents ComputeNewStateAndDataOutputs with the arity the source has', () => {
    const real = goReturnArity(interp, 'ComputeNewStateAndDataOutputs');
    expect(real).toBe(5);
    const m = readme.match(/func ComputeNewStateAndDataOutputs\([^)]*\) \(([^)]*)\)/s);
    expect(m, 'README signature').not.toBeNull();
    expect(m![1]!.split(',').length).toBe(real);
  });

  it('does not say only four functions panic', () => {
    expect(readme).not.toMatch(/Four functions panic/);
  });

  it('does not call the integration helper the canonical invocation and names compiler.CompileFromSource', () => {
    expect(readme).not.toMatch(/for the canonical invocation/);
    expect(readme).toMatch(/compiler\.CompileFromSource/);
  });

  it('says the webapp playground returns the ANF IR too', () => {
    const i = readme.indexOf('The webapp under `examples/end2end-example/webapp/`');
    expect(i).toBeGreaterThan(-1);
    const para = readme.slice(i, i + 700).replace(/\s+/g, ' ');
    expect(para).not.toMatch(/to script hex and ASM\./);
    expect(para).toMatch(/ANF IR/);
  });

  it('lists every Extract* accessor and does not call ExtractOutputHash fixed', () => {
    for (const fn of ['ExtractHashSequence', 'ExtractScriptCode', 'ExtractPrevOutputScript']) {
      expect(readme, fn).toContain(`func ${fn}(`);
    }
    expect(readme).not.toMatch(/Test-mode preimage accessors\. Return deterministic mock values\./);
  });
  // Round 2.
  it('does not say the ANF interpreter panics on a script-level failure', () => {
    // runMethod recovers AssertionFailureError / ScriptOpcodeError / IntentIntrinsicError
    // and returns them as `error` (anf_interpreter.go).
    expect(readme).not.toMatch(/and so does the ANF interpreter on a script-level failure/);
    expect(readme).toMatch(/script-level failures[^.]*come back as errors/);
  });

  it('does not point at API-reference entries that say nothing about panics', () => {
    expect(readme).not.toMatch(/malformed operands \(see their API-reference entries\)/);
  });

  it('the section-3 summary line is no longer a four-function list', () => {
    expect(readme).not.toMatch(
      /small set of programmer-error panics in `NewRunarContract`, `BuildUnlockingScript`, `InsertUnlockingScript`, and `BuildP2PKHScript`/,
    );
    expect(readme).toMatch(/\[Section 14\]\(#14-error-handling\) lists them/);
  });

  it('documents both SerializeState panic message variants', () => {
    expect(readme).toMatch(/runar: SerializeState: state field/);
    expect(readme).toMatch(/runar: SerializeState: bigint state field/);
  });
});
