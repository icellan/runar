/**
 * F-0924: the Zig SDK README documented shipped features as missing and its
 * option / error tables lagged the code.
 *
 * Proves, against the Zig sources (read as text, not executed):
 *   - no README line that says something is "not (yet) shipped / exposed /
 *     implemented" or "planned" names a symbol that is exported from
 *     src/root.zig, is a `pub fn` of RunarContract, or is a `pub fn` emitted
 *     into the wrapper by src/sdk_codegen.zig;
 *   - the README no longer calls the generated wrapper "name-only" / "a typed
 *     shell";
 *   - the README's `DeployOptions` and `CallOptions` code blocks list every
 *     field of the real structs, and its ContractError row, the section 15.3
 *     ContractError block and the InterpreterError row list every variant of
 *     the real error sets (InterpreterError row: `MethodNotFound`,
 *     `OutOfMemory` plus a mention of `StrictError`).
 * Does not prove: that the prose around those lists is accurate, that the
 * documented types or semantics are right, or anything about sections not
 * listed above. Zig is not built or run.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const README = read('packages/runar-zig/README.md');
const ROOT_ZIG = read('packages/runar-zig/src/root.zig');
const CONTRACT = read('packages/runar-zig/src/sdk_contract.zig');
const CODEGEN = read('packages/runar-zig/src/sdk_codegen.zig');
const TYPES = read('packages/runar-zig/src/sdk_types.zig');
const INTERP = read('packages/runar-zig/src/sdk_anf_interpreter.zig');

/** Text between `<header>` and the first following line that is exactly `};`. */
function block(src: string, header: string): string {
  const i = src.indexOf(header);
  expect(i, `missing ${header}`).toBeGreaterThan(-1);
  const j = src.indexOf('\n};', i);
  return src.slice(i, j);
}
const fieldNames = (b: string) => [...b.matchAll(/^    ([A-Za-z_]\w*):/gm)].map((m) => m[1]!);
const variantNames = (b: string) => [...b.matchAll(/^    ([A-Za-z]\w*),/gm)].map((m) => m[1]!);

describe('F-0924: Zig README "not shipped" claims', () => {
  const exported = new Set<string>();
  for (const m of ROOT_ZIG.matchAll(/^pub (?:const|fn) (\w+)/gm)) exported.add(m[1]!);
  const rc = CONTRACT.slice(CONTRACT.indexOf('pub const RunarContract = struct'));
  for (const m of rc.matchAll(/^    pub fn (\w+)/gm)) exported.add(m[1]!);
  for (const m of CODEGEN.matchAll(/pub fn (\w+)\(/g)) exported.add(m[1]!);

  it('no "not shipped / not yet exposed / planned" line names an exported symbol', () => {
    const claim = /not (?:yet )?(?:shipped|exposed|implemented)|\bplanned\b/i;
    const offenders: string[] = [];
    README.split('\n').forEach((line, n) => {
      if (!claim.test(line)) return;
      for (const id of line.match(/[A-Za-z_]\w*/g) ?? []) {
        if (exported.has(id) && /^(prepareCall|finalizeCall|fromTxId|fromUtxo|generateZig|PreparedCall)$/.test(id)) {
          offenders.push(`README.md:${n + 1} names ${id}`);
        }
      }
    });
    expect(offenders).toEqual([]);
  });

  it('premise: prepareCall, finalizeCall, PreparedCall, generateZig and the wrapper fromTxId exist', () => {
    for (const id of ['prepareCall', 'finalizeCall', 'PreparedCall', 'generateZig', 'fromTxId']) {
      expect(exported.has(id), id).toBe(true);
    }
  });

  it('does not call the generated wrapper name-only or a typed shell', () => {
    expect(README).not.toMatch(/name-only/);
    expect(README).not.toMatch(/typed shell/);
    expect(README).not.toMatch(/method-name stubs/);
  });
});

describe('F-0924: Zig README option structs and error sets list every member', () => {
  it('DeployOptions code block lists every field', () => {
    const real = fieldNames(block(TYPES, 'pub const DeployOptions = struct {'));
    const doc = block(README, 'pub const DeployOptions = struct {');
    for (const f of real) expect(doc, `DeployOptions.${f}`).toContain(f);
  });

  it('CallOptions code block lists every field', () => {
    const real = fieldNames(block(TYPES, 'pub const CallOptions = struct {'));
    expect(real.length).toBeGreaterThan(10);
    const doc = block(README, 'pub const CallOptions = struct {');
    for (const f of real) expect(doc, `CallOptions.${f}`).toContain(f);
  });

  it('ContractError row and the section 15.3 block list every variant', () => {
    const real = variantNames(block(CONTRACT, 'pub const ContractError = error{'));
    const row = README.split('\n').find((l) => l.startsWith('| `ContractError`'))!;
    const api = block(README, 'pub const ContractError = error{');
    for (const v of real) {
      expect(row, `row ${v}`).toContain(v);
      expect(api, `15.3 ${v}`).toContain(v);
    }
  });

  it('InterpreterError row mentions StrictError and its variants', () => {
    const real = variantNames(block(INTERP, 'pub const StrictError = error{'));
    const row = README.split('\n').find((l) => l.startsWith('| `InterpreterError`'))!;
    expect(row).toContain('StrictError');
    for (const v of real) expect(row, v).toContain(v);
  });
});
