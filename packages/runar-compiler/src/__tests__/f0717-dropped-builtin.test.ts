import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { compile } from '../index.js';

/**
 * F-0717: a built-in call whose result is dropped is refused unless the built-in
 * can fail the script by itself.
 *
 * Proves: for each built-in in the TypeScript type table, `f(...);` is refused
 * when it returns a boolean, and else exactly when the script of `f(...)` holds
 * no VERIFY opcode, so the list of asserting built-ins in 02-validate.ts matches
 * the code generator.
 * Does not prove: anything about the built-ins in `NEEDS_CONTEXT`, which compile
 * only next to other checks, or about the six other compilers
 * (`conformance/negatives/f0717-unused-comparison-parity.test.ts`).
 */
const NEEDS_CONTEXT = /^(extract\w+|currentBlockHeight|continuationAmount|requireOutputP2PKH|groth16\w*|assertGroth16\w*)$/;

const table = readFileSync(new URL('../passes/03-typecheck.ts', import.meta.url), 'utf8')
  .split('const BUILTIN_FUNCTIONS')[1]!.split('\n]);')[0]!;
const BUILTINS = [...table.matchAll(/\['(\w+)',\s*\{ params: \[(.*?)\], returnType: '(\w+)' \}\]/g)]
  .map(([, name, params, returns]) => ({
    name: name!, returns: returns!, params: params ? params.split(',').map((p) => p.trim().replace(/'/g, '')) : [],
  }));

/** unlock() with one parameter per argument; `numbers` replaces the bigint arguments that must be constants. */
function source(b: (typeof BUILTINS)[number], prefix: string, numbers?: string[]): string {
  const params = b.params.map((t, i) => `, p${i}: ${t.replace('[]', '')}`).join('');
  const args = b.params.map((t, i) => (t.endsWith('[]') ? `[p${i}]` : t === 'bigint' && numbers ? numbers[i === 1 ? 1 : 0] : `p${i}`));
  return `import { SmartContract, assert, ${b.name} } from 'runar-lang';
class C extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(z: bigint${params}) { ${prefix}${b.name}(${args.join(', ')}); assert(z > this.k); }
}
`;
}
const messages = (src: string): string[] => compile(src, { fileName: 'C.runar.ts' }).diagnostics.map((d) => d.message);

describe('F-0717: a dropped built-in result', () => {
  it('reads the whole type table', () => {
    expect(BUILTINS.length).toBe((table.match(/returnType:/g) ?? []).length);
  });

  for (const b of BUILTINS.filter((x) => x.returns === 'boolean')) {
    it(`${b.name}(...); is refused`, () => {
      expect(messages(source(b, '')).join('\n')).toContain(b.name === 'checkPreimage'
        ? "public method 'unlock' must assert checkPreimage(p0) on every path"
        : `result of '${b.name}' has no effect; did you mean assert(${b.name}(...))?`);
    });
  }

  for (const b of BUILTINS.filter((x) => !['boolean', 'void'].includes(x.returns) && !NEEDS_CONTEXT.test(x.name))) {
    it(`${b.name}(...); is refused unless its script holds a VERIFY`, () => {
      const bound = [undefined, ['5n', '8n'], ['0n', '8n']]
        .map((numbers) => ({ numbers, r: compile(source(b, 'const r = ', numbers), { fileName: 'C.runar.ts' }) }))
        .find((c) => c.r.success);
      expect(bound, `${b.name} does not compile`).toBeDefined();
      const asserts = /VERIFY/.test(bound!.r.scriptAsm!);
      expect(messages(source(b, '', bound!.numbers)).filter((m) => m.startsWith('result of')))
        .toEqual(asserts ? [] : [`result of '${b.name}' has no effect; use it or remove it`]);
    }, 120_000);
  }
});
