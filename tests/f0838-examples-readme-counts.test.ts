/**
 * F-0838: examples/README.md quoted stale per-tree counts ("ts/ 80 dirs / 83
 * sources", "sol/move/go/ruby/zig 78", "each Sol/Move tree carries 78"), put
 * the contracts in the index behind `{ts,go,rust,python,zig}` braces although
 * ruby, java, sol and move carry them too, described Escrow as having four
 * spending paths (it has `release` and `refund`), said CovenantVault requires
 * an amount that "must exceed" a minimum (it requires exactly `minAmount`),
 * gave a `runar deploy` example without the constructor `--args` the CLI
 * refuses to run without, and showed a TestContract sample whose only
 * assertion was `typeof result.success === 'boolean'`.
 *
 * Counts are measured the way the README says a reader would: over the tracked
 * tree (`git ls-files`), a "contract directory" being a directory that holds a
 * tracked `.runar.*` source (Java: under src/main/java/runar/examples/).
 *
 * Proves: the README's per-tree table and the "each carries N" sentence equal
 * those measurements; the Escrow, CovenantVault, index-scope, deploy and
 * sample claims above are gone; every wildcard-tree index row names a directory that
 * exists in all nine trees.
 * Does not prove: that the "Complexity" prose, descriptions of other rows, or
 * the sdk-usage paragraph are otherwise accurate.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const readme = readFileSync(join(ROOT, 'examples/README.md'), 'utf8');
const tracked = execFileSync('git', ['ls-files', 'examples'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  .split('\n')
  .filter(Boolean);

const EXT: Record<string, string> = {
  ts: 'ts', sol: 'sol', move: 'move', go: 'go', rust: 'rs', python: 'py', ruby: 'rb', zig: 'zig', java: 'java',
};

function measure(tree: string): { dirs: number; sources: number } {
  const base = tree === 'java' ? `examples/java/src/main/java/runar/examples/` : `examples/${tree}/`;
  const re = new RegExp(`\\.runar\\.${EXT[tree]}$`);
  const sources = tracked.filter((f) => f.startsWith(base) && re.test(f));
  const dirs = new Set(sources.map((f) => f.slice(base.length).split('/')[0]));
  return { dirs: dirs.size, sources: sources.length };
}

/** `| \`ts/\` | 91 | 95 \`.runar.ts\` |` -> { dirs: 91, sources: 95 } */
function claimed(tree: string): { dirs: number; sources: number } | undefined {
  const m = readme.match(new RegExp(`^\\| \`${tree}/\` \\| (\\d+)(?: \\([^)]*\\))? \\| (\\d+) \`\\.runar\\.\\w+\` \\|`, 'm'));
  return m ? { dirs: Number(m[1]), sources: Number(m[2]) } : undefined;
}

describe('F-0838: examples/README.md', () => {
  it('measurement is not vacuous', () => {
    expect(measure('ts').dirs).toBeGreaterThan(50);
    expect(measure('java').dirs).toBeGreaterThan(50);
  });

  for (const tree of Object.keys(EXT)) {
    it(`the scale table row for ${tree}/ matches the tracked tree`, () => {
      expect(claimed(tree), `no per-tree row for ${tree}/ in the scale table`).toEqual(measure(tree));
    });
  }

  it('the sol/move breadth sentence quotes the measured directory count', () => {
    const m = readme.match(/each carries (\d+) contract directories/);
    expect(m, 'sentence not found').not.toBeNull();
    expect(measure('sol').dirs).toBe(measure('move').dirs);
    expect(Number(m![1])).toBe(measure('sol').dirs);
  });

  it('Escrow is described by the methods the contract has', () => {
    const src = readFileSync(join(ROOT, 'examples/ts/escrow/Escrow.runar.ts'), 'utf8');
    const methods = [...src.matchAll(/public (\w+)\(/g)].map((m) => m[1]);
    expect(methods.sort()).toEqual(['refund', 'release']);
    expect(readme).not.toMatch(/Four spending paths/i);
    expect(readme).not.toMatch(/releaseBySeller|releaseByArbiter|refundToBuyer|refundByArbiter/);
  });

  it('CovenantVault is described as an exact single-output amount', () => {
    const row = readme.split('\n').find((l) => l.includes('**Covenant Vault**'))!;
    expect(row).not.toMatch(/must exceed/);
    expect(row).toMatch(/exactly/);
  });

  it('the index does not restrict contracts that exist in every tree to five trees', () => {
    expect(readme).not.toContain('{ts,go,rust,python,zig}');
    const trees = [...Object.keys(EXT)];
    const names = [...readme.matchAll(/^\| \*\*[^|]+\*\* \| `\*\/([\w-]+)\/` \|/gm)].map((m) => m[1]!);
    expect(names.length).toBeGreaterThan(20);
    for (const n of names) {
      for (const t of trees) {
        const dir = t === 'java' ? `examples/java/src/main/java/runar/examples/${n}` : `examples/${t}/${n}`;
        expect(existsSync(join(ROOT, dir)), `${dir} is missing but the index lists */${n}/`).toBe(true);
      }
    }
  });

  it('the BLAKE3 row names builtins that exist', () => {
    const row = readme.split('\n').find((l) => l.includes('**BLAKE3 Test**'))!;
    expect(row).toContain('blake3Hash');
    expect(row).not.toMatch(/`blake3` codegen/);
  });

  it('the deploy example passes the constructor arguments the CLI requires', () => {
    const block = readme.slice(readme.indexOf('runar deploy ./artifacts/P2PKH.json'));
    expect(block.slice(0, block.indexOf('```'))).toContain('--args');
  });

  it('the TestContract sample asserts the call result, not just its type', () => {
    expect(readme).not.toContain("expect(typeof result.success).toBe('boolean')");
  });
});
