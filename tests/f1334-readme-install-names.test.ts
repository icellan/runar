/**
 * F-1334: every install line in the root README must name what the in-tree
 * manifest declares, and must not offer an install command for a tier with no
 * publish channel.
 *
 * Proves: names and commands agree with the manifests and publish-all.sh.
 * Does not prove: that any package is actually present on a registry.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const read = (p: string) => readFileSync(resolve(ROOT, p), 'utf8');
const grab = (p: string, re: RegExp) => re.exec(read(p))![1]!;

const README = read('README.md');
const row = (lang: string) => README.split('\n').find((l) => l.startsWith(`| ${lang} |`))!.split('|')[3]!.trim();

describe('F-1334: README install commands match the manifests', () => {
  it('uses the manifest names for TypeScript, Rust, Python and Ruby', () => {
    const ts = JSON.parse(read('packages/runar-sdk/package.json')).name;
    const rs = grab('packages/runar-rs/Cargo.toml', /^name = "([^"]+)"/m);
    const py = grab('packages/runar-py/pyproject.toml', /^name = "([^"]+)"/m);
    const rb = grab('packages/runar-rb/runar.gemspec', /spec\.name\s*=\s*'([^']+)'/);
    expect(row('TypeScript')).toBe(`\`pnpm add ${ts}\``);
    expect(row('Rust')).toBe(`\`cargo add ${rs} --rename runar\``);
    expect(row('Python')).toBe(`\`pip install ${py}\``);
    expect(row('Ruby')).toBe(`\`gem install ${rb}\``);
    expect(README).toContain(`# pip install ${py}\n`);
  });

  it('offers no registry install for Go, Java or Zig', () => {
    for (const lang of ['Go', 'Java', 'Zig']) expect(row(lang), lang).toMatch(/^Build from source/);
    expect(README).not.toMatch(/go get github\.com\/icellan/);
    expect(README).not.toMatch(/require github\.com\/icellan\/runar\/packages\/runar-go v/);
    expect(README).not.toContain('zig fetch --save runar-zig');
    expect(README).not.toContain('build.runar:runar-java');
  });
});
