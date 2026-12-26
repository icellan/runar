/**
 * F-0474 (CL-BUG-440): the non-TypeScript `runar init` scaffolds could not be
 * built outside this repository: wrong crate and gem names, paths into
 * ../packages, an unresolvable Go module, a `runcar.` typo in the Go contract,
 * and a build.zig.zon Zig refuses.
 *
 * Proves: each manifest names the package its real manifest in this repository
 * declares, at the CLI's version; the Zig manifest has the fields and the
 * name-bound fingerprint Zig requires; every scaffolded contract compiles; and
 * a name that no manifest could hold is refused before anything is written.
 * Does not prove: that the packages are published, or that each toolchain
 * builds the project (no Go, Cargo, Zig, pip or Bundler runs here).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { crc32 } from 'node:zlib';
import { compile } from 'runar-compiler';
import { initCommand } from '../commands/init.js';

type Lang = 'zig' | 'go' | 'rust' | 'python' | 'ruby';
const ROOT = path.resolve(__dirname, '../../../..');
const VERSION = (JSON.parse(fs.readFileSync(path.join(ROOT, 'packages/runar-cli/package.json'), 'utf8')) as {
  version: string;
}).version;

let tmp: string;
let cwd: string;
let out: string[];

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-f0474-'));
  cwd = process.cwd();
  process.chdir(tmp);
  out = [];
  vi.spyOn(console, 'log').mockImplementation((m?: unknown) => { out.push(String(m)); });
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  process.chdir(cwd);
  vi.restoreAllMocks();
  fs.rmSync(tmp, { recursive: true, force: true });
});

async function init(lang: Lang, file: string, name = 'my-app'): Promise<string> {
  await initCommand(name, { lang });
  return fs.readFileSync(path.join(tmp, name, file), 'utf8');
}
const repo = (file: string) => fs.readFileSync(path.join(ROOT, file), 'utf8');

describe('F-0474: scaffolded manifests', () => {
  it('rust: depends on the published crate', async () => {
    const crate = /^name = "([^"]+)"/m.exec(repo('packages/runar-rs/Cargo.toml'))![1];
    const toml = await init('rust', 'Cargo.toml');
    expect(toml).toContain(`runar = { package = "${crate}", version = "${VERSION}" }`);
    expect(toml).not.toContain('path = "../');
  });

  it('ruby: depends on the published gem', async () => {
    const gemspec = fs.readdirSync(path.join(ROOT, 'packages/runar-rb')).find((f) => f.endsWith('.gemspec'))!;
    const gem = /spec\.name\s*=\s*'([^']+)'/.exec(repo(`packages/runar-rb/${gemspec}`))![1];
    const gemfile = await init('ruby', 'Gemfile');
    expect(gemfile).toContain(`gem '${gem}', '${VERSION}'`);
    expect(gemfile).not.toContain('path:');
  });

  it('python: requires the runtime and the compiler it checks with', async () => {
    const req = await init('python', 'requirements.txt');
    for (const file of ['packages/runar-py/pyproject.toml', 'compilers/python/pyproject.toml']) {
      const dist = /^name = "([^"]+)"/m.exec(repo(file))![1];
      expect(req).toContain(`${dist}==${VERSION}\n`);
    }
    expect(out.join('\n')).not.toContain('../packages');
  });

  it('go: requires the module the contract imports, and takes both halves of its cycle from a checkout', async () => {
    const mod = /^module (\S+)/m.exec(repo('packages/runar-go/go.mod'))![1];
    const goMod = await init('go', 'go.mod');
    expect(goMod).toMatch(/^module my-app$/m);
    expect(goMod).toContain(`require ${mod} v${VERSION}\n`);
    const replaced = [...goMod.matchAll(/^\t(\S+) => \.\.\/runar\/(\S+)$/gm)];
    expect(replaced.map((m) => m[1]).sort()).toEqual(['github.com/icellan/runar/compilers/go', mod]);
    for (const [, name, dir] of replaced) {
      expect(repo(`${dir}/go.mod`)).toContain(`module ${name}\n`);
    }
    expect(out.join('\n')).toContain('go mod tidy');
  });

  for (const name of ['my-app', 'error', 'a-name-that-is-longer-than-thirty-two-bytes']) {
    it(`zig: the manifest for ${name} is one Zig accepts`, async () => {
      const zon = await init('zig', 'build.zig.zon', name);
      const pkg = /^ {4}\.name = \.([a-z_][a-z0-9_]*),$/m.exec(zon)![1]!;
      expect(pkg.length).toBeLessThanOrEqual(32);
      expect(pkg).not.toBe('error');
      expect(zon).toMatch(/^ {4}\.version = "0\.1\.0",$/m);
      const fingerprint = BigInt(/^ {4}\.fingerprint = (0x[0-9a-f]{16}),$/m.exec(zon)![1]!);
      expect(fingerprint >> 32n).toBe(BigInt(crc32(pkg)));
      const id = fingerprint & 0xffffffffn;
      expect(id).not.toBe(0n);
      expect(id).not.toBe(0xffffffffn);

      // A URL dependency without a hash is refused, and the archive of this
      // repository has no build.zig.zon at its root.
      expect(zon).not.toContain('.url');
      const dep = /\.(\w+) = \.\{ \.path = "\.\.\/runar\/([^"]+)" \}/.exec(zon)!;
      expect(fs.existsSync(path.join(ROOT, dep[2]!, 'build.zig.zon'))).toBe(true);
      const build = fs.readFileSync(path.join(tmp, name, 'build.zig'), 'utf8');
      expect(build).toContain(`b.dependency("${dep[1]}"`);
    });
  }

  it('the zig fingerprint algorithm matches the manifests Zig wrote in this repository', () => {
    const zon = repo('packages/runar-zig/build.zig.zon');
    const name = /\.name = \.(\w+)/.exec(zon)![1]!;
    const fp = BigInt(/\.fingerprint = (0x[0-9a-f]+)/.exec(zon)![1]!);
    expect(fp >> 32n).toBe(BigInt(crc32(name)));
  });

  for (const [lang, file] of [
    ['zig', 'src/P2PKH.runar.zig'],
    ['go', 'Counter.runar.go'],
    ['rust', 'Counter.runar.rs'],
    ['python', 'Counter.runar.py'],
    ['ruby', 'Counter.runar.rb'],
  ] as Array<[Lang, string]>) {
    it(`${lang}: the scaffolded contract compiles`, async () => {
      const source = await init(lang, file);
      const r = compile(source, { fileName: path.basename(file) });
      expect(r.diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
      expect(r.success).toBe(true);
    });
  }

  it('zig: byte strings are compared with bytesEq, since Zig has no == on slices', async () => {
    expect(await init('zig', 'src/P2PKH.runar.zig')).toContain('runar.bytesEq(runar.hash160(pubKey), self.pubKeyHash)');
  });

  for (const name of ['a"\n[patch]', 'a b', '1abc', "a', path: 'x", '-x']) {
    it(`refuses the project name ${JSON.stringify(name)}`, async () => {
      const before = process.exitCode;
      process.exitCode = 0;
      try {
        await initCommand(name, { lang: 'rust' });
        expect(process.exitCode).toBe(1);
        expect(fs.readdirSync(tmp)).toEqual([]);
      } finally {
        process.exitCode = before;
      }
    });
  }
});
