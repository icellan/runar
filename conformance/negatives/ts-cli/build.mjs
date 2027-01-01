/**
 * Bundle the TypeScript tier's CLI so that spawning it does not transpile and
 * load about a thousand modules every time. Usage: `node build.mjs <tsx loader path>`;
 * prints the path of a loader that takes tsx's place:
 *
 *   node --import <tsx loader> packages/runar-cli/src/bin.ts compile ...
 *   node --import <this loader> packages/runar-cli/src/bin.ts compile ...
 *
 * Both run the same sources through the same transpiler (tsx's own esbuild).
 * Module resolution is the same too: the CLI and the compiler come from `src/`,
 * every other workspace package from its `dist/`, as its package.json says.
 *
 * The bundle is rebuilt on every call and its directory is named by a hash of
 * what was built, so it cannot be older than the sources. Only the finished
 * files are shared between processes.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import nodeModule, { createRequire } from 'node:module';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const CACHE = join(REPO, 'conformance/.tmp/ts-cli');
const DAY_MS = 24 * 60 * 60 * 1000;

const ENTRIES = {
  cli: join(REPO, 'packages/runar-cli/src/bin.ts'),
  // Imported by the CLI through a computed URL (`compilerEntryFor`), which a
  // bundler cannot follow, so it is an entry of its own.
  compiler: join(REPO, 'packages/runar-compiler/src/index.ts'),
};

/** Keep `import.meta.url`, `__filename` and `__dirname` those of the original file. */
const originalLocation = {
  name: 'original-location',
  setup(build) {
    build.onLoad({ filter: /\.[cm]?[jt]s$/ }, ({ path }) => {
      const source = readFileSync(path, 'utf-8');
      let head = '';
      if (source.includes('import.meta.url')) head += `const __originalUrl = ${JSON.stringify(pathToFileURL(path).href)};`;
      else if (/\b__(file|dir)name\b/.test(source)) {
        head += `var __filename = ${JSON.stringify(path)}, __dirname = ${JSON.stringify(dirname(path))};`;
      }
      const contents = source.startsWith('#!') ? source.replace('\n', `\n${head}`) : head + source;
      return { contents, loader: /ts$/.test(path) ? 'ts' : 'js', resolveDir: dirname(path) };
    });
  },
};

// Checked here because a loader that dies on import exits 1 with a message, and
// the harness would read that as the compiler refusing the program.
if (typeof nodeModule.registerHooks !== 'function') throw new Error(`Node ${process.version} has no module.registerHooks; use 22.15 or later`);

const { build } = createRequire(process.argv[2])('esbuild');
const { outputFiles } = await build({
  absWorkingDir: REPO,
  entryPoints: ENTRIES,
  bundle: true,
  splitting: true,
  format: 'esm',
  platform: 'node',
  target: `node${process.versions.node}`,
  keepNames: true,
  outExtension: { '.js': '.mjs' },
  outdir: CACHE,
  define: { 'import.meta.url': '__originalUrl' },
  banner: { js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);" },
  plugins: [originalLocation],
  write: false,
  logLevel: 'error',
});

const loader = `import { enableCompileCache, registerHooks } from 'node:module';
enableCompileCache(new URL('./compile-cache', import.meta.url).pathname);
const bundled = new Map(${JSON.stringify(Object.entries(ENTRIES).map(([name, src]) => [pathToFileURL(src).href, `./${name}.mjs`]))});
registerHooks({
  resolve(specifier, context, next) {
    const resolved = next(specifier, context);
    const file = bundled.get(resolved.url);
    return file ? { url: new URL(file, import.meta.url).href, format: 'module', shortCircuit: true } : resolved;
  },
});
`;

const files = [['loader.mjs', loader], ...outputFiles.map((f) => [basename(f.path), f.contents])];
const hash = createHash('sha256').update(process.version);
for (const [name, contents] of files) hash.update(`\0${name}\0`).update(contents);
const dir = join(CACHE, hash.digest('hex').slice(0, 32));

if (!existsSync(dir)) {
  mkdirSync(CACHE, { recursive: true });
  for (const old of readdirSync(CACHE)) {
    const path = join(CACHE, old);
    if (Date.now() - statSync(path, { throwIfNoEntry: false })?.mtimeMs > DAY_MS) rmSync(path, { recursive: true, force: true });
  }
  const tmp = mkdtempSync(join(CACHE, 'new-'));
  for (const [name, contents] of files) writeFileSync(join(tmp, name), contents);
  try {
    renameSync(tmp, dir);
  } catch (error) {
    // Another worker finished the same bundle first.
    rmSync(tmp, { recursive: true, force: true });
    if (!existsSync(dir)) throw error;
  }
}
process.stdout.write(join(dir, 'loader.mjs'));
