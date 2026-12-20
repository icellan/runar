/**
 * F-1013 (CX-DOC-071): the Ruby regtest demo's header listed a regtest node, a
 * funded wallet and "pnpm install && pnpm run build". Following it from a clean
 * checkout fails or misleads in four ways:
 *
 *  - the documented command starts with `bundle exec`, and Gemfile.lock records
 *    BUNDLED WITH 2.6.2, which Bundler will not run without that exact version;
 *    nothing told the reader to `bundle install`, or which Ruby/Bundler to use;
 *  - the demo is pure Ruby: it loads the SDK from packages/runar-rb/lib and runs
 *    the native Ruby compiler (compilers/ruby/bin/runar-compiler-ruby, stdlib
 *    only). No file it loads invokes node, npx or pnpm, so the pnpm build line
 *    was a stale prerequisite (the spec suite runs with node_modules absent);
 *  - it calls getrawtransaction with a txid and no block hash, which only works
 *    on a node run with txindex=1;
 *  - its funding and spend transactions pay no fee ("Fee 0 sats").
 *
 * Proves: (1) those four facts about the code and lockfile still hold (so the
 * documented prerequisites are tied to what the demo does, not to a claim);
 * (2) the header states the Ruby and Bundler versions the lockfile and gemspec
 * require, `bundle install`, that no pnpm build is needed, and the node
 * requirements (txindex=1, zero-fee transactions, the integration/regtest.sh
 * profile).
 * Does not prove: that the demo reaches a confirmed cancel transaction. That
 * needs a running BSV regtest node and was not run for this change (no Docker
 * daemon available); the zero-fee acceptance of the integration/regtest.sh
 * profile in particular is stated as a requirement to check, not as verified.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const RB = join(ROOT, 'examples/end2end-example/ruby');
const read = (p: string) => readFileSync(p, 'utf8');
const demo = read(join(RB, 'regtest_demo.rb'));
const header = demo.split('\n').slice(0, 60).join('\n').replace(/\n#\s*/g, ' ');

describe('F-1013: facts the Ruby regtest demo prerequisites rest on', () => {
  it('Gemfile.lock pins Bundler 2.6.2 and the gemspec requires Ruby >= 3.0', () => {
    expect(read(join(RB, 'Gemfile.lock'))).toMatch(/BUNDLED WITH\n\s+2\.6\.2\n/);
    expect(read(join(ROOT, 'packages/runar-rb/runar.gemspec'))).toMatch(/required_ruby_version = '>= 3\.0'/);
  });

  it('the demo looks transactions up by txid only (needs txindex=1)', () => {
    const calls = demo.match(/rpc\('getrawtransaction'[^)]*\)/g) ?? [];
    expect(calls.length).toBeGreaterThan(0);
    for (const c of calls) expect(c).toMatch(/^rpc\('getrawtransaction', \w+, true\)$/);
  });

  it("the demo's transactions pay no fee", () => {
    expect(demo).toContain("label('Fee', '0 sats')");
  });

  it('no Ruby file the demo loads invokes node, npx or pnpm', () => {
    for (const f of readdirSync(RB).filter((n) => n.endsWith('.rb') && !n.endsWith('_spec.rb'))) {
      const code = read(join(RB, f)).split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
      expect(code, f).not.toMatch(/\b(pnpm|npx)\b|['"`]node['"`]/);
    }
    expect(read(join(RB, 'compiler_runner.rb'))).toContain('compilers/ruby/bin/runar-compiler-ruby');
  });
});

describe('F-1013: regtest_demo.rb header states the prerequisites', () => {
  it('names the supported Ruby and Bundler and the bundle install step', () => {
    expect(header).toMatch(/Ruby >= 3\.0/);
    expect(header).toMatch(/Bundler 2\.6\.2/);
    expect(header).toMatch(/gem install bundler -v 2\.6\.2/);
    expect(header).toMatch(/bundle install/);
  });

  it('no longer lists the pnpm build and says it is not needed', () => {
    expect(header).not.toMatch(/pnpm install && pnpm run build/);
    expect(header).toMatch(/No pnpm install or pnpm run build is needed/);
  });

  it('states the node requirements and does not present a fee profile as known-good', () => {
    expect(header).toMatch(/txindex=1/);
    expect(header).toMatch(/pay no fee/);
    expect(header).toMatch(/integration\/regtest\.sh/);
    // Round 2: the repo's profile sets a non-zero fee floor and nobody ran the demo against it.
    expect(header).toMatch(/UNCONFIRMED for integration\/regtest\.sh/);
    expect(header).toMatch(/minminingtxfee=0\.00000001 \(BSV\/kB, i\.e\. 1 satoshi per kB, not zero\)/);
    expect(header).not.toMatch(/acceptnonstdtxn/);
    expect(header).not.toMatch(/same bitcoin\.conf/);
    expect(header).not.toMatch(/before relying on a different configuration/);
  });

  it('integration/regtest.sh sets a non-zero minminingtxfee and no minrelaytxfee', () => {
    const conf = readFileSync(join(ROOT, 'integration/regtest.sh'), 'utf8');
    expect(conf).toMatch(/^minminingtxfee=0\.00000001$/m);
    expect(conf).toMatch(/^txindex=1$/m);
    expect(conf).not.toMatch(/minrelaytxfee/);
  });
});
