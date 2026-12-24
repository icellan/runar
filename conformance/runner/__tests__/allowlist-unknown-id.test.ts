import { describe, it, expect, afterAll, afterEach } from 'vitest';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  parseFoldOnAllowlist,
  readFixtureCompilerAllowlist,
  updateGoldenFiles,
  runAllIrParityChecks,
  runConformanceTest,
  runConformanceTestForFormat,
  shutdownJavaDaemon,
} from '../runner.js';

// F-050 (CL-BUG-089): an unrecognised compiler id in a fixture's source.json
// `compilers` allowlist was cast straight to a Set<CompilerId>. A typo ("gp")
// matched no tier, so every tier was filtered out and the fixture compared
// nothing — the row was not a failure. The same happened for an empty list.
//
// What this proves: a scratch fixture whose allowlist names an unknown id, is
// empty, or holds a non-string entry is REJECTED, with an error naming the
// fixture and the bad value, by the reader and by all three runner modes that
// consume the allowlist (golden, multi-format, IR-parity); and every real
// fixture's source.json in conformance/tests still validates.
// What it does not prove: that an allowlist naming only real ids is the RIGHT
// set of tiers for its fixture — that is allowlist-audit.test.ts's job.

const __dirname = dirname(fileURLToPath(import.meta.url));
const REAL_TESTS_DIR = join(__dirname, '../../tests');
const DONOR = join(REAL_TESTS_DIR, 'basic-p2pkh');
const DONOR_SOURCE = resolve(__dirname, '../../../examples/ts/p2pkh/P2PKH.runar.ts');
const FIXTURE_NAME = 'typo-allowlist';

const sandboxes: string[] = [];
afterEach(() => {
  while (sandboxes.length > 0) rmSync(sandboxes.pop()!, { recursive: true, force: true });
});
afterAll(async () => {
  await shutdownJavaDaemon();
});

/** A scratch tests/ dir holding one fixture with the given `compilers` value. */
function makeFixture(compilers: unknown): { testsDir: string; fixtureDir: string } {
  const root = mkdtempSync(join(tmpdir(), 'runar-f050-'));
  sandboxes.push(root);
  const testsDir = join(root, 'tests');
  const fixtureDir = join(testsDir, FIXTURE_NAME);
  mkdirSync(fixtureDir, { recursive: true });
  copyFileSync(join(DONOR, 'expected-ir.json'), join(fixtureDir, 'expected-ir.json'));
  copyFileSync(join(DONOR, 'expected-script.hex'), join(fixtureDir, 'expected-script.hex'));
  writeFileSync(
    join(fixtureDir, 'source.json'),
    JSON.stringify({ sources: { '.runar.ts': DONOR_SOURCE }, compilers }, null, 2),
  );
  return { testsDir, fixtureDir };
}

const BAD_ALLOWLISTS: Array<[string, unknown, RegExp]> = [
  ['typo id', ['gp'], /typo-allowlist.*"gp"/s],
  ['renamed id beside a real one', ['go', 'golang'], /typo-allowlist.*"golang"/s],
  ['empty list', [], /typo-allowlist.*empty/s],
  ['non-string entry', ['go', 7], /typo-allowlist.*7/s],
];

describe('F-050: unknown compiler id in a fixture allowlist fails closed', () => {
  for (const [label, compilers, msg] of BAD_ALLOWLISTS) {
    it(`reader rejects: ${label}`, () => {
      const { fixtureDir } = makeFixture(compilers);
      expect(() => readFixtureCompilerAllowlist(fixtureDir)).toThrow(msg);
    });
  }

  it('golden mode (runConformanceTest) rejects a typo id', async () => {
    const { fixtureDir } = makeFixture(['gp']);
    await expect(runConformanceTest(fixtureDir)).rejects.toThrow(/typo-allowlist.*"gp"/s);
  }, 60_000);

  it('multi-format mode (runConformanceTestForFormat) rejects a typo id', async () => {
    const { fixtureDir } = makeFixture(['gp']);
    await expect(
      runConformanceTestForFormat(fixtureDir, { ext: '.runar.ts', sourceFile: DONOR_SOURCE }),
    ).rejects.toThrow(/typo-allowlist.*"gp"/s);
  }, 60_000);

  it('IR-parity mode (runAllIrParityChecks) rejects a typo id', async () => {
    const { testsDir } = makeFixture(['gp']);
    await expect(runAllIrParityChecks(testsDir)).rejects.toThrow(/typo-allowlist.*"gp"/s);
  }, 60_000);

  // N-193: the reader used to `catch { return null }` on a source.json that
  // does not parse, which read as "no allowlist = every tier" - the same
  // fail-open F-050 removed for a bad id. Proves: unparseable JSON, and a
  // source.json that is a directory (unreadable), are rejected naming the
  // fixture. Does not prove: anything about a parseable but wrongly shaped file.
  it('reader rejects a malformed source.json', () => {
    const { fixtureDir } = makeFixture(['go']);
    writeFileSync(join(fixtureDir, 'source.json'), '{ "compilers": ["go"', 'utf-8');
    expect(() => readFixtureCompilerAllowlist(fixtureDir)).toThrow(/typo-allowlist.*source\.json/s);
  });

  it('reader rejects an unreadable source.json', () => {
    const { fixtureDir } = makeFixture(['go']);
    rmSync(join(fixtureDir, 'source.json'));
    mkdirSync(join(fixtureDir, 'source.json'));
    expect(() => readFixtureCompilerAllowlist(fixtureDir)).toThrow(/typo-allowlist.*source\.json/s);
  });

  it('every real fixture source.json still validates', () => {
    const dirs = readdirSync(REAL_TESTS_DIR, { withFileTypes: true }).filter((d) => d.isDirectory());
    expect(dirs.length).toBeGreaterThan(0);
    for (const d of dirs) {
      expect(() => readFixtureCompilerAllowlist(join(REAL_TESTS_DIR, d.name)), d.name).not.toThrow();
    }
  });
});

// F-0731 (CX-BUG-005): a PRESENT but non-array `compilers` field (a string, an
// object, null, false, 0) was read as an ABSENT allowlist, i.e. "run every
// tier" - and let the golden updater stamp from TS. Likewise a present but
// non-array `formats` in a fold-ON exception was read as absent, widening the
// exception from named formats to the whole fixture. A malformed config turned
// into a different effective policy.
//
// What this proves: every present non-array `compilers` value is rejected by
// the reader and by the golden updater (before TS runs, goldens untouched);
// the fold-ON entry parser rejects a present non-array `formats`, a
// non-string or unknown-extension format entry, an empty list, and a present
// non-array `skip`, and still accepts the well-formed shapes.
// What it does not prove: that a well-formed allowlist is the right policy.
const NON_ARRAY_COMPILERS: Array<[string, unknown]> = [
  ['string', 'go'],
  ['object', { go: true }],
  ['null', null],
  ['false', false],
  ['zero', 0],
  ['empty string', ''],
];

describe('F-0731: a present, non-array compilers field fails closed', () => {
  for (const [label, compilers] of NON_ARRAY_COMPILERS) {
    it(`reader rejects compilers = ${label}`, () => {
      const { fixtureDir } = makeFixture(compilers);
      expect(() => readFixtureCompilerAllowlist(fixtureDir)).toThrow(
        /typo-allowlist.*"compilers".*array/s,
      );
    });
  }

  it('an absent compilers field still means every tier', () => {
    const { fixtureDir } = makeFixture(undefined);
    expect(readFixtureCompilerAllowlist(fixtureDir)).toBeNull();
  });

  it('reader rejects a source.json whose top level is not an object', () => {
    const { fixtureDir } = makeFixture(['go']);
    writeFileSync(join(fixtureDir, 'source.json'), 'null', 'utf-8');
    expect(() => readFixtureCompilerAllowlist(fixtureDir)).toThrow(/typo-allowlist.*source\.json/s);
  });

  it('golden updater rejects before invoking TS and leaves both goldens untouched', async () => {
    const { fixtureDir } = makeFixture('go');
    const sentinelIr = '{"sentinel":"pre-existing golden"}\n';
    const sentinelHex = 'deadbeef\n';
    writeFileSync(join(fixtureDir, 'expected-ir.json'), sentinelIr);
    writeFileSync(join(fixtureDir, 'expected-script.hex'), sentinelHex);
    await expect(updateGoldenFiles(fixtureDir)).rejects.toThrow(/typo-allowlist.*"compilers".*array/s);
    expect(readFileSync(join(fixtureDir, 'expected-ir.json'), 'utf-8')).toBe(sentinelIr);
    expect(readFileSync(join(fixtureDir, 'expected-script.hex'), 'utf-8')).toBe(sentinelHex);
  }, 60_000);
});

describe('F-0731: fold-ON allowlist entry shapes fail closed', () => {
  const reason = 'known divergence';
  it('accepts an entry without formats (whole fixture) and one with formats', () => {
    expect(
      parseFoldOnAllowlist({
        skip: [
          { fixture: 'a', reason },
          { fixture: 'b', reason, formats: ['.runar.ts', '.runar.sol'], tracking: 'x' },
        ],
      }),
    ).toEqual([
      { fixture: 'a', formats: undefined, reason, tracking: undefined },
      { fixture: 'b', formats: ['.runar.ts', '.runar.sol'], reason, tracking: 'x' },
    ]);
  });

  it('accepts a file with no skip field', () => {
    expect(parseFoldOnAllowlist({})).toEqual([]);
  });

  const BAD: Array<[string, unknown, RegExp]> = [
    ['string formats', { skip: [{ fixture: 'a', reason, formats: '.runar.ts' }] }, /"formats".*array/s],
    ['null formats', { skip: [{ fixture: 'a', reason, formats: null }] }, /"formats".*array/s],
    ['object formats', { skip: [{ fixture: 'a', reason, formats: { x: 1 } }] }, /"formats".*array/s],
    ['empty formats', { skip: [{ fixture: 'a', reason, formats: [] }] }, /"formats".*empty/s],
    ['non-string format', { skip: [{ fixture: 'a', reason, formats: [7] }] }, /"formats".*7/s],
    ['unknown format ext', { skip: [{ fixture: 'a', reason, formats: ['.runar.zzz'] }] }, /"formats".*\.runar\.zzz/s],
    ['non-array skip', { skip: 'none' }, /"skip".*array/s],
    ['null skip', { skip: null }, /"skip".*array/s],
    ['non-object file', [], /object/],
  ];
  for (const [label, raw, msg] of BAD) {
    it(`rejects: ${label}`, () => {
      expect(() => parseFoldOnAllowlist(raw)).toThrow(msg);
    });
  }

  it('the checked-in fold-on-allowlist.json still parses', () => {
    const raw = JSON.parse(
      readFileSync(resolve(__dirname, '../../fold-on-allowlist.json'), 'utf-8'),
    ) as unknown;
    expect(() => parseFoldOnAllowlist(raw)).not.toThrow();
  });
});
