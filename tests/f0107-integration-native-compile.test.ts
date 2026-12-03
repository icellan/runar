/**
 * F-0107: integration specs must deploy the bytes their OWN tier compiles.
 *
 * F-276 switched `compile_contract` (integration/ruby/spec/spec_helper.rb)
 * to the native Ruby compiler, but eleven Ruby specs carried a private
 * helper that compiled their inline `<<~TS` sources by shelling out to the
 * TypeScript reference compiler (`node -e ... packages/runar-compiler/dist`).
 * Python's TicTacToe test likewise called `compile_contract_ts` (Node) instead
 * of `compile_contract` (the Python compiler). So Ruby-compiled bytes for
 * BLAKE3, SHA-256 compress/finalize, WOTS+, SLH-DSA, EC, BabyBear, Merkle and
 * the data-output / NULLFAIL constructs never reached a node, and neither did
 * Python's TicTacToe bytes.
 *
 * Part 1 (static, unconditional) is the RED/GREEN gate: no Ruby spec may
 * reference the TS compiler's dist bundle, and no Python integration test may
 * use (or define) a TS-compiler bypass.
 *
 * Part 2 is the offline proof the switch is safe (integration suites need a
 * regtest node, which this test does not): every inline source the eleven
 * Ruby specs compile, and Python's TicTacToe, compiled by the tier compiler
 * and by the TS reference (in-process, fold-ON — the default every CLI uses)
 * yield identical script hex and identical ABI / state-field / constructor-
 * slot / code-separator metadata — the fields the SDK reads to deploy and call.
 *
 * What this does NOT prove: that the spend legs pass on a node. They run
 * only in the integration CI job against regtest.
 */

import { describe, it, expect } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { readFileSync, readdirSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findRubyBinary } from '../conformance/runner/runner.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const RUBY_SPEC_DIR = join(ROOT, 'integration/ruby/spec');
const PY_DIR = join(ROOT, 'integration/python');

const rubySpecs = readdirSync(RUBY_SPEC_DIR).filter((f) => f.endsWith('.rb'));
const pyFiles = readdirSync(PY_DIR).filter((f) => f.endsWith('.py'));

describe('F-0107: integration specs compile with their own tier compiler (static)', () => {
  it('no Ruby integration spec shells out to the TS compiler', () => {
    const offenders = rubySpecs.filter((f) =>
      /runar-compiler\/dist|node -e|NODE_BIN/.test(readFileSync(join(RUBY_SPEC_DIR, f), 'utf-8')),
    );
    expect(offenders).toEqual([]);
  });

  it('no Python integration test uses or defines a TS-compiler bypass', () => {
    const offenders = pyFiles.filter((f) =>
      /compile_contract_ts|runar-compiler\/dist/.test(readFileSync(join(PY_DIR, f), 'utf-8')),
    );
    expect(offenders).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Part 2: offline byte + metadata parity
// ---------------------------------------------------------------------------

/** Every `<<~TS` heredoc body in the Ruby specs, dedented like Ruby's `<<~`. */
function inlineRubySources(): { spec: string; className: string; source: string }[] {
  const out: { spec: string; className: string; source: string }[] = [];
  for (const spec of rubySpecs) {
    const text = readFileSync(join(RUBY_SPEC_DIR, spec), 'utf-8');
    for (const m of text.matchAll(/<<~TS[^\n]*\n([\s\S]*?)^[ \t]*TS$/gm)) {
      const lines = m[1].split('\n');
      const indents = lines.filter((l) => l.trim() !== '').map((l) => l.match(/^[ \t]*/)![0].length);
      const strip = Math.min(...indents);
      const source = lines.map((l) => (l.trim() === '' ? '' : l.slice(strip))).join('\n');
      const cls = source.match(/^(?:export )?class (\w+)/m);
      if (!cls) throw new Error(`no contract class in a TS heredoc of ${spec}`);
      out.push({ spec, className: cls[1], source });
    }
  }
  return out;
}

interface Art {
  script: string;
  [k: string]: unknown;
}

type Obj = Record<string, unknown>;
const pickKeys = (o: Obj, keys: string[]): Obj =>
  Object.fromEntries(keys.filter((k) => o[k] !== undefined && o[k] !== null).map((k) => [k, o[k]]));

/**
 * The projection of an artifact the Ruby and Python SDKs actually read to
 * deploy and call (runar-rb sdk/types.rb, runar-py sdk/types.py `from_dict`),
 * key-order-insensitive, bigints/numbers normalized to strings.
 *
 * State fields and constructor slots are projected onto the keys those SDKs
 * read for deploy/call. The TS compiler additionally stamps slot name/type/valueEncoding and
 * state-field encoding/byteLength/byteOffset/tailOffset, which the Ruby and
 * Python compilers do not emit — a pre-existing artifact-shape difference
 * that already applies to every native `compile_contract` spec and that
 * neither SDK reads (both derive encodings from the ABI / field type, which
 * IS compared here).
 */
function shape(a: Art): string {
  const pick = {
    script: a.script,
    abi: a.abi,
    stateFields: ((a.stateFields ?? []) as Obj[]).map((f) =>
      pickKeys(f, ['name', 'type', 'index', 'initialValue', 'fixedArray']),
    ),
    constructorSlots: ((a.constructorSlots ?? []) as Obj[]).map((c) =>
      // fixedValueByteLength is NOT compared: only the TS compiler emits it
      // (no native tier does — grep compilers/), and the SDKs consult it
      // solely in `matches_artifact` (recognising an on-chain script as this
      // artifact's), never in deploy/call, which is all these specs do.
      pickKeys(c, ['paramIndex', 'byteOffset']),
    ),
    codeSeparatorIndex: a.codeSeparatorIndex ?? null,
    codeSeparatorIndices: a.codeSeparatorIndices ?? [],
    codeSepIndexSlots: a.codeSepIndexSlots ?? [],
    codePartLenSlots: a.codePartLenSlots ?? [],
    pqPubKeyParams: a.pqPubKeyParams ?? null,
    unsoundPrimitives: a.unsoundPrimitives ?? [],
  };
  return JSON.stringify(pick, (_k, v) => {
    if (typeof v === 'bigint') return v.toString();
    if (typeof v === 'string' && /^-?\d+n$/.test(v)) return v.slice(0, -1);
    if (typeof v === 'number') return String(v);
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      return Object.fromEntries(Object.keys(v).sort().map((k) => [k, (v as Obj)[k]]));
    }
    return v;
  });
}

async function tsArtifact(source: string, fileName: string): Promise<Art> {
  const { compile } = await import('runar-compiler');
  const r = compile(source, { fileName });
  if (!r.success) {
    throw new Error(`TS compile failed for ${fileName}:\n${r.diagnostics.map((d) => d.message).join('\n')}`);
  }
  return r.artifact as unknown as Art;
}

const rubyBinary = findRubyBinary();

function pythonAvailable(): boolean {
  try {
    execSync('python3 -c "import runar_compiler"', {
      cwd: join(ROOT, 'compilers/python'),
      stdio: 'pipe',
    });
    return true;
  } catch {
    return false;
  }
}

describe('F-0107: tier-compiled bytes match the TS reference (offline)', () => {
  const sources = inlineRubySources();
  const hasPython = pythonAvailable();

  it('at least one of the two switched tiers (ruby, python) is available — a zero-tier run proves nothing', () => {
    expect([rubyBinary !== null, hasPython].filter(Boolean).length).toBeGreaterThanOrEqual(1);
  });

  it('found every inline source the eleven Ruby specs compile', () => {
    // 25 `<<~TS` heredocs across the 11 specs that used the TS helper.
    // A count change means a spec gained/lost an inline contract: update
    // the number deliberately so a missed heredoc cannot pass silently.
    expect(sources.length).toBe(25);
  });

  describe.skipIf(rubyBinary === null)('ruby', () => {
    for (const { spec, className, source } of sources) {
      it(`${spec}: ${className} matches`, async () => {
        const fileName = `${className}.runar.ts`;
        const expected = await tsArtifact(source, fileName);
        const dir = mkdtempSync(join(tmpdir(), 'f0107-rb-'));
        const path = join(dir, fileName);
        writeFileSync(path, source);
        const parts = rubyBinary!.trim().split(/\s+/);
        const res = spawnSync(parts[0], [...parts.slice(1), '--source', path], {
          cwd: join(ROOT, 'compilers/ruby'),
          encoding: 'utf-8',
          timeout: 600_000,
          maxBuffer: 256 * 1024 * 1024,
        });
        rmSync(dir, { recursive: true, force: true });
        expect(res.status, `ruby failed: ${(res.stderr ?? '').slice(0, 400)}`).toBe(0);
        const artifact = JSON.parse(res.stdout) as Art & { compilerVersion: string };
        expect(artifact.compilerVersion).toMatch(/-ruby$/);
        expect(shape(artifact)).toEqual(shape(expected));
      }, 600_000);
    }
  });

  describe.skipIf(!hasPython)('python', () => {
    it('examples/ts/tic-tac-toe/TicTacToe.runar.ts matches', async () => {
      const rel = 'examples/ts/tic-tac-toe/TicTacToe.runar.ts';
      const expected = await tsArtifact(readFileSync(join(ROOT, rel), 'utf-8'), 'TicTacToe.runar.ts');
      // Exactly what integration/python/conftest.py's compile_contract does.
      const res = spawnSync(
        'python3',
        [
          '-c',
          'import sys; from runar_compiler.compiler import compile_from_source, artifact_to_json; ' +
            'sys.stdout.write(artifact_to_json(compile_from_source(sys.argv[1])))',
          join(ROOT, rel),
        ],
        { cwd: join(ROOT, 'compilers/python'), encoding: 'utf-8', timeout: 300_000, maxBuffer: 64 * 1024 * 1024 },
      );
      expect(res.status, `python failed: ${(res.stderr ?? '').slice(0, 400)}`).toBe(0);
      expect(shape(JSON.parse(res.stdout) as Art)).toEqual(shape(expected));
    }, 300_000);
  });
});
