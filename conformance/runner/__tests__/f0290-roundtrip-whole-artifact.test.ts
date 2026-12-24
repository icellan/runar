import { afterAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { compareRoundTripArtifacts, compareTsRoundTripArtifacts, runAllIrRoundTripChecks } from '../runner.js';

// F-0290 (AG-BUG-059 part 2): `--ir-roundtrip` compared script, parentClass,
// abi and stateFields only, and left TS out. An `--ir` artifact with wrong or
// missing constructorSlots (the byte offsets the SDK splices constructor
// arguments into) or a wrong codeSeparatorIndex (which decides what the SDK
// signs) passed the gate.
//
// What this proves: the comparison reports a difference in any artifact field,
// also when only one side has the field, except the build clock and the source
// map, and Zig's anf on one contract (a known gap); and the TS tier takes
// part, through its own `--ir` -> `--from-ir` CLI.
// What it does not prove: that every fixture round-trips in every tier. The
// `--ir-roundtrip` run itself does that.

const ir = { parentClass: 'SmartContract', properties: [{ name: 'k', type: 'PubKey', readonly: true }] };
const base = {
  version: 'v1',
  compilerVersion: '1.0.0',
  contractName: 'C',
  parentClass: 'SmartContract',
  script: '51',
  asm: 'OP_1',
  abi: { constructor: { params: [] }, methods: [{ name: 'unlock', params: [], isPublic: true }] },
  constructorSlots: [{ paramIndex: 0, byteOffset: 3 }],
  codeSeparatorIndex: 7,
  codeSeparatorIndices: [7],
  rawScriptSpans: [{ start: 0, end: 1 }],
  unsoundPrimitives: ['verifyWOTS'],
  anf: { contractName: 'C', methods: [{ name: 'unlock', body: [{ name: 't0', value: { kind: 'load_const', value: 1 } }] }] },
};
const compare = (over: Record<string, unknown>) =>
  compareRoundTripArtifacts('go', ir, base, { ...base, ...over }).join('\n');

describe('F-0290: the round trip compares the whole artifact', () => {
  it('passes an equal pair', () => {
    expect(compare({})).toBe('');
  });

  it.each([
    ['constructorSlots', [{ paramIndex: 0, byteOffset: 4 }]],
    ['codeSeparatorIndex', 8],
    ['codeSeparatorIndices', [7, 9]],
    ['rawScriptSpans', []],
    ['unsoundPrimitives', []],
    ['asm', 'OP_2'],
    ['contractName', 'D'],
    ['compilerVersion', '1.0.1'],
    ['version', 'v2'],
    ['anf', { contractName: 'C', methods: [] }],
    ['aFieldAddedLater', true],
  ])('reports a different %s', (field, value) => {
    expect(compare({ [field]: value })).toContain(`go: ${field} differs`);
  });

  it.each(['constructorSlots', 'codeSeparatorIndex', 'anf'])('reports %s when the --ir artifact lacks it', (field) => {
    expect(compare({ [field]: undefined })).toContain(`go: ${field} differs`);
  });

  it('leaves out only `anf`, only for zig, and only on OversizeBigintShift (known gap)', () => {
    const diff = (id: string, contractName: string, over: Record<string, unknown>) => {
      const direct = { ...base, contractName };
      return compareRoundTripArtifacts(id, ir, direct, { ...direct, ...over }).join('\n');
    };
    expect(diff('zig', 'OversizeBigintShift', { anf: {} })).toBe('');
    expect(diff('zig', 'OversizeBigintShift', { constructorSlots: [] })).toContain('zig: constructorSlots differs');
    expect(diff('zig', 'C', { anf: {} })).toContain('zig: anf differs');
    for (const id of ['go', 'rust', 'python', 'ruby', 'java']) {
      expect(diff(id, 'OversizeBigintShift', { anf: {} })).toContain(`${id}: anf differs`);
    }
  });

  it('ignores the build clock, the source map and ANF source locations', () => {
    const located = structuredClone(base.anf) as { methods: Array<{ body: Array<Record<string, unknown>> }> };
    located.methods[0]!.body[0]!.sourceLoc = { file: 'C.runar.ts', line: 1, column: 1 };
    expect(compare({ buildTimestamp: '2026-01-01T00:00:00Z', sourceMap: { mappings: [] }, anf: located })).toBe('');
  });
});

describe('F-0290: the TS tier takes part', () => {
  const direct = { contractName: 'C', script: '51', asm: 'OP_1' };

  it('compares the three fields `compile --from-ir` writes', () => {
    expect(compareTsRoundTripArtifacts(direct, { ...direct })).toEqual([]);
    for (const field of ['contractName', 'script', 'asm'] as const) {
      expect(compareTsRoundTripArtifacts(direct, { ...direct, [field]: 'x' }).join('\n')).toContain(`ts: ${field} differs`);
      expect(compareTsRoundTripArtifacts({ ...direct, [field]: '' }, { ...direct, [field]: '' }).join('\n'))
        .toMatch(new RegExp(`ts: .*${field}`));
    }
  });

  const dir = mkdtempSync(join(tmpdir(), 'f0290-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('runs on a fixture whose allowlist names only ts', async () => {
    const fixture = join(dir, 'f0290-ts');
    mkdirSync(fixture);
    const source = resolve(__dirname, '../../../examples/ts/p2pkh/P2PKH.runar.ts');
    writeFileSync(join(fixture, 'source.json'), JSON.stringify({ sources: { '.runar.ts': source }, compilers: ['ts'] }));
    const report = await runAllIrRoundTripChecks(dir);
    expect(report.results).toHaveLength(1);
    expect(report.results[0]).toMatchObject({ status: 'ok', activeCompilers: ['ts'], errors: [] });
  });
});
