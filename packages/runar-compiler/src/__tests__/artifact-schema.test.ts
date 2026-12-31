/**
 * Artifact schema round-trip test.
 *
 * Previously, `validateArtifact()` in runar-ir-schema would reject every
 * real compiler output because the JSON schema at
 * `packages/runar-ir-schema/src/schemas/artifact.schema.json` declared
 * `additionalProperties: false` at the root but only listed a subset of
 * the fields a real artifact carries (missing `anf`, `constructorSlots`,
 * `codeSepIndexSlots`, `codeSeparatorIndex`, `codeSeparatorIndices`,
 * plus `fixedArray` on ABIParam and `isTerminal` on ABIMethod).
 *
 * This test guards against that drift by compiling real contracts end
 * to end, round-tripping the resulting artifact through canonical JSON
 * (to strip bigints to plain integers), and feeding it into the
 * validator. Any new top-level or nested field added to `RunarArtifact`
 * must therefore also be added to the JSON schema, or this test fails.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { canonicalJsonStringify } from 'runar-ir-schema';
import { validateANF, validateArtifact } from 'runar-ir-schema/validators';
import { compile } from '../index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const WORKTREE_ROOT = join(__dirname, '..', '..', '..', '..');

function loadExample(relPath: string): string {
  return readFileSync(join(WORKTREE_ROOT, relPath), 'utf-8');
}

/**
 * Round-trip an artifact through canonical JSON so bigint values are
 * serialised as bare JSON integers (and parsed back as plain numbers).
 * This is what the on-disk representation of an artifact looks like
 * to the schema validator, which sees no `bigint` type.
 */
function toPlainJson(data: unknown): unknown {
  return JSON.parse(canonicalJsonStringify(data));
}

describe('artifact schema — real compile output', () => {
  it('validates a minimal stateless P2PKH artifact', () => {
    const source = `
      class P2PKH extends SmartContract {
        readonly pk: PubKey;

        constructor(pk: PubKey) {
          super(pk);
          this.pk = pk;
        }

        public unlock(sig: Sig) {
          assert(checkSig(sig, this.pk));
        }
      }
    `;
    const result = compile(source);
    expect(result.success).toBe(true);
    expect(result.artifact).toBeDefined();
    const result2 = validateArtifact(toPlainJson(result.artifact));
    if (!result2.valid) {
      throw new Error(
        'validateArtifact rejected a fresh P2PKH artifact:\n' +
          result2.errors.map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`).join('\n'),
      );
    }
    expect(result2.valid).toBe(true);
  });

  it('validates the TicTacToe v2 artifact (FixedArray + stateful)', () => {
    const source = loadExample('examples/ts/tic-tac-toe/TicTacToe.v2.runar.ts');
    const result = compile(source, { fileName: 'TicTacToe.v2.runar.ts' });
    expect(result.success).toBe(true);
    expect(result.artifact).toBeDefined();
    expect(result.artifact!.stateFields).toBeDefined();
    // Sanity: FixedArray should be present on state fields.
    const boardField = result.artifact!.stateFields!.find((f) => f.name === 'board');
    expect(boardField).toBeDefined();
    expect(boardField!.fixedArray).toBeDefined();

    const result2 = validateArtifact(toPlainJson(result.artifact));
    if (!result2.valid) {
      throw new Error(
        'validateArtifact rejected a fresh TicTacToe v2 artifact:\n' +
          result2.errors.map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`).join('\n'),
      );
    }
    expect(result2.valid).toBe(true);
  });

  it('validates a stateful artifact with IR debug snapshots included', () => {
    // Include IR to exercise the `ir.anf` / `ir.stack` sub-schemas too.
    const source = `
      class Counter extends StatefulSmartContract {
        count: bigint = 0n;

        constructor() {
          super(0n);
        }

        public increment() {
          this.count = this.count + 1n;
        }
      }
    `;
    // Real compile() does not expose an `includeIR` option, but the
    // artifact always includes `anf` for stateful contracts. That alone
    // exercises the top-level `anf` field against the schema.
    const result = compile(source);
    expect(result.success).toBe(true);
    expect(result.artifact).toBeDefined();
    expect(result.artifact!.anf).toBeDefined();

    const result2 = validateArtifact(toPlainJson(result.artifact));
    if (!result2.valid) {
      throw new Error(
        'validateArtifact rejected a fresh Counter artifact:\n' +
          result2.errors.map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`).join('\n'),
      );
    }
    expect(result2.valid).toBe(true);
  });
  // -------------------------------------------------------------------------
  // R-089 — a NON-DEFAULT `@sighash` mode must survive the schema gate.
  //
  // Two live defects (N-079b in the TS `subContext`, N-086 in Zig's FixedArray
  // expansion) shipped a *dropped* sighash field because no fixture ever ran a
  // `@sighash` artifact through `validateArtifact` / `validateANF` — and the
  // schemas could not have processed one if it had, since `sighashFlag` and
  // `sigHashType` were missing from `additionalProperties: false` objects.
  //
  // This case both closes that hole and asserts the fields are actually there,
  // so a future tier that silently drops one fails here instead of on-chain.
  // -------------------------------------------------------------------------
  it('validates a stateful artifact compiled under a non-default @sighash mode', () => {
    const source = `
      class SighashCounter extends StatefulSmartContract {
        n: bigint;

        constructor(n: bigint) {
          super(n);
          this.n = n;
        }

        /** @sighash SINGLE|FORKID */
        public bump(): void {
          this.addOutput(1000n, this.n);
        }
      }
    `;
    const result = compile(source, { fileName: 'SighashCounter.runar.ts' });
    expect(result.success).toBe(true);
    expect(result.artifact).toBeDefined();

    // The mode reached the ABI (0x43 = SINGLE|FORKID). Guards against a tier
    // dropping it on the way out of the pipeline.
    const bump = result.artifact!.abi.methods.find((m) => m.name === 'bump');
    expect(bump).toBeDefined();
    expect(bump!.sigHashType).toBe(0x43);

    // …and into the embedded ANF's check_preimage node.
    const plain = toPlainJson(result.artifact) as {
      anf?: unknown;
    };
    const flags: unknown[] = [];
    const walk = (node: unknown): void => {
      if (Array.isArray(node)) {
        node.forEach(walk);
      } else if (node && typeof node === 'object') {
        const rec = node as Record<string, unknown>;
        if (rec.kind === 'check_preimage') flags.push(rec.sighashFlag);
        Object.values(rec).forEach(walk);
      }
    };
    walk(plain.anf);
    expect(flags).toContain(0x43);

    // The schema gate itself — both the artifact and its embedded ANF.
    const artifactResult = validateArtifact(plain);
    if (!artifactResult.valid) {
      throw new Error(
        'validateArtifact rejected a fresh @sighash SINGLE|FORKID artifact:\n' +
          artifactResult.errors
            .map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`)
            .join('\n'),
      );
    }
    expect(artifactResult.valid).toBe(true);

    const anfResult = validateANF(plain.anf);
    if (!anfResult.valid) {
      throw new Error(
        'validateANF rejected the ANF of a fresh @sighash SINGLE|FORKID artifact:\n' +
          anfResult.errors
            .map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`)
            .join('\n'),
      );
    }
    expect(anfResult.valid).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// F-0055 (CL-BUG-124 / AG-BUG-074 item 2) — `codePartLenSlots` and
// `unsoundPrimitives` are declared on `RunarArtifact` in all three TS
// declarations (see tests/r245-artifact-definition-sync.test.ts) but were
// missing from the JSON schema, whose root is `additionalProperties: false`.
// `validateArtifact` therefore rejected every real artifact carrying a
// deploy-time `verify_code_part_len` pin: all seven tiers emit
// `codePartLenSlots: [{byteOffset}]` for CodeSepMatrix, state-covenant and
// state-covenant-mechanics (swept against the go/rust/python/zig/ruby/java
// CLIs while fixing this; the shape is identical in every tier).
//
// What this proves: the TS compiler's own output for a contract with
// `codePartLenSlots` validates; the schema's root property set covers every
// field the shared `RunarArtifact` interface declares (the JSON schema is a
// FOURTH description of the artifact that the R-245 gate does not read); an
// artifact carrying `unsoundPrimitives` validates; the new `$defs` stay strict.
// What it does not prove: no tier emits `unsoundPrimitives` at HEAD (F-007
// made the only such builtin a compile error), so that case is a hand-built
// artifact, not compiler output. The native tiers are not run here — this
// suite needs no compiler binaries — so cross-tier coverage rests on the
// shape being shared, which is pinned by the strict `CodePartLenSlot` $def.
// ---------------------------------------------------------------------------

describe('F-0055: artifact schema accepts codePartLenSlots / unsoundPrimitives', () => {
  const compileCodeSepMatrix = () => {
    const rel = 'conformance/sdk-vertical/contracts/CodeSepMatrix.runar.ts';
    const result = compile(loadExample(rel), { fileName: 'CodeSepMatrix.runar.ts' });
    expect(result.success).toBe(true);
    expect(result.artifact).toBeDefined();
    return toPlainJson(result.artifact) as Record<string, unknown>;
  };

  const explain = (r: ReturnType<typeof validateArtifact>) =>
    r.valid ? '' : r.errors.map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`).join('\n');

  it('validates the real TS artifact of CodeSepMatrix, which carries codePartLenSlots', () => {
    const plain = compileCodeSepMatrix();
    // Not vacuous: the field under test is really there.
    const slots = plain.codePartLenSlots as Array<{ byteOffset: number }> | undefined;
    expect(Array.isArray(slots) && slots.length > 0).toBe(true);
    expect(slots).toEqual([{ byteOffset: 490 }, { byteOffset: 1345 }]);

    const r = validateArtifact(plain);
    if (!r.valid) {
      throw new Error('validateArtifact rejected a fresh CodeSepMatrix artifact:\n' + explain(r));
    }
    expect(r.valid).toBe(true);
  });

  it('validates an artifact carrying unsoundPrimitives (older-compiler shape the SDK gates read)', () => {
    const plain = { ...compileCodeSepMatrix(), unsoundPrimitives: ['verifySP1FRI'] };
    const r = validateArtifact(plain);
    if (!r.valid) {
      throw new Error('validateArtifact rejected an artifact carrying unsoundPrimitives:\n' + explain(r));
    }
    expect(r.valid).toBe(true);
  });

  it('keeps the new fields strict', () => {
    const base = compileCodeSepMatrix();
    for (const bad of [
      { codePartLenSlots: [{ byteOffset: -1 }] },
      { codePartLenSlots: [{ byteOffset: 1.5 }] },
      { codePartLenSlots: [{}] },
      { codePartLenSlots: [{ byteOffset: 490, extra: 1 }] },
      { codePartLenSlots: { byteOffset: 490 } },
      { unsoundPrimitives: [''] },
      { unsoundPrimitives: [7] },
      { unsoundPrimitives: 'verifySP1FRI' },
    ]) {
      expect(validateArtifact({ ...base, ...bad }).valid, JSON.stringify(bad)).toBe(false);
    }
  });

  it('declares every RunarArtifact field the shared TS interface declares', () => {
    // The JSON schema is the fourth description of the artifact; the R-245
    // gate compares only the three TS ones. A field added there and not here
    // is rejected by `additionalProperties: false` on real output.
    const src = loadExample('packages/runar-ir-schema/src/artifact.ts');
    const start = src.indexOf('export interface RunarArtifact {');
    expect(start).toBeGreaterThan(-1);
    const fields: string[] = [];
    let depth = 0;
    for (const raw of src.slice(start).split('\n')) {
      if (depth === 1) {
        const m = raw.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\??\s*:/);
        if (m) fields.push(m[1]!);
      }
      depth += (raw.match(/\{/g) ?? []).length;
      depth -= (raw.match(/\}/g) ?? []).length;
      if (depth === 0 && raw.includes('}')) break;
    }
    expect(fields).toContain('codePartLenSlots');
    expect(fields).toContain('unsoundPrimitives');

    const schema = JSON.parse(
      loadExample('packages/runar-ir-schema/src/schemas/artifact.schema.json'),
    ) as { properties: Record<string, unknown> };
    const missing = fields.filter((f) => !(f in schema.properties));
    expect(missing, 'RunarArtifact fields missing from artifact.schema.json').toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// R-089 — the checked-in conformance goldens ARE the ANF wire format.
//
// The schemas are strict (`additionalProperties: false` on every object), so
// any field the seven compilers agree on but the schema omits is a silent
// rejection waiting to happen — which is exactly how `check_preimage`'s
// `sighashFlag` and `add_output`'s empty-string `preimage` sentinel ended up
// unrepresentable. Sweeping every golden closes that loop: a future wire-format
// field that lands in the compilers without landing in the schema fails HERE.
// ---------------------------------------------------------------------------

describe('ANF schema — every checked-in conformance golden', () => {
  const goldenDir = join(WORKTREE_ROOT, 'conformance', 'tests');
  const fixtures = readdirSync(goldenDir).filter((name) => {
    try {
      readFileSync(join(goldenDir, name, 'expected-ir.json'), 'utf-8');
      return true;
    } catch {
      return false;
    }
  });

  it('finds the golden ANF fixtures at all', () => {
    // Guards against the sweep below silently passing on an empty list.
    expect(fixtures.length).toBeGreaterThan(50);
  });

  it.each(fixtures)('validateANF accepts the %s golden ANF', (fixture) => {
    const anf = JSON.parse(
      readFileSync(join(goldenDir, fixture, 'expected-ir.json'), 'utf-8'),
    );
    const result = validateANF(anf);
    if (!result.valid) {
      // Report only the errors that name a real over-tight / missing
      // constraint; `oneOf` sibling-branch noise is dropped.
      const signal = result.errors.filter(
        (e) => e.keyword !== 'oneOf' && e.keyword !== 'const' && e.keyword !== 'required',
      );
      throw new Error(
        `validateANF rejected the checked-in ${fixture} golden ANF:\n` +
          (signal.length ? signal : result.errors)
            .map((e) => `  ${e.path}: ${e.message} [${e.keyword}]`)
            .join('\n'),
      );
    }
    expect(result.valid).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// F-0546 (CL-BUG-130) — ABIMethod.sigHashType is one of the six FORKID modes
// the `@sighash` grammar produces, the same enum the ANF schema declares for
// ANFMethod.sigHashType. The artifact schema used to accept any byte 0..255,
// so an artifact claiming e.g. 0x05 (no FORKID; no BSV spend can satisfy it)
// validated while the ANF it was compiled from could not.
//
// What this proves: validateArtifact refuses 0x05, 0x00 and 0x41|0x80 without
// FORKID, and accepts each of the six FORKID modes on a real compiled
// artifact. What it does not prove: anything about the SDK artifact loaders,
// which do their own checks.
// ---------------------------------------------------------------------------
describe('F-0546: artifact ABIMethod.sigHashType is the FORKID-mode enum', () => {
  const source = `
    class P2PKH extends SmartContract {
      readonly pk: PubKey;
      constructor(pk: PubKey) { super(pk); this.pk = pk; }
      public unlock(sig: Sig) { assert(checkSig(sig, this.pk)); }
    }
  `;
  const withSigHashType = (t: number): unknown => {
    const result = compile(source);
    expect(result.success).toBe(true);
    const plain = toPlainJson(result.artifact) as { abi: { methods: Array<Record<string, unknown>> } };
    const unlock = plain.abi.methods.find((m) => m.name === 'unlock');
    expect(unlock).toBeDefined();
    unlock!.sigHashType = t;
    return plain;
  };

  for (const t of [0x05, 0x00, 0x81, 0x01]) {
    it(`refuses sigHashType 0x${t.toString(16)}`, () => {
      expect(validateArtifact(withSigHashType(t)).valid).toBe(false);
    });
  }

  for (const t of [65, 66, 67, 193, 194, 195]) {
    it(`accepts sigHashType ${t}`, () => {
      const r = validateArtifact(withSigHashType(t));
      expect(r.valid, r.valid ? '' : JSON.stringify(r.errors)).toBe(true);
    });
  }
});

describe('F-1522: the artifact schema refuses a malformed artifact', () => {
  const plain = (): Record<string, unknown> => {
    const result = compile(`
      class P2PKH extends SmartContract {
        readonly pk: PubKey;
        constructor(pk: PubKey) { super(pk); this.pk = pk; }
        public unlock(sig: Sig) { assert(checkSig(sig, this.pk)); }
      }
    `);
    expect(result.success).toBe(true);
    return toPlainJson(result.artifact) as Record<string, unknown>;
  };
  const without = (key: string): Record<string, unknown> => {
    const { [key]: _dropped, ...rest } = plain();
    return rest;
  };

  it('accepts the artifact the malformed ones are made from', () => {
    expect(validateArtifact(plain()).valid).toBe(true);
  });

  it.each([
    ['an unknown root field', () => ({ ...plain(), bogus: 1 }), 'additionalProperties'],
    ['no script', () => without('script'), 'required'],
    ['a script that is not a string', () => ({ ...plain(), script: 5 }), 'type'],
    ['no abi', () => without('abi'), 'required'],
  ])('refuses %s', (_name, make, keyword) => {
    const r = validateArtifact(make());
    expect(r.valid).toBe(false);
    if (!r.valid) expect(r.errors.map((e) => e.keyword)).toContain(keyword);
  });
});
