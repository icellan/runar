// -----------------------------------------------------------------------------
// Tests for the MUST-MOVE-A-GOLDEN wire-format gate (plan §0.1 #3 / §2 P9 / §3 F1).
// -----------------------------------------------------------------------------
//
// The gate under test exists because of one concrete 2026-08 incident: a change
// altered the state-section wire framing in ALL SEVEN SDK serializers and moved
// ZERO pinned bytes, because the encoder and the decoder were co-changed and
// every test was a round-trip. The headline test below (`#110 regression`) is
// that exact shape and must stay red-if-broken forever.
//
// The second load-bearing test is `glob liveness`: a gate whose globs match
// nothing is worse than no gate, because it reports green. Every wire glob must
// match at least one file that exists in the repo today.
// -----------------------------------------------------------------------------

import { describe, it, expect, afterAll, onTestFinished } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  auditChangedPaths,
  loadExceptions,
  runCli,
  globToRegExp,
  matchesAnyGlob,
  pinKindOf,
  pinDiffIsMaterial,
  WIRE_FORMAT_RULES,
  WIRE_FORMAT_GLOBS,
  WIRE_FORMAT_ANCHORS,
  WIRE_FAMILY_PIN_GLOBS,
  PIN_PATH_SCOPE,
  WITNESS_KIND_REQUIREMENTS,
  BYTE_ARTIFACT_PIN_GLOBS,
  CONTENT_SENSITIVE_PIN_GLOBS,
  WEAK_PIN_GLOBS,
  TIER_LOCAL_PIN_TEST_ROOT_GLOBS,
  TIER_LOCAL_PIN_NAME_GLOBS,
  PIN_GLOBS_NOT_YET_CREATED,
  EXCEPTIONS_REL,
  type WireFormatException,
  type ContentAccess,
} from '../wire-format-pr-audit.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '../../..');

/**
 * Every file that exists in the repo today, repo-root-relative POSIX paths:
 * tracked files PLUS untracked-but-not-ignored ones. `--others
 * --exclude-standard` matters because a fixture directory added by in-flight
 * work (e.g. Phase C's `conformance/sdk-vertical/`) is real the moment it is
 * written, not when it is staged — while `.gitignore` still keeps
 * `node_modules/`, `dist/`, `target/` and the worktree cache out.
 */
function repoFiles(): string[] {
  const out = execFileSync(
    'git',
    ['-C', REPO_ROOT, 'ls-files', '--cached', '--others', '--exclude-standard'],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  );
  return [...new Set(out.split('\n').map((s) => s.trim()).filter(Boolean))];
}

/**
 * The wire-format implementation paths touched by the real 2026-08 state-framing
 * change (commit bd7ec284 "port #110 MINIMALDATA encode_push_data to the other 6
 * SDKs" plus the Rust cherry-pick), stripped to the implementation files only.
 * This is the changed set the gate must reject.
 */
const HISTORICAL_110_WIRE_PATHS = [
  'packages/runar-sdk/src/state.ts',
  'packages/runar-sdk/src/contract.ts',
  'packages/runar-go/sdk_state.go',
  'packages/runar-rs/src/sdk/state.rs',
  'packages/runar-py/runar/sdk/state.py',
  'packages/runar-zig/src/sdk_state.zig',
  'packages/runar-rb/lib/runar/sdk/state.rb',
  'packages/runar-java/src/main/java/runar/lang/sdk/ScriptUtils.java',
];

/**
 * The LITERAL changed set of `bd7ec284` ("fix(sdk): port #110 MINIMALDATA
 * encode_push_data to the other 6 SDKs"), verbatim from
 * `git show --name-only bd7ec284` — implementation files AND the test files the
 * same commit co-added. This is the incident the whole gate exists for: it
 * changed state-section framing in seven SDKs, moved zero pinned bytes, and its
 * own commit message reports "SDK-output conformance 46/46".
 *
 * Feeding it back through the gate MUST exit 1. It did not until 2026-08-06:
 * the co-added `encode-push-data-minimaldata.test.ts` matched the `*minimaldata*`
 * tier-local WEAK-pin glob, and a weak pin used to satisfy the rule with only a
 * `⚠` warning. See the `bd7ec284` describe block below.
 */
const BD7EC284_CHANGED_SET = [
  'packages/runar-go/sdk_state.go',
  'packages/runar-go/sdk_test.go',
  'packages/runar-java/src/main/java/runar/lang/sdk/ScriptUtils.java',
  'packages/runar-java/src/test/java/runar/lang/sdk/ScriptUtilsTest.java',
  'packages/runar-py/runar/sdk/state.py',
  'packages/runar-py/tests/test_sdk_state.py',
  'packages/runar-rb/lib/runar/sdk/state.rb',
  'packages/runar-rb/spec/sdk/state_spec.rb',
  'packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts',
  'packages/runar-sdk/src/contract.ts',
  'packages/runar-sdk/src/state.ts',
  'packages/runar-zig/src/sdk_state.zig',
];

/**
 * P0-1 (2026-08 gate audit). The P2PKH / OP_RETURN output-framing constants
 * (`1976a914`, `88ac`, `6a`) are emitted one pass UPSTREAM of stack-lower, in
 * anf-lower, in all seven tiers — plus the Zig stateful templates that hold the
 * same byte constants. anf-lower also owns `addOutputRefs` ordering, which
 * `hash256(outputs)` binds. The reviewer changed all eight and the gate passed.
 */
const ANF_LOWER_FRAMING_PATHS = [
  'packages/runar-compiler/src/passes/04-anf-lower.ts',
  'compilers/go/frontend/anf_lower.go',
  'compilers/rust/src/frontend/anf_lower.rs',
  'compilers/python/runar_compiler/frontend/anf_lower.py',
  'compilers/zig/src/passes/anf_lower.zig',
  'compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb',
  'compilers/java/src/main/java/runar/compiler/passes/AnfLower.java',
  'compilers/zig/src/passes/helpers/stateful_templates.zig',
];

/** P1-2. The SDK-side ANF interpreters compute post-state values + the ordered
 *  output sequence that `hash256(outputs)` binds — seven independent copies. */
const SDK_ANF_INTERPRETER_PATHS = [
  'packages/runar-sdk/src/anf-interpreter.ts',
  'packages/runar-go/anf_interpreter.go',
  'packages/runar-rs/src/sdk/anf_interpreter.rs',
  'packages/runar-py/runar/sdk/anf_interpreter.py',
  'packages/runar-zig/src/sdk_anf_interpreter.zig',
  'packages/runar-rb/lib/runar/sdk/anf_interpreter.rb',
  'packages/runar-java/src/main/java/runar/lang/sdk/AnfInterpreter.java',
];

/** P1-3. Hand-rolled BIP-143 signing-preimage serialization (TS/Go/Zig delegate
 *  to an upstream SDK or to the already-globbed contract module). */
const BIP143_PREIMAGE_PATHS = [
  'packages/runar-rs/src/sdk/signer.rs',
  'packages/runar-py/runar/sdk/local_signer.py',
  'packages/runar-rb/lib/runar/sdk/bip143.rb',
  'packages/runar-java/src/main/java/runar/lang/sdk/RawTx.java',
];

/** A real witness, used verbatim as the reviewer's laundering fixture. */
const WITNESS_REL = 'conformance/witnesses/real-crypto/stateful-counter.json';
const WITNESS_BEFORE = readFileSync(join(REPO_ROOT, WITNESS_REL), 'utf8');
/** The reviewer's bypass: edit ONE free-text `note` and nothing else. */
const WITNESS_NOTE_ONLY = WITNESS_BEFORE.replace(
  '"note": "count 5->6"',
  '"note": "count 5->6 (increment path)"',
);
/** The honest version of the same edit: the pinned post-state actually moved. */
const WITNESS_STATE_MOVED = WITNESS_BEFORE.replace('"count": "6n"', '"count": "7n"');

const NOW = new Date('2026-08-05T12:00:00Z');
const STATE_TS_SHA = 'a'.repeat(64);

/** A well-formed exception entry (P1-4 requires expires + sha256 + reviewer). */
function exception(over: Partial<WireFormatException> = {}): WireFormatException {
  return {
    path: 'packages/runar-sdk/src/state.ts',
    reason: 'comment-only touch; no byte change over the state value-class matrix',
    date: '2026-08-05',
    expires: '2026-09-05',
    sha256: STATE_TS_SHA,
    reviewer: 'gh:siggi',
    ...over,
  };
}

/** In-memory ContentAccess so the pure gate can be driven without a repo. */
function stubContent(opts: {
  sha?: Record<string, string>;
  pins?: Record<string, { before: string | null; after: string | null }>;
}): ContentAccess {
  return {
    sha256: (p) => opts.sha?.[p] ?? null,
    pinContent: (p) => opts.pins?.[p] ?? null,
  };
}

describe('wire-format-pr-audit — glob engine', () => {
  it('translates * to a single-segment wildcard', () => {
    expect(globToRegExp('packages/*/src/state.ts').test('packages/runar-sdk/src/state.ts')).toBe(true);
    expect(globToRegExp('packages/*/src/state.ts').test('packages/a/b/src/state.ts')).toBe(false);
  });

  it('translates **/ to zero-or-more path segments', () => {
    const re = globToRegExp('**/*codesep*');
    expect(re.test('packages/runar-rb/spec/sdk/codesep_offsets_spec.rb')).toBe(true);
    expect(re.test('codesep.ts')).toBe(true);
    expect(re.test('packages/runar-sdk/src/state.ts')).toBe(false);
  });

  it('translates a trailing ** to any suffix', () => {
    const re = globToRegExp('conformance/sdk-output/**');
    expect(re.test('conformance/sdk-output/tests/x/expected-locking.hex')).toBe(true);
    expect(re.test('conformance/sdk-outputs/tests/x.hex')).toBe(false);
  });

  it('anchors both ends (no accidental substring matches)', () => {
    const re = globToRegExp('packages/runar-sdk/src/state.ts');
    expect(re.test('packages/runar-sdk/src/state.ts')).toBe(true);
    expect(re.test('vendor/packages/runar-sdk/src/state.ts')).toBe(false);
    expect(re.test('packages/runar-sdk/src/state.tsx')).toBe(false);
  });

  it('escapes regex metacharacters in literal path segments', () => {
    // `06-emit.ts` — the `.` must not match an arbitrary character.
    const re = globToRegExp('packages/runar-compiler/src/passes/06-emit.ts');
    expect(re.test('packages/runar-compiler/src/passes/06-emit.ts')).toBe(true);
    expect(re.test('packages/runar-compiler/src/passes/06-emitXts')).toBe(false);
  });
});

describe('wire-format-pr-audit — auditChangedPaths', () => {
  it('#110 regression: all 7 SDK state serializers changed with ZERO pins ⇒ FAIL', () => {
    const res = auditChangedPaths(HISTORICAL_110_WIRE_PATHS);

    expect(res.ok).toBe(false);
    expect(res.pinHits).toEqual([]);
    // Every wire path must be named in the report — the author needs to know
    // exactly which files tripped the gate.
    for (const p of HISTORICAL_110_WIRE_PATHS) {
      expect(res.wireHits).toContain(p);
      expect(res.message).toContain(p);
    }
    // The message must tell the author what to do, not just that it failed.
    expect(res.message).toMatch(/must move a golden|MUST-MOVE-A-GOLDEN/i);
    expect(res.message).toContain('conformance/sdk-output/tests/');
    expect(res.message).toContain(EXCEPTIONS_REL);
  });

  it('the same wire change PLUS an sdk-output golden diff ⇒ pass', () => {
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
    ]);
    expect(res.ok).toBe(true);
    expect(res.pinHits).toContain(
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
    );
  });

  it('sdk-output TOOLING is not a pin — only its fixtures are', () => {
    // Editing the cross-SDK runner must not satisfy a must-move-a-golden gate.
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-output/runner/sdk-runner.ts',
      'conformance/sdk-output/generate-inputs.ts',
    ]);
    expect(res.ok).toBe(false);
    expect(res.pinHits).toEqual([]);
  });

  it('a wire change plus a conformance fixture golden ⇒ pass', () => {
    const res = auditChangedPaths([
      'packages/runar-compiler/src/passes/05-stack-lower.ts',
      'conformance/tests/stateful/expected-script.hex',
      'conformance/tests/stateful/expected-ir.json',
    ]);
    expect(res.ok).toBe(true);
    expect(res.pinHits).toHaveLength(2);
  });

  it('docs-only change ⇒ pass (no wire hits at all)', () => {
    const res = auditChangedPaths([
      'docs/testing-guide.md',
      'conformance/README.md',
      'docs/audit/2026-08-testing-gap-remediation-plan.md',
    ]);
    expect(res.ok).toBe(true);
    expect(res.wireHits).toEqual([]);
    expect(res.message).toMatch(/no wire-format/i);
  });

  it('non-wire source change ⇒ pass', () => {
    const res = auditChangedPaths([
      'packages/runar-cli/src/index.ts',
      'packages/runar-sdk/src/providers/mock.ts',
      'compilers/go/frontend/parser_ts.go',
    ]);
    expect(res.ok).toBe(true);
    expect(res.wireHits).toEqual([]);
  });

  it('empty changed set ⇒ pass', () => {
    expect(auditChangedPaths([]).ok).toBe(true);
  });

  it('wire change covered by an exception entry ⇒ pass, and the exception is reported', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [exception({ reason: 'pure rename of a private helper; encoder output byte-identical over the C1 matrix' })],
      content: stubContent({ sha: { 'packages/runar-sdk/src/state.ts': STATE_TS_SHA } }),
      now: NOW,
    });

    expect(res.ok).toBe(true);
    expect(res.wireHits).toEqual([]);
    expect(res.exceptionsUsed).toHaveLength(1);
    expect(res.exceptionsUsed[0]?.path).toBe('packages/runar-sdk/src/state.ts');
    // Every exception used must be printed, with its reason and date.
    expect(res.message).toContain('packages/runar-sdk/src/state.ts');
    expect(res.message).toContain('pure rename of a private helper');
    expect(res.message).toContain('2026-08-05');
  });

  it('an exception covers only its exact path — peers still trip the gate', () => {
    const res = auditChangedPaths(HISTORICAL_110_WIRE_PATHS, {
      exceptions: [exception()],
      content: stubContent({ sha: { 'packages/runar-sdk/src/state.ts': STATE_TS_SHA } }),
      now: NOW,
    });

    expect(res.ok).toBe(false);
    expect(res.wireHits).not.toContain('packages/runar-sdk/src/state.ts');
    expect(res.wireHits).toContain('packages/runar-go/sdk_state.go');
    expect(res.exceptionsUsed).toHaveLength(1);
  });

  it('a malformed exception entry is a hard failure, never a free pass', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [{ path: 'packages/runar-sdk/src/state.ts', reason: 'nope', date: 'yesterday' } as WireFormatException],
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.problems.length).toBeGreaterThan(0);
    expect(res.message).toMatch(/malformed/i);
  });

  it('an unused exception entry does not silently mask anything', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [exception({ path: 'packages/runar-go/sdk_state.go' })],
      content: stubContent({ sha: { 'packages/runar-go/sdk_state.go': STATE_TS_SHA } }),
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.exceptionsUsed).toEqual([]);
  });

  it('reports the wire family for each hit so the author knows which register row moved', () => {
    const res = auditChangedPaths(['packages/runar-rb/lib/runar/sdk/state.rb']);
    expect(res.ok).toBe(false);
    expect(res.message).toContain('sdk-state-serialization');
  });

  it('a tier-local unit test is a WEAK pin and is NOT sufficient on its own ⇒ FAIL', () => {
    // FLIPPED 2026-08-06. This test used to assert the opposite — "flags a
    // tier-local unit test as a WEAK pin (round-trip class) WITHOUT failing" —
    // and its own comment said "if the pin list is ever tightened to require a
    // cross-component byte pin, this test goes red on purpose". It has been
    // tightened, for one measured reason: replaying the LITERAL changed set of
    // bd7ec284 (the incident this gate exists for) through the gate exited 0,
    // because that commit co-added exactly this file and a weak pin satisfied
    // the rule. The warn-only allowance was granted when
    // `conformance/sdk-vertical/**` did not exist; it does now (39 cases × 7
    // tiers of absolute pins), so a strong pin is available to any wire change
    // and there is nothing left to soften for. See the `bd7ec284` block below.
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts',
    ]);
    expect(res.ok).toBe(false);
    expect(res.weakPinOnly).toBe(true);
    // Still counted and still named as a pin — it is evidence, just not
    // sufficient evidence — and the report must say which pins were weak.
    expect(res.pinHits).toContain(
      'packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts',
    );
    expect(res.message).toMatch(/WEAK/);
    expect(res.message).toContain('encode-push-data-minimaldata.test.ts');
  });

  it('a cross-component byte pin is not flagged weak', () => {
    // F-0125: the witness now carries verifiable content. A witness whose
    // content cannot be read covers no wire family (it cannot show its kind);
    // see "unverified witness" in the F-0125 block.
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/witnesses/real-crypto/stateful-counter.json',
    ], {
      content: stubContent({ pins: { [WITNESS_REL]: { before: WITNESS_BEFORE, after: WITNESS_STATE_MOVED } } }),
    });
    expect(res.ok).toBe(true);
    expect(res.weakPinOnly).toBe(false);
  });

  it('ignores blank entries and normalises leading ./ in the changed set', () => {
    const res = auditChangedPaths(['', '   ', './packages/runar-sdk/src/state.ts']);
    expect(res.wireHits).toEqual(['packages/runar-sdk/src/state.ts']);
  });
});

// -----------------------------------------------------------------------------
// THE HEADLINE REGRESSION. Named after the commit on purpose: this gate exists
// because of `bd7ec284`, and until 2026-08-06 replaying that commit's literal
// changed set through it exited 0. If you are here because one of these tests
// went red, you are undoing the fix for the exact incident the gate was built
// for — say so out loud in the PR description before you weaken it.
// -----------------------------------------------------------------------------
describe('wire-format-pr-audit — bd7ec284 (the incident this gate exists for)', () => {
  it('bd7ec284: the literal changed set FAILS (a co-added weak pin is not evidence)', () => {
    const res = auditChangedPaths(BD7EC284_CHANGED_SET);

    expect(res.ok).toBe(false);
    // The only pin that commit moved was its own tier-local codec test.
    expect(res.pinHits).toEqual([
      'packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts',
    ]);
    expect(res.weakPinOnly).toBe(true);
    // Seven implementation paths across three wire families tripped it.
    expect(res.wireHits).toContain('packages/runar-sdk/src/state.ts');
    expect(res.wireHits).toContain('packages/runar-go/sdk_state.go');
    expect(res.wireHits).toContain('packages/runar-py/runar/sdk/state.py');
    expect(res.wireHits).toContain('packages/runar-rb/lib/runar/sdk/state.rb');
    expect(res.wireHits).toContain('packages/runar-zig/src/sdk_state.zig');
    expect(res.wireHits).toContain(
      'packages/runar-java/src/main/java/runar/lang/sdk/ScriptUtils.java',
    );
    expect(res.wireHits).toContain('packages/runar-sdk/src/contract.ts');
    // The co-added tier tests that are NOT pins must not be reported as pins.
    expect(res.pinHits).not.toContain('packages/runar-go/sdk_test.go');
    expect(res.pinHits).not.toContain('packages/runar-py/tests/test_sdk_state.py');
  });

  it('bd7ec284: the failure names the weak pin AND the strong-pin families', () => {
    const { message } = auditChangedPaths(BD7EC284_CHANGED_SET);
    expect(message).toMatch(/MUST-MOVE-A-GOLDEN GATE FAILED/);
    expect(message).toContain(
      'packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts',
    );
    // The three strong-pin families that were unavailable in 2026-07 and are
    // available now — an author who trips this must be told where to go.
    expect(message).toContain('conformance/sdk-vertical/cases/*/expected-*');
    expect(message).toContain('conformance/sdk-output/tests/*/expected-*.hex');
    expect(message).toContain('conformance/tests/**/expected-*');
  });

  it('bd7ec284: adding ONE strong pin turns the same changed set green (the gate stays passable)', () => {
    // The control run from the 2026-08-06 drill. Tightening weak pins must not
    // make the gate unpassable: the identical wire change with a real
    // cross-component byte pin is exactly what the author is being asked for.
    const res = auditChangedPaths([
      ...BD7EC284_CHANGED_SET,
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
    ]);
    expect(res.ok).toBe(true);
    expect(res.weakPinOnly).toBe(false);
    // The weak pin still counts as (insufficient) evidence and is still listed.
    expect(res.pinHits).toContain(
      'packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts',
    );
  });
});

// -----------------------------------------------------------------------------
// 2026-08 adversarial audit of THIS GATE. Every changed-set below is a bypass an
// adversarial reviewer executed against the CLI and got a clean exit 0 from.
// Each one is reproduced verbatim and must now FAIL.
// -----------------------------------------------------------------------------
describe('wire-format-pr-audit — audit regressions: unglobbed wire paths', () => {
  it('P0-1: the eight anf-lower framing paths are wire paths (P2PKH/OP_RETURN consts live one pass upstream)', () => {
    const res = auditChangedPaths(ANF_LOWER_FRAMING_PATHS);
    expect(res.ok).toBe(false);
    for (const p of ANF_LOWER_FRAMING_PATHS) {
      expect(res.wireHits, `unglobbed wire path: ${p}`).toContain(p);
    }
    // Same register row as stack-lower: it is the same OP_RETURN / P2PKH framing.
    expect(res.message).toContain('state-framing-stack-lower');
  });

  it('P0-2: the shared state width table is a wire path (compiler AND SDK read it)', () => {
    // STATE_FIELD_WIDTHS decides every state field's byte width for the
    // assembler (artifact/assembler.ts) and for the SDK serializer
    // (sdk/state.ts, sdk/slot-layout.ts). Changing it moves deployed bytes in
    // both directions at once; the gate globbed only the sibling type file.
    const res = auditChangedPaths(['packages/runar-ir-schema/src/state-layout.ts']);
    expect(res.ok).toBe(false);
    expect(res.wireHits).toContain('packages/runar-ir-schema/src/state-layout.ts');
    expect(res.message).toContain('sdk-state-serialization');
  });

  it('P2-9: the artifact JSON schema is a wire path (it types the fields SDKs splice on)', () => {
    const res = auditChangedPaths(['packages/runar-ir-schema/src/schemas/artifact.schema.json']);
    expect(res.ok).toBe(false);
    expect(res.wireHits).toContain('packages/runar-ir-schema/src/schemas/artifact.schema.json');
  });

  it('P1-1: continuation-output assembly outside the contract module is a wire path', () => {
    // Java literally does `codePart + "6a" + stateHex`; Zig assembles the
    // contract-output list (and therefore the hash256(outputs) ordering).
    const recipe = [
      'packages/runar-java/src/main/java/runar/lang/sdk/TransactionBuilder.java',
      'packages/runar-zig/src/sdk_call.zig',
    ];
    const res = auditChangedPaths(recipe);
    expect(res.ok).toBe(false);
    for (const p of recipe) expect(res.wireHits).toContain(p);
  });

  it('P1-2: the seven SDK ANF interpreters are wire paths (post-state + output ordering)', () => {
    const res = auditChangedPaths(SDK_ANF_INTERPRETER_PATHS);
    expect(res.ok).toBe(false);
    for (const p of SDK_ANF_INTERPRETER_PATHS) expect(res.wireHits).toContain(p);
  });

  it('P1-2: the cross-tier ANF-interpreter expected outputs are a byte pin', () => {
    const res = auditChangedPaths([
      ...SDK_ANF_INTERPRETER_PATHS,
      'conformance/anf-interpreter/expected/stateful-counter-increment.json',
    ]);
    expect(res.ok).toBe(true);
    expect(res.weakPinOnly).toBe(false);
  });

  it('P1-3: hand-rolled BIP-143 preimage serialization is a wire path', () => {
    const res = auditChangedPaths(BIP143_PREIMAGE_PATHS);
    expect(res.ok).toBe(false);
    for (const p of BIP143_PREIMAGE_PATHS) expect(res.wireHits).toContain(p);
  });

  it('P1-3: the cross-tier BIP-143 fixture is a byte pin', () => {
    const res = auditChangedPaths([
      ...BIP143_PREIMAGE_PATHS,
      'conformance/sdk-bip143/fixtures.json',
    ]);
    expect(res.ok).toBe(true);
    expect(res.weakPinOnly).toBe(false);
  });

  it('P2-10: multi-contract unlocking-script assembly is a wire path', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/multi-contract.ts']);
    expect(res.ok).toBe(false);
    expect(res.wireHits).toContain('packages/runar-sdk/src/multi-contract.ts');
  });
});

describe('wire-format-pr-audit — audit regressions: pin inflation (P0-3)', () => {
  it('P0-3a: a brand-new doc file whose NAME contains "codesep" is not a pin', () => {
    // Verbatim reviewer bypass: `conformance/codesep-notes.md` matched the
    // unanchored `**/*codesep*` glob AND counted as a STRONG pin, so the whole
    // #110 changed set shipped with zero warnings.
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, 'conformance/codesep-notes.md']);
    expect(res.ok).toBe(false);
    expect(res.pinHits).toEqual([]);
  });

  it('P0-3a: the same trick from anywhere else in the tree is not a pin either', () => {
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'docs/state_push_framing.md',
      'notes/constructor-slots.txt',
      'packages/runar-sdk/README-codesep.md',
    ]);
    expect(res.ok).toBe(false);
    expect(res.pinHits).toEqual([]);
  });

  it('P0-3a: a REAL tier-local framing test is a pin (weak) in every tier — counted, not sufficient', () => {
    // FLIPPED 2026-08-06 alongside the `bd7ec284` block: a tier-local test is
    // still recognised as a pin in all seven tiers (that half of P0-3a is
    // unchanged — a doc named `*codesep*` must NOT be), but weak-only no longer
    // satisfies the gate. The distinction being asserted here is pin
    // CLASSIFICATION, which is what P0-3a was about; sufficiency moved.
    const realTierLocalPins = [
      'packages/runar-sdk/src/__tests__/codesep-offsets.test.ts',
      'packages/runar-go/sdk_state_push_framing_test.go',
      'packages/runar-rs/tests/state_push_framing.rs',
      'packages/runar-py/tests/test_codesep_offsets.py',
      'packages/runar-zig/src/sdk_c9_s1_minimaldata_roundtrip_test.zig',
      'packages/runar-rb/spec/sdk/state_push_framing_spec.rb',
      'packages/runar-java/src/test/java/runar/lang/sdk/StatePushFramingTest.java',
    ];
    for (const pin of realTierLocalPins) {
      const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, pin]);
      expect(res.pinHits, `${pin} should be a pin`).toContain(pin);
      expect(res.weakPinOnly, `${pin} is tier-local ⇒ weak`).toBe(true);
      expect(res.ok, `${pin} is weak ⇒ must not satisfy the gate alone`).toBe(false);
      // ... but it does satisfy it next to one cross-component byte pin.
      const withStrong = auditChangedPaths([
        ...HISTORICAL_110_WIRE_PATHS,
        pin,
        'conformance/sdk-vertical/cases/bigint-0/expected-locking.hex',
      ]);
      expect(withStrong.ok, `${pin} + a strong pin should pass`).toBe(true);
      expect(withStrong.weakPinOnly).toBe(false);
    }
  });

  it('P0-3c: sdk-output INPUTS are not goldens — only expected-*.hex is', () => {
    // Verbatim reviewer bypass: the pin glob was `sdk-output/tests/**`, which
    // swallowed all 48 `input.json` files. Touching an input moves no golden.
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-output/tests/arithmetic/input.json',
      'conformance/sdk-output/tests/auction/input.json',
    ]);
    expect(res.ok).toBe(false);
    expect(res.pinHits).toEqual([]);
  });

  it('P0-3c: the same fixture directory’s expected-locking.hex IS a pin', () => {
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-output/tests/arithmetic/expected-locking.hex',
    ]);
    expect(res.ok).toBe(true);
    expect(res.weakPinOnly).toBe(false);
  });

  it('P0-3c: sdk-vertical inputs/tooling are not pins; its expected-* files are', () => {
    const notPins = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-vertical/cases/bigint-0/input.json',
      'conformance/sdk-vertical/runner/vertical-runner.ts',
      'conformance/sdk-vertical/generate.ts',
      'conformance/sdk-vertical/contracts/SlotMatrix.runar.ts',
    ]);
    expect(notPins.ok).toBe(false);
    expect(notPins.pinHits).toEqual([]);

    const pins = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-vertical/cases/bigint-0/expected-locking.hex',
    ]);
    expect(pins.ok).toBe(true);
    expect(pins.weakPinOnly).toBe(false);
  });

  it('P0-3d: a strong pin means "is a byte artifact", not "lives under conformance/"', () => {
    // The construct ledger is prose evidence, not bytes. FLIPPED 2026-08-06:
    // it no longer satisfies the gate on its own either (same reason as the
    // `bd7ec284` block — a weak pin is a claim about bytes, not bytes).
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, 'conformance/construct-ledger.json']);
    expect(res.ok).toBe(false);
    expect(res.weakPinOnly).toBe(true);

    const bytes = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/tests/stateful/expected-script.hex',
    ]);
    expect(bytes.weakPinOnly).toBe(false);
  });
});

// -----------------------------------------------------------------------------
// F-0125 (CL-GAP-141 / AG-BUG-059 part 4): cross-family pin laundering.
//
// The rule used to be `wireHits.length === 0 || pinHits.some(isStrongPin)`:
// ONE strong pin of ANY family satisfied EVERY wire hit. So a hand-rolled
// BIP-143 serializer change shipped alongside an unrelated compiler-golden move
// passed, although a compiler golden is produced by a pipeline that never runs
// the BIP-143 signer. Each wire hit must now be covered by a strong pin from a
// family declared in WIRE_FAMILY_PIN_GLOBS as able to evidence THAT hit, and a
// wire family with no declared mapping fails closed.
//
// What these tests prove: the gate ties pins to wire families, per family, and
// the declared mapping only names real families and real strong-pin globs.
// What they do NOT prove: that a mapped pin moved because of THIS change, or
// that it exercises the TIER that changed (the real-crypto witnesses are
// TS-only, yet map to seven-SDK families) — the gate stays a process gate,
// mapping by family, not by tier or by causation.
// -----------------------------------------------------------------------------
describe('wire-format-pr-audit — F-0125: a pin only evidences the wire families it can see', () => {
  it('BIP-143 serializer change + an unrelated compiler-golden move ⇒ FAIL, naming the family', () => {
    // The reviewer's testable assertion, verbatim.
    const res = auditChangedPaths([
      ...BIP143_PREIMAGE_PATHS,
      'conformance/tests/stateful/expected-script.hex',
    ]);
    expect(res.ok).toBe(false);
    expect(res.weakPinOnly).toBe(false);
    expect(res.uncoveredFamilies.map((u) => u.family)).toEqual(['bip143-sighash-preimage']);
    expect(res.message).toMatch(/MUST-MOVE-A-GOLDEN GATE FAILED/);
    expect(res.message).toContain('bip143-sighash-preimage');
    // The author is told which pin WOULD evidence the family.
    expect(res.message).toContain('conformance/sdk-bip143/fixtures.json');
    // And the pin that moved is named as not covering it.
    expect(res.message).toContain('conformance/tests/stateful/expected-script.hex');
  });

  it('the same BIP-143 change with the cross-tier BIP-143 fixture ⇒ pass', () => {
    const res = auditChangedPaths([
      ...BIP143_PREIMAGE_PATHS,
      'conformance/sdk-bip143/fixtures.json',
    ]);
    expect(res.ok).toBe(true);
    expect(res.uncoveredFamilies).toEqual([]);
  });

  it('a pin covers only its own families: mixed wire change fails on exactly the uncovered family', () => {
    // sdk-output locking hex evidences the state serializers, push-data and
    // constructor splicing — but not the BIP-143 signer.
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      ...BIP143_PREIMAGE_PATHS,
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
    ]);
    expect(res.ok).toBe(false);
    expect(res.uncoveredFamilies.map((u) => u.family)).toEqual(['bip143-sighash-preimage']);
    expect(res.uncoveredFamilies[0]!.paths).toEqual([...BIP143_PREIMAGE_PATHS].sort());

    const fixed = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      ...BIP143_PREIMAGE_PATHS,
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
      'conformance/sdk-bip143/fixtures.json',
    ]);
    expect(fixed.ok).toBe(true);
  });

  it('SDK ANF interpreters + a compiler golden ⇒ FAIL; + the cross-tier ANF-interpreter expectation ⇒ pass', () => {
    const bad = auditChangedPaths([
      ...SDK_ANF_INTERPRETER_PATHS,
      'conformance/tests/stateful/expected-script.hex',
    ]);
    expect(bad.ok).toBe(false);
    expect(bad.uncoveredFamilies.map((u) => u.family)).toEqual(['sdk-anf-interpreter']);

    const good = auditChangedPaths([
      ...SDK_ANF_INTERPRETER_PATHS,
      'conformance/anf-interpreter/expected/stateful-counter-increment.json',
    ]);
    expect(good.ok).toBe(true);
  });

  it('SDK state serializers + only a compiler golden ⇒ FAIL (the #110 shape: the compiler never ran the SDK)', () => {
    const res = auditChangedPaths([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/tests/stateful/expected-script.hex',
    ]);
    expect(res.ok).toBe(false);
    // The FULL uncovered set: a compiler golden evidences none of the three SDK
    // families #110 touched — including push-data-encoding, which holds the
    // bd7ec284 file ScriptUtils.java.
    expect(res.uncoveredFamilies.map((u) => u.family).sort()).toEqual([
      'constructor-slot-splicing',
      'push-data-encoding',
      'sdk-state-serialization',
    ]);
  });

  it('a wire family with NO declared mapping fails closed, even next to a pin of every strong family', () => {
    // Every family is mapped today, so one mapping is taken away for this test.
    const mapping = WIRE_FAMILY_PIN_GLOBS as Record<string, readonly string[]>;
    const saved = mapping['sdk-transaction-assembly']!;
    delete mapping['sdk-transaction-assembly'];
    onTestFinished(() => { mapping['sdk-transaction-assembly'] = saved; });
    const res = auditChangedPaths([
      'packages/runar-zig/src/sdk_call.zig',
      'conformance/tests/stateful/expected-script.hex',
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
      'conformance/sdk-vertical/cases/bigint-0/expected-locking.hex',
      'conformance/anf-interpreter/expected/stateful-counter-increment.json',
      'conformance/sdk-bip143/fixtures.json',
      WITNESS_REL,
    ]);
    expect(res.ok).toBe(false);
    expect(res.uncoveredFamilies).toHaveLength(1);
    expect(res.uncoveredFamilies[0]!.family).toBe('sdk-transaction-assembly');
    expect(res.uncoveredFamilies[0]!.acceptable).toBeNull();
    expect(res.message).toContain('sdk-transaction-assembly');
    expect(res.message).toContain('WIRE_FAMILY_PIN_GLOBS');
  });

  it('the mapping names only real wire families and only real STRONG pin globs', () => {
    const families = new Set(WIRE_FORMAT_RULES.map((r) => r.family));
    for (const [family, globs] of Object.entries(WIRE_FAMILY_PIN_GLOBS)) {
      expect(families.has(family), `unknown wire family in mapping: ${family}`).toBe(true);
      expect(globs.length, `${family} maps to no pins`).toBeGreaterThan(0);
      for (const g of globs) {
        expect(BYTE_ARTIFACT_PIN_GLOBS, `${family} → ${g} is not a strong pin glob`).toContain(g);
      }
    }
  });

  it('no wire family is unmapped', () => {
    // A NEW wire family added without a mapping fails closed in the gate; this
    // makes that visible here too. Map it (with a reason) or extend this list
    // in the open.
    const unmapped = WIRE_FORMAT_RULES.map((r) => r.family).filter(
      (f) => WIRE_FAMILY_PIN_GLOBS[f] === undefined,
    );
    expect(unmapped).toEqual([]);
  });

  it('java-deploy-builder: TransactionBuilder.java + a moved sdk-output locking hex ⇒ pass; + only a compiler golden ⇒ FAIL', () => {
    // F-0145: the Java sdk-output driver builds every plain deploy through
    // TransactionBuilder.buildDeployTransaction and refuses when its output 0
    // differs from the locking script, so an sdk-output hex executes the builder.
    const builder = 'packages/runar-java/src/main/java/runar/lang/sdk/TransactionBuilder.java';
    const good = auditChangedPaths([
      builder,
      'conformance/sdk-output/tests/f0145-stateful-bytes/expected-locking.hex',
    ]);
    expect(good.ok).toBe(true);

    const bad = auditChangedPaths([builder, 'conformance/tests/stateful/expected-script.hex']);
    expect(bad.ok).toBe(false);
    expect(bad.uncoveredFamilies.map((u) => u.family)).toEqual(['java-deploy-builder']);
  });

  it('sdk-multi-contract-assembly: multi-contract.ts + the multi-contract vector ⇒ pass; + an sdk-output hex alone ⇒ FAIL', () => {
    // F-0158: RunarContract.call never reaches multi-contract.ts, so no
    // sdk-output / sdk-vertical / witness pin executes it. Only the committed
    // multi-contract vector (reassembled + replayed on Spend) does.
    const assembler = 'packages/runar-sdk/src/multi-contract.ts';
    const good = auditChangedPaths([assembler, 'conformance/sdk-multi-contract/vectors.json']);
    expect(good.ok).toBe(true);

    const bad = auditChangedPaths([
      assembler,
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
      'conformance/tests/stateful/expected-script.hex',
    ]);
    expect(bad.ok).toBe(false);
    expect(bad.uncoveredFamilies.map((u) => u.family)).toEqual(['sdk-multi-contract-assembly']);
  });

  // --- F-1345: the terminal-call vector ------------------------------------
  // It counts for the seven SDK contract files, when its transactions move,
  // and for nothing else.
  const TERMINAL = 'conformance/sdk-call/terminal-call.json';
  const terminalVector = (over: Record<string, unknown> = {}) => {
    const c = { preparedTxHex: 'aa', sighash: 'bb', broadcastTxHex: 'cc' };
    return JSON.stringify({ notes: 'n', artifact: { asm: 'x' }, funded: c, unfunded: c, ...over });
  };
  const movedTx = terminalVector({ funded: { preparedTxHex: 'aa', sighash: 'bb', broadcastTxHex: 'cd' } });
  const withTerminal = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, TERMINAL], {
      content: { sha256: () => null, pinContent: (p) => (p === TERMINAL ? { before, after } : null) },
    });

  it('terminal-call vector: a moved transaction covers each SDK contract file, and all seven together', () => {
    const files = PIN_PATH_SCOPE[TERMINAL]!;
    expect(files.length).toBe(7);
    const splicing = WIRE_FORMAT_RULES.find((r) => r.family === 'constructor-slot-splicing')!;
    for (const f of files) expect(splicing.globs).toContain(f);
    for (const paths of [...files.map((f) => [f]), [...files]]) {
      expect(withTerminal(paths, terminalVector(), movedTx).ok, paths.join()).toBe(true);
      expect(withTerminal(paths, null, terminalVector()).ok, `new vector: ${paths.join()}`).toBe(true);
      expect(auditChangedPaths(paths).ok, `no pin: ${paths.join()}`).toBe(false);
    }
  });

  it('terminal-call vector: covers no other wire-format file, alone or next to a contract file', () => {
    const scope = PIN_PATH_SCOPE[TERMINAL]!;
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-sdk/src/slot-layout.ts');
    expect(others).toContain('packages/runar-java/src/main/java/runar/lang/sdk/ContractScript.java');
    for (const p of others) {
      expect(withTerminal([p], terminalVector(), movedTx).ok, p).toBe(false);
      expect(withTerminal([scope[0]!, p], terminalVector(), movedTx).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(TERMINAL)).map(([f]) => f))
      .toEqual(['constructor-slot-splicing']);
  });

  it('terminal-call vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const file = [PIN_PATH_SCOPE[TERMINAL]![0]!];
    const base = terminalVector();
    const cases: Array<[string, string | null]> = [
      ['notes', terminalVector({ notes: 'rewritten' })],
      ['artifact', terminalVector({ artifact: { asm: 'y' } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['a case removed', terminalVector({ unfunded: undefined })],
      ['an empty transaction', terminalVector({ funded: { preparedTxHex: 'aa', sighash: 'bb', broadcastTxHex: '' } })],
    ];
    for (const [name, after] of cases) expect(withTerminal(file, base, after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, TERMINAL]).ok, 'content unavailable').toBe(false);
  });

  it('terminal-call vector: nothing else in sdk-call/ is a pin, and the checked-in file is readable as one', () => {
    for (const f of ['stateful-merge-prepared.json', 'expected-script.hex', 'generate-terminal-call.ts', 'TerminalVault.runar.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, TERMINAL), 'utf8');
    expect(withTerminal([...PIN_PATH_SCOPE[TERMINAL]!], null, real).ok).toBe(true);
  });

  // --- F-0262: the preimage-param-call vector -------------------------------
  // Same rules as the terminal-call vector, over its own three cases.
  const PREIMAGE = 'conformance/sdk-call/preimage-param-call.json';
  const preimageCase = { preparedTxHex: 'aa', sighash: 'bb', signature: 'ss', broadcastTxHex: 'cc' };
  const preimageVector = (cases: Record<string, unknown> = {}, over: Record<string, unknown> = {}) =>
    JSON.stringify({
      notes: 'n',
      contracts: { twoClaims: { artifact: { asm: 'x' } } },
      cases: { covenantSpend: preimageCase, claim: preimageCase, claimWith: preimageCase, ...cases },
      ...over,
    });
  const withPreimage = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, PREIMAGE], {
      content: { sha256: () => null, pinContent: (p) => (p === PREIMAGE ? { before, after } : null) },
    });

  it('preimage-param-call vector: a moved transaction of any case covers the seven SDK contract files', () => {
    const files = [...PIN_PATH_SCOPE[PREIMAGE]!];
    expect(files).toEqual([...PIN_PATH_SCOPE[TERMINAL]!]);
    for (const name of ['covenantSpend', 'claim', 'claimWith']) {
      for (const key of ['preparedTxHex', 'sighash', 'broadcastTxHex']) {
        const moved = preimageVector({ [name]: { ...preimageCase, [key]: 'dd' } });
        expect(withPreimage(files, preimageVector(), moved).ok, `${name}.${key}`).toBe(true);
      }
    }
    for (const f of files) expect(withPreimage([f], null, preimageVector()).ok, `new vector: ${f}`).toBe(true);
  });

  it('preimage-param-call vector: covers no other wire-format file, alone or next to a contract file', () => {
    const scope = PIN_PATH_SCOPE[PREIMAGE]!;
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-sdk/src/slot-layout.ts');
    for (const p of others) {
      expect(withPreimage([p], null, preimageVector()).ok, p).toBe(false);
      expect(withPreimage([scope[0]!, p], null, preimageVector()).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(PREIMAGE)).map(([f]) => f))
      .toEqual(['constructor-slot-splicing']);
  });

  it('preimage-param-call vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const file = ['packages/runar-zig/src/sdk_contract.zig'];
    const cases: Array<[string, string | null]> = [
      ['notes', preimageVector({}, { notes: 'rewritten' })],
      ['artifact', preimageVector({}, { contracts: { twoClaims: { artifact: { asm: 'y' } } } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['a case removed', preimageVector({ claimWith: undefined })],
      ['an empty transaction', preimageVector({ claim: { ...preimageCase, broadcastTxHex: '' } })],
      ['an extra case only', preimageVector({ other: { ...preimageCase, sighash: 'dd' } })],
      ['the shape of the terminal-call vector', terminalVector()],
    ];
    for (const [name, after] of cases) expect(withPreimage(file, preimageVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, PREIMAGE]).ok, 'content unavailable').toBe(false);
  });

  it('preimage-param-call vector: its generator, source and test are no pins, and the checked-in file is readable as one', () => {
    for (const f of ['generate-preimage-param-call.ts', 'preimage-param-call.test.ts', 'TwoClaims.runar.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, PREIMAGE), 'utf8');
    expect(withPreimage([...PIN_PATH_SCOPE[PREIMAGE]!], null, real).ok).toBe(true);
  });

  // --- F-0463: the merge-null-args vector -----------------------------------
  // Same rules as the two vectors above; its one transaction is at the top level.
  const MERGE = 'conformance/sdk-call/merge-null-args.json';
  const mergeVector = (over: Record<string, unknown> = {}) =>
    JSON.stringify({ notes: 'n', artifact: { asm: 'x' }, ...preimageCase, ...over });
  const withMerge = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, MERGE], {
      content: { sha256: () => null, pinContent: (p) => (p === MERGE ? { before, after } : null) },
    });

  it('merge-null-args vector: a moved transaction covers the seven SDK contract files', () => {
    const files = [...PIN_PATH_SCOPE[MERGE]!];
    expect(files).toEqual([...PIN_PATH_SCOPE[TERMINAL]!]);
    for (const key of ['preparedTxHex', 'sighash', 'broadcastTxHex']) {
      expect(withMerge(files, mergeVector(), mergeVector({ [key]: 'dd' })).ok, key).toBe(true);
    }
    for (const f of files) expect(withMerge([f], null, mergeVector()).ok, `new vector: ${f}`).toBe(true);
  });

  it('merge-null-args vector: covers no other wire-format file, alone or next to a contract file', () => {
    const scope = PIN_PATH_SCOPE[MERGE]!;
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-sdk/src/slot-layout.ts');
    for (const p of others) {
      expect(withMerge([p], null, mergeVector()).ok, p).toBe(false);
      expect(withMerge([scope[0]!, p], null, mergeVector()).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(MERGE)).map(([f]) => f))
      .toEqual(['constructor-slot-splicing']);
  });

  it('merge-null-args vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const file = ['packages/runar-sdk/src/contract.ts'];
    const cases: Array<[string, string | null]> = [
      ['notes', mergeVector({ notes: 'rewritten' })],
      ['artifact', mergeVector({ artifact: { asm: 'y' } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['an empty transaction', mergeVector({ broadcastTxHex: '' })],
      ['a transaction removed', mergeVector({ preparedTxHex: undefined })],
      ['the shape of the preimage-param-call vector', preimageVector()],
    ];
    for (const [name, after] of cases) expect(withMerge(file, mergeVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, MERGE]).ok, 'content unavailable').toBe(false);
  });

  it('merge-null-args vector: its generator, source and test are no pins, and the checked-in file is readable as one', () => {
    for (const f of ['generate-merge-null-args.ts', 'merge-null-args.test.ts', 'TwoKeyMerge.runar.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, MERGE), 'utf8');
    expect(withMerge([...PIN_PATH_SCOPE[MERGE]!], null, real).ok).toBe(true);
  });

  // --- F-0448: the outputs-then-call vector ---------------------------------
  // Same rules as the vectors above; it records two transactions.
  const OUTPUTS = 'conformance/sdk-call/outputs-then-call.json';
  const outputsVector = (split: object = {}, inc: object = {}, over: object = {}) =>
    JSON.stringify({
      notes: 'n', artifact: { asm: 'x' }, split: { ...preimageCase, ...split }, inc: { ...preimageCase, ...inc }, ...over,
    });
  const withOutputs = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, OUTPUTS], {
      content: { sha256: () => null, pinContent: (p) => (p === OUTPUTS ? { before, after } : null) },
    });

  it('outputs-then-call vector: either moved transaction covers the seven SDK contract files', () => {
    const files = [...PIN_PATH_SCOPE[OUTPUTS]!];
    expect(files).toEqual([...PIN_PATH_SCOPE[TERMINAL]!]);
    for (const key of ['preparedTxHex', 'sighash', 'broadcastTxHex']) {
      expect(withOutputs(files, outputsVector(), outputsVector({ [key]: 'dd' })).ok, `split ${key}`).toBe(true);
      expect(withOutputs(files, outputsVector(), outputsVector({}, { [key]: 'dd' })).ok, `inc ${key}`).toBe(true);
    }
    for (const f of files) expect(withOutputs([f], null, outputsVector()).ok, `new vector: ${f}`).toBe(true);
  });

  it('outputs-then-call vector: covers no other wire-format file, alone or next to a contract file', () => {
    const scope = PIN_PATH_SCOPE[OUTPUTS]!;
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-sdk/src/slot-layout.ts');
    for (const p of others) {
      expect(withOutputs([p], null, outputsVector()).ok, p).toBe(false);
      expect(withOutputs([scope[0]!, p], null, outputsVector()).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(OUTPUTS)).map(([f]) => f))
      .toEqual(['constructor-slot-splicing']);
  });

  it('outputs-then-call vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const file = ['packages/runar-sdk/src/contract.ts'];
    const cases: Array<[string, string | null]> = [
      ['notes', outputsVector({}, {}, { notes: 'rewritten' })],
      ['artifact', outputsVector({}, {}, { artifact: { asm: 'y' } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['an empty transaction', outputsVector({}, { broadcastTxHex: '' })],
      ['a transaction removed', outputsVector({ preparedTxHex: undefined })],
      ['a call removed', outputsVector({}, {}, { inc: undefined })],
      ['the shape of the merge-null-args vector', mergeVector()],
    ];
    for (const [name, after] of cases) expect(withOutputs(file, outputsVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, OUTPUTS]).ok, 'content unavailable').toBe(false);
  });

  it('outputs-then-call vector: its generator, source and test are no pins, and the checked-in file is readable as one', () => {
    for (const f of ['generate-outputs-then-call.ts', 'outputs-then-call.test.ts', 'Splitter.runar.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, OUTPUTS), 'utf8');
    expect(withOutputs([...PIN_PATH_SCOPE[OUTPUTS]!], null, real).ok).toBe(true);
  });

  // --- F-0448: the same with a FixedArray state field -----------------------
  const ARRAY_OUTPUTS = 'conformance/sdk-call/array-outputs-then-call.json';
  const arrayVector = (moved: Record<string, object> = {}, over: object = {}) =>
    JSON.stringify({
      notes: 'n', artifact: { asm: 'x' },
      ...Object.fromEntries(['first', 'withOutputs', 'after'].map((k) => [k, { ...preimageCase, ...moved[k] }])),
      ...over,
    });
  const withArray = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, ARRAY_OUTPUTS], {
      content: { sha256: () => null, pinContent: (p) => (p === ARRAY_OUTPUTS ? { before, after } : null) },
    });

  it('array-outputs-then-call vector: any moved transaction covers the seven SDK contract files and nothing else', () => {
    const files = [...PIN_PATH_SCOPE[ARRAY_OUTPUTS]!];
    expect(files).toEqual([...PIN_PATH_SCOPE[TERMINAL]!]);
    for (const step of ['first', 'withOutputs', 'after']) {
      for (const key of ['preparedTxHex', 'sighash', 'broadcastTxHex']) {
        expect(withArray(files, arrayVector(), arrayVector({ [step]: { [key]: 'dd' } })).ok, `${step} ${key}`).toBe(true);
      }
    }
    for (const f of files) expect(withArray([f], null, arrayVector()).ok, `new vector: ${f}`).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !files.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-sdk/src/slot-layout.ts');
    for (const p of others) {
      expect(withArray([p], null, arrayVector()).ok, p).toBe(false);
      expect(withArray([files[0]!, p], null, arrayVector()).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(ARRAY_OUTPUTS)).map(([f]) => f))
      .toEqual(['constructor-slot-splicing']);
  });

  it('array-outputs-then-call vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const file = ['packages/runar-sdk/src/contract.ts'];
    const cases: Array<[string, string | null]> = [
      ['notes', arrayVector({}, { notes: 'rewritten' })],
      ['artifact', arrayVector({}, { artifact: { asm: 'y' } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['an empty transaction', arrayVector({ after: { broadcastTxHex: '' } })],
      ['a call removed', arrayVector({}, { after: undefined })],
      ['the shape of the outputs-then-call vector', outputsVector()],
    ];
    for (const [name, after] of cases) expect(withArray(file, arrayVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, ARRAY_OUTPUTS]).ok, 'content unavailable').toBe(false);
    for (const f of ['generate-array-outputs-then-call.ts', 'array-outputs-then-call.test.ts', 'GridBump.runar.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, ARRAY_OUTPUTS), 'utf8');
    expect(withArray([...PIN_PATH_SCOPE[ARRAY_OUTPUTS]!], null, real).ok).toBe(true);
  });

  // --- F-0204 / F-0250: the script-code-params vector -----------------------
  // Same rules as the vectors above. The cases an SDK refuses record no bytes.
  const SCRIPT_CODE = 'conformance/sdk-call/script-code-params.json';
  const SCRIPT_CODE_CASES = [
    'sigFirst', 'sigFirstFunded', 'preimageFirst', 'preimageFirstFunded', 'noSeparatorMethod',
    'separatorAfterPlainMethod', 'separatorAfterPlainMethodFunded', 'secondSeparator', 'secondSeparatorFunded',
    'signatureOnlyMethod', 'multiSigBefore', 'multiSigAfter', 'branchOrders', 'branchPreimage', 'branchPreimageSig',
    'branchSigBefore', 'branchSigAfter', 'branchOneNullSig', 'branchOneArm', 'besideBranchMethod', 'bothSidesOneSupplied',
    'firstPreimageSupplied', 'secondPreimageSupplied', 'bothPreimagesSupplied', 'missingSeparatorPreimageSupplied',
    'armsFirst', 'armsSecond', 'armBeforeSupplied', 'otherArmBeforeSupplied', 'unknownPaths', 'onePartOnly',
  ];
  const scriptCodeCase = { preparedTxHex: 'aa', broadcastTxHex: 'cc' };
  const scriptCodeVector = (moved: Record<string, unknown> = {}, over: object = {}) =>
    JSON.stringify({
      notes: 'n', contracts: { SigThenPre: { artifact: { asm: 'x' } } },
      cases: {
        ...Object.fromEntries(SCRIPT_CODE_CASES.map((k) => [k, scriptCodeCase])),
        bothSides: { refused: 'text' }, ...moved,
      },
      ...over,
    });
  const withScriptCode = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, SCRIPT_CODE], {
      content: { sha256: () => null, pinContent: (p) => (p === SCRIPT_CODE ? { before, after } : null) },
    });

  it('script-code-params vector: any moved transaction covers the seven SDK contract files and nothing else', () => {
    const files = [...PIN_PATH_SCOPE[SCRIPT_CODE]!];
    expect(files).toEqual([...PIN_PATH_SCOPE[TERMINAL]!]);
    for (const name of SCRIPT_CODE_CASES) {
      for (const key of ['preparedTxHex', 'broadcastTxHex']) {
        const moved = scriptCodeVector({ [name]: { ...scriptCodeCase, [key]: 'dd' } });
        expect(withScriptCode(files, scriptCodeVector(), moved).ok, `${name} ${key}`).toBe(true);
      }
    }
    for (const f of files) expect(withScriptCode([f], null, scriptCodeVector()).ok, `new vector: ${f}`).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !files.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-sdk/src/multi-contract.ts');
    for (const p of others) {
      expect(withScriptCode([p], null, scriptCodeVector()).ok, p).toBe(false);
      expect(withScriptCode([files[0]!, p], null, scriptCodeVector()).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(SCRIPT_CODE)).map(([f]) => f))
      .toEqual(['constructor-slot-splicing']);
  });

  it('script-code-params vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const file = ['packages/runar-sdk/src/contract.ts'];
    const cases: Array<[string, string | null]> = [
      ['notes', scriptCodeVector({}, { notes: 'rewritten' })],
      ['artifact', scriptCodeVector({}, { contracts: { SigThenPre: { artifact: { asm: 'y' } } } })],
      ['a refusal text', scriptCodeVector({ bothSides: { refused: 'other text' } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['an empty transaction', scriptCodeVector({ sigFirst: { ...scriptCodeCase, broadcastTxHex: '' } })],
      ['a case removed', scriptCodeVector({ multiSigAfter: undefined })],
      ['an extra case only', scriptCodeVector({ other: { ...scriptCodeCase, broadcastTxHex: 'dd' } })],
      ['the shape of the preimage-param-call vector', preimageVector()],
    ];
    for (const [name, after] of cases) expect(withScriptCode(file, scriptCodeVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, SCRIPT_CODE]).ok, 'content unavailable').toBe(false);
  });

  it('script-code-params vector: its generator and tests are no pins, and the checked-in file is readable as one', () => {
    for (const f of ['generate-script-code-params.ts', 'script-code-params.test.ts', 'script-code-params-compilers.test.ts', 'script-code/shapes.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, SCRIPT_CODE), 'utf8');
    expect(withScriptCode([...PIN_PATH_SCOPE[SCRIPT_CODE]!], null, real).ok).toBe(true);
    const recorded = Object.entries(JSON.parse(real).cases as Record<string, { refused?: string }>);
    expect(recorded.filter(([, c]) => !c.refused).map(([n]) => n)).toEqual(SCRIPT_CODE_CASES);
  });

  // --- F-0392: the change-pkh vector ----------------------------------------
  // The first pin of sdk-transaction-assembly. It counts for sdk_call.zig only.
  const CHANGE_PKH = 'conformance/sdk-call/change-pkh.json';
  const CALL_ZIG = 'packages/runar-zig/src/sdk_call.zig';
  const changeCase = { artifact: { asm: 'x' }, preparedTxHex: 'aa', sighash: 'bb', broadcastTxHex: 'cc' };
  const changeVector = (over: Record<string, unknown> = {}) =>
    JSON.stringify({ notes: 'n', stateful: changeCase, stateless: changeCase, ...over });
  const withChange = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, CHANGE_PKH], {
      content: { sha256: () => null, pinContent: (p) => (p === CHANGE_PKH ? { before, after } : null) },
    });

  it('change-pkh vector: a moved transaction of either case covers sdk_call.zig', () => {
    expect(auditChangedPaths([CALL_ZIG]).ok, 'no pin').toBe(false);
    expect(withChange([CALL_ZIG], null, changeVector()).ok, 'new vector').toBe(true);
    for (const name of ['stateful', 'stateless']) {
      for (const key of ['preparedTxHex', 'sighash', 'broadcastTxHex']) {
        const moved = changeVector({ [name]: { ...changeCase, [key]: 'dd' } });
        expect(withChange([CALL_ZIG], changeVector(), moved).ok, `${name}.${key}`).toBe(true);
      }
    }
  });

  it('change-pkh vector: no deploy or witness pin covers sdk_call.zig, and it covers no other wire-format file', () => {
    const res = auditChangedPaths([
      CALL_ZIG,
      'conformance/tests/stateful/expected-script.hex',
      'conformance/sdk-output/tests/stateful-bytestring-op-n-state/expected-locking.hex',
      'conformance/sdk-vertical/cases/bigint-0/expected-locking.hex',
      'conformance/sdk-multi-contract/vectors.json',
      WITNESS_REL,
    ]);
    expect(res.uncoveredFamilies.map((u) => u.family)).toEqual(['sdk-transaction-assembly']);
    expect(PIN_PATH_SCOPE[CHANGE_PKH]).toEqual([CALL_ZIG]);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => g !== CALL_ZIG)
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-zig/src/sdk_contract.zig');
    for (const p of others) {
      expect(withChange([p], null, changeVector()).ok, p).toBe(false);
      expect(withChange([CALL_ZIG, p], null, changeVector()).ok, `sdk_call.zig + ${p}`).toBe(false);
    }
  });

  it('change-pkh vector: prose, artifact-only, deleted, broken or unreadable content does not count', () => {
    const cases: Array<[string, string | null]> = [
      ['notes', changeVector({ notes: 'rewritten' })],
      ['artifact', changeVector({ stateful: { ...changeCase, artifact: { asm: 'y' } } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['a case removed', changeVector({ stateless: undefined })],
      ['an empty transaction', changeVector({ stateful: { ...changeCase, broadcastTxHex: '' } })],
    ];
    for (const [name, after] of cases) expect(withChange([CALL_ZIG], changeVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([CALL_ZIG, CHANGE_PKH]).ok, 'content unavailable').toBe(false);
  });

  it('change-pkh vector: its generator and test are no pins, and the checked-in file is readable as one', () => {
    for (const f of ['generate-change-pkh.ts', 'change-pkh.test.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, CHANGE_PKH), 'utf8');
    expect(withChange([CALL_ZIG], null, real).ok).toBe(true);
  });

  // --- F-0901: the binding-variant vector ------------------------------------
  // The nVersion of a call. The SDKs read the artifact's ABI and build the
  // transactions, and the seven compilers write that ABI, so both are its bytes.
  const VARIANT = 'conformance/sdk-call/binding-variant-spend.json';
  const VARIANT_FAMILIES = [
    'constructor-slot-splicing', 'codeseparator-emit-and-artifact', 'sdk-artifact-readers',
    'sdk-transaction-assembly', 'sdk-multi-contract-assembly',
  ];
  const VARIANT_CASES = [
    'statelessTerminal', 'statelessFunded', 'statelessSigned', 'statelessSignedFunded', 'statelessStandard',
    'statelessStandardFunded', 'stateful', 'statefulStandard', 'statefulTerminal',
  ];
  const variantCase = { version: 2, preparedTxHex: 'aa', broadcastTxHex: 'cc' };
  const variantContract = { artifact: { asm: 'x', abi: { methods: [{ name: 'm', bindingVariant: 'all' }] } } };
  const variantVector = (moved: Record<string, unknown> = {}, contract: object = variantContract, over: object = {}) =>
    JSON.stringify({
      notes: 'n', contracts: { VariantStateless: variantContract, VariantStateful: contract },
      cases: { ...Object.fromEntries(VARIANT_CASES.map((k) => [k, variantCase])), ...moved }, ...over,
    });
  const withVariant = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, VARIANT], {
      content: { sha256: () => null, pinContent: (p) => (p === VARIANT ? { before, after } : null) },
    });

  it('binding-variant vector: a moved transaction or ABI covers the files that build or read it, and nothing else', () => {
    const files = [...PIN_PATH_SCOPE[VARIANT]!];
    expect(files).toEqual([
      ...PIN_PATH_SCOPE[TERMINAL]!,
      'packages/runar-go/sdk_types.go',
      'packages/runar-rs/src/sdk/types.rs',
      'packages/runar-py/runar/sdk/types.py',
      'packages/runar-zig/src/sdk_types.zig',
      'packages/runar-rb/lib/runar/sdk/types.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/RunarArtifact.java',
      CALL_ZIG,
      'packages/runar-sdk/src/multi-contract.ts',
      'packages/runar-compiler/src/artifact/assembler.ts',
      'packages/runar-compiler/src/ir/artifact.ts',
      'packages/runar-ir-schema/src/artifact.ts',
      'packages/runar-ir-schema/src/schemas/artifact.schema.json',
      'compilers/zig/src/codegen/emit.zig',
    ]);
    for (const name of VARIANT_CASES) {
      for (const key of ['preparedTxHex', 'broadcastTxHex']) {
        const moved = variantVector({ [name]: { ...variantCase, [key]: 'dd' } });
        expect(withVariant(files, variantVector(), moved).ok, `${name} ${key}`).toBe(true);
      }
    }
    const abi = variantVector({}, { artifact: { asm: 'x', abi: { methods: [{ name: 'm' }] } } });
    expect(withVariant(files, variantVector(), abi).ok, 'the ABI').toBe(true);
    for (const f of files) expect(withVariant([f], null, variantVector()).ok, `new vector: ${f}`).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !files.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('compilers/go/codegen/emit.go');
    expect(others).toContain('packages/runar-java/src/main/java/runar/lang/sdk/TransactionBuilder.java');
    for (const p of others) {
      expect(withVariant([p], null, variantVector()).ok, p).toBe(false);
      expect(withVariant([files[0]!, p], null, variantVector()).ok, `contract.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(VARIANT)).map(([f]) => f).sort())
      .toEqual([...VARIANT_FAMILIES].sort());
  });

  it('binding-variant vector: prose, other artifact fields, deleted, broken or unreadable content does not count', () => {
    const cases: Array<[string, string | null]> = [
      ['notes', variantVector({}, variantContract, { notes: 'rewritten' })],
      ['asm', variantVector({}, { artifact: { ...variantContract.artifact, asm: 'y' } })],
      ['deleted', null],
      ['not JSON', '{'],
      ['an empty transaction', variantVector({ stateful: { ...variantCase, broadcastTxHex: '' } })],
      ['a case removed', variantVector({ statefulTerminal: undefined })],
      ['an extra case only', variantVector({ other: { ...variantCase, broadcastTxHex: 'dd' } })],
      ['a contract without an ABI', variantVector({}, { artifact: { asm: 'x' } })],
    ];
    for (const [name, after] of cases) expect(withVariant([CALL_ZIG], variantVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([CALL_ZIG, VARIANT]).ok, 'content unavailable').toBe(false);
  });

  it('binding-variant vector: its generator and tests are no pins, and the checked-in file is readable as one', () => {
    for (const f of ['generate-binding-variant-spend.ts', 'binding-variant-spend.test.ts', 'binding-variant-compilers.test.ts']) {
      expect(pinKindOf(`conformance/sdk-call/${f}`), f).toBeNull();
    }
    const real = readFileSync(join(REPO_ROOT, VARIANT), 'utf8');
    expect(withVariant([...PIN_PATH_SCOPE[VARIANT]!], null, real).ok).toBe(true);
    expect(Object.keys(JSON.parse(real).cases)).toEqual(VARIANT_CASES);
  });

  // --- F-0408: the asm key gate vector ---------------------------------------
  // Compiled by all seven compilers, so it covers their stack lowerers only.
  const ASM_GATE = 'conformance/negatives/f0408-asm-pubkey-width-gate.json';
  const asmVector = (scripts: unknown[] = ['aa', 'bb'], over: Record<string, unknown> = {}) =>
    JSON.stringify({ description: 'd', cases: scripts.map((scriptHex, i) => ({ name: `c${i}`, source: 's', scriptHex })), ...over });
  const withAsm = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, ASM_GATE], {
      content: { sha256: () => null, pinContent: (p) => (p === ASM_GATE ? { before, after } : null) },
    });

  it('asm key gate vector: a moved script covers the seven stack lowerers and no other wire-format file', () => {
    const scope = [...PIN_PATH_SCOPE[ASM_GATE]!];
    expect(scope).toHaveLength(7);
    expect(withAsm(scope, asmVector(), asmVector(['aa', 'cc'])).ok).toBe(true);
    for (const f of scope) expect(withAsm([f], null, asmVector()).ok, `new vector: ${f}`).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-compiler/src/passes/04-anf-lower.ts');
    for (const p of others) {
      expect(withAsm([p], null, asmVector()).ok, p).toBe(false);
      expect(withAsm([scope[0]!, p], null, asmVector()).ok, `05-stack-lower.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(ASM_GATE)).map(([f]) => f))
      .toEqual(['state-framing-stack-lower']);
  });

  it('asm key gate vector: prose, source-only, deleted, empty or broken content does not count', () => {
    const file = ['compilers/go/codegen/stack.go'];
    const cases: Array<[string, string | null]> = [
      ['description', asmVector(undefined, { description: 'rewritten' })],
      ['source', asmVector().replace('"source":"s"', '"source":"t"')],
      ['deleted', null],
      ['not JSON', '{'],
      ['no cases', asmVector([])],
      ['an empty script', asmVector(['aa', ''])],
    ];
    for (const [name, after] of cases) expect(withAsm(file, asmVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, ASM_GATE]).ok, 'content unavailable').toBe(false);
  });

  it('asm key gate vector: the test beside it is no pin, and the checked-in file is readable as one', () => {
    expect(pinKindOf('conformance/negatives/f0408-asm-pubkey-width-gate-parity.test.ts')).toBeNull();
    const real = readFileSync(join(REPO_ROOT, ASM_GATE), 'utf8');
    expect(withAsm([...PIN_PATH_SCOPE[ASM_GATE]!], null, real).ok).toBe(true);
  });

  // --- F-0987: the raw_script multi-output vector ----------------------------
  // Compiled by all seven compilers, so it covers their stack lowerers only.
  const RAW_MULTI = 'conformance/negatives/f0987-raw-script-multi-output.json';
  const rawVector = (scripts: unknown[] = ['aa', 'bb'], over: Record<string, unknown> = {}) =>
    JSON.stringify({ description: 'd', cases: scripts.map((scriptHex, i) => ({ name: `c${i}`, source: 's', scriptHex })), ...over });
  const withRaw = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, RAW_MULTI], {
      content: { sha256: () => null, pinContent: (p) => (p === RAW_MULTI ? { before, after } : null) },
    });

  it('raw_script multi-output vector: a moved script covers the seven stack lowerers and no other wire-format file', () => {
    const scope = [...PIN_PATH_SCOPE[RAW_MULTI]!];
    expect(scope).toHaveLength(7);
    expect(withRaw(scope, rawVector(), rawVector(['aa', 'cc'])).ok).toBe(true);
    for (const f of scope) expect(withRaw([f], null, rawVector()).ok, `new vector: ${f}`).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('packages/runar-compiler/src/passes/04-anf-lower.ts');
    for (const p of others) {
      expect(withRaw([p], null, rawVector()).ok, p).toBe(false);
      expect(withRaw([scope[0]!, p], null, rawVector()).ok, `05-stack-lower.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(RAW_MULTI)).map(([f]) => f))
      .toEqual(['state-framing-stack-lower']);
  });

  it('raw_script multi-output vector: prose, source-only, deleted, empty or broken content does not count', () => {
    const file = ['compilers/go/codegen/stack.go'];
    const cases: Array<[string, string | null]> = [
      ['description', rawVector(undefined, { description: 'rewritten' })],
      ['source', rawVector().replace('"source":"s"', '"source":"t"')],
      ['deleted', null],
      ['not JSON', '{'],
      ['no cases', rawVector([])],
      ['an empty script', rawVector(['aa', ''])],
    ];
    for (const [name, after] of cases) expect(withRaw(file, rawVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, RAW_MULTI]).ok, 'content unavailable').toBe(false);
  });

  it('raw_script multi-output vector: the test beside it is no pin, and the checked-in file is readable as one', () => {
    expect(pinKindOf('conformance/negatives/f0987-raw-script-multi-output-parity.test.ts')).toBeNull();
    const real = readFileSync(join(REPO_ROOT, RAW_MULTI), 'utf8');
    expect(withRaw([...PIN_PATH_SCOPE[RAW_MULTI]!], null, real).ok).toBe(true);
  });

  // --- F-0529: the public constructor vector ---------------------------------
  // Compiled by all seven compilers, so it covers their stack lowerers only.
  const PUBLIC_CTOR = 'conformance/negatives/f0529-public-constructor.json';
  const ctorVector = (scripts: unknown[] = ['aa', 'bb'], over: Record<string, unknown> = {}) =>
    JSON.stringify({ description: 'd', cases: scripts.map((scriptHex, i) => ({ name: `c${i}`, ir: 's', scriptHex })), ...over });
  const withCtor = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, PUBLIC_CTOR], {
      content: { sha256: () => null, pinContent: (p) => (p === PUBLIC_CTOR ? { before, after } : null) },
    });

  it('public constructor vector: a moved script covers the seven stack lowerers and no other wire-format file', () => {
    const scope = [...PIN_PATH_SCOPE[PUBLIC_CTOR]!];
    expect(scope).toEqual([...PIN_PATH_SCOPE[RAW_MULTI]!]);
    expect(withCtor(scope, ctorVector(), ctorVector(['aa', 'cc'])).ok).toBe(true);
    for (const f of scope) expect(withCtor([f], null, ctorVector()).ok, `new vector: ${f}`).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => !scope.includes(g))
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('compilers/zig/src/passes/anf_lower.zig');
    for (const p of others) {
      expect(withCtor([p], null, ctorVector()).ok, p).toBe(false);
      expect(withCtor([scope[0]!, p], null, ctorVector()).ok, `05-stack-lower.ts + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(PUBLIC_CTOR)).map(([f]) => f))
      .toEqual(['state-framing-stack-lower']);
  });

  it('public constructor vector: prose, program-only, deleted, empty or broken content does not count', () => {
    const file = ['compilers/zig/src/passes/stack_lower.zig'];
    const cases: Array<[string, string | null]> = [
      ['description', ctorVector(undefined, { description: 'rewritten' })],
      ['program', ctorVector().replace('"ir":"s"', '"ir":"t"')],
      ['deleted', null],
      ['not JSON', '{'],
      ['no cases', ctorVector([])],
      ['an empty script', ctorVector(['aa', ''])],
    ];
    for (const [name, after] of cases) expect(withCtor(file, ctorVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([...file, PUBLIC_CTOR]).ok, 'content unavailable').toBe(false);
  });

  it('public constructor vector: the test beside it is no pin, and the checked-in file is readable as one', () => {
    expect(pinKindOf('conformance/negatives/f0529-public-constructor-parity.test.ts')).toBeNull();
    const real = readFileSync(join(REPO_ROOT, PUBLIC_CTOR), 'utf8');
    expect(withCtor([...PIN_PATH_SCOPE[PUBLIC_CTOR]!], null, real).ok).toBe(true);
  });

  // --- F-0290: the artifact big-int vector -----------------------------------
  // Records JSON texts written by the artifact emitter; covers emit.zig only.
  const BIG_INT = 'conformance/negatives/f0290-artifact-big-int.json';
  const EMIT_ZIG = 'compilers/zig/src/codegen/emit.zig';
  const bigIntVector = (constants: unknown[] = ['"9n"'], over: Record<string, unknown> = {}) =>
    JSON.stringify({ description: 'd', cases: [{ name: 'c', source: 's', constants, initialValues: ['1'] }], ...over });
  const withBigInt = (paths: string[], before: string | null, after: string | null) =>
    auditChangedPaths([...paths, BIG_INT], {
      content: { sha256: () => null, pinContent: (p) => (p === BIG_INT ? { before, after } : null) },
    });

  it('artifact big-int vector: a moved text covers emit.zig and no other wire-format file', () => {
    expect(PIN_PATH_SCOPE[BIG_INT]).toEqual([EMIT_ZIG]);
    expect(withBigInt([EMIT_ZIG], null, bigIntVector()).ok).toBe(true);
    expect(withBigInt([EMIT_ZIG], bigIntVector(), bigIntVector(['"8n"'])).ok).toBe(true);
    const others = WIRE_FORMAT_RULES.flatMap((r) => r.globs)
      .filter((g) => g !== EMIT_ZIG)
      .map((g) => g.replace(/\*+/g, 'x'))
      .filter((p) => matchesAnyGlob(p, WIRE_FORMAT_GLOBS));
    expect(others).toContain('compilers/go/codegen/emit.go');
    for (const p of others) {
      expect(withBigInt([p], null, bigIntVector()).ok, p).toBe(false);
      expect(withBigInt([EMIT_ZIG, p], null, bigIntVector()).ok, `emit.zig + ${p}`).toBe(false);
    }
    expect(Object.entries(WIRE_FAMILY_PIN_GLOBS).filter(([, g]) => g.includes(BIG_INT)).map(([f]) => f))
      .toEqual(['codeseparator-emit-and-artifact']);
  });

  it('artifact big-int vector: prose, source-only, deleted, empty or broken content does not count', () => {
    const cases: Array<[string, string | null]> = [
      ['description', bigIntVector(undefined, { description: 'rewritten' })],
      ['source', bigIntVector().replace('"source":"s"', '"source":"t"')],
      ['deleted', null],
      ['not JSON', '{'],
      ['no cases', bigIntVector(undefined, { cases: [] })],
      ['an empty text', bigIntVector(['"9n"', ''])],
    ];
    for (const [name, after] of cases) expect(withBigInt([EMIT_ZIG], bigIntVector(), after).ok, name).toBe(false);
    expect(auditChangedPaths([EMIT_ZIG, BIG_INT]).ok, 'content unavailable').toBe(false);
  });

  it('artifact big-int vector: the test beside it is no pin, and the checked-in file is readable as one', () => {
    expect(pinKindOf('conformance/negatives/f0290-artifact-big-int-parity.test.ts')).toBeNull();
    const real = readFileSync(join(REPO_ROOT, BIG_INT), 'utf8');
    expect(withBigInt([EMIT_ZIG], null, real).ok).toBe(true);
  });

  // --- F-0125 review round 2 -------------------------------------------------
  // A real-crypto witness only evidences what its KIND executes: `stateful`
  // drives deploy → call through the TS SDK on the real engine; `stateless-
  // signed` compiles and runs the script with no SDK; `precompiled-hex` runs a
  // committed hex and executes neither compiler nor SDK.

  /** A material diff: the witness is brand new (before = null). */
  function newWitness(rel: string, after: string): ContentAccess {
    return stubContent({ pins: { [rel]: { before: null, after } } });
  }
  const P2PKH_WITNESS = 'conformance/witnesses/real-crypto/basic-p2pkh.json';
  const BN254_WITNESS = 'conformance/witnesses/real-crypto/bn254-pairing.json';
  const readRepo = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8');

  it('a stateless-signed witness does not evidence an SDK state serializer', () => {
    const res = auditChangedPaths(['packages/runar-go/sdk_state.go', P2PKH_WITNESS], {
      content: newWitness(P2PKH_WITNESS, readRepo(P2PKH_WITNESS)),
    });
    expect(res.ok).toBe(false);
    expect(res.uncoveredFamilies.map((u) => u.family)).toEqual(['sdk-state-serialization']);
  });

  it('a stateless-signed witness does not evidence sighash-scriptcode or the SDK ANF interpreters', () => {
    const res = auditChangedPaths([
      'packages/runar-java/src/main/java/runar/lang/sdk/OpPushTx.java',
      'packages/runar-rb/lib/runar/sdk/anf_interpreter.rb',
      P2PKH_WITNESS,
    ], { content: newWitness(P2PKH_WITNESS, readRepo(P2PKH_WITNESS)) });
    expect(res.ok).toBe(false);
    expect(res.uncoveredFamilies.map((u) => u.family).sort()).toEqual([
      'sdk-anf-interpreter',
      'sighash-scriptcode',
    ]);
  });

  it('a stateless-signed witness DOES evidence compiler lowering (it compiles and runs the script)', () => {
    const res = auditChangedPaths(['compilers/zig/src/passes/stack_lower.zig', P2PKH_WITNESS], {
      content: newWitness(P2PKH_WITNESS, readRepo(P2PKH_WITNESS)),
    });
    expect(res.ok).toBe(true);
  });

  it('a precompiled-hex witness evidences no compiler or SDK family', () => {
    for (const wire of [
      'compilers/zig/src/passes/stack_lower.zig',
      'packages/runar-go/sdk_state.go',
      'packages/runar-compiler/src/passes/push-encoding.ts',
    ]) {
      const res = auditChangedPaths([wire, BN254_WITNESS], {
        content: newWitness(BN254_WITNESS, readRepo(BN254_WITNESS)),
      });
      expect(res.ok, `${wire} + precompiled-hex witness`).toBe(false);
    }
  });

  it('a stateful witness still evidences an SDK state serializer', () => {
    const res = auditChangedPaths(['packages/runar-go/sdk_state.go', WITNESS_REL], {
      content: stubContent({ pins: { [WITNESS_REL]: { before: WITNESS_BEFORE, after: WITNESS_STATE_MOVED } } }),
    });
    expect(res.ok).toBe(true);
  });

  it('a stateful witness evidences the SDK ANF interpreters only when a spend carries expectedState', () => {
    const noState = JSON.stringify({
      fixture: 'x',
      kind: 'stateful',
      spends: [{ method: 'm', args: [], expect: 'accept' }],
    });
    const wire = 'packages/runar-rb/lib/runar/sdk/anf_interpreter.rb';
    const without = auditChangedPaths([wire, WITNESS_REL], { content: newWitness(WITNESS_REL, noState) });
    expect(without.ok).toBe(false);
    expect(without.uncoveredFamilies.map((u) => u.family)).toEqual(['sdk-anf-interpreter']);

    const withState = auditChangedPaths([wire, WITNESS_REL], {
      content: newWitness(WITNESS_REL, WITNESS_BEFORE),
    });
    expect(withState.ok).toBe(true);
  });

  it('an unverified witness (no content access) evidences no family', () => {
    const res = auditChangedPaths(['packages/runar-go/sdk_state.go', WITNESS_REL]);
    expect(res.ok).toBe(false);
    expect(res.unverifiedPins).toContain(WITNESS_REL);
    expect(res.uncoveredFamilies.map((u) => u.family)).toEqual(['sdk-state-serialization']);
  });

  it('SDK push encoders are not evidenced by a compiler golden (bd7ec284 touched ScriptUtils.java)', () => {
    for (const wire of [
      'packages/runar-go/sdk_script_utils.go',
      'packages/runar-java/src/main/java/runar/lang/sdk/ScriptUtils.java',
    ]) {
      const res = auditChangedPaths([wire, 'conformance/tests/arithmetic/expected-script.hex']);
      expect(res.ok, `${wire} + compiler golden`).toBe(false);
      expect(res.uncoveredFamilies.map((u) => u.family)).toEqual(['push-data-encoding']);
    }
  });

  it('the compiler push encoder IS evidenced by a compiler golden', () => {
    const res = auditChangedPaths([
      'packages/runar-compiler/src/passes/push-encoding.ts',
      'conformance/tests/arithmetic/expected-script.hex',
    ]);
    expect(res.ok).toBe(true);
  });

  it('SDK artifact readers are not evidenced by a compiler golden', () => {
    const res = auditChangedPaths([
      'packages/runar-go/sdk_types.go',
      'conformance/tests/arithmetic/expected-script.hex',
    ]);
    expect(res.ok).toBe(false);
    expect(res.uncoveredFamilies).toHaveLength(1);
    // ... but the cross-SDK locking hex (every SDK driver reads the artifact) is.
    const ok = auditChangedPaths([
      'packages/runar-go/sdk_types.go',
      'conformance/sdk-output/tests/arithmetic/expected-locking.hex',
    ]);
    expect(ok.ok).toBe(true);
  });

  it('the cross-tier BIP-143 fixture evidences the oppushtx modules it replays in six tiers', () => {
    const res = auditChangedPaths([
      'packages/runar-java/src/main/java/runar/lang/sdk/OpPushTx.java',
      'conformance/sdk-bip143/fixtures.json',
    ]);
    expect(res.ok).toBe(true);
  });

  it('every family that accepts a real-crypto witness declares which witness kinds count', () => {
    for (const [family, globs] of Object.entries(WIRE_FAMILY_PIN_GLOBS)) {
      if (!globs.includes('conformance/witnesses/real-crypto/*.json')) continue;
      const req = WITNESS_KIND_REQUIREMENTS[family];
      expect(req, `${family} accepts witnesses but declares no kind requirement`).toBeDefined();
      expect(req!.kinds.length).toBeGreaterThan(0);
      expect(req!.kinds).not.toContain('precompiled-hex');
    }
  });
});

describe('wire-format-pr-audit — audit regressions: witness laundering (P0-3b)', () => {
  it('a witness diff that edits ONLY free text does not count as a pin', () => {
    // Verbatim reviewer bypass: edit one `"note"` string in
    // conformance/witnesses/real-crypto/stateful-counter.json and the entire
    // #110 wire changed set ships green, reported as a STRONG cross-component
    // byte pin. Prose is not evidence that a byte moved.
    expect(WITNESS_NOTE_ONLY).not.toBe(WITNESS_BEFORE);
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, WITNESS_REL], {
      content: stubContent({ pins: { [WITNESS_REL]: { before: WITNESS_BEFORE, after: WITNESS_NOTE_ONLY } } }),
    });
    expect(res.ok).toBe(false);
    expect(res.pinHits).toEqual([]);
    expect(res.immaterialPins).toContain(WITNESS_REL);
    expect(res.message).toMatch(/free text|free-text/i);
  });

  it('the same witness counts when the pinned post-state actually moves', () => {
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, WITNESS_REL], {
      content: stubContent({ pins: { [WITNESS_REL]: { before: WITNESS_BEFORE, after: WITNESS_STATE_MOVED } } }),
    });
    expect(res.ok).toBe(true);
    expect(res.pinHits).toContain(WITNESS_REL);
    expect(res.weakPinOnly).toBe(false);
  });

  it('a brand-new witness with no spends is not evidence either', () => {
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, WITNESS_REL], {
      content: stubContent({
        pins: { [WITNESS_REL]: { before: null, after: '{"fixture":"x","kind":"stateful","spends":[]}\n' } },
      }),
    });
    expect(res.ok).toBe(false);
    expect(res.immaterialPins).toContain(WITNESS_REL);
  });

  it('a brand-new witness that carries spends IS evidence', () => {
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, WITNESS_REL], {
      content: stubContent({ pins: { [WITNESS_REL]: { before: null, after: WITNESS_BEFORE } } }),
    });
    expect(res.ok).toBe(true);
    expect(res.pinHits).toContain(WITNESS_REL);
  });

  it('when the before/after content is unavailable the pin still counts, and the report says so', () => {
    // Fail-open on the PIN side only: never hard-fail a PR because git could
    // not produce the base blob. It is reported so it cannot pass unnoticed.
    // FLIPPED by F-0125: the pin is still counted and named, but an unverified
    // witness cannot show its kind, so it evidences no wire family and the #110
    // changed set now fails.
    const res = auditChangedPaths([...HISTORICAL_110_WIRE_PATHS, WITNESS_REL]);
    expect(res.ok).toBe(false);
    expect(res.pinHits).toContain(WITNESS_REL);
    expect(res.unverifiedPins).toContain(WITNESS_REL);
    expect(res.message).toMatch(/could not be verified|unverified/i);
  });

  // F-0288: a pin that is gone compares nothing, so deleting it cannot be the
  // evidence for a wire change. Both kinds: content-sensitive and byte golden.
  it.each([WITNESS_REL, 'conformance/tests/stateful/expected-script.hex', 'conformance/sdk-output/tests/stateful/expected-locking.hex'])(
    'a deleted pin does not count: %s',
    (pin) => {
      const wire = pin.startsWith('conformance/tests/')
        ? ['packages/runar-compiler/src/passes/push-encoding.ts']
        : HISTORICAL_110_WIRE_PATHS;
      const run = (after: string | null) =>
        auditChangedPaths([...wire, pin], {
          content: stubContent({ pins: { [pin]: { before: WITNESS_BEFORE, after } } }),
        });
      const res = run(null);
      expect(res.ok).toBe(false);
      expect(res.pinHits).toEqual([]);
      expect(res.immaterialPins).toEqual([pin]);
      expect(res.message).toMatch(/deleted/);
      // Control: the same pin, present and moved, is evidence.
      expect(run(WITNESS_STATE_MOVED).ok).toBe(true);
    },
  );

  it('pinDiffIsMaterial ignores note/description/comment at any depth', () => {
    const base = JSON.stringify({
      fixture: 'x',
      note: 'top',
      spends: [{ method: 'increment', note: 'inner', expectedState: { count: '6n' } }],
    });
    const prose = JSON.stringify({
      fixture: 'x',
      note: 'top rewritten',
      spends: [{ method: 'increment', note: 'inner rewritten', expectedState: { count: '6n' } }],
    });
    const evidence = JSON.stringify({
      fixture: 'x',
      note: 'top',
      spends: [{ method: 'increment', note: 'inner', expectedState: { count: '7n' } }],
    });
    expect(pinDiffIsMaterial(base, prose)).toBe(false);
    expect(pinDiffIsMaterial(base, evidence)).toBe(true);
    // A deleted pin is no evidence (F-0288); unparseable content is never assumed cosmetic.
    expect(pinDiffIsMaterial(base, null)).toBe(false);
    expect(pinDiffIsMaterial(base, '{ not json')).toBe(true);
  });

  it('the cross-SDK WOTS+ wallet fixture is a content-sensitive byte pin: cases move it, prose does not', () => {
    const FIX = 'conformance/sdk-wots-plus-wallet/fixture.json';
    expect(pinKindOf(FIX)).toBe('byte-artifact');
    expect(pinKindOf('conformance/sdk-wots-plus-wallet/generate.ts')).toBeNull();
    expect(pinKindOf('conformance/sdk-wots-plus-wallet/README.md')).toBeNull();
    const base = JSON.stringify({
      description: 'old',
      cases: [{ name: 'spend', expected: { wotsSig: 'aa', unlockingScript: 'bb' } }],
    });
    const prose = JSON.stringify({
      description: 'rewritten',
      cases: [{ name: 'spend', expected: { wotsSig: 'aa', unlockingScript: 'bb' } }],
    });
    const evidence = JSON.stringify({
      description: 'old',
      cases: [{ name: 'spend', expected: { wotsSig: 'ab', unlockingScript: 'bb' } }],
    });
    expect(pinDiffIsMaterial(base, prose)).toBe(false);
    expect(pinDiffIsMaterial(base, evidence)).toBe(true);
    // A new fixture is evidence only if it carries cases.
    expect(pinDiffIsMaterial(null, JSON.stringify({ cases: [] }))).toBe(false);
    expect(pinDiffIsMaterial(null, base)).toBe(true);
  });
});

describe('wire-format-pr-audit — audit regressions: exception hardening (P1-4)', () => {
  it('an exception without an expiry is malformed (exceptions are never permanent)', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [{ ...exception(), expires: undefined } as unknown as WireFormatException],
      content: stubContent({ sha: { 'packages/runar-sdk/src/state.ts': STATE_TS_SHA } }),
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.problems.join('\n')).toMatch(/expires/);
  });

  it('an expired exception is a hard failure, not a silent pass', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [exception({ date: '2026-01-01', expires: '2026-02-01' })],
      content: stubContent({ sha: { 'packages/runar-sdk/src/state.ts': STATE_TS_SHA } }),
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.problems.join('\n')).toMatch(/expired/i);
  });

  it('an exception that outlives the cap is malformed', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [exception({ expires: '2030-01-01' })],
      content: stubContent({ sha: { 'packages/runar-sdk/src/state.ts': STATE_TS_SHA } }),
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.problems.join('\n')).toMatch(/180/);
  });

  it('an exception without a content pin or a reviewer is malformed', () => {
    const noSha = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [{ ...exception(), sha256: undefined } as unknown as WireFormatException],
      now: NOW,
    });
    expect(noSha.problems.join('\n')).toMatch(/sha256/);

    const noReviewer = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [{ ...exception(), reviewer: undefined } as unknown as WireFormatException],
      now: NOW,
    });
    expect(noReviewer.problems.join('\n')).toMatch(/reviewer/);
  });

  it('an exception whose sha256 does not match the file suppresses nothing', () => {
    // The content pin is what stops an entry granted for a comment-only touch
    // from covering every LATER change to the same file (P1-4).
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [exception()],
      content: stubContent({ sha: { 'packages/runar-sdk/src/state.ts': 'b'.repeat(64) } }),
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.exceptionsUsed).toEqual([]);
    expect(res.exceptionsRejected).toHaveLength(1);
    expect(res.message).toMatch(/sha256 mismatch|no longer matches/i);
  });

  it('an exception cannot apply at all when the content is unreadable (fail closed)', () => {
    const res = auditChangedPaths(['packages/runar-sdk/src/state.ts'], {
      exceptions: [exception()],
      now: NOW,
    });
    expect(res.ok).toBe(false);
    expect(res.exceptionsUsed).toEqual([]);
  });
});

describe('wire-format-pr-audit — glob liveness (a gate that matches nothing is worse than no gate)', () => {
  const files = repoFiles();

  it('every wire glob matches at least one file that exists in the repo today', () => {
    const dead: string[] = [];
    for (const rule of WIRE_FORMAT_RULES) {
      for (const glob of rule.globs) {
        const re = globToRegExp(glob);
        if (!files.some((f) => re.test(f))) dead.push(`${rule.family}: ${glob}`);
      }
    }
    expect(dead, `dead wire glob(s) — they can never fire:\n  ${dead.join('\n  ')}`).toEqual([]);
  });

  it('every pin glob either matches a real file or is declared not-yet-created', () => {
    const dead: string[] = [];
    for (const glob of [
      ...BYTE_ARTIFACT_PIN_GLOBS,
      ...WEAK_PIN_GLOBS,
      ...TIER_LOCAL_PIN_TEST_ROOT_GLOBS,
    ]) {
      if (PIN_GLOBS_NOT_YET_CREATED.includes(glob)) continue;
      const re = globToRegExp(glob);
      if (!files.some((f) => re.test(f))) dead.push(glob);
    }
    expect(dead, `dead pin glob(s):\n  ${dead.join('\n  ')}`).toEqual([]);
  });

  it('every tier-local pin NAME glob matches a real file inside a real tier test root', () => {
    // The name globs are the second half of the two-part tier-local match; a
    // dead one silently drops a whole framing family from the pin list.
    const dead = TIER_LOCAL_PIN_NAME_GLOBS.filter((nameGlob) => {
      const re = globToRegExp(nameGlob);
      return !files.some(
        (f) => pinKindOf(f) === 'weak' && re.test(f.slice(f.lastIndexOf('/') + 1)),
      );
    });
    expect(dead, `dead tier-local pin name glob(s):\n  ${dead.join('\n  ')}`).toEqual([]);
  });

  it('every content-sensitive pin glob is also a byte-artifact pin glob', () => {
    for (const g of CONTENT_SENSITIVE_PIN_GLOBS) {
      expect(BYTE_ARTIFACT_PIN_GLOBS, `${g} must be declared as a pin first`).toContain(g);
    }
  });

  it('every declared not-yet-created pin glob really does not exist yet', () => {
    // Once Phase C/D lands these paths, the entry must be removed from the
    // not-yet-created list so the liveness check starts guarding them.
    const landed = PIN_GLOBS_NOT_YET_CREATED.filter((g) => {
      const re = globToRegExp(g);
      return files.some((f) => re.test(f));
    });
    expect(
      landed,
      'These pin globs now match a real file, so the "not yet created" waiver is stale ' +
        'and is hiding them from the dead-glob check. Fix: delete the listed entr(y|ies) ' +
        'from PIN_GLOBS_NOT_YET_CREATED in conformance/scripts/wire-format-pr-audit.ts.',
    ).toEqual([]);
  });

  it('covers the SDK state serializer of all seven tiers', () => {
    const stateRule = WIRE_FORMAT_RULES.find((r) => r.family === 'sdk-state-serialization');
    expect(stateRule).toBeDefined();
    const tierMarkers = [
      'packages/runar-sdk/',
      'packages/runar-go/',
      'packages/runar-rs/',
      'packages/runar-py/',
      'packages/runar-zig/',
      'packages/runar-rb/',
      'packages/runar-java/',
    ];
    for (const marker of tierMarkers) {
      expect(
        stateRule!.globs.some((g) => g.startsWith(marker)),
        `no state-serialization glob for tier ${marker}`,
      ).toBe(true);
    }
  });

  it('WIRE_FORMAT_GLOBS is the flattened view of WIRE_FORMAT_RULES', () => {
    expect([...WIRE_FORMAT_GLOBS].sort()).toEqual(
      WIRE_FORMAT_RULES.flatMap((r) => r.globs).sort(),
    );
  });

  it('no glob appears in both the wire list and the pin list', () => {
    const pinGlobs = [
      ...BYTE_ARTIFACT_PIN_GLOBS,
      ...WEAK_PIN_GLOBS,
      ...TIER_LOCAL_PIN_TEST_ROOT_GLOBS,
    ];
    const overlap = WIRE_FORMAT_GLOBS.filter((g) => pinGlobs.includes(g));
    expect(overlap).toEqual([]);
  });

  it('no wire glob matches a pin file (a pin can never satisfy and trip the gate at once)', () => {
    const pinFiles = files.filter((f) => pinKindOf(f) !== null);
    const collisions = pinFiles.filter((f) => matchesAnyGlob(f, WIRE_FORMAT_GLOBS));
    expect(collisions).toEqual([]);
  });

  it('P2-8: every wire anchor token still lives in its globbed file', () => {
    // Glob liveness proves the PATH exists. This proves the ENCODING LOGIC is
    // still in it. Extracting the encoder into a new file (leaving a re-export
    // shim) would otherwise pay the pin cost exactly once and leave every later
    // edit of the new file ungated.
    const missing: string[] = [];
    for (const anchor of WIRE_FORMAT_ANCHORS) {
      expect(
        matchesAnyGlob(anchor.path, WIRE_FORMAT_GLOBS),
        `anchor ${anchor.path} is not covered by any wire glob`,
      ).toBe(true);
      const abs = join(REPO_ROOT, anchor.path);
      if (!existsSync(abs)) {
        missing.push(`${anchor.path}: file is gone`);
        continue;
      }
      const body = readFileSync(abs, 'utf8');
      for (const token of anchor.tokens) {
        if (!body.includes(token)) missing.push(`${anchor.path}: lost token '${token}' (${anchor.why})`);
      }
    }
    expect(
      missing,
      'A globbed wire file no longer contains the byte token it was globbed FOR. ' +
        'The logic moved: glob the file it moved to and update WIRE_FORMAT_ANCHORS.\n  ' +
        missing.join('\n  '),
    ).toEqual([]);
  });
});

describe('wire-format-pr-audit — CLI', () => {
  /** Run the CLI in-process, capturing stdout+stderr and the exit code. */
  function cli(argv: string[]): { code: number; out: string } {
    const chunks: string[] = [];
    const log = console.log;
    const err = console.error;
    console.log = (...a: unknown[]) => void chunks.push(a.join(' '));
    console.error = (...a: unknown[]) => void chunks.push(a.join(' '));
    try {
      return { code: runCli(argv), out: chunks.join('\n') };
    } finally {
      console.log = log;
      console.error = err;
    }
  }

  const cliRoots: string[] = [];
  afterAll(() => {
    for (const r of cliRoots) rmSync(r, { recursive: true, force: true });
  });

  function changedFile(paths: string[]): string {
    const root = mkdtempSync(join(tmpdir(), 'wire-audit-cli-'));
    cliRoots.push(root);
    const file = join(root, 'changed.txt');
    writeFileSync(file, `${paths.join('\n')}\n`);
    return file;
  }

  it('--changed-file reproducing #110 exits 1', () => {
    const file = changedFile(HISTORICAL_110_WIRE_PATHS);
    const { code, out } = cli(['--changed-file', file, '--root', REPO_ROOT]);
    expect(code).toBe(1);
    expect(out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
  });

  it('--changed-file with the literal bd7ec284 changed set exits 1', () => {
    // The drill's exact invocation, end to end through the CLI. Before
    // 2026-08-06 this printed a ✓ plus a ⚠ and returned 0.
    const file = changedFile(BD7EC284_CHANGED_SET);
    const { code, out } = cli(['--changed-file', file, '--root', REPO_ROOT]);
    expect(code).toBe(1);
    expect(out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
    expect(out).toContain('encode-push-data-minimaldata.test.ts');
  });

  it('--warn-only reports the same failure but exits 0', () => {
    const file = changedFile(HISTORICAL_110_WIRE_PATHS);
    const { code, out } = cli(['--changed-file', file, '--root', REPO_ROOT, '--warn-only']);
    expect(code).toBe(0);
    expect(out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
    expect(out).toContain('--warn-only');
  });

  it('exits 0 once a pin moves', () => {
    const file = changedFile([
      ...HISTORICAL_110_WIRE_PATHS,
      'conformance/sdk-output/tests/stateful/expected-locking.hex',
    ]);
    expect(cli(['--changed-file', file, '--root', REPO_ROOT]).code).toBe(0);
  });

  it('tolerates the bare `--` that `pnpm run <script> -- --flag` forwards', () => {
    const file = changedFile(['docs/testing-guide.md']);
    expect(cli(['--', '--changed-file', file, '--root', REPO_ROOT]).code).toBe(0);
  });

  it('--json emits the machine-readable result', () => {
    const file = changedFile(HISTORICAL_110_WIRE_PATHS);
    const { code, out } = cli(['--changed-file', file, '--root', REPO_ROOT, '--json']);
    expect(code).toBe(1);
    const parsed = JSON.parse(out) as {
      ok: boolean;
      wireHits: string[];
      exceptionsUsed: { path: string }[];
    };
    expect(parsed.ok).toBe(false);
    // The TOTAL stays pinned at the full historical set. Some of those paths
    // may be covered by a live, content-pinned entry in
    // wire-format-exceptions.json (2026-08-28: `packages/runar-sdk/src/contract.ts`
    // is, for the issue-#106 warning-scoping change), and such a path is
    // reported under `exceptionsUsed` rather than `wireHits`. Asserting
    // hits + excepted == the historical set keeps this a real regression test
    // for the #110 incident: an exception can MOVE a path between the two
    // buckets, but it can never make one disappear. Lowering the expected
    // count to match whatever is excepted today would delete exactly the
    // property this test exists to hold.
    expect(parsed.wireHits.length + parsed.exceptionsUsed.length).toBe(
      HISTORICAL_110_WIRE_PATHS.length,
    );
    const accounted = [...parsed.wireHits, ...parsed.exceptionsUsed.map((e) => e.path)].sort();
    expect(accounted).toEqual([...HISTORICAL_110_WIRE_PATHS].sort());
  });
});

describe('wire-format-pr-audit — CLI over a real git repo', () => {
  /** Run the CLI in-process, capturing stdout+stderr and the exit code. */
  function cli(argv: string[]): { code: number; out: string } {
    const chunks: string[] = [];
    const log = console.log;
    const err = console.error;
    console.log = (...a: unknown[]) => void chunks.push(a.join(' '));
    console.error = (...a: unknown[]) => void chunks.push(a.join(' '));
    try {
      return { code: runCli(argv), out: chunks.join('\n') };
    } finally {
      console.log = log;
      console.error = err;
    }
  }

  interface Repo {
    root: string;
    git: (...args: string[]) => string;
    write: (rel: string, body: string) => void;
    commit: (msg: string) => string;
  }

  const roots: string[] = [];

  function repo(): Repo {
    const root = mkdtempSync(join(tmpdir(), 'wire-audit-repo-'));
    roots.push(root);
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' }).trim();
    git('init', '-q', '-b', 'main');
    git('config', 'user.email', 'gate@example.invalid');
    git('config', 'user.name', 'gate');
    git('config', 'commit.gpgsign', 'false');
    return {
      root,
      git,
      write(rel, body) {
        const abs = join(root, rel);
        mkdirSync(dirname(abs), { recursive: true });
        writeFileSync(abs, body);
      },
      commit(msg) {
        git('add', '-A');
        git('commit', '-q', '--no-verify', '-m', msg);
        return git('rev-parse', 'HEAD');
      },
    };
  }

  afterAll(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true });
  });

  it('P0-3b: a note-only witness edit no longer launders a wire change (end to end)', () => {
    const r = repo();
    r.write('packages/runar-sdk/src/state.ts', 'export const width = 8;\n');
    r.write(WITNESS_REL, WITNESS_BEFORE);
    r.commit('base');

    r.write('packages/runar-sdk/src/state.ts', 'export const width = 9;\n');
    r.write(WITNESS_REL, WITNESS_NOTE_ONLY);
    r.commit('wire change + a prose touch');

    const { code, out } = cli(['--root', r.root, '--base', 'HEAD~1']);
    expect(code).toBe(1);
    expect(out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
    expect(out).toContain(WITNESS_REL);
  });

  it('P0-3b: the same edit passes once the witness evidence moves', () => {
    const r = repo();
    r.write('packages/runar-sdk/src/state.ts', 'export const width = 8;\n');
    r.write(WITNESS_REL, WITNESS_BEFORE);
    r.commit('base');

    r.write('packages/runar-sdk/src/state.ts', 'export const width = 9;\n');
    r.write(WITNESS_REL, WITNESS_STATE_MOVED);
    r.commit('wire change + moved expectedState');

    expect(cli(['--root', r.root, '--base', 'HEAD~1']).code).toBe(0);
  });

  it('P2-7: DELETING a wire file is a wire change', () => {
    const r = repo();
    r.write('packages/runar-rb/lib/runar/sdk/state.rb', "module Runar; end\n");
    r.write('README.md', 'x\n');
    r.commit('base');

    rmSync(join(r.root, 'packages/runar-rb/lib/runar/sdk/state.rb'));
    r.commit('drop the Ruby state serializer');

    const { code, out } = cli(['--root', r.root, '--base', 'HEAD~1']);
    expect(code).toBe(1);
    expect(out).toContain('packages/runar-rb/lib/runar/sdk/state.rb');
  });

  it('P1-5: the base is the merge-base resolved at run time, not a stale base tip', () => {
    // Reproduce the CI shape: HEAD is a PR merge ref (feature merged with the
    // CURRENT base tip), while `github.event.pull_request.base.sha` still names
    // the base tip from the last sync. Diffing from the stale sha drags in the
    // goldens another PR merged in between — and one of THOSE satisfies the
    // gate for a PR that moved nothing.
    const r = repo();
    r.write('packages/runar-sdk/src/state.ts', 'export const width = 8;\n');
    const staleBase = r.commit('base');

    r.git('checkout', '-q', '-b', 'feature');
    r.write('packages/runar-sdk/src/state.ts', 'export const width = 9;\n');
    r.commit('this PR: wire change, no pin moved');

    r.git('checkout', '-q', 'main');
    r.write('conformance/sdk-output/tests/arithmetic/expected-locking.hex', '52935387\n');
    r.commit('ANOTHER PR: regenerate a cross-SDK golden');

    r.git('checkout', '-q', 'feature');
    r.git('merge', '-q', '--no-edit', 'main');

    // Stale base.sha: the other PR's golden is inside the range ⇒ false green.
    expect(cli(['--root', r.root, '--base', staleBase]).code).toBe(0);
    // Resolved at run time against the base BRANCH ⇒ only this PR's changes.
    const { code, out } = cli(['--root', r.root, '--base', 'main']);
    expect(code).toBe(1);
    expect(out).toContain('packages/runar-sdk/src/state.ts');
    expect(out).not.toContain('expected-locking.hex');
  });
});

describe('wire-format-pr-audit — exceptions file loader', () => {
  function withTempRoot(write: (root: string) => void): string {
    const root = mkdtempSync(join(tmpdir(), 'wire-audit-'));
    mkdirSync(join(root, dirname(EXCEPTIONS_REL)), { recursive: true });
    write(root);
    return root;
  }

  it('returns no exceptions when the file is absent', () => {
    const root = mkdtempSync(join(tmpdir(), 'wire-audit-'));
    try {
      expect(loadExceptions(root)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reads entries from conformance/wire-format-exceptions.json', () => {
    const root = withTempRoot((r) => {
      writeFileSync(
        join(r, EXCEPTIONS_REL),
        JSON.stringify({
          entries: [
            {
              path: 'packages/runar-sdk/src/state.ts',
              reason: 'comment-only touch; no byte change over the state value-class matrix',
              date: '2026-08-05',
            },
          ],
        }),
      );
    });
    try {
      const entries = loadExceptions(root);
      expect(entries).toHaveLength(1);
      expect(entries[0]?.path).toBe('packages/runar-sdk/src/state.ts');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('throws on malformed JSON rather than silently returning an empty list', () => {
    const root = withTempRoot((r) => writeFileSync(join(r, EXCEPTIONS_REL), '{ not json'));
    try {
      expect(() => loadExceptions(root)).toThrow(/wire-format-exceptions\.json/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('every checked-in exception still matches its file — a DEAD entry is deleted, never left to rot', () => {
    // N-069. An entry is content-pinned to the sha256 of the file version it
    // was reviewed against, so the moment that file is edited again the entry
    // stops suppressing anything and the gate prints it as REJECTED. That
    // fail-closed behaviour is correct and is covered elsewhere; what is NOT
    // covered is what happens NEXT. A dead entry has no effect on the gate's
    // verdict, so nothing makes anyone remove it, and it sits in the file
    // being printed as REJECTED on every single run. The one signal the escape
    // hatch has — "look at this, it did not apply" — then fires on every run
    // for reasons nobody needs to act on, and reviewers learn to scroll past
    // the block that exists to be read.
    //
    // So: an exception is authorised for exactly one version of one file. Once
    // that version is gone the entry is spent. If the NEW version still needs
    // cover it gets a fresh, freshly-reviewed, freshly-dated entry; if it does
    // not (the usual case — it moved a golden like everything else), the entry
    // is deleted. Either way a stale sha256 is never the resting state.
    const entries = loadExceptions(REPO_ROOT);
    const dead = entries
      .filter((e) => existsSync(join(REPO_ROOT, e.path)))
      .map((e) => ({
        path: e.path,
        pinned: e.sha256,
        actual: createHash('sha256')
          .update(readFileSync(join(REPO_ROOT, e.path)))
          .digest('hex'),
      }))
      .filter((r) => r.pinned !== r.actual);

    expect(
      dead,
      'these exception entries are pinned to a file version that no longer exists — ' +
        'they suppress nothing and must be removed (or re-reviewed and re-pinned)',
    ).toEqual([]);
  });

  it('the checked-in exceptions file holds exactly the reviewed entries (P1-4: an exception is never routine)', () => {
    // The whole point of the gate is that a wire change moves bytes. Every
    // entry here is a wire change that shipped with NO byte evidence, so the
    // count is part of the gate's own audit trail: adding one must be a
    // deliberate, reviewed edit to THIS assertion, not a quiet JSON append.
    //
    // 2026-08-28 — three entries, one per SDK tier, covered the issue-#106
    // warning-scoping change on `contract.{ts,rs,py}` (PR #147): a read-only
    // OR-CHECKSIG probe feeding an INFORMATIONAL warn() call, in files listed
    // under constructor-slot-splicing.
    //
    // 2026-09-11 (N-069) — all three DELETED, spent. Each was pinned to the
    // sha256 of the file version it was reviewed against, and all three files
    // have since been edited by changes in the same warn-only family
    // (21fa4cbd, 0f81289a, 1805e635) plus one error-propagation fix (493cf3ce,
    // `)` -> `)?`). Every content pin therefore mismatched and the gate had
    // been printing all three as REJECTED on every run, suppressing nothing.
    // The changes that invalidated them did not need cover: replayed against
    // this branch the gate passes on 62 moved pins with the exceptions NOT
    // applied. An entry authorises exactly one version of one file; when that
    // version is gone the entry is spent and is deleted rather than
    // re-stamped. See the `DEAD entry` test above, which now keeps it that
    // way.
    //
    // 2026-11-04 — one entry, `compilers/go/codegen/stack.go` (PR sync of
    // #173): the change adds a compile-time refusal of vk.json-pinned public
    // inputs on the non-MSM Groth16 WA path; every script that still compiles
    // is byte-identical (go-only-parity + bn254-pairing hex unchanged). It is
    // spent, and must be deleted, on the next edit to stack.go.
    //
    // 2026-11-04 — DELETED, spent: the #179 port (#178 branch-arm order fix)
    // edits stack.go and moves its own pins (conformance/anf-interpreter
    // branch-permuted-* cases), so it needs no cover.
    //
    // 2026-11-12 — four entries, one per codegen file whose ONLY change is
    // the `@bindingVariant all` comment (the 376-byte blob needs nVersion
    // greater than 1, not merely other than 1; @bsv/sdk Spend.isRelaxed).
    // A comment cannot move a byte. Each is spent, and must be deleted, on
    // the next edit to its file.
    //
    // 2026-11-17 — all four DELETED, spent: PR B (#180/#213) edits every one
    // of those files (the public-method entry width gate) and moves its own
    // pins (50 conformance goldens, sdk-output, sdk-vertical), so it needs no
    // cover.
    // 2026-11-17 — the python `stack.py` nVersion entry is SPENT (PR F edited
    // the file) and deleted; one new entry replaces it for that edit: a
    // refusal-only change (`_lower_load_prop` refuses an undeclared property
    // even with an empty constructor-param list). No accepted program's bytes
    // change (multi-format fold-OFF 892/892 against the goldens). Spent, and
    // must be deleted, on the next edit to stack.py.
    // 2026-11-18 — that entry is SPENT and deleted: the D12 BM-F3 reverseBytes
    // guard edits stack.py and moves its own pin (byte-builtins golden).
    // 2026-11-23 — seven entries, one per lowering/codegen file whose ONLY
    // change is deleting file-private helpers nothing references (N-511
    // dead-helper batch). No emitted code path changes (multi-format fold-OFF
    // 892/892 against the goldens). Each is spent, and must be deleted, on the
    // next edit to its file.
    // 2026-11-23 — SPENT and deleted by the PQ-F1 / currentBlockHeight pin PR
    // (it edits these files and moves its own pins): compilers/go/frontend/anf_lower.go, compilers/rust/src/frontend/anf_lower.rs, compilers/zig/src/codegen/emit.zig.
    // 2026-11-23 (later) — the zig `stack_lower.zig` N-511 entry is SPENT and
    // replaced: a test-only edit (two refusal tests lower
    // std.testing.log_level so their expected diagnostic stays off stderr).
    // No non-test line changes. Spent, and must be deleted, on the next edit
    // to stack_lower.zig.
    // 2026-11-24 — merging main: all four remaining entries (the three N-511
    // stack-lowering ones and the zig stderr-quieting one) are SPENT and
    // deleted by the currentBlockHeight helper/ternary fix, which edits every
    // one of those files (helper-read liveness) and moves its own pins (the
    // current-block-height-helper-ternary goldens + witness):
    // compilers/go/codegen/stack.go, compilers/java/src/main/java/runar/compiler/passes/StackLower.java,
    // compilers/rust/src/codegen/stack.rs, compilers/zig/src/passes/stack_lower.zig.
    // 2026-12-08 — one entry, `packages/runar-sdk/src/contract.ts` (PR #255):
    // the change adds only finalizeCall's optional `lateArgs` (a byte-string
    // arg supplied after signing, same byte length as its prepareCall
    // placeholder). The file is listed under constructor-slot-splicing, but no
    // splicing, state-framing or locking-script code changed, so no pinned
    // locking bytes can move; the unlocking bytes it affects are executed on
    // @bsv/sdk Spend by finalizecall-late-args.test.ts and
    // wots-plus-wallet.test.ts. Spent, and must be deleted, on the next edit
    // to contract.ts.
    // 2026-12-10 — SPENT and deleted (user decision): merging main into
    // remediation/v1-multi-review brings that branch's own contract.ts edits
    // (F-0083 / F-0141 / F-0162 and others) onto the file, so the content pin
    // no longer matches and the entry suppresses nothing.
    // 2026-12-10 — one entry, `packages/runar-zig/src/sdk_contract.zig` (PR
    // #262): stateful prepareCall now derives the post-call state from the ANF
    // through the same autoComputeState call() uses (its results are pinned
    // cross-SDK by conformance/anf-interpreter); explicit new_state still wins;
    // data/raw-output methods are refused. No splicing or framing code changed.
    // Spent, and must be deleted, on the next edit to sdk_contract.zig.
    // 2026-12-13 — SPENT and deleted: merging main into
    // remediation/v1-multi-review brings that branch's own sdk_contract.zig
    // edits (F-0021 / F-0141 / F-0162) onto the file, so the content pin no
    // longer matches and the entry suppresses nothing.
    // 2026-12-17 — one entry, `packages/runar-java/src/main/java/runar/lang/sdk/
    // RunarContract.java` (F-0593): prepareCall's stateless and terminal paths
    // now refuse a wrong user-arg count and an oversized contract script before
    // any transaction is built. The file is listed under
    // constructor-slot-splicing, but no splicing code changed and a refusal
    // emits no bytes, so no pinned byte can move. Spent, and must be deleted,
    // on the next edit to RunarContract.java.
    // 2026-12-18 — five entries, the Zig SDK files of the zigsdkrobust batch
    // (F-0639, F-0641, F-0642, F-0643, F-0644): `sdk_anf_interpreter.zig`,
    // `sdk_call.zig`, `sdk_contract.zig`, `sdk_state.zig`, `sdk_types.zig`.
    // Refusals and error propagation on inputs that previously panicked or got
    // a silent default; minInt(i64) now encodes (it panicked) to the bytes Go
    // produces; F-0642 resizes the allPrevouts placeholder only for calls
    // funded by more than one input, which no pinned call vector covers. Each
    // is spent, and must be deleted, on the next edit to its file.
    // 2026-12-18 — the RunarContract.java entry is re-pinned (F-0677: a repeat
    // finalizeCall no longer rewinds the tracked UTXO; bookkeeping only) and one
    // entry is added, `packages/runar-rs/src/sdk/anf_interpreter.rs` (F-0680:
    // an over-wide shift returns the same zero bytes without allocating, and a
    // num2bin/int2str width above 4 MiB is refused). The interpreter evaluates,
    // it does not splice, so no pinned byte can move. Both are spent, and must be
    // deleted or re-pinned, on the next edit to their file.
    // 2026-12-20 — SPENT and deleted (user decision): main's four PR #300
    // entries (`runar-ir-schema` artifact.ts and artifact.schema.json,
    // `runar-compiler` assembler.ts and ir/artifact.ts, the optional
    // `leanCertificate` field) were pinned to file versions that this branch's
    // own F-0182 `ctorParamIndex` edits replaced when main was merged in, so the
    // pins no longer matched and the entries suppressed nothing; the artifact
    // goldens move in the same change, which is what the gate asks for.
    // 2026-12-20 — three entries for the bip143-sighash-preimage family, none of
    // which moves a preimage byte: `packages/runar-py/runar/sdk/local_signer.py`
    // (F-0074 address network, F-0226 key range, F-0332 shared raw-tx parser
    // with the same output shape, F-0321 index refusals),
    // `packages/runar-rb/lib/runar/sdk/bip143.rb` (F-0321 index / satoshi
    // refusals before serialization) and `packages/runar-rs/src/sdk/signer.rs`
    // (F-0074 address version byte only). Byte-identity is evidenced by
    // conformance/sdk-bip143/fixtures.json, replayed through each file by
    // test_bip143_interop.py, bip143_interop_spec.rb and bip143_interop.rs; the
    // fixture did not move because no byte did. Each is spent, and must be
    // deleted, on the next edit to its file.
    // 2026-12-20 — SPENT and deleted (user decision): F-0712 moves the
    // sdk-anf-interpreter pin (wots-verdict-probe) and edits both
    // `packages/runar-rs/src/sdk/anf_interpreter.rs` and
    // `packages/runar-zig/src/sdk_anf_interpreter.zig`, so their content pins
    // no longer match and the entries suppressed nothing.
    // 2026-12-21 — SPENT and deleted (merging main into remediation/v1-multi-review):
    // main's seventeen PR #300 / PR #315 entries (the `leanCertificate` type files
    // in `runar-{go,java,py,rb,rs,zig}` and `runar-compiler` artifact.ts, the three
    // Rust SDK test-literal files, and the seven `stack-lower` files) and this
    // branch's `packages/runar-zig/src/sdk_types.zig` entry were pinned to file
    // versions that this branch's own edits replaced, so the pins no longer match
    // and the entries suppress nothing; the goldens move in the same change, which
    // is what the gate asks for.
    // 2026-12-22 — SPENT and deleted (user decision): F-1345 edits
    // `packages/runar-java/src/main/java/runar/lang/sdk/RunarContract.java` and
    // `packages/runar-zig/src/sdk_contract.zig` and moves its own pins (the
    // terminal-call vector and six real-crypto witnesses), so both content pins no
    // longer match and the entries suppressed nothing.
    // 2026-12-23 — three entries (F-0456) for `contract.rs`,
    // `RunarContract.java` and `sdk_contract.zig` are deleted. The first two
    // files also held F-0448's state tracking at the pinned hash, so they were
    // not refuse-only, and the outputs-then-call vector covers all three files
    // without an exception.
    // 2026-12-23 — the `sdk_state.zig` entry is SPENT and deleted: F-0450 edits
    // the file (a FixedArray value of the wrong shape is refused) and moves its
    // own pin, the new sdk-output fixture state-nested-fixed-array.
    // 2026-12-24 — two entries (F-0613), `packages/runar-rs/src/sdk/contract.rs`
    // and `script_utils.rs`: bad change addresses, change keys, byte arguments
    // and scripts are refused with an Err where they panicked or were encoded
    // as garbage. No encoding or splicing line changed, so no pinned byte can
    // move. Each is spent, and must be deleted, on the next edit to its file.
    // 2026-12-24 — eight entries (F-0529), the ANF lowerers of go, java, python,
    // ruby and rust, the push encoders of python and ruby, and the Zig stack
    // lowerer: input they cannot lower is refused where it became 0, OP_0, OP_1
    // or nothing. No accepted program reaches those arms, so no pinned byte can
    // move. Each is spent, and must be deleted, on the next edit to its file.
    // 2026-12-24 — the `stack_lower.zig` entry of F-0529 is SPENT and deleted: the
    // file now skips a constructor marked public, which is not refuse-only, and
    // the public-constructor vector covers it.
    // 2026-12-24 — the `sdk_call.zig` entry of F-0639 is SPENT and deleted: F-0392
    // edits the file and adds the change-pkh vector, the first pin of its family.
    // 2026-12-26 — SPENT and deleted (user decision): the five F-0529 ANF lowerer
    // entries (go, java, python, ruby, rust). F-0251 and the helper-write fix
    // edit those files and move their own pins, so the content pins no longer
    // match and the entries suppressed nothing.
    // 2026-12-26 — the local_signer.py entry is re-pinned (F-0451: the private
    // key format check also runs before the bsv-sdk backend; refuse-only).
    // 2026-12-26 — SPENT and deleted (user decision): the two F-0613 entries,
    // `packages/runar-rs/src/sdk/contract.rs` and `script_utils.rs`. F-0204 /
    // F-0250 edit both files and the script-code-params vector covers the
    // first, so the content pins no longer match and the entries suppressed
    // nothing.
    // 2026-12-30 — SPENT and deleted (user decision): the last two F-0529
    // entries, the push encoders `compilers/python/runar_compiler/codegen/emit.py`
    // and `compilers/ruby/lib/runar_compiler/codegen/emit.rb`. F-0197 edits both
    // files (the source-map opcode index of a raw span), so the content pins no
    // longer match and the entries suppressed nothing.
    //
    // 2026-12-30 — three entries deleted (user-approved), pr:324 (Wave 89):
    // `runar-ir-schema` artifact.ts and artifact.schema.json and
    // `runar-rs/src/sdk/contract.rs`. This branch edits all three files after
    // merging that PR, so the content pins no longer match.
    // 2026-12-31 — two entries deleted (user-approved), the bip143.rb (F-0321)
    // and signer.rs (F-0074) entries of 2026-12-20. Main has both files as this
    // branch has them, so the entries suppressed nothing.
    // 2026-12-31 — one entry (F-1693), the Java `TransactionBuilder.java`: a
    // deploy that pays from or sends change to a published test key is refused
    // unless the provider reports a test network. No line that builds the
    // transaction changed. It is spent, and must be deleted, on the next edit.
    // 2027-01-01 — one entry (F-0901, user-approved), the Rust `script_utils.rs`:
    // one struct-literal line inside its test module. Spent on the next edit.
    const entries = loadExceptions(REPO_ROOT);
    const expected: Record<string, { expires: string; reviewer: string }> = {
      'packages/runar-py/runar/sdk/local_signer.py': {
        expires: '2027-06-24',
        reviewer: 'fix-session: sdkmed (independent review: remediation/reviews/group-sdkmed.md, Fable)',
      },
      'packages/runar-java/src/main/java/runar/lang/sdk/TransactionBuilder.java': {
        expires: '2027-06-29',
        reviewer: 'fix-session: F-1693 published test keys (independent review: remediation/reviews/c49.md)',
      },
      'packages/runar-rs/src/sdk/script_utils.rs': {
        expires: '2027-06-29',
        reviewer: 'fix-session: F-0901 PR gates (independent review: remediation/reviews/pr-gates.md)',
      },
    };
    expect(entries.map((e) => e.path).sort()).toEqual(Object.keys(expected).sort());
    // Pin the shape too: an entry that loses its expiry or sign-off is not an
    // exception, it is a permanent hole.
    for (const e of entries) {
      expect(e.expires).toBe(expected[e.path].expires);
      expect(e.reviewer).toBe(expected[e.path].reviewer);
      expect(e.sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('the checked-in exceptions file (if present) is well formed', () => {
    // Loading it must not throw, and every entry must pass validation — an
    // unreadable or malformed escape hatch is a gate outage.
    const entries = loadExceptions(REPO_ROOT);
    const res = auditChangedPaths([], { exceptions: entries });
    expect(res.problems).toEqual([]);
  });
});

describe('wire-format-pr-audit — CI wiring (P0-4: the audit must run on the path the incident took)', () => {
  const ci = readFileSync(join(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8');

  /** The `wire-format-must-move-golden:` job block, up to the next job key. */
  function jobBlock(): string {
    const start = ci.indexOf('\n  wire-format-must-move-golden:');
    expect(start, 'job wire-format-must-move-golden not found in ci.yml').toBeGreaterThan(-1);
    const rest = ci.slice(start + 1);
    const next = rest.slice(1).search(/\n {2}[a-z][a-z0-9-]*:\n/);
    return next === -1 ? rest : rest.slice(0, next + 1);
  }

  it('the audit step is NOT gated on pull_request only', () => {
    // bd7ec284 — the commit this whole gate exists for — is on origin/main's
    // FIRST-PARENT chain: pushed directly, never a PR. Only 5 of the last 100
    // commits reachable from main are PR merges; the most recent 25 contain
    // none. A gate that only runs on `pull_request` would not have seen it.
    expect(jobBlock()).not.toMatch(/if:\s*github\.event_name\s*==\s*'pull_request'/);
  });

  it('the workflow also runs on merge_group (a queued merge is the last chance to block)', () => {
    const onBlock = ci.slice(0, ci.indexOf('\njobs:'));
    expect(onBlock).toMatch(/^ {2}merge_group:/m);
  });

  it('the PR base is a REF resolved at run time, never the stale base.sha (P1-5)', () => {
    // `github.event.pull_request.base.sha` is the base tip at the last sync,
    // while the checkout resolves refs/pull/N/merge against the CURRENT base —
    // so `base.sha...HEAD` drags in every golden other PRs merged in between,
    // and one of THOSE satisfies this gate. Resolve `origin/<base.ref>` instead.
    // Assert on the WIRING (the `${{ }}` interpolations), not on the prose —
    // the comment above the step is allowed to name the SHA it rejects.
    const wiring = jobBlock()
      .split('\n')
      .filter((l) => !/^\s*#/.test(l))
      .join('\n');
    expect(wiring).not.toContain('${{ github.event.pull_request.base.sha }}');
    expect(wiring).toContain('${{ github.event.pull_request.base.ref }}');
  });
});

describe('wire-format-pr-audit — F-0834: exception grant date and duplicate paths', () => {
  const STATE = 'packages/runar-sdk/src/state.ts';
  const content = () => stubContent({ sha: { [STATE]: STATE_TS_SHA } });

  it('control: a well-formed exception granted today still applies', () => {
    const res = auditChangedPaths([STATE], { exceptions: [exception()], content: content(), now: NOW });
    expect(res.ok).toBe(true);
    expect(res.exceptionsUsed).toHaveLength(1);
  });

  it('a future-dated grant cannot stretch the 180-day cap (date must not be after now)', () => {
    const res = auditChangedPaths([STATE], {
      exceptions: [exception({ date: '2031-01-01', expires: '2031-06-01' })],
      content: content(),
      now: NOW,
    });
    expect(res.ok, 'a grant dated 5 years ahead was accepted').toBe(false);
    expect(res.exceptionsUsed).toEqual([]);
    expect(res.problems.join('\n')).toMatch(/"date".*(future|after)/i);
  });

  it('a grant dated tomorrow is refused, today is fine', () => {
    const tomorrow = auditChangedPaths([STATE], {
      exceptions: [exception({ date: '2026-08-06', expires: '2026-09-05' })],
      content: content(),
      now: NOW,
    });
    expect(tomorrow.ok).toBe(false);
    const today = auditChangedPaths([STATE], {
      exceptions: [exception({ date: '2026-08-05' })],
      content: content(),
      now: NOW,
    });
    expect(today.ok).toBe(true);
  });

  it('two entries for one path are a problem, and neither silently shadows the other', () => {
    const res = auditChangedPaths([STATE], {
      exceptions: [exception(), exception({ reason: 'a second, different justification for the same file' })],
      content: content(),
      now: NOW,
    });
    expect(res.ok, 'a duplicated exception path was accepted').toBe(false);
    expect(res.problems.join('\n')).toMatch(/duplicate/i);
    expect(res.exceptionsUsed).toEqual([]);
  });

  it('distinct paths are not duplicates', () => {
    const other = 'packages/runar-rb/lib/runar/sdk/state.rb';
    const res = auditChangedPaths([STATE, other], {
      exceptions: [exception(), exception({ path: other })],
      content: stubContent({ sha: { [STATE]: STATE_TS_SHA, [other]: STATE_TS_SHA } }),
      now: NOW,
    });
    expect(res.problems.filter((p) => /duplicate/i.test(p))).toEqual([]);
  });
});
