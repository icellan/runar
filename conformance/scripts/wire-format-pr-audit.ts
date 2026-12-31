#!/usr/bin/env tsx
// -----------------------------------------------------------------------------
// MUST-MOVE-A-GOLDEN GATE for wire-format changes
// (testing-gap plan §0.1 reviewer #3, §2 P9, §3 Phase F1 — finding TG-011)
// -----------------------------------------------------------------------------
//
// Problem this exists for. In 2026-08 a change altered the state-section wire
// framing in ALL SEVEN SDK serializers and moved ZERO pinned bytes. It looked
// safe: the SDK suites were green, cross-SDK conformance was 46/46. It was
// green because the encoder and the decoder were co-changed and every test was a
// round-trip — `deserialize(serialize(x)) === x` holds for *any* self-consistent
// framing, including a wrong one. The result was a contract whose state section
// no longer matched what the compiler emitted.
//
// The rule. A wire-format change that moves no pinned bytes is UNTESTED BY
// DEFINITION, and a tier-local codec test is not "pinned bytes" — it is the
// encoder graded against its own inverse. So:
//
//     changed ∩ WIRE_FORMAT_GLOBS ≠ ∅   ∧   changed ∩ STRONG_PIN_GLOBS = ∅  ⇒  FAIL
//
// applied PER WIRE FAMILY (F-0125): each family that moved needs a strong pin
// from the globs WIRE_FAMILY_PIN_GLOBS declares for THAT family. One strong pin
// of an unrelated family is not evidence (a compiler golden says nothing about
// a hand-rolled BIP-143 serializer), and a family with no declared mapping
// fails closed.
//
// The STRONG qualifier is load-bearing, and was added on 2026-08-06 after the
// gate was replayed against the literal changed set of `bd7ec284` — the very
// commit it was built to catch — and exited 0. That commit CO-ADDED
// `packages/runar-sdk/src/__tests__/encode-push-data-minimaldata.test.ts`, whose
// name matches the `*minimaldata*` tier-local pin glob; the gate counted it as a
// pin, warned that it was weak, and passed. A round-trip-class test added in the
// same PR as the encoder it exercises is not independent evidence of anything.
// The weak-pin allowance was granted because `conformance/sdk-vertical/**` did
// not exist yet. It does now — 39 cases × 7 tiers of absolute compiler↔SDK pins —
// so every wire-format change has a strong pin available to it.
//
// "Wire format" = anything whose bytes cross a component boundary: the SDK state
// serializers + the shared field-width table, push-data / MINIMALDATA encoding,
// constructor-arg splicing into the locking script, OP_CODESEPARATOR emission +
// the artifact fields that describe it, the sighash scriptCode that consumes
// them, hand-rolled BIP-143 preimage serialization, the OP_RETURN / P2PKH output
// framing emitted by anf-lower AND stack-lower, the SDK ANF interpreters, and
// the transaction assembly that concatenates codePart ‖ OP_RETURN ‖ state.
// "Pin" = a checked-in byte artifact that a framing change is *supposed* to
// move: conformance goldens, cross-SDK locking hex, vertical compiler↔SDK
// fixtures, cross-tier ANF-interpreter expectations, the BIP-143 fixture,
// real-crypto witnesses, and the named framing/MINIMALDATA/codesep test files.
//
// This is deliberately a *process* gate, not a correctness proof. It cannot tell
// a right encoding from a wrong one. It only refuses to let a wire change ship
// with no evidence that anyone looked at the resulting bytes.
//
// Stated limits of the per-family rule (F-0125):
//   * it maps by FAMILY, not by tier and not by causation: a pin counts when
//     it executes the family's code in SOME tier (the witnesses are TS-only),
//     and nothing checks that the pin moved because of THIS change;
//   * it maps by FILE: the Zig BIP-143 signing serializer `computeBip143Sighash`
//     lives in `sdk_contract.zig`, globbed under `constructor-slot-splicing`. No
//     pin executes it, and an sdk-output locking hex satisfies that family, so
//     a Zig signing-preimage change still passes on a deploy-time pin;
//   * the mapping is a judgement derived from what each pin's generator or
//     runner executes; the reason for each edge is next to it.
//
// What a pin is NOT (2026-08 adversarial audit of this gate — every one of these
// was executed against the CLI and got a clean exit 0):
//   * a brand-new doc whose NAME contains "codesep" — tier-local pins are now
//     matched in two parts, a tier test ROOT and a framing NAME;
//   * an `input.json` under sdk-output/ or sdk-vertical/ — those are inputs, and
//     the pin globs name the `expected-*` files explicitly;
//   * a witness touch that edits only a free-text `note` — content-sensitive
//     pins count only when the evidence (spends / expectedState) actually moved;
//   * "lives under conformance/" — a strong pin means the file's content IS the
//     wire bytes, not that it sits in the conformance directory.
//
// Escape hatch. `conformance/wire-format-exceptions.json` — narrow, per-path,
// content-pinned (sha256 of the reviewed file), expiring, reviewer-signed. Every
// exception used is printed on every run, and one whose content pin no longer
// matches is printed as REJECTED, so an exception can never quietly become the
// norm or silently cover the next change. Malformed / expired entries are a hard
// failure, never a free pass.
//
// NOT implemented: comment/doc-only diff detection. Deciding "this hunk is only
// comments" correctly across TypeScript / Go / Rust / Python / Zig / Ruby / Java
// means handling line comments, block comments, docstrings, and strings that
// contain comment markers, in seven grammars. A half-correct implementation
// fails OPEN (a real byte change misread as a comment ⇒ silent pass), which is
// the one failure mode this gate must not have. Use an exceptions entry for the
// rare comment-only touch of a wire file — it costs one reviewable JSON entry.
//
// Usage:
//   tsx conformance/scripts/wire-format-pr-audit.ts
//       Resolve `git merge-base <base> HEAD` and diff that..HEAD. Base defaults
//       to $WIRE_FORMAT_GATE_BASE, else origin/main. Pass a REF, not a pinned
//       SHA: a stale base SHA sweeps in the goldens other PRs merged in between.
//   tsx conformance/scripts/wire-format-pr-audit.ts --base origin/main
//   tsx conformance/scripts/wire-format-pr-audit.ts --changed-file list.txt
//       Read a newline-delimited changed set (CI can feed it directly).
//   Flags: --root <dir>, --json, --warn-only (report but exit 0).
//
// Exit code: 0 = satisfied (or warn-only); 1 = a wire family changed with no
// moved strong pin that evidences it (or a malformed exception entry); 2 =
// usage / internal error.
// -----------------------------------------------------------------------------

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';

// --- Wire-format implementation paths ---------------------------------------
// Grouped by wire family so a failure names the register row that moved. Every
// glob here is liveness-checked by `__tests__/wire-format-pr-audit.test.ts`: a
// glob that matches no file in the repo is a hard test failure, because a gate
// whose globs match nothing reports green forever.

export interface WireFormatRule {
  /** Wire-primitive family (plan §3 C0 register rows). */
  readonly family: string;
  /** One-line description used in the failure report. */
  readonly what: string;
  readonly globs: readonly string[];
}

export const WIRE_FORMAT_RULES: readonly WireFormatRule[] = [
  {
    family: 'sdk-state-serialization',
    what: 'state-section framing written into the deployed locking script (7 SDKs) + the shared field-width table',
    globs: [
      'packages/runar-sdk/src/state.ts',
      'packages/runar-go/sdk_state.go',
      'packages/runar-rs/src/sdk/state.rs',
      'packages/runar-py/runar/sdk/state.py',
      'packages/runar-zig/src/sdk_state.zig',
      'packages/runar-rb/lib/runar/sdk/state.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/StateSerializer.java',
      // STATE_FIELD_WIDTHS: the ONE table that decides every state field's byte
      // width + encoding, read by the compiler (artifact/assembler.ts) AND by
      // the SDK (sdk/state.ts, sdk/slot-layout.ts). Editing it moves deployed
      // bytes on both sides of the boundary at once — the exact class of change
      // that must never ship without a golden moving (gate audit P0-2).
      'packages/runar-ir-schema/src/state-layout.ts',
    ],
  },
  {
    family: 'push-data-encoding',
    what: 'push-data / MINIMALDATA opcode selection (encodeArg, encodePushData) — 7 SDKs',
    globs: [
      'packages/runar-sdk/src/script-utils.ts',
      'packages/runar-go/sdk_script_utils.go',
      'packages/runar-rs/src/sdk/script_utils.rs',
      'packages/runar-py/runar/sdk/script_utils.py',
      'packages/runar-zig/src/sdk_script_utils.zig',
      'packages/runar-rb/lib/runar/sdk/script_utils.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/ScriptUtils.java',
    ],
  },
  {
    // Split from push-data-encoding (F-0125): the compiler's encoder writes
    // into the compiler goldens, the SDK encoders above never do (no compiler
    // calls them), so the two halves are evidenced by different pins.
    family: 'compiler-push-encoding',
    what: 'push-data / MINIMALDATA opcode selection in the compiler (every literal push it emits)',
    globs: ['packages/runar-compiler/src/passes/push-encoding.ts'],
  },
  {
    family: 'constructor-slot-splicing',
    what: 'constructor-arg splicing into the locking-script template at constructorSlots offsets (7 SDKs)',
    globs: [
      'packages/runar-sdk/src/slot-layout.ts',
      'packages/runar-sdk/src/contract.ts',
      'packages/runar-go/sdk_contract.go',
      'packages/runar-rs/src/sdk/contract.rs',
      'packages/runar-py/runar/sdk/contract.py',
      'packages/runar-zig/src/sdk_contract.zig',
      'packages/runar-rb/lib/runar/sdk/contract.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/ContractScript.java',
      'packages/runar-java/src/main/java/runar/lang/sdk/RunarContract.java',
    ],
  },
  {
    family: 'codeseparator-emit-and-artifact',
    what: 'OP_CODESEPARATOR emission + the artifact fields (constructorSlots, codeSeparatorIndex/Indices) the compiler writes and the shared schema types',
    globs: [
      'packages/runar-compiler/src/passes/06-emit.ts',
      'packages/runar-compiler/src/artifact/assembler.ts',
      'packages/runar-compiler/src/ir/artifact.ts',
      'packages/runar-ir-schema/src/artifact.ts',
      // The JSON schema is the machine-checkable peer of artifact.ts: it types
      // constructorSlots / codeSeparatorIndices, the fields every SDK splices
      // and signs on. Changing the shape here without moving a golden means no
      // artifact was ever re-emitted against the new shape (gate audit P2-9).
      'packages/runar-ir-schema/src/schemas/artifact.schema.json',
      'compilers/go/codegen/emit.go',
      'compilers/rust/src/codegen/emit.rs',
      'compilers/python/runar_compiler/codegen/emit.py',
      'compilers/zig/src/codegen/emit.zig',
      'compilers/ruby/lib/runar_compiler/codegen/emit.rb',
      'compilers/java/src/main/java/runar/compiler/passes/Emit.java',
    ],
  },
  {
    // Split from codeseparator-emit-and-artifact (F-0125): these SDK readers
    // parse the artifact fields the compiler emits, but no compiler output can
    // move because of them, so a compiler golden is not evidence for them.
    family: 'sdk-artifact-readers',
    what: 'SDK-side readers of the artifact fields (constructorSlots, codeSeparatorIndex/Indices) — 6 SDKs; TS reads runar-ir-schema',
    globs: [
      'packages/runar-go/sdk_types.go',
      'packages/runar-rs/src/sdk/types.rs',
      'packages/runar-py/runar/sdk/types.py',
      'packages/runar-zig/src/sdk_types.zig',
      'packages/runar-rb/lib/runar/sdk/types.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/RunarArtifact.java',
    ],
  },
  {
    family: 'sighash-scriptcode',
    what: 'BIP-143 scriptCode built from the codeSeparator offsets (OP_PUSH_TX preimage, 7 SDKs)',
    globs: [
      'packages/runar-sdk/src/oppushtx.ts',
      'packages/runar-go/sdk_oppushtx.go',
      'packages/runar-rs/src/sdk/oppushtx.rs',
      'packages/runar-py/runar/sdk/oppushtx.py',
      'packages/runar-zig/src/sdk_oppushtx.zig',
      'packages/runar-rb/lib/runar/sdk/oppushtx.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/OpPushTx.java',
    ],
  },
  {
    family: 'bip143-sighash-preimage',
    what: 'hand-rolled BIP-143 signing-preimage serialization (Rust/Python/Ruby/Java; TS+Go delegate to an upstream SDK, Zig builds it inside the globbed sdk_contract.zig)',
    globs: [
      'packages/runar-rs/src/sdk/signer.rs',
      'packages/runar-py/runar/sdk/local_signer.py',
      'packages/runar-rb/lib/runar/sdk/bip143.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/RawTx.java',
    ],
  },
  {
    family: 'state-framing-stack-lower',
    what: 'OP_RETURN / P2PKH output framing + addOutput ordering, emitted by anf-lower AND stack-lower (7 compilers)',
    globs: [
      'packages/runar-compiler/src/passes/05-stack-lower.ts',
      'compilers/go/codegen/stack.go',
      'compilers/rust/src/codegen/stack.rs',
      'compilers/python/runar_compiler/codegen/stack.py',
      'compilers/zig/src/passes/stack_lower.zig',
      'compilers/ruby/lib/runar_compiler/codegen/stack.rb',
      'compilers/java/src/main/java/runar/compiler/passes/StackLower.java',
      // The framing constants are emitted ONE PASS UPSTREAM of stack-lower:
      // `load_const '1976a914'` / `'88ac'` (the P2PKH script the intent
      // builtins pin) live in anf-lower in all seven tiers, and anf-lower also
      // owns addOutputRefs ordering — which hash256(outputs) binds. Globbing
      // only stack-lower left the whole output-framing surface open (P0-1).
      'packages/runar-compiler/src/passes/04-anf-lower.ts',
      'compilers/go/frontend/anf_lower.go',
      'compilers/rust/src/frontend/anf_lower.rs',
      'compilers/python/runar_compiler/frontend/anf_lower.py',
      'compilers/zig/src/passes/anf_lower.zig',
      'compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb',
      'compilers/java/src/main/java/runar/compiler/passes/AnfLower.java',
      // Same byte constants, held as Zig templates: op_return_byte,
      // p2pkh_prefix_with_len, p2pkh_suffix, varint_fd_prefix.
      'compilers/zig/src/passes/helpers/stateful_templates.zig',
    ],
  },
  {
    family: 'sdk-anf-interpreter',
    what: 'off-chain ANF interpreter (7 SDKs): computes the post-state values and the ordered output sequence that hash256(outputs) binds',
    globs: [
      'packages/runar-sdk/src/anf-interpreter.ts',
      'packages/runar-go/anf_interpreter.go',
      'packages/runar-rs/src/sdk/anf_interpreter.rs',
      'packages/runar-py/runar/sdk/anf_interpreter.py',
      'packages/runar-zig/src/sdk_anf_interpreter.zig',
      'packages/runar-rb/lib/runar/sdk/anf_interpreter.rb',
      'packages/runar-java/src/main/java/runar/lang/sdk/AnfInterpreter.java',
    ],
  },
  {
    family: 'sdk-transaction-assembly',
    what: 'continuation-output list assembly done OUTSIDE the per-tier contract module (Zig)',
    globs: [
      // Builds the contract-output list, and therefore the output ORDER that
      // hash256(outputs) commits to.
      'packages/runar-zig/src/sdk_call.zig',
    ],
  },
  {
    // Split from sdk-transaction-assembly (F-0145): the Java sdk-output driver
    // now builds every plain deploy through buildDeployTransaction, so this
    // file has a strong pin of its own.
    family: 'java-deploy-builder',
    what: 'Java static deploy builder: the deployed locking script incl. the initial state section, + the transaction layout of the static call builders (the continuation script itself is assembled in RunarContract.java, a constructor-slot-splicing glob)',
    globs: [
      'packages/runar-java/src/main/java/runar/lang/sdk/TransactionBuilder.java',
    ],
  },
  {
    // Split from sdk-transaction-assembly (F-0158): TS-only module with no
    // peer tier; its strong pin is the committed multi-contract vector.
    family: 'sdk-multi-contract-assembly',
    what: 'multi-contract per-input unlocking-script layout (TS): stateful prefix ‖ args ‖ change ‖ newAmount ‖ preimage ‖ selector',
    globs: [
      'packages/runar-sdk/src/multi-contract.ts',
    ],
  },
];

// --- Wire anchors (P2-8) -----------------------------------------------------
// Glob liveness proves a PATH still exists. It does NOT prove the encoding logic
// still lives there. Two-step evasion: PR 1 extracts the encoder into a new
// file and leaves a re-export shim (paying the pin cost once); every later PR
// edits the new, unglobbed file freely. Each anchor below pins a byte-level
// token to the file that must still contain it — move the logic and the gate's
// own test goes red until the new file is globbed.

export interface WireFormatAnchor {
  /** A path that is (and must stay) covered by a wire glob. */
  readonly path: string;
  /** Byte-level tokens that must still appear in that file. */
  readonly tokens: readonly string[];
  /** What moving these tokens elsewhere would silently un-gate. */
  readonly why: string;
}

export const WIRE_FORMAT_ANCHORS: readonly WireFormatAnchor[] = [
  ...[
    'packages/runar-compiler/src/passes/04-anf-lower.ts',
    'compilers/go/frontend/anf_lower.go',
    'compilers/rust/src/frontend/anf_lower.rs',
    'compilers/python/runar_compiler/frontend/anf_lower.py',
    'compilers/zig/src/passes/anf_lower.zig',
    'compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb',
    'compilers/java/src/main/java/runar/compiler/passes/AnfLower.java',
  ].map((path) => ({
    path,
    tokens: ['1976a914', '88ac'] as const,
    why: 'P2PKH output framing pinned by the intent builtins',
  })),
  {
    path: 'compilers/zig/src/passes/helpers/stateful_templates.zig',
    tokens: ['p2pkh_prefix_with_len', 'p2pkh_suffix', 'op_return_byte', 'varint_fd_prefix'],
    why: 'Zig holds the same output-framing constants as named templates',
  },
  {
    path: 'packages/runar-ir-schema/src/state-layout.ts',
    tokens: ['STATE_FIELD_WIDTHS'],
    why: 'the single state field-width/encoding table read by both the compiler and the SDK',
  },
  {
    path: 'packages/runar-java/src/main/java/runar/lang/sdk/TransactionBuilder.java',
    tokens: ['contract.lockingScript()'],
    why: 'F-0145: buildDeployTransaction deploys RunarContract.lockingScript() (state section included), the script the Java sdk-output driver compares it against',
  },
];

export const WIRE_FORMAT_GLOBS: readonly string[] = WIRE_FORMAT_RULES.flatMap((r) => r.globs);

// --- Pin paths --------------------------------------------------------------
// Two classes, and the distinction is
// the file's CONTENT, not its directory (gate audit P0-3d — a plain
// `path.startsWith('conformance/')` used to promote any file under conformance/,
// including a brand-new markdown note, to "cross-component byte evidence"):
//
//   * byte-artifact pins — the file's content IS the wire bytes (or a byte-level
//     assertion about them): compiler goldens, cross-SDK locking hex, the
//     compiler↔SDK vertical pins, the cross-tier ANF-interpreter expectations,
//     the BIP-143 fixture, and the real-crypto witnesses. A moved one satisfies
//     the rule only for the wire families WIRE_FAMILY_PIN_GLOBS maps it to
//     (F-0125), and a witness only for the kinds WITNESS_KIND_REQUIREMENTS allows.
//   * weak pins — evidence ABOUT bytes rather than the bytes themselves: the
//     named tier-local MINIMALDATA / state-framing / codesep / constructor-slot
//     tests, and the construct ledger. They are reported as moved evidence but
//     they do NOT satisfy the rule on their own: a tier-local codec test is
//     usually the encoder graded against its own inverse (plan P3, reviewer #4),
//     and `bd7ec284` shipped a seven-SDK framing change on exactly one of them.

/** Pins whose bytes ARE the wire format. Every glob is liveness-checked. */
export const BYTE_ARTIFACT_PIN_GLOBS: readonly string[] = [
  // Compiler goldens.
  'conformance/tests/**/expected-*.json',
  'conformance/tests/**/expected-script.hex',
  // Cross-SDK deployed locking scripts. Scoped to the `expected-*` files on
  // purpose (P0-3c): `sdk-output/tests/**` also covered the 48 `input.json`
  // INPUTS — editing an input moves no golden, and `sdk-output/runner/**` /
  // `tools/**` are tooling. A new pin family under sdk-output/ must be added
  // here explicitly: a loud one-line failure, never a silent bypass.
  'conformance/sdk-output/tests/*/expected-*.hex',
  // Vertical compiler↔SDK pins. Same scoping: `cases/*/input.json`,
  // `reference/**`, `runner/**`, `generate.ts` and the contracts are inputs and
  // tooling, not evidence.
  'conformance/sdk-vertical/cases/*/expected-*.hex',
  'conformance/sdk-vertical/cases/*/expected-*.json',
  'conformance/sdk-vertical/artifacts/*.json',
  // Cross-tier ANF-interpreter expectations: post-state values + the ordered
  // output sequence, replayed by all 7 tiers.
  'conformance/anf-interpreter/expected*/*.json',
  // Cross-tier BIP-143 sighash preimage fixture.
  'conformance/sdk-bip143/fixtures.json',
  // TS multi-contract call vector (F-0158): the expected tx, per-input
  // unlocking scripts and preimages, reassembled by assembleMultiContractCall
  // and replayed input by input on @bsv/sdk Spend by sdk-multi-contract.test.ts.
  'conformance/sdk-multi-contract/vectors.json',
  // Cross-SDK WOTS+ wallet helper fixture: key, locking-script hash, WOTS+
  // signature and unlocking script every SDK reproduces byte for byte, against
  // the TS helper whose spend re-executes on @bsv/sdk Spend. Covers the
  // finalize late-argument path in all seven SDK contract files. CONTENT
  // SENSITIVE — see CONTENT_SENSITIVE_PIN_GLOBS.
  'conformance/sdk-wots-plus-wallet/fixture.json',
  // Cross-SDK terminal-call vector (F-1345): the prepared and broadcast
  // transactions every SDK's RunarContract builds for a terminal method.
  // CONTENT SENSITIVE and limited to the SDK contract files, see PIN_PATH_SCOPE.
  // The other files in sdk-call/ are not registered.
  'conformance/sdk-call/terminal-call.json',
  // Cross-SDK vector for a SigHashPreimage param of a contract without mutable
  // state (F-0262). Same rules as the terminal-call vector.
  'conformance/sdk-call/preimage-param-call.json',
  // Cross-SDK vector for null per-input args of a merge (F-0463). Same rules.
  'conformance/sdk-call/merge-null-args.json',
  // Cross-SDK vector for the call after a call with CallOptions.outputs
  // (F-0448). Same rules.
  'conformance/sdk-call/outputs-then-call.json',
  // The same for a FixedArray state field (F-0448). Same rules.
  'conformance/sdk-call/array-outputs-then-call.json',
  // Cross-SDK vector for the part of the locking script a Sig or SigHashPreimage
  // is checked against (F-0204 / F-0250). Same rules.
  'conformance/sdk-call/script-code-params.json',
  // Cross-SDK vector for a changeAddress given as a pubkey hash (F-0392). CONTENT
  // SENSITIVE and limited to the Zig call builder, see PIN_PATH_SCOPE.
  'conformance/sdk-call/change-pkh.json',
  // Cross-SDK vector for the nVersion of a call (F-0901), and the ABI field the
  // compilers write for it. CONTENT SENSITIVE and limited to the files that build
  // or read those bytes, see PIN_PATH_SCOPE.
  'conformance/sdk-call/binding-variant-spend.json',
  // Compiler vector for the PubKey width gate in contracts with asm() (F-0408):
  // the script all seven compilers emit, run on @bsv/sdk Spend by the test
  // beside it. CONTENT SENSITIVE and limited to the seven stack lowerers, see
  // PIN_PATH_SCOPE. Nothing else in negatives/ is registered.
  'conformance/negatives/f0408-asm-pubkey-width-gate.json',
  // Compiler vector for a raw_script with several outputs (F-0987). Same rules.
  'conformance/negatives/f0987-raw-script-multi-output.json',
  // Compiler vector for an --ir constructor marked public (F-0529). Same rules.
  'conformance/negatives/f0529-public-constructor.json',
  // Compiler vector for integers past 2^53 - 1 in the artifact (F-0290): counts
  // only when a recorded JSON text moves, and only for the Zig emitter.
  'conformance/negatives/f0290-artifact-big-int.json',
  // Real-crypto execution witnesses (accept/reject + expectedState). CONTENT
  // SENSITIVE — see CONTENT_SENSITIVE_PIN_GLOBS.
  'conformance/witnesses/real-crypto/*.json',
];

/**
 * Byte-artifact pins that carry free text alongside the evidence. A diff that
 * touches only the prose is NOT a moved byte (gate audit P0-3b: editing one
 * `"note"` string in a witness used to launder an entire wire changed set).
 * These count only when `pinDiffIsMaterial` says the evidence itself moved.
 */
export const CONTENT_SENSITIVE_PIN_GLOBS: readonly string[] = [
  'conformance/witnesses/real-crypto/*.json',
  'conformance/sdk-wots-plus-wallet/fixture.json',
  'conformance/sdk-call/terminal-call.json',
  'conformance/sdk-call/preimage-param-call.json',
  'conformance/sdk-call/merge-null-args.json',
  'conformance/sdk-call/outputs-then-call.json',
  'conformance/sdk-call/array-outputs-then-call.json',
  'conformance/sdk-call/script-code-params.json',
  'conformance/sdk-call/change-pkh.json',
  'conformance/sdk-call/binding-variant-spend.json',
  'conformance/negatives/f0408-asm-pubkey-width-gate.json',
  'conformance/negatives/f0987-raw-script-multi-output.json',
  'conformance/negatives/f0529-public-constructor.json',
  'conformance/negatives/f0290-artifact-big-int.json',
];

/** Evidence ABOUT bytes, in a repo-level file rather than a tier's test root. */
export const WEAK_PIN_GLOBS: readonly string[] = [
  // Prose + coverage claims, not bytes.
  'conformance/construct-ledger.json',
];

/**
 * Tier-local pins are matched in TWO parts — a tier test root AND a framing
 * name — because one unanchored recursive `codesep` glob let a brand-new
 * `conformance/codesep-notes.md` (or `docs/state_push_framing.md`, or
 * `README-codesep.md`) satisfy the gate, and satisfy it as a STRONG pin (P0-3a).
 */
export const TIER_LOCAL_PIN_TEST_ROOT_GLOBS: readonly string[] = [
  'packages/*/src/__tests__/**', // TypeScript
  'packages/*/tests/**', // Rust, Python
  'packages/*/spec/**', // Ruby
  'packages/*/src/test/**', // Java
  'packages/runar-go/*_test.go', // Go
  'packages/runar-zig/src/*_test.zig', // Zig
];

/** Matched against the BASENAME of a file already inside a tier test root. */
export const TIER_LOCAL_PIN_NAME_GLOBS: readonly string[] = [
  '*minimaldata*',
  '*MinimalData*',
  '*codesep*',
  '*Codesep*',
  '*state-push-framing*',
  '*state_push_framing*',
  '*StatePushFraming*',
  '*constructor-slots*',
];

/**
 * Pin globs whose target does not exist yet because the phase that creates it
 * has not landed. Declared explicitly so the liveness test can tell "not built
 * yet" apart from "typo'd and therefore dead". Phase C (`sdk-vertical/`) and
 * Phase D0 (`construct-ledger.json`) have both landed, so this is now empty —
 * every pin glob is liveness-checked.
 */
export const PIN_GLOBS_NOT_YET_CREATED: readonly string[] = [];

function isTierLocalPin(path: string): boolean {
  if (!matchesAnyGlob(path, TIER_LOCAL_PIN_TEST_ROOT_GLOBS)) return false;
  const base = path.slice(path.lastIndexOf('/') + 1);
  return matchesAnyGlob(base, TIER_LOCAL_PIN_NAME_GLOBS);
}

export type PinKind = 'byte-artifact' | 'weak';

/** Which pin class a path belongs to, or null if it is not a pin at all. */
export function pinKindOf(path: string): PinKind | null {
  if (matchesAnyGlob(path, BYTE_ARTIFACT_PIN_GLOBS)) return 'byte-artifact';
  if (matchesAnyGlob(path, WEAK_PIN_GLOBS)) return 'weak';
  if (isTierLocalPin(path)) return 'weak';
  return null;
}

/** Pins whose content IS the wire bytes, rather than a claim about them. */
function isStrongPin(path: string): boolean {
  return pinKindOf(path) === 'byte-artifact';
}

// --- Which strong pins can evidence which wire family (F-0125) --------------
// A strong pin only counts for the wire families whose bytes it actually
// carries. The rule used to be "any strong pin satisfies every wire hit", so a
// hand-rolled BIP-143 serializer change shipped next to an unrelated compiler
// golden passed: a compiler golden comes out of a pipeline that never runs the
// BIP-143 signer. Each entry names the BYTE_ARTIFACT_PIN_GLOBS whose bytes are
// produced by (or replayed through) code of that family, with the reason.
//
// Granularity is the FAMILY, not the tier: a pin counts when it executes code
// of the family in SOME tier. The real-crypto witnesses run the TypeScript SDK
// only, yet count for seven-SDK families; sdk-output embeds TS-compiled
// artifacts, yet counts for the seven-compiler lowering family.
//
// Real-crypto witnesses additionally count only for the witness KINDS that
// execute the family's code (WITNESS_KIND_REQUIREMENTS), and a witness whose
// content the gate cannot read counts for no family at all.
//
// A wire family with NO entry fails closed: the gate names it and tells the
// editor to add a mapping here. It never falls back to "any strong pin".
// No family is unmapped today. `sdk-transaction-assembly` was the last one: it
// got the change-pkh vector (F-0392). TransactionBuilder.java and
// multi-contract.ts used to sit in it; each was split into its own family once a
// strong pin executed it (java-deploy-builder, sdk-multi-contract-assembly).
//
// Known residual (file-level granularity): the Zig tier's BIP-143 signing
// serializer, `computeBip143Sighash`, lives in `sdk_contract.zig`, which is
// globbed under `constructor-slot-splicing`. No pin executes it
// (`sdk_bip143_interop_test.zig` imports sdk_oppushtx / sdk_envelope /
// sdk_signer, not sdk_contract), and an sdk-output locking hex satisfies that
// family, so a Zig signing-preimage change still passes on a deploy-time pin.

const COMPILER_GOLDEN_PINS = [
  'conformance/tests/**/expected-*.json',
  'conformance/tests/**/expected-script.hex',
] as const;
const SDK_OUTPUT_PINS = ['conformance/sdk-output/tests/*/expected-*.hex'] as const;
const SDK_VERTICAL_PINS = [
  'conformance/sdk-vertical/cases/*/expected-*.hex',
  'conformance/sdk-vertical/cases/*/expected-*.json',
  'conformance/sdk-vertical/artifacts/*.json',
] as const;
const ANF_INTERPRETER_PINS = ['conformance/anf-interpreter/expected*/*.json'] as const;
const BIP143_FIXTURE_PINS = ['conformance/sdk-bip143/fixtures.json'] as const;
const REAL_CRYPTO_WITNESS_PINS = ['conformance/witnesses/real-crypto/*.json'] as const;
const MULTI_CONTRACT_VECTOR_PINS = ['conformance/sdk-multi-contract/vectors.json'] as const;
const TERMINAL_CALL_VECTOR = 'conformance/sdk-call/terminal-call.json';
const PREIMAGE_PARAM_CALL_VECTOR = 'conformance/sdk-call/preimage-param-call.json';
const MERGE_NULL_ARGS_VECTOR = 'conformance/sdk-call/merge-null-args.json';
const OUTPUTS_THEN_CALL_VECTOR = 'conformance/sdk-call/outputs-then-call.json';
const ARRAY_OUTPUTS_VECTOR = 'conformance/sdk-call/array-outputs-then-call.json';
const SCRIPT_CODE_PARAMS_VECTOR = 'conformance/sdk-call/script-code-params.json';
const CHANGE_PKH_VECTOR = 'conformance/sdk-call/change-pkh.json';
const BINDING_VARIANT_VECTOR = 'conformance/sdk-call/binding-variant-spend.json';
const ASM_KEY_GATE_VECTOR = 'conformance/negatives/f0408-asm-pubkey-width-gate.json';
const RAW_MULTI_OUTPUT_VECTOR = 'conformance/negatives/f0987-raw-script-multi-output.json';
const PUBLIC_CONSTRUCTOR_VECTOR = 'conformance/negatives/f0529-public-constructor.json';
const ARTIFACT_BIG_INT_VECTOR = 'conformance/negatives/f0290-artifact-big-int.json';

/** The files the sdk-call vectors evidence: RunarContract in each SDK. */
const SDK_CONTRACT_FILES = [
  'packages/runar-sdk/src/contract.ts',
  'packages/runar-go/sdk_contract.go',
  'packages/runar-rs/src/sdk/contract.rs',
  'packages/runar-py/runar/sdk/contract.py',
  'packages/runar-zig/src/sdk_contract.zig',
  'packages/runar-rb/lib/runar/sdk/contract.rb',
  'packages/runar-java/src/main/java/runar/lang/sdk/RunarContract.java',
] as const;

/** The stack lowerer of each compiler, the only wire file that places the width gate, names raw_script outputs or picks the spend methods. */
const STACK_LOWER_FILES = [
  'packages/runar-compiler/src/passes/05-stack-lower.ts',
  'compilers/go/codegen/stack.go',
  'compilers/rust/src/codegen/stack.rs',
  'compilers/python/runar_compiler/codegen/stack.py',
  'compilers/zig/src/passes/stack_lower.zig',
  'compilers/ruby/lib/runar_compiler/codegen/stack.rb',
  'compilers/java/src/main/java/runar/compiler/passes/StackLower.java',
] as const;

/**
 * Strong pins that evidence only SOME files of a family. Such a pin covers a
 * family only when every changed wire path of that family is listed here.
 *
 * Six of the sdk-call vectors are replayed by the RunarContract of all seven SDKs,
 * so they evidence those seven files. They do not evidence the rest of
 * `constructor-slot-splicing`: contract.ts never calls slot-layout.ts, and
 * ContractScript.java (the splicing itself) is pinned by the deploy-time hexes.
 *
 * The change-pkh vector evidences sdk_call.zig alone. The Zig SDK replays it
 * through RunarContract.call and prepareCall, which build the whole transaction
 * with buildCallTransaction; the contract files are not what it was added for.
 *
 * The binding-variant vector records the nVersion of a call and the artifact
 * field that decides it, so it evidences code of five families: the seven
 * contract files and the Zig call builder that write the version, the six SDK
 * readers of the field, multi-contract.ts (binding-variant-spend.test.ts
 * assembles the recorded transactions with it), and the compiler files that
 * write the field (binding-variant-compilers.test.ts compares the ABI of every
 * tier with the recorded one). In the five other compilers the ABI is written
 * outside the emit file of this family.
 *
 * The asm key gate, raw_script multi-output and public constructor vectors are
 * compiled by all seven compilers. Their contracts have no transaction outputs, so they do not evidence
 * the framing in anf-lower.
 *
 * The artifact big-int vector evidences the Zig emitter alone. It records JSON
 * texts, no script, and in the other tiers the artifact's integers are written
 * outside the emit file of this family.
 */
export const PIN_PATH_SCOPE: Readonly<Record<string, readonly string[]>> = {
  [TERMINAL_CALL_VECTOR]: SDK_CONTRACT_FILES,
  [PREIMAGE_PARAM_CALL_VECTOR]: SDK_CONTRACT_FILES,
  [MERGE_NULL_ARGS_VECTOR]: SDK_CONTRACT_FILES,
  [OUTPUTS_THEN_CALL_VECTOR]: SDK_CONTRACT_FILES,
  [ARRAY_OUTPUTS_VECTOR]: SDK_CONTRACT_FILES,
  [SCRIPT_CODE_PARAMS_VECTOR]: SDK_CONTRACT_FILES,
  [CHANGE_PKH_VECTOR]: ['packages/runar-zig/src/sdk_call.zig'],
  [BINDING_VARIANT_VECTOR]: [
    ...SDK_CONTRACT_FILES,
    'packages/runar-go/sdk_types.go',
    'packages/runar-rs/src/sdk/types.rs',
    'packages/runar-py/runar/sdk/types.py',
    'packages/runar-zig/src/sdk_types.zig',
    'packages/runar-rb/lib/runar/sdk/types.rb',
    'packages/runar-java/src/main/java/runar/lang/sdk/RunarArtifact.java',
    'packages/runar-zig/src/sdk_call.zig',
    'packages/runar-sdk/src/multi-contract.ts',
    'packages/runar-compiler/src/artifact/assembler.ts',
    'packages/runar-compiler/src/ir/artifact.ts',
    'packages/runar-ir-schema/src/artifact.ts',
    'packages/runar-ir-schema/src/schemas/artifact.schema.json',
    'compilers/zig/src/codegen/emit.zig',
  ],
  [ASM_KEY_GATE_VECTOR]: STACK_LOWER_FILES,
  [RAW_MULTI_OUTPUT_VECTOR]: STACK_LOWER_FILES,
  [PUBLIC_CONSTRUCTOR_VECTOR]: STACK_LOWER_FILES,
  [ARTIFACT_BIG_INT_VECTOR]: ['compilers/zig/src/codegen/emit.zig'],
};

export const WIRE_FAMILY_PIN_GLOBS: Readonly<Record<string, readonly string[]>> = {
  // The state section is part of the deployed locking script: sdk-output pins
  // it across the seven SDKs (the C2 state family, per sdk-vertical/README.md
  // "Scope boundaries"); sdk-vertical's expected-locking.hex carries the
  // stateful rows' initial state tail as all seven tiers write it; a stateful
  // witness deploys, spends on the real engine and reads back expectedState. A
  // compiler golden does NOT count: #110 changed the SDK serializers and no
  // compiler output could move.
  'sdk-state-serialization': [...SDK_OUTPUT_PINS, ...SDK_VERTICAL_PINS, ...REAL_CRYPTO_WITNESS_PINS],
  // The SDK encoders write constructor args and state into the deployed
  // script: sdk-output and sdk-vertical (SPEC/SEMANTIC layers over the value
  // class matrix) pin those bytes; a stateful witness deploys through the SDK.
  // A compiler golden does NOT count: no compiler calls the SDK encoders.
  'push-data-encoding': [...SDK_OUTPUT_PINS, ...SDK_VERTICAL_PINS, ...REAL_CRYPTO_WITNESS_PINS],
  // The compiler encoder writes every literal push into the compiled script:
  // the goldens, the TS-compiled artifacts inside sdk-output / sdk-vertical, and
  // the script a stateful or stateless-signed witness compiles and runs.
  'compiler-push-encoding': [
    ...COMPILER_GOLDEN_PINS,
    ...SDK_OUTPUT_PINS,
    ...SDK_VERTICAL_PINS,
    ...REAL_CRYPTO_WITNESS_PINS,
  ],
  // Splicing happens at deploy time in the SDK: sdk-vertical is the C3 pin for
  // it, sdk-output is the spliced locking script, a stateful witness deploys
  // through RunarContract. Seven sdk-call vectors count for the seven SDK
  // contract files of this family only (PIN_PATH_SCOPE).
  'constructor-slot-splicing': [
    ...SDK_OUTPUT_PINS,
    ...SDK_VERTICAL_PINS,
    ...REAL_CRYPTO_WITNESS_PINS,
    TERMINAL_CALL_VECTOR,
    PREIMAGE_PARAM_CALL_VECTOR,
    MERGE_NULL_ARGS_VECTOR,
    OUTPUTS_THEN_CALL_VECTOR,
    ARRAY_OUTPUTS_VECTOR,
    SCRIPT_CODE_PARAMS_VECTOR,
    BINDING_VARIANT_VECTOR,
  ],
  // Emit moves the compiler goldens; sdk-vertical is the C4 pin (codesep
  // indices vs the real opcode walk, plus the compiled artifacts); sdk-output
  // embeds compiled artifacts and splices at their constructorSlots; a stateful
  // witness signs across the real OP_CODESEPARATOR on the real engine. The
  // binding-variant vector records the ABI that every compiler writes.
  'codeseparator-emit-and-artifact': [
    ...COMPILER_GOLDEN_PINS,
    ...SDK_VERTICAL_PINS,
    ...SDK_OUTPUT_PINS,
    ...REAL_CRYPTO_WITNESS_PINS,
    ARTIFACT_BIG_INT_VECTOR,
    BINDING_VARIANT_VECTOR,
  ],
  // Every SDK driver in sdk-output and sdk-vertical parses the artifact before
  // it can produce a locking script or a readback verdict. Compiler goldens do
  // NOT count (no compiler output moves because an SDK reader changed), and
  // neither do the witnesses: they run the TS SDK, which reads the artifact
  // through runar-ir-schema, not through any file of this family. The
  // binding-variant vector is replayed by all six from the recorded artifact,
  // and its version 2 transactions need the field these files read.
  'sdk-artifact-readers': [...SDK_OUTPUT_PINS, ...SDK_VERTICAL_PINS, BINDING_VARIANT_VECTOR],
  // The OP_PUSH_TX scriptCode is checked by sdk-vertical D5/X1/X2 (baked index,
  // TS getSubscriptForSigning, a real reseal spend) and by every stateful
  // witness (real checkPreimage). The BIP-143 fixture IS included, on purpose:
  // the interop tests replay it through the oppushtx modules of six tiers
  // (bip143_interop.rs `compute_op_push_tx_with_code_sep_sighash`,
  // test_bip143_interop.py `compute_op_push_tx`, Bip143InteropTest.java
  // `OpPushTx.preimage`, sdk_bip143_interop_test.go `ComputeOpPushTxWithSigHash`,
  // Zig via sdk_oppushtx.zig), so it is the only byte pin that executes the
  // non-TS files of this family. Limit: those replays pass codeSepIndex -1 /
  // the whole prevScript, so a BF move does not exercise the codeSeparator CUT
  // itself — only the preimage serialization around it.
  'sighash-scriptcode': [...SDK_VERTICAL_PINS, ...REAL_CRYPTO_WITNESS_PINS, ...BIP143_FIXTURE_PINS],
  // Only the cross-tier BIP-143 fixture is recomputed by the hand-rolled
  // Rust/Python/Ruby/Java serializers this family globs. The witnesses are
  // TS-only (TS delegates BIP-143 to @bsv/sdk), so they never run these files.
  'bip143-sighash-preimage': [...BIP143_FIXTURE_PINS],
  // anf-lower + stack-lower output IS the compiler golden; sdk-output and
  // sdk-vertical embed TS-compiled artifacts; a witness compiles the script and
  // runs it on the real engine. The anf-interpreter expectations do NOT count:
  // they carry post-state values and output sequences, not script bytes, so no
  // lowering change can move them (their `programs/` also hold .runar.ts
  // sources that cross-interpreter.test.ts compiles, but the compiled script is
  // not what the expectation files pin). The asm key gate, raw_script
  // multi-output and public constructor vectors count for the seven stack
  // lowerers of this family only (PIN_PATH_SCOPE).
  'state-framing-stack-lower': [
    ...COMPILER_GOLDEN_PINS,
    ...SDK_OUTPUT_PINS,
    ...SDK_VERTICAL_PINS,
    ...REAL_CRYPTO_WITNESS_PINS,
    ASM_KEY_GATE_VECTOR,
    RAW_MULTI_OUTPUT_VECTOR,
    PUBLIC_CONSTRUCTOR_VECTOR,
  ],
  // The cross-tier ANF-interpreter expectations are replayed by all seven SDK
  // interpreters; a stateful witness's expectedState is the TS interpreter's
  // post-state, confirmed by the real engine.
  'sdk-anf-interpreter': [...ANF_INTERPRETER_PINS, ...REAL_CRYPTO_WITNESS_PINS],
  // The Java sdk-output driver (tools/java-driver Driver.java) builds every
  // fixture without an inscription or walletDeploy through
  // TransactionBuilder.buildDeployTransaction and exits non-zero when the
  // returned lockingScriptHex or output 0 of the signed tx differs from the
  // locking script it prints, so every sdk-output hex executes the deploy
  // builder. Limit (file-level granularity): an sdk-output hex executes only the
  // deploy builder, yet it satisfies the family for an edit to the same file's
  // static call builders (buildCallTransactionFull*) too.
  'java-deploy-builder': [...SDK_OUTPUT_PINS],
  // The Zig SDK replays both cases of the vector through
  // RunarContract.call and prepareCall, so buildCallTransaction in sdk_call.zig
  // builds the inputs, the continuation, the change output and the fee of each
  // recorded tx. Limit: neither case has a data output, a second contract input,
  // a locktime or terminal outputs, yet an edit to those lines is covered too.
  // The binding-variant vector is replayed the same way and pins the version.
  // The other pins do NOT count: sdk-output and sdk-vertical only deploy, and
  // the witnesses run the TS SDK.
  'sdk-transaction-assembly': [CHANGE_PKH_VECTOR, BINDING_VARIANT_VECTOR],
  // TS-only module (no peer SDK implements it), so the oracle is the script
  // engine: the vector's expected bytes are reassembled by
  // assembleMultiContractCall and every input is run on @bsv/sdk Spend.
  // sdk-output / sdk-vertical / the witnesses do NOT count: RunarContract.call
  // never imports multi-contract.ts. The binding-variant vector counts because
  // its test rebuilds the recorded stateless transactions, which the other six
  // SDKs build with call(), with assembleMultiContractCall.
  'sdk-multi-contract-assembly': [...MULTI_CONTRACT_VECTOR_PINS, BINDING_VARIANT_VECTOR],
};

export interface WitnessKindRequirement {
  /** Witness `kind` values that execute this family's code. */
  readonly kinds: readonly string[];
  /** The witness must also carry at least one spend with `expectedState`. */
  readonly needsExpectedState: boolean;
}

/**
 * Which real-crypto witnesses can evidence each family that lists
 * REAL_CRYPTO_WITNESS_PINS (F-0125 review). A family that lists the witness
 * glob but has no entry here accepts no witness (fail closed).
 *   * `stateful` — deploy → call through the TS SDK (RunarContract) with a
 *     real checkPreimage continuation, on @bsv/sdk's Spend.
 *   * `stateless-signed` — the TS compiler bakes the constructor args and the
 *     script runs on Spend; no SDK deploy, no OP_PUSH_TX, no interpreter state.
 *   * `precompiled-hex` — runs a committed hex as-is; executes neither the
 *     compiler nor the SDK, so it is never evidence for these families.
 */
export const WITNESS_KIND_REQUIREMENTS: Readonly<Record<string, WitnessKindRequirement>> = {
  'sdk-state-serialization': { kinds: ['stateful'], needsExpectedState: false },
  'push-data-encoding': { kinds: ['stateful'], needsExpectedState: false },
  'compiler-push-encoding': { kinds: ['stateful', 'stateless-signed'], needsExpectedState: false },
  'constructor-slot-splicing': { kinds: ['stateful'], needsExpectedState: false },
  'codeseparator-emit-and-artifact': { kinds: ['stateful'], needsExpectedState: false },
  'sighash-scriptcode': { kinds: ['stateful'], needsExpectedState: false },
  'state-framing-stack-lower': { kinds: ['stateful', 'stateless-signed'], needsExpectedState: false },
  'sdk-anf-interpreter': { kinds: ['stateful'], needsExpectedState: true },
};

/** What the gate could read out of a witness's current content. */
interface WitnessInfo {
  kind: string | null;
  hasExpectedState: boolean;
}

function witnessInfoOf(after: string | null): WitnessInfo | null {
  if (after === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(after);
  } catch {
    return null;
  }
  const kind = (parsed as { kind?: unknown } | null)?.kind;
  const spends = (parsed as { spends?: unknown } | null)?.spends;
  return {
    kind: typeof kind === 'string' ? kind : null,
    hasExpectedState:
      Array.isArray(spends) &&
      spends.some((s) => s !== null && typeof s === 'object' && 'expectedState' in (s as object)),
  };
}

/** Mapping lookups use own keys only, so a family named like a prototype key cannot resolve to one. */
function ownEntry<T>(table: Readonly<Record<string, T>>, key: string): T | null {
  return Object.hasOwn(table, key) ? table[key]! : null;
}

/** Can this moved strong pin evidence this family? */
function pinCoversFamily(
  pin: string,
  family: string,
  acceptable: readonly string[],
  witnesses: ReadonlyMap<string, WitnessInfo>,
  famPaths: readonly string[],
  unverifiedPins: readonly string[],
): boolean {
  if (!matchesAnyGlob(pin, acceptable)) return false;
  const scope = ownEntry(PIN_PATH_SCOPE, pin);
  if (scope) return !unverifiedPins.includes(pin) && famPaths.every((p) => scope.includes(p));
  if (!matchesAnyGlob(pin, REAL_CRYPTO_WITNESS_PINS)) return true;
  const req = ownEntry(WITNESS_KIND_REQUIREMENTS, family);
  const info = witnesses.get(pin);
  if (!req || !info || info.kind === null) return false;
  return req.kinds.includes(info.kind) && (!req.needsExpectedState || info.hasExpectedState);
}

function acceptedPinsText(family: string, acceptable: readonly string[]): string {
  const req = ownEntry(WITNESS_KIND_REQUIREMENTS, family);
  return acceptable
    .map((g) => {
      const scope = ownEntry(PIN_PATH_SCOPE, g);
      if (scope) return `${g} (only for changes limited to: ${scope.join(', ')})`;
      if (!REAL_CRYPTO_WITNESS_PINS.includes(g as (typeof REAL_CRYPTO_WITNESS_PINS)[number])) return g;
      if (!req) return `${g} (no witness kind accepted)`;
      return `${g} (kind ${req.kinds.join('/')}${req.needsExpectedState ? ' with expectedState' : ''}, content readable)`;
    })
    .join(', ');
}

export interface UncoveredFamily {
  readonly family: string;
  readonly what: string;
  /** The wire paths of this family that count against the PR. */
  readonly paths: readonly string[];
  /** Strong-pin globs that would evidence it, or null when no mapping is declared. */
  readonly acceptable: readonly string[] | null;
}

// --- Content access ---------------------------------------------------------
// Two questions the gate cannot answer from paths alone:
//   * does an exception still describe the version of the file it was granted
//     for? (content pin, mirroring conformance/golden-provenance-allowlist.json)
//   * did a content-sensitive pin actually move EVIDENCE, or only prose?
// The CLI supplies a git-backed implementation; the gate stays pure over it.

export interface PinContent {
  /** File content at the merge-base, or null when the file was added. */
  before: string | null;
  /** File content now, or null when the file was deleted. */
  after: string | null;
}

export interface ContentAccess {
  /** sha256 of the path's CURRENT content, or null if unreadable/absent. */
  sha256(path: string): string | null;
  /** before/after content of a pin path, or null when it cannot be determined. */
  pinContent(path: string): PinContent | null;
}

/**
 * Keys whose value is prose for a human, never bytes for a machine. A diff that
 * touches only these has moved no evidence.
 */
const FREE_TEXT_KEYS = new Set([
  'note',
  'notes',
  'description',
  'comment',
  'comments',
  '_comment',
  '_doc',
  'documentation',
]);

function stripFreeText(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stripFreeText);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FREE_TEXT_KEYS.has(k)) continue;
      out[k] = stripFreeText(v);
    }
    return out;
  }
  return value;
}

/** A pin is evidence only if it actually replays something: a witness's
 *  `spends`, or a cross-SDK fixture's `cases`. */
function carriesEvidence(parsed: unknown): boolean {
  const p = parsed as { spends?: unknown; cases?: unknown } | null;
  return (Array.isArray(p?.spends) && p.spends.length > 0) || (Array.isArray(p?.cases) && p.cases.length > 0);
}

/**
 * Did this diff to a content-sensitive pin move EVIDENCE?
 *
 * The audit bypass this closes: editing one free-text `"note"` string in
 * `conformance/witnesses/real-crypto/stateful-counter.json` satisfied the gate
 * for an entire seven-SDK wire change. Prose is not a moved byte. Neither is a
 * brand-new witness with an empty `spends` array.
 *
 * Conservative in the safe direction: a deleted pin is no evidence (F-0288:
 * nothing is left that compares a byte), and unparseable JSON or any change
 * outside the free-text keys is material.
 */
export function pinDiffIsMaterial(before: string | null, after: string | null): boolean {
  if (after === null) return false;
  let afterJson: unknown;
  try {
    afterJson = JSON.parse(after);
  } catch {
    return true; // never assume unparseable content is cosmetic
  }
  if (!carriesEvidence(afterJson)) return false;
  if (before === null) return true; // genuinely new evidence
  let beforeJson: unknown;
  try {
    beforeJson = JSON.parse(before);
  } catch {
    return true;
  }
  return JSON.stringify(stripFreeText(beforeJson)) !== JSON.stringify(stripFreeText(afterJson));
}

const callTxs = (c: any): unknown[] => [c.preparedTxHex, c.sighash, c.broadcastTxHex];

/** The cases of the script-code-params vector that record a transaction; the SDKs refuse the others. */
const SCRIPT_CODE_PARAMS_CASES = [
  'sigFirst', 'sigFirstFunded', 'preimageFirst', 'preimageFirstFunded', 'noSeparatorMethod',
  'separatorAfterPlainMethod', 'separatorAfterPlainMethodFunded', 'secondSeparator', 'secondSeparatorFunded',
  'signatureOnlyMethod', 'multiSigBefore', 'multiSigAfter', 'branchOrders', 'branchPreimage', 'branchPreimageSig',
  'branchSigBefore', 'branchSigAfter', 'branchOneNullSig', 'branchOneArm', 'besideBranchMethod', 'bothSidesOneSupplied',
  'firstPreimageSupplied', 'secondPreimageSupplied', 'bothPreimagesSupplied', 'missingSeparatorPreimageSupplied',
  'armsFirst', 'armsSecond', 'armBeforeSupplied', 'otherArmBeforeSupplied', 'unknownPaths', 'onePartOnly',
];

const BINDING_VARIANT_CASES = [
  'statelessTerminal', 'statelessFunded', 'statelessSigned', 'statelessSignedFunded', 'statelessStandard',
  'statelessStandardFunded', 'stateful', 'statefulStandard', 'statefulTerminal',
];

/** The recorded bytes of each vector that also carries sources or artifacts. */
const VECTOR_BYTES: Readonly<Record<string, (v: any) => unknown[]>> = {
  [TERMINAL_CALL_VECTOR]: (v) => [v.funded, v.unfunded].flatMap(callTxs),
  [PREIMAGE_PARAM_CALL_VECTOR]: (v) => [v.cases.covenantSpend, v.cases.claim, v.cases.claimWith].flatMap(callTxs),
  [MERGE_NULL_ARGS_VECTOR]: (v) => callTxs(v),
  [OUTPUTS_THEN_CALL_VECTOR]: (v) => [v.split, v.inc].flatMap(callTxs),
  [ARRAY_OUTPUTS_VECTOR]: (v) => [v.first, v.withOutputs, v.after].flatMap(callTxs),
  // Not the sighash: a method without a Sig records none, and the signature in
  // the broadcast transaction covers it.
  [SCRIPT_CODE_PARAMS_VECTOR]: (v) =>
    SCRIPT_CODE_PARAMS_CASES.flatMap((n) => [v.cases[n].preparedTxHex, v.cases[n].broadcastTxHex]),
  [CHANGE_PKH_VECTOR]: (v) => [v.stateful, v.stateless].flatMap(callTxs),
  [BINDING_VARIANT_VECTOR]: (v) => [
    ...BINDING_VARIANT_CASES.flatMap((n) => [v.cases[n].preparedTxHex, v.cases[n].broadcastTxHex]),
    ...[v.contracts.VariantStateless, v.contracts.VariantStateful].map((c: any) => JSON.stringify(c.artifact.abi)),
  ],
  [ASM_KEY_GATE_VECTOR]: (v) => v.cases.map((c: any) => c.scriptHex),
  [RAW_MULTI_OUTPUT_VECTOR]: (v) => v.cases.map((c: any) => c.scriptHex),
  [PUBLIC_CONSTRUCTOR_VECTOR]: (v) => v.cases.map((c: any) => c.scriptHex),
  [ARTIFACT_BIG_INT_VECTOR]: (v) => v.cases.flatMap((c: any) => [...c.constants, ...c.initialValues]),
};

/** The recorded bytes of a vector, or null if it has none or is unreadable. */
function vectorBytes(bytesOf: (v: any) => unknown[], content: string | null): string | null {
  if (content === null) return null;
  try {
    const bytes = bytesOf(JSON.parse(content));
    return bytes.length > 0 && bytes.every((t) => typeof t === 'string' && t.length > 0) ? bytes.join() : null;
  } catch {
    return null;
  }
}

/**
 * Did this diff move the evidence of a content-sensitive pin? A vector in
 * VECTOR_BYTES also carries sources or compiled artifacts, so only its recorded
 * transactions or scripts count, and a deleted or unreadable one is no evidence.
 */
function pinEvidenceMoved(path: string, c: PinContent): boolean {
  const bytesOf = ownEntry(VECTOR_BYTES, path);
  if (!bytesOf) return pinDiffIsMaterial(c.before, c.after);
  const after = vectorBytes(bytesOf, c.after);
  return after !== null && after !== vectorBytes(bytesOf, c.before);
}

// --- Exceptions -------------------------------------------------------------

export const EXCEPTIONS_REL = 'conformance/wire-format-exceptions.json';

/** An exception may not outlive this many days from the date it was granted. */
export const EXCEPTION_MAX_DAYS = 180;

export interface WireFormatException {
  /** Exact repo-root-relative path this exception covers. Globs are not allowed. */
  path: string;
  /** Why this wire-file change cannot move any pinned bytes. */
  reason: string;
  /** ISO date (YYYY-MM-DD) the exception was granted. */
  date: string;
  /** ISO date (YYYY-MM-DD) it stops applying. Hard failure once passed. */
  expires: string;
  /**
   * sha256 of the covered file's content AS REVIEWED. Content-pinned exactly
   * like conformance/golden-provenance-allowlist.json: the entry authorises ONE
   * reviewed version of the file, and self-invalidates on the next edit — an
   * exception granted for a comment-only touch can never cover a later change.
   */
  sha256: string;
  /** Sign-off marker, e.g. `gh:handle`. */
  reviewer: string;
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function parseIsoDate(s: string): Date | null {
  if (!ISO_DATE.test(s)) return null;
  const d = new Date(`${s}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Validate one exception entry. Returns human-readable problems, empty if fine. */
function exceptionProblems(entry: WireFormatException, index: number, now: Date): string[] {
  const at = `${EXCEPTIONS_REL} entries[${index}]`;
  const problems: string[] = [];
  if (typeof entry?.path !== 'string' || entry.path.trim().length === 0) {
    problems.push(`${at}: missing "path"`);
  } else if (/[*?]/.test(entry.path)) {
    problems.push(`${at}: "path" must be an exact path — globs are not allowed in an exception`);
  }
  if (typeof entry?.reason !== 'string' || entry.reason.trim().length < 20) {
    problems.push(`${at}: missing "reason" (>= 20 chars saying why no pinned bytes can move)`);
  }
  if (typeof entry?.reviewer !== 'string' || entry.reviewer.trim().length === 0) {
    problems.push(`${at}: missing "reviewer" sign-off marker (e.g. "gh:handle")`);
  }
  if (typeof entry?.sha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(entry.sha256 ?? '')) {
    problems.push(
      `${at}: missing/invalid "sha256" (64 hex chars) — an exception must pin the exact ` +
        'file content it was granted for, so it cannot silently cover the NEXT change too',
    );
  }
  const granted = typeof entry?.date === 'string' ? parseIsoDate(entry.date) : null;
  if (!granted) {
    problems.push(`${at}: missing/invalid "date" (must be YYYY-MM-DD)`);
  } else if (granted.getTime() > now.getTime()) {
    // A grant dated in the future would let "expires" sit years out while still
    // passing the 180-day-after-"date" cap (F-0834).
    problems.push(
      `${at}: "date" ${entry.date} is in the future — a grant cannot be dated after the day it is reviewed`,
    );
  }
  const expires = typeof entry?.expires === 'string' ? parseIsoDate(entry.expires) : null;
  if (!expires) {
    problems.push(
      `${at}: missing/invalid "expires" (must be YYYY-MM-DD) — a wire-format exception is ` +
        'always temporary; an undated waiver is how a hole becomes the norm',
    );
  } else {
    if (expires.getTime() < now.getTime()) {
      problems.push(
        `${at}: EXPIRED on ${entry.expires} — move a pinned byte artifact, or re-review and ` +
          're-date the entry (and re-pin its sha256)',
      );
    }
    if (granted && expires.getTime() - granted.getTime() > EXCEPTION_MAX_DAYS * DAY_MS) {
      problems.push(
        `${at}: "expires" is more than ${EXCEPTION_MAX_DAYS} days after "date" — cap it at ` +
          `${EXCEPTION_MAX_DAYS} days so the waiver comes back for review`,
      );
    }
  }
  return problems;
}

interface ExceptionRejection {
  entry: WireFormatException;
  why: string;
}

/** A validated exception still has to match the file it was granted for. */
function exceptionApplies(
  entry: WireFormatException,
  content: ContentAccess | undefined,
): { applies: true } | { applies: false; why: string } {
  const actual = content?.sha256(entry.path) ?? null;
  if (actual === null) {
    return {
      applies: false,
      why:
        'its sha256 content pin could not be verified (file unreadable, or the gate was run ' +
        'without repository access) — an unverifiable exception never applies',
    };
  }
  if (actual.toLowerCase() !== entry.sha256.toLowerCase()) {
    return {
      applies: false,
      why:
        `sha256 mismatch — the entry pins ${entry.sha256.slice(0, 12)}… but the file now hashes ` +
        `to ${actual.slice(0, 12)}…. The exception was granted for a DIFFERENT version of this ` +
        'file; move a golden, or re-review and re-pin.',
    };
  }
  return { applies: true };
}

/** Read `conformance/wire-format-exceptions.json`. Absent file ⇒ no exceptions. */
export function loadExceptions(root: string): WireFormatException[] {
  const abs = join(root, EXCEPTIONS_REL);
  if (!existsSync(abs)) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(abs, 'utf8'));
  } catch (e) {
    throw new Error(`${EXCEPTIONS_REL} is not valid JSON: ${(e as Error).message}`);
  }
  const entries = (parsed as { entries?: unknown })?.entries;
  if (!Array.isArray(entries)) {
    throw new Error(`${EXCEPTIONS_REL} must have an "entries" array`);
  }
  return entries as WireFormatException[];
}

// --- Glob matching ----------------------------------------------------------

/**
 * Translate a path glob to an anchored RegExp.
 *   `**​/`  → zero or more path segments
 *   `**`   → any suffix (including `/`)
 *   `*`    → any run of non-`/` characters
 *   `?`    → one non-`/` character
 * Everything else is matched literally.
 */
export function globToRegExp(glob: string): RegExp {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:[^/]+/)*';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else {
      out += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${out}$`);
}

const globCache = new Map<string, RegExp>();
function cachedGlob(glob: string): RegExp {
  let re = globCache.get(glob);
  if (!re) {
    re = globToRegExp(glob);
    globCache.set(glob, re);
  }
  return re;
}

export function matchesAnyGlob(path: string, globs: readonly string[]): boolean {
  return globs.some((g) => cachedGlob(g).test(path));
}

/** Which wire family a path belongs to, or null. */
function wireFamilyOf(path: string): WireFormatRule | null {
  for (const rule of WIRE_FORMAT_RULES) {
    if (matchesAnyGlob(path, rule.globs)) return rule;
  }
  return null;
}

// --- The gate ---------------------------------------------------------------

export interface AuditOptions {
  exceptions?: readonly WireFormatException[];
  /** Repository content, for exception content-pins and content-sensitive pins. */
  content?: ContentAccess;
  /** Clock, for exception expiry. Defaults to now. */
  now?: Date;
}

export interface AuditResult {
  /** False ⇒ the PR must not merge as-is. */
  ok: boolean;
  /** Wire-format paths that count against the PR (exceptions already removed). */
  wireHits: string[];
  /** Pin paths that actually count as moved evidence. */
  pinHits: string[];
  /** Pin paths that were deleted, or whose diff moved only free text — reported, but not evidence. */
  immaterialPins: string[];
  /** Content-sensitive pins whose diff could not be inspected; listed, but they evidence no wire family. */
  unverifiedPins: string[];
  /** Exceptions that actually suppressed a wire hit — always reported. */
  exceptionsUsed: WireFormatException[];
  /** Exceptions that matched a path but did NOT apply (stale content pin, ...). */
  exceptionsRejected: ExceptionRejection[];
  /** True when the only pins are weak (round-trip-class / prose evidence). */
  weakPinOnly: boolean;
  /**
   * Wire families with no moved strong pin able to evidence them (F-0125).
   * Non-empty ⇒ failure, even when strong pins of OTHER families moved.
   */
  uncoveredFamilies: UncoveredFamily[];
  /** Malformed exception entries. Non-empty ⇒ hard failure. */
  problems: string[];
  /** Human-readable report. */
  message: string;
}

/**
 * The gate, pure over its inputs. `changed` is a list of repo-root-relative
 * paths (a PR's three-dot diff against its merge-base).
 */
export function auditChangedPaths(changed: readonly string[], opts: AuditOptions = {}): AuditResult {
  const paths = [...new Set(
    changed.map((p) => p.trim().replace(/^\.\//, '')).filter((p) => p.length > 0),
  )].sort();

  const now = opts.now ?? new Date();
  const content = opts.content;
  const exceptions = opts.exceptions ?? [];
  const validated = exceptions.map((e, i) => ({ entry: e, problems: exceptionProblems(e, i, now) }));
  const problems = validated.flatMap((v) => v.problems);
  // Two entries for one path would let the later one silently replace the
  // earlier in the lookup below. Report it, and let NEITHER apply (F-0834).
  const pathCounts = new Map<string, number>();
  for (const v of validated) {
    if (typeof v.entry?.path === 'string') pathCounts.set(v.entry.path, (pathCounts.get(v.entry.path) ?? 0) + 1);
  }
  for (const [path, n] of pathCounts) {
    if (n > 1) {
      problems.push(
        `${EXCEPTIONS_REL}: duplicate entries for "${path}" (${n}) — one path may have one exception; ` +
          'merge them or remove the stale one',
      );
    }
  }
  // A malformed entry never justifies anything.
  const exceptionByPath = new Map(
    validated
      .filter((v) => v.problems.length === 0 && (pathCounts.get(v.entry.path) ?? 0) === 1)
      .map((v) => [v.entry.path, v.entry]),
  );

  const allWireHits = paths.filter((p) => wireFamilyOf(p) !== null);
  const exceptionsUsed: WireFormatException[] = [];
  const exceptionsRejected: ExceptionRejection[] = [];
  const wireHits: string[] = [];
  for (const p of allWireHits) {
    const ex = exceptionByPath.get(p);
    if (!ex) {
      wireHits.push(p);
      continue;
    }
    const verdict = exceptionApplies(ex, content);
    if (verdict.applies) {
      exceptionsUsed.push(ex);
    } else {
      exceptionsRejected.push({ entry: ex, why: verdict.why });
      wireHits.push(p);
    }
  }

  const pinHits: string[] = [];
  const immaterialPins: string[] = [];
  const unverifiedPins: string[] = [];
  /** Kind / expectedState of each witness whose current content was readable. */
  const witnesses = new Map<string, WitnessInfo>();
  for (const p of paths) {
    if (pinKindOf(p) === null) continue;
    const c = content?.pinContent(p);
    if (!matchesAnyGlob(p, CONTENT_SENSITIVE_PIN_GLOBS)) {
      // Path alone is enough, unless the file is gone: a deleted golden compares nothing (F-0288).
      (c && c.after === null ? immaterialPins : pinHits).push(p);
      continue;
    }
    if (!c) {
      // Content could not be read (no ContentAccess, or git could not produce a
      // blob). The pin is still listed in pinHits and named in unverifiedPins,
      // but its kind is unknown, so it evidences NO wire family (F-0125): when
      // it is the only evidence for a family, the gate fails closed.
      unverifiedPins.push(p);
      pinHits.push(p);
    } else if (pinEvidenceMoved(p, c)) {
      pinHits.push(p);
      if (matchesAnyGlob(p, REAL_CRYPTO_WITNESS_PINS)) {
        const info = witnessInfoOf(c.after);
        if (info) witnesses.set(p, info);
      }
    } else {
      immaterialPins.push(p);
    }
  }

  const weakPinOnly = pinHits.length > 0 && !pinHits.some(isStrongPin);

  // Only a STRONG pin satisfies the rule. A weak pin is still recorded and
  // reported (it IS evidence — just not evidence that any cross-component byte
  // was compared), but it cannot close a wire-format change on its own: that is
  // precisely how `bd7ec284` passed this gate when the drill replayed it.
  // And a strong pin only satisfies the wire families it can evidence
  // (WIRE_FAMILY_PIN_GLOBS, F-0125): every family hit needs its own.
  const strongPins = pinHits.filter(isStrongPin);
  const hitsByFamily = new Map<string, { rule: WireFormatRule; paths: string[] }>();
  for (const p of wireHits) {
    const rule = wireFamilyOf(p)!;
    const entry = hitsByFamily.get(rule.family) ?? { rule, paths: [] };
    entry.paths.push(p);
    hitsByFamily.set(rule.family, entry);
  }
  const uncoveredFamilies: UncoveredFamily[] = [];
  for (const [family, { rule, paths: famPaths }] of hitsByFamily) {
    const acceptable = ownEntry(WIRE_FAMILY_PIN_GLOBS, family);
    if (acceptable !== null && strongPins.some((p) => pinCoversFamily(p, family, acceptable, witnesses, famPaths, unverifiedPins))) {
      continue;
    }
    uncoveredFamilies.push({ family, what: rule.what, paths: famPaths, acceptable });
  }

  const ok = problems.length === 0 && uncoveredFamilies.length === 0;

  return {
    ok,
    wireHits,
    pinHits,
    immaterialPins,
    unverifiedPins,
    exceptionsUsed,
    exceptionsRejected,
    weakPinOnly,
    uncoveredFamilies,
    problems,
    message: renderMessage({
      ok,
      wireHits,
      pinHits,
      immaterialPins,
      unverifiedPins,
      exceptionsUsed,
      exceptionsRejected,
      weakPinOnly,
      uncoveredFamilies,
      problems,
    }),
  };
}

function renderMessage(res: Omit<AuditResult, 'message'>): string {
  const lines: string[] = [];

  if (res.exceptionsUsed.length > 0) {
    lines.push(`Wire-format exceptions applied (${EXCEPTIONS_REL}):`);
    for (const e of res.exceptionsUsed) {
      lines.push(`  ~ ${e.path}`);
      lines.push(`      granted ${e.date}, expires ${e.expires}, reviewer ${e.reviewer}: ${e.reason}`);
    }
    lines.push('');
  }

  if (res.exceptionsRejected.length > 0) {
    lines.push(`Wire-format exceptions NOT applied (${EXCEPTIONS_REL}):`);
    for (const r of res.exceptionsRejected) {
      lines.push(`  ✗ ${r.entry.path}`);
      lines.push(`      ${r.why}`);
    }
    lines.push('');
  }

  if (res.immaterialPins.length > 0) {
    lines.push('Pin(s) that did NOT count — deleted, only free text changed, or no recorded transaction moved:');
    for (const p of res.immaterialPins) lines.push(`    ~ ${p}`);
    lines.push(
      '    A witness whose spends / expectedState did not move is prose, not evidence that ' +
        'any byte moved (gate audit P0-3b). A deleted pin compares nothing (F-0288).',
    );
    lines.push('');
  }

  if (res.unverifiedPins.length > 0) {
    lines.push(
      'Pin(s) listed but unverified — their before/after content could not be verified, so they ' +
        'do NOT satisfy any wire family (a witness\'s kind cannot be read without its content):',
    );
    for (const p of res.unverifiedPins) lines.push(`    ? ${p}`);
    lines.push('    Run the gate in a repository with the base ref fetched (fetch-depth: 0).');
    lines.push('');
  }

  if (res.problems.length > 0) {
    lines.push('✗ MUST-MOVE-A-GOLDEN GATE FAILED — malformed exception entries:');
    for (const p of res.problems) lines.push(`    ${p}`);
    lines.push('');
    lines.push('A malformed escape hatch is a gate outage; fix the entries or remove them.');
    return lines.join('\n');
  }

  if (res.wireHits.length === 0) {
    lines.push('✓ Must-move-a-golden gate: no wire-format implementation paths changed.');
    return lines.join('\n');
  }

  if (res.uncoveredFamilies.length === 0) {
    lines.push(
      `✓ Must-move-a-golden gate: ${res.wireHits.length} wire-format path(s) changed, ` +
        `${res.pinHits.length} pinned byte artifact(s) moved with them.`,
    );
    for (const p of res.pinHits) {
      lines.push(`    pin${isStrongPin(p) ? '' : ' (weak)'}: ${p}`);
    }
    return lines.join('\n');
  }

  lines.push('✗ MUST-MOVE-A-GOLDEN GATE FAILED');
  lines.push('');
  if (res.weakPinOnly) {
    lines.push(
      `${res.wireHits.length} wire-format implementation path(s) changed, and every pin that ` +
        'moved with them is WEAK — evidence ABOUT bytes, never the bytes themselves:',
    );
    lines.push('');
    for (const p of res.pinHits) lines.push(`      ~ ${p}  (WEAK pin)`);
    lines.push('');
    lines.push('A tier-local codec test written in the same PR as the encoder it exercises is');
    lines.push('the encoder graded against its own inverse (round-trip class, plan §2 P3) — it');
    lines.push('holds for ANY self-consistent framing, including a wrong one. This is not a');
    lines.push('hypothetical: bd7ec284 changed state-section framing in seven SDKs, co-added');
    lines.push('exactly one such test, reported "SDK-output conformance 46/46", and shipped a');
    lines.push('state section the compiler no longer agreed with. Replaying that commit through');
    lines.push('this gate used to exit 0 on the strength of that one file.');
    lines.push('');
    lines.push('Move a cross-component byte pin as well — one that evidences EACH wire family below');
    lines.push('(the pins each family accepts are listed under it). The strong-pin families are:');
    lines.push('        conformance/sdk-vertical/cases/*/expected-*      (compiler↔SDK vertical pin)');
    lines.push('        conformance/sdk-output/tests/*/expected-*.hex    (cross-SDK locking hex)');
    lines.push('        conformance/tests/**/expected-*                  (compiler golden)');
    lines.push('        conformance/anf-interpreter/expected*/*.json     (cross-tier post-state + outputs)');
    lines.push('        conformance/sdk-bip143/fixtures.json             (cross-tier sighash preimage)');
    lines.push('        conformance/sdk-multi-contract/vectors.json      (TS multi-contract call vector)');
    lines.push('        conformance/sdk-wots-plus-wallet/fixture.json    (cross-SDK WOTS+ wallet helper)');
    lines.push('        conformance/sdk-call/terminal-call.json          (terminal calls; SDK contract files only)');
    lines.push('        conformance/sdk-call/preimage-param-call.json    (SigHashPreimage params; SDK contract files only)');
    lines.push('        conformance/sdk-call/merge-null-args.json        (null per-input merge args; SDK contract files only)');
    lines.push('        conformance/sdk-call/outputs-then-call.json      (a call after CallOptions.outputs; SDK contract files only)');
    lines.push('        conformance/sdk-call/array-outputs-then-call.json (the same with array state; SDK contract files only)');
    lines.push('        conformance/sdk-call/script-code-params.json     (the script part a Sig covers; SDK contract files only)');
    lines.push('        conformance/sdk-call/change-pkh.json              (changeAddress as a pubkey hash; sdk_call.zig only)');
    lines.push('        conformance/sdk-call/binding-variant-spend.json   (nVersion of a call + the ABI field for it; see PIN_PATH_SCOPE)');
    lines.push('        conformance/negatives/f0408-asm-pubkey-width-gate.json (asm() key gate; stack lowerers only)');
    lines.push('        conformance/negatives/f0987-raw-script-multi-output.json (raw_script with several outputs; stack lowerers only)');
    lines.push('        conformance/negatives/f0529-public-constructor.json (--ir constructor marked public; stack lowerers only)');
    lines.push('        conformance/negatives/f0290-artifact-big-int.json (integers past 2^53 - 1 in the artifact; emit.zig only)');
    lines.push('        conformance/witnesses/real-crypto/*.json         (spends + expectedState)');
    lines.push('');
    lines.push('The wire-format path(s) that need it, by family:');
  } else if (res.pinHits.some(isStrongPin)) {
    lines.push(
      `${res.uncoveredFamilies.length} wire-format family(ies) changed and no strong pin able to ` +
        'evidence them moved. Strong pins DID move, but none of them carries bytes of these ' +
        'families (F-0125 — a pin only counts for the families declared in WIRE_FAMILY_PIN_GLOBS):',
    );
    lines.push('');
    for (const p of res.pinHits.filter(isStrongPin)) lines.push(`      ~ ${p}  (does not cover the families below)`);
    lines.push('');
    lines.push('The uncovered family(ies), and the pins that would evidence each:');
  } else {
    lines.push(
      `${res.wireHits.length} wire-format implementation path(s) changed and NOT ONE pinned byte ` +
        'artifact moved with them:',
    );
  }
  lines.push('');
  for (const u of res.uncoveredFamilies) {
    lines.push(`  [${u.family} — ${u.what}]`);
    for (const m of u.paths) lines.push(`      ✗ ${m}`);
    if (u.acceptable === null) {
      lines.push(
        '      NO PIN MAPPING DECLARED for this family — no strong pin can satisfy it. Add an entry ' +
          'to WIRE_FAMILY_PIN_GLOBS in conformance/scripts/wire-format-pr-audit.ts (with the reason ' +
          'that pin carries this family\'s bytes), or use an exception (3) below.',
      );
    } else {
      lines.push(`      accepted pins: ${acceptedPinsText(u.family, u.acceptable)}`);
    }
  }
  lines.push('');
  lines.push('A wire-format change that moves ZERO pinned bytes is untested by definition:');
  lines.push('a co-changed encoder + decoder round-trips cleanly for ANY self-consistent');
  lines.push('framing, including a wrong one. That is exactly how the 2026-08 state-section');
  lines.push('regression shipped green across all seven SDKs.');
  lines.push('');
  lines.push('Do ONE of the following:');
  lines.push('');
  lines.push('  (1) Move a pinned byte artifact in this PR (preferred):');
  lines.push('        conformance/tests/<fixture>/expected-script.hex     (compiler golden)');
  lines.push('        conformance/sdk-output/tests/*/expected-*.hex        (cross-SDK locking hex)');
  lines.push('        conformance/sdk-vertical/cases/*/expected-*          (compiler↔SDK vertical pin)');
  lines.push('        conformance/anf-interpreter/expected*/*.json         (cross-tier post-state + outputs)');
  lines.push('        conformance/sdk-bip143/fixtures.json                 (cross-tier sighash preimage)');
  lines.push('        conformance/sdk-multi-contract/vectors.json          (TS multi-contract call vector)');
  lines.push('        conformance/sdk-wots-plus-wallet/fixture.json        (cross-SDK WOTS+ wallet helper)');
  lines.push('        conformance/sdk-call/terminal-call.json              (terminal calls; SDK contract files only)');
  lines.push('        conformance/sdk-call/preimage-param-call.json        (SigHashPreimage params; SDK contract files only)');
  lines.push('        conformance/sdk-call/merge-null-args.json            (null per-input merge args; SDK contract files only)');
  lines.push('        conformance/sdk-call/outputs-then-call.json          (a call after CallOptions.outputs; SDK contract files only)');
  lines.push('        conformance/sdk-call/array-outputs-then-call.json    (the same with array state; SDK contract files only)');
  lines.push('        conformance/sdk-call/script-code-params.json         (the script part a Sig covers; SDK contract files only)');
  lines.push('        conformance/sdk-call/change-pkh.json                 (changeAddress as a pubkey hash; sdk_call.zig only)');
  lines.push('        conformance/sdk-call/binding-variant-spend.json      (nVersion of a call + the ABI field for it; see PIN_PATH_SCOPE)');
  lines.push('        conformance/negatives/f0408-asm-pubkey-width-gate.json (asm() key gate; stack lowerers only)');
  lines.push('        conformance/negatives/f0987-raw-script-multi-output.json (raw_script with several outputs; stack lowerers only)');
  lines.push('        conformance/negatives/f0529-public-constructor.json (--ir constructor marked public; stack lowerers only)');
  lines.push('        conformance/negatives/f0290-artifact-big-int.json (integers past 2^53 - 1 in the artifact; emit.zig only)');
  lines.push('        conformance/witnesses/real-crypto/*.json             (spends + expectedState)');
  lines.push('      An `input.json`, a runner, a generator or a note is NOT a pin, and a');
  lines.push('      tier-local unit test is only a WEAK pin — it never satisfies this gate');
  lines.push('      on its own (see bd7ec284).');
  lines.push('      If no existing fixture exercises the value class you changed, ADD ONE.');
  lines.push('      "No fixture covers it" is the hole, not the excuse.');
  lines.push('');
  lines.push('  (2) Add a cross-component pin for the primitive you touched — a byte');
  lines.push('      comparison against the OTHER implementation of the format, never');
  lines.push('      `deserialize(serialize(x)) === x` (plan §2 P3).');
  lines.push('');
  lines.push(`  (3) If the change genuinely cannot move any bytes, add an entry to`);
  lines.push(`      ${EXCEPTIONS_REL}:`);
  lines.push('        { "path": "<the file above>",');
  lines.push('          "reason": "why no pinned bytes can move",');
  lines.push('          "date": "YYYY-MM-DD",');
  lines.push(`          "expires": "YYYY-MM-DD",   // <= ${EXCEPTION_MAX_DAYS} days after "date"`);
  lines.push('          "sha256": "<sha256 of that file\'s reviewed content>",');
  lines.push('          "reviewer": "gh:your-handle" }');
  lines.push('      Exceptions are per-exact-path, content-pinned (so they cannot cover the NEXT');
  lines.push('      change to the same file), expiring, printed on every run, reviewed in the diff.');
  lines.push('');
  lines.push('  Checklist + full path list: conformance/README.md → "Encoding-change checklist".');

  return lines.join('\n');
}

// --- Changed-set discovery --------------------------------------------------

function git(root: string, args: string[]): string {
  return execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

/**
 * Resolve the merge-base of `<base>` and HEAD **at run time**.
 *
 * Pass a BRANCH ref (`origin/main`), not a pinned SHA. On a `pull_request` the
 * checkout is `refs/pull/N/merge` — the PR branch already merged with the
 * CURRENT base tip — while `github.event.pull_request.base.sha` is the base tip
 * as of the last sync. Diffing from that stale SHA sweeps in every commit the
 * base advanced by in between, so another PR's regenerated golden lands in this
 * PR's changed set and satisfies the gate for a PR that moved nothing (P1-5).
 */
export function resolveMergeBase(root: string, base: string): string {
  try {
    return git(root, ['merge-base', base, 'HEAD']).trim();
  } catch (e) {
    throw new Error(
      `git merge-base failed for '${base}': ${(e as Error).message.split('\n')[0]}. ` +
        'Ensure the base ref is fetched (checkout with fetch-depth: 0).',
    );
  }
}

function gitChangedFiles(root: string, mergeBase: string): string[] {
  // --diff-filter=ACMRTD keeps Deletions: DELETING a wire-format file is a
  // wire-format change (P2-7 — the old ACMRT filter let a removed serializer
  // contribute no wire hit at all).
  const range = `${mergeBase}..HEAD`;
  let out: string;
  try {
    out = git(root, ['diff', '--name-only', '--diff-filter=ACMRTD', range]);
  } catch (e) {
    throw new Error(
      `git diff failed for range '${range}': ${(e as Error).message.split('\n')[0]}. ` +
        'Ensure the base ref is fetched (checkout with fetch-depth: 0).',
    );
  }
  return out.split('\n').map((s) => s.trim()).filter(Boolean);
}

/**
 * Repository-backed content access: the working tree for "after" (in CI the
 * checkout IS the head commit), the merge-base blob for "before".
 */
function repoContentAccess(root: string, mergeBase: () => string | null): ContentAccess {
  return {
    sha256(path: string): string | null {
      const abs = join(root, path);
      if (!existsSync(abs)) return null;
      try {
        return createHash('sha256').update(readFileSync(abs)).digest('hex');
      } catch {
        return null;
      }
    },
    pinContent(path: string): PinContent | null {
      const base = mergeBase();
      if (!base) return null;
      let before: string | null;
      try {
        before = git(root, ['show', `${base}:${path}`]);
      } catch {
        before = null; // absent at the merge-base ⇒ the file was added
      }
      const abs = join(root, path);
      const after = existsSync(abs) ? readFileSync(abs, 'utf8') : null;
      return { before, after };
    },
  };
}

// --- CLI --------------------------------------------------------------------

interface CliArgs {
  root: string;
  base: string;
  changedFile?: string;
  json?: boolean;
  warnOnly?: boolean;
}

/**
 * The repository top level for `dir`. `git diff --name-only` yields repo-root
 * relative paths and the content access joins them onto `root`, so a root that
 * is a subdirectory (cwd, or an explicit `--root <repo>/conformance`) made every
 * evidence file look absent. Outside a git work tree the directory is used as is.
 */
function repoTopLevel(dir: string): string {
  try {
    const top = execFileSync('git', ['-C', dir, 'rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (top) return top;
  } catch {
    /* not a git work tree */
  }
  return dir;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    root: process.cwd(),
    base: process.env.WIRE_FORMAT_GATE_BASE || 'origin/main',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    // `pnpm run wire-format-audit -- --base X` forwards the bare `--` verbatim.
    if (a === '--') continue;
    else if (a === '--base') args.base = argv[++i]!;
    else if (a === '--root') args.root = resolve(argv[++i]!);
    else if (a === '--changed-file') args.changedFile = argv[++i]!;
    else if (a === '--json') args.json = true;
    else if (a === '--warn-only') args.warnOnly = true;
    else {
      console.error(`Unknown argument: ${a}`);
      process.exit(2);
    }
  }
  args.root = repoTopLevel(args.root);
  return args;
}

/**
 * Run the CLI over an already-parsed argv and return the process exit code.
 * Exported so the gate's own tests can exercise `--changed-file` / `--warn-only`
 * in-process, without a subprocess and without a conditional skip.
 */
export function runCli(argv: string[]): number {
  const args = parseArgs(argv);

  // Resolved once, lazily: `--changed-file` mode is usable in a directory with
  // no base ref at all, and must not crash there — it just cannot content-verify.
  let mergeBase: string | null | undefined;
  const lazyMergeBase = (): string | null => {
    if (mergeBase === undefined) {
      try {
        mergeBase = resolveMergeBase(args.root, args.base);
      } catch {
        mergeBase = null;
      }
    }
    return mergeBase;
  };

  let changed: string[];
  if (args.changedFile) {
    changed = readFileSync(args.changedFile, 'utf8').split('\n');
  } else {
    const base = resolveMergeBase(args.root, args.base);
    mergeBase = base;
    changed = gitChangedFiles(args.root, base);
    if (!args.json) {
      console.log(
        `Wire-format gate: base=${args.base} merge-base=${base.slice(0, 12)} ` +
          `(${changed.length} changed path(s))`,
      );
    }
  }

  const res = auditChangedPaths(changed, {
    exceptions: loadExceptions(args.root),
    content: repoContentAccess(args.root, lazyMergeBase),
  });

  if (args.json) {
    console.log(JSON.stringify(res, null, 2));
  } else if (res.ok) {
    console.log(res.message);
  } else {
    console.error(res.message);
  }

  if (res.ok) return 0;
  if (args.warnOnly) {
    console.error('');
    console.error('(--warn-only: reporting the failure but exiting 0)');
    return 0;
  }
  return 1;
}

// Entry-point check on REAL paths: `import.meta.url` has symlinks resolved, and
// the raw argv[1] does not, so a run through a symlinked directory skipped the
// gate entirely (exit 0, no output) (F-0832).
function invokedDirectly(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}
if (invokedDirectly()) {
  try {
    process.exit(runCli(process.argv.slice(2)));
  } catch (e) {
    console.error(`wire-format-pr-audit: ${(e as Error).message}`);
    process.exit(2);
  }
}
