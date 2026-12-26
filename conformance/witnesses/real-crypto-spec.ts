/**
 * Spec model and literal decoders for `witnesses/real-crypto/<fixture>.json`.
 *
 * Shared by `real-crypto-execution.test.ts` (fold-ON execution) and
 * `fold-equivalence.test.ts` (fold-OFF replay on the committed golden, F-0106)
 * so the two lanes decode every spec identically. Moved here verbatim from
 * `real-crypto-execution.test.ts`; see the DIALECT WARNING on `scalar`.
 */
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { testKey, type StatelessArg } from '../../packages/runar-testing/src/index.js';

const TESTS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'tests');

export interface Spec {
  fixture: string;
  kind: 'stateless-signed' | 'stateful' | 'precompiled-hex';
  /** precompiled-hex: sha256 pins of the committed goldens it executes. */
  goldenHashes?: Record<string, string>;
  signerKey?: string;
  constructorArgs?: unknown;
  spends: SpendSpec[];
}
export interface SpendSpec {
  method: string;
  args: unknown[];
  expect: 'accept' | 'reject';
  note?: string;
  // stateless
  checkInterpreter?: boolean;
  // stateful
  signerKey?: string;
  constructorArgs?: unknown;
  lockTime?: number;
  /** nSequence for every input of the call tx. Unset = the SDK default
   *  (0xfffffffe when `lockTime` is non-zero, else 0xffffffff). Set it to model
   *  an all-final transaction, whose nLockTime consensus ignores entirely. */
  sequence?: number;
  satoshis?: number;
  /** Satoshis the deploy locks (F-024 value-conservation specs). */
  deploySatoshis?: number;
  tamperOutput?: boolean;
  /** N-045: build the call with an attacker SDK that believes these
   *  fixed-width types have these byte widths (see `attackerFieldWidths` in
   *  real-crypto-execution.ts), so the covenant's own width check rejects. */
  attackerFieldWidths?: Record<string, number>;
  /** N-051: claim a truncated `_codePart` ending at a 0x6a inside a baked
   *  readonly value (see `truncatedCodePart` in real-crypto-execution.ts). */
  truncatedCodePart?: { within: string; at: number };
  /** F-134-FU: build the call as an attacker who skips the SDK's local ANF
   *  pre-check and commits this continuation state (see `attackerNewState` in
   *  real-crypto-execution.ts). Only for a `cryptoNearMiss` reject: the row
   *  also asserts the default SDK path still refuses the same call. */
  attackerNewState?: Record<string, unknown>;
  /** Independent, hand-authored expected continuation state after an accepted
   *  stateful spend (audit #4). Property → scalar ("1n" | true | "0x.."). The
   *  on-chain state decoded from the call tx MUST equal this — accept/reject
   *  cannot catch a state-transition miscompile that is self-consistent between
   *  the SDK-built output and the covenant. Required for every stateful accept
   *  spend unless `noContinuation` or `noStateCheck` is set. */
  expectedState?: Record<string, unknown>;
  /** Stateful accept of a TERMINAL method (F-1345): the call must leave no
   *  output that carries the contract (see `assertNoContinuation`). Takes the
   *  place of `expectedState`; setting both is refused. */
  noContinuation?: true;
  /** Opt out of the state-value check (justify in `note`) — only for a stateful
   *  accept whose continuation genuinely carries no decodable state. Requires
   *  a non-empty `issue` field alongside `note` (audit P2-3) — a free opt-out
   *  with no residual accounting is exactly the hole this check exists to
   *  keep loud. Nothing uses it today; `coverage-claims.test.ts` pins the
   *  count at 0. */
  noStateCheck?: boolean;
  /** Mandatory when `noStateCheck` is set — see above. */
  issue?: string;
  /** Stateful accept only: read the EXECUTED deploy locking script back
   *  through the SDK's `matchesArtifact` / `extractConstructorArgs` (see
   *  `checkArtifactReadback`). */
  artifactReadback?: ArtifactReadback;
  // both
  cryptoNearMiss?: boolean;
  /** precompiled-hex or stateless-signed reject: the engine error must match
   *  this (case-insensitive) regex, pinning the FAILURE CLASS and not just the
   *  verdict. */
  vmErrorPattern?: string;
  /** Stateful accept only: the slot layout and slot-excised template hash of
   *  the EXECUTED deployment (see `checkTemplateHash`). */
  templateHash?: TemplateHashPin;
}

/**
 * F-1345: an accepted terminal spend must not re-create the contract in ANY
 * output. Throws when one does, and when the oracle reported nothing (a rejected
 * or tampered spend), so the check cannot pass on missing evidence.
 */
export function assertNoContinuation(
  label: string,
  r: { contractOutputs?: number[]; continuationState?: Record<string, unknown> | null },
): void {
  if (r.contractOutputs === undefined) {
    throw new Error(`${label}: "noContinuation" needs an accepted, untampered spend`);
  }
  if (r.contractOutputs.length > 0 || r.continuationState) {
    throw new Error(
      `${label}: "noContinuation" is set, but the contract is re-created at output(s) ` +
        `[${r.contractOutputs.join(', ')}] with state ${JSON.stringify(r.continuationState, (_k, v) =>
          typeof v === 'bigint' ? `${v}n` : v)}`,
    );
  }
}

/** Resolve the `.runar.ts` source for a fixture. */
export function loadSource(fixture: string): { source: string; fileName: string } {
  const cfg = JSON.parse(readFileSync(join(TESTS_DIR, fixture, 'source.json'), 'utf-8'));
  const rel: string | undefined = cfg.sources?.['.runar.ts'] ?? cfg.path;
  if (!rel) throw new Error(`no .runar.ts source in ${fixture}/source.json`);
  const p = resolve(join(TESTS_DIR, fixture), rel);
  return { source: readFileSync(p, 'utf-8'), fileName: p.split('/').pop()! };
}

export const hexBytes = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex.startsWith('0x') ? hex.slice(2) : hex, 'hex'));

/** Placeholder object like {"$pubkey":"alice"}. */
export function placeholder(v: unknown): { tag: string; key: string } | null {
  if (v && typeof v === 'object' && !Array.isArray(v)) {
    const keys = Object.keys(v as object);
    if (keys.length === 1 && keys[0]!.startsWith('$')) {
      return { tag: keys[0]!.slice(1), key: (v as Record<string, string>)[keys[0]!]! };
    }
  }
  return null;
}

/**
 * Decode a scalar literal: "27n"→bigint, "0x.."→hex string, bool passthrough,
 * bare string→hex byte payload.
 *
 * DIALECT WARNING — this is NOT interchangeable with `decodeCtor`/`decodeArg`
 * in witnesses/differential.test.ts. That harness reads `witnesses/*.json` and
 * REJECTS a bare (un-prefixed) string; this one reads `witnesses/real-crypto/`
 * and accepts it as hex, which its specs rely on ("deadbeef", a 20-byte PKH of
 * zeros, "00"/"01"). The two spec sets are disjoint directories, so no single
 * file is decoded both ways — but a spec COPIED between the directories will
 * decode differently (or throw). Keep bare-hex literals in real-crypto/ and
 * 0x-prefixed literals in witnesses/, or convert on the move.
 */
export function scalar(v: unknown): bigint | boolean | string {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string') {
    if (/^-?\d+n$/.test(v)) return BigInt(v.slice(0, -1));
    if (v.startsWith('0x')) return v.slice(2);
    return v; // bare hex string (byte payload) — see DIALECT WARNING above
  }
  throw new Error(`unencodable scalar ${JSON.stringify(v)}`);
}

/**
 * Decode an `expectedState` VALUE, which unlike a constructor arg may be an
 * array: a `FixedArray<T, N>` property is expanded into N scalar slots by pass
 * 3b and regrouped by the artifact assembler, so the decoded continuation state
 * hands it back as a real array (R-094).
 *
 * Nested arrays decode too — `FixedArray<FixedArray<T, A>, B>` regroups into an
 * array of arrays — so the recursion is not speculative.
 */
export function stateValue(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stateValue);
  return scalar(v);
}

/**
 * D25: `{"$spentOutpointHash": "deploy:0"}` = sha256(spent outpoint as BIP-143
 * serializes it: deploy txid in wire order || vout u32 LE). Computed here from
 * the outpoint the call tx's input 0 spends (pinned to deploy:0 by the oracle's
 * auditCallShape), NOT from the SDK's derived state, so a wrong hidden-field
 * value written by the covenant or the SDK cannot match it.
 */
export function spentOutpointHash(which: string, deployTxid: string | undefined): string {
  if (which !== 'deploy:0') throw new Error(`$spentOutpointHash: only "deploy:0" is supported, got ${which}`);
  if (!deployTxid || !/^[0-9a-f]{64}$/.test(deployTxid)) throw new Error('$spentOutpointHash: no deploy txid');
  const wire = Buffer.concat([Buffer.from(deployTxid, 'hex').reverse(), Buffer.from([0, 0, 0, 0])]);
  return createHash('sha256').update(wire).digest('hex');
}

/** Resolve constructor args (record for stateless, array for stateful). */
export function resolveCtorRecord(raw: unknown): Record<string, bigint | boolean | string> {
  const out: Record<string, bigint | boolean | string> = {};
  for (const [k, v] of Object.entries((raw ?? {}) as Record<string, unknown>)) {
    const ph = placeholder(v);
    if (ph?.tag === 'pubkey') out[k] = testKey(ph.key).pubKey;
    else if (ph?.tag === 'pkh') out[k] = testKey(ph.key).pubKeyHash;
    else out[k] = scalar(v);
  }
  return out;
}
export function resolveCtorArray(raw: unknown): (bigint | boolean | string)[] {
  return ((raw ?? []) as unknown[]).map((v) => {
    const ph = placeholder(v);
    if (ph?.tag === 'pubkey') return testKey(ph.key).pubKey;
    if (ph?.tag === 'pkh') return testKey(ph.key).pubKeyHash;
    return scalar(v);
  });
}

/** Resolve stateless method args (sig → SignMarker, pubkey/pkh → bytes).
 *  F-0233: `{"$preimage": "spend" | "other-tx"}` is a real BIP-143 preimage and
 *  `{"$p256sig": "<private scalar hex>"}` a real P-256 signature over it; the
 *  runner fills in both, see PreimageMarker and P256SignMarker. */
export function resolveStatelessArgs(raw: unknown[]): StatelessArg[] {
  return raw.map((v) => {
    const ph = placeholder(v);
    if (ph?.tag === 'sig') return { signWith: ph.key };
    if (ph?.tag === 'preimage') {
      if (ph.key !== 'spend' && ph.key !== 'other-tx') throw new Error(`$preimage: unknown value ${ph.key}`);
      return { preimageOf: ph.key };
    }
    if (ph?.tag === 'p256sig') {
      if (!/^[0-9a-f]{64}$/.test(ph.key)) throw new Error('$p256sig: need a 32-byte private scalar in hex');
      return { p256SignWith: ph.key };
    }
    if (ph?.tag === 'pubkey') return hexBytes(testKey(ph.key).pubKey);
    if (ph?.tag === 'pkh') return hexBytes(testKey(ph.key).pubKeyHash);
    const s = scalar(v);
    return typeof s === 'string' ? hexBytes(s) : s;
  });
}

/** Resolve stateful method args (null passthrough, pubkey → hex string). */
export function resolveStatefulArgs(raw: unknown[]): unknown[] {
  return raw.map((v) => {
    if (v === null) return null;
    const ph = placeholder(v);
    if (ph?.tag === 'pubkey') return testKey(ph.key).pubKey;
    if (ph?.tag === 'pkh') return testKey(ph.key).pubKeyHash;
    return scalar(v);
  });
}

/** Hex bytes written as one literal, a placeholder, or a list of either. */
export type HexParts = string | Record<string, string> | (string | Record<string, string>)[];
export function hexOf(v: HexParts): string {
  if (Array.isArray(v)) return v.map(hexOf).join('');
  const ph = placeholder(v);
  if (ph?.tag === 'pubkey') return testKey(ph.key).pubKey;
  if (ph?.tag === 'pkh') return testKey(ph.key).pubKeyHash;
  if (typeof v === 'string' && /^([0-9a-f]{2})*$/.test(v)) return v;
  throw new Error(`not a hex literal or placeholder: ${JSON.stringify(v)}`);
}

/** One change to the executed script, at a DEPLOYED byte offset. `was` is
 *  what must already be there (hand-derived from the artifact's template
 *  offsets and the deploy args); `with` replaces exactly those bytes. */
export interface ScriptEdit {
  at: number;
  was: HexParts;
  with: HexParts;
}
export interface ArtifactReadback {
  /** What extractConstructorArgs must return for the executed script. */
  constructorArgs: Record<string, unknown>;
  /** Byte where the code part ends; the OP_RETURN (0x6a) must sit there. */
  codePartByteLength: number;
  /** Hand-derived bytes at hand-derived deployed offsets, checked as-is. */
  holds: { at: number; was: HexParts }[];
  /** Scripts no deployment of this artifact produces: matchesArtifact must
   *  return false for every one. `extractThrows`: extractConstructorArgs must
   *  refuse it with MalformedScriptError. `dropStateTail`: cut the script at
   *  codePartByteLength (the code part with no OP_RETURN and no state). */
  notDeployments: { name: string; edits?: ScriptEdit[]; dropStateTail?: boolean; extractThrows?: boolean }[];
}

export interface TemplateHashPin {
  /** hash256 of the code part with every constructor slot's value bytes cut
   *  out, push headers kept. Derived offline from the compiler's template
   *  (`artifact.script` with the excised placeholder bytes removed), not
   *  from slot-layout.ts. */
  hash256: string;
  /** Byte where the code part ends; the OP_RETURN (0x6a) must sit there. */
  codePartByteLength: number;
  /** Every constructor slot, at its DEPLOYED offset: `was` is the hand-derived
   *  bytes deploy writes there, `pushHeaderBytes` how many of them are a
   *  push header (kept in the hash) rather than value (cut). */
  slots: { param: string; at: number; was: string; encoding: string; pushHeaderBytes: number }[];
}
