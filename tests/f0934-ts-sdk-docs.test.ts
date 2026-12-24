/**
 * F-0934: TS SDK docs contradicted the code.
 *
 *  - anf-interpreter-contract.md said every interpreter returns `undefined` for
 *    a builtin it does not model and "all seven agree" (TS throws; Ruby, Rust and
 *    Zig refuse; Go, Java and Python return nothing), claimed all three modes
 *    exist in all seven SDKs (its own table says two), pointed at a "Tiering"
 *    section that does not exist, and said a passing on-chain-authoritative run
 *    "guarantees the on-chain VM will accept the call".
 *  - runar-sdk/README.md said MockProvider.broadcast returns a fake txid and does
 *    not register a TransactionData entry (it returns the real txid and
 *    registers one), said the TS SDK ships no MockSigner (it does), and named
 *    only RPCProvider as needing Buffer in a browser (canonicalJson and
 *    verifyEnvelope did too; see the executed test
 *    packages/runar-sdk/src/__tests__/f0934-envelope-without-buffer.test.ts).
 *
 * Proves: the premises hold in the source (TS default arm throws; MockProvider
 * registers the transaction; MockSigner is exported; no Buffer use remains in
 * canonical-json.ts / envelope.ts), and the docs no longer carry the quoted
 * false statements.
 * Does not prove: that the other six SDKs' fall-through behaviour is exactly as
 * the corrected prose says beyond what the sources show; other README claims.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const flat = (s: string) => s.replace(/\s*\n\s*/g, ' ');

describe('F-0934: premises in the source', () => {
  it('the TS ANF interpreter refuses a builtin it does not model', () => {
    expect(read('packages/runar-sdk/src/anf-interpreter.ts')).toMatch(
      /ANF interpreter does not model the builtin/,
    );
  });
  it('MockProvider.broadcast registers the transaction under its real txid', () => {
    const t = read('packages/runar-sdk/src/providers/mock.ts');
    expect(t).toMatch(/this\.transactions\.set\(txid, txToTransactionData\(txid, tx\)\)/);
  });
  it('MockSigner is exported from the TS SDK', () => {
    expect(read('packages/runar-sdk/src/index.ts')).toMatch(/MockSigner/);
  });
  it('canonical-json.ts and envelope.ts do not use Buffer', () => {
    expect(read('packages/runar-ir-schema/src/canonical-json.ts')).not.toMatch(/\bBuffer\b/);
    expect(read('packages/runar-sdk/src/envelope.ts')).not.toMatch(/\bBuffer\b/);
  });
});

describe('F-0934: anf-interpreter-contract.md', () => {
  const doc = flat(read('packages/runar-sdk/docs/anf-interpreter-contract.md'));
  it('does not say every interpreter returns undefined for an unmodelled builtin', () => {
    expect(doc).not.toMatch(/falls through to a default that returns `undefined`/);
    expect(doc).not.toMatch(/All seven interpreters agree on this default/);
  });
  it('does not claim all three modes exist in all seven SDKs', () => {
    expect(doc).not.toMatch(/all three available across all seven SDKs/i);
    expect(doc).not.toMatch(/Every SDK ships the same three execution modes/);
  });
  it('does not point at a Tiering section that does not exist', () => {
    if (/Tiering/.test(doc)) expect(read('packages/runar-sdk/docs/anf-interpreter-contract.md')).toMatch(/^#+ .*Tiering/m);
  });
  it('does not guarantee on-chain acceptance of a passing run', () => {
    expect(doc).not.toMatch(/a passing run guarantees the on-chain VM/);
  });
});

describe('F-0934: runar-sdk README', () => {
  const readme = read('packages/runar-sdk/README.md');
  it('does not say MockProvider.broadcast skips the TransactionData entry or returns a fake txid', () => {
    expect(readme).not.toMatch(/deterministic fake txid/);
    expect(readme).not.toMatch(/does \*?not\*? register a `TransactionData`/);
    expect(readme).not.toMatch(/`MockProvider\.getTransaction\(txid\)` throws after `broadcast`/);
  });
  it('does not say the TS SDK has no MockSigner', () => {
    expect(readme).not.toMatch(/does \*\*not\*\* ship a separate `MockSigner`/);
  });
  it('the browser note names canonicalJson / verifyEnvelope as Buffer-free and RPCProvider as the Buffer user', () => {
    const i = readme.indexOf('**Browser support.**');
    expect(i).toBeGreaterThan(-1);
    const note = readme.slice(i, i + 900);
    expect(note).toMatch(/RPCProvider/);
    expect(note).toMatch(/canonicalJson/);
  });
});
