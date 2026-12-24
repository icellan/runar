/**
 * F-1206 (CX-DOC-024): AttributedToken's header said `attestor`, `category` and
 * `batchId` are "baked at deploy" and inherited byte-for-byte through the code
 * part. `batchId` is readonly but no method reads it, so the compiler eliminates
 * it: it is not in the locking script and no verifier can read it on-chain. The
 * existing CompanionVerifier.test.ts already pins exactly two constructor slots.
 *
 * Proves: the attribute list the header documents as travelling in the code part
 * equals the names of the compiled artifact's constructorSlots, and the header,
 * the `batchId` field comment and the split comment no longer put `batchId` among
 * the inherited on-chain attributes. Also executes the claim: changing `batchId`
 * does not change the locking script.
 * Does not prove: anything about a design that WOULD commit `batchId` (the
 * example does not), or that no emitted byte moved (comment edits only; IR, hex
 * and source map are compared before and after outside this test).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract } from 'runar-sdk';
import { BOB, CHARLIE } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TOKEN = 'examples/ts/companion-verifier/AttributedToken.runar.ts';
const source = readFileSync(join(ROOT, TOKEN), 'utf8');
const normalize = (s: string) => s.replace(/\n\s*(\*(?!\/)|\/\/)/g, ' ').replace(/\s+/g, ' ');
const text = normalize(source);

const artifact = compile(source, { fileName: 'AttributedToken.runar.ts' }).artifact!;
const slotNames = (artifact.constructorSlots ?? []).map((s) => s.name).sort();

/** Backticked names in the "Attributes travel in the code part" bullet, up to the first sentence end. */
function documentedOnChainAttributes(): string[] {
  const m = text.match(/\*\*Attributes travel in the code part\.\*\* (.*?\.) /);
  expect(m, 'header bullet "Attributes travel in the code part."').not.toBeNull();
  return [...m![1]!.matchAll(/`([A-Za-z]+)`/g)].map((x) => x[1]!).sort();
}

describe('F-1206: the documented on-chain attributes are the compiled constructor slots', () => {
  it('the artifact commits exactly attestor and category', () => {
    expect(slotNames).toEqual(['attestor', 'category']);
  });

  it('the header lists exactly those attributes as travelling in the code part', () => {
    expect(documentedOnChainAttributes()).toEqual(slotNames);
  });

  it('batchId is described as not on-chain in the header, its field comment and split', () => {
    expect(text).toMatch(/`batchId` is NOT one/);
    expect(text).toMatch(/Constructor metadata only/);
    expect(text).not.toMatch(/Readonly, inherited by all children/);
    expect(text).not.toMatch(/attestor\/category\/batchId are inherited/);
    expect(text).toMatch(/attestor\/category are inherited automatically/);
  });

  it('changing batchId does not change the locking script (so it is not inherited on-chain)', () => {
    const script = (batchId: string) =>
      new RunarContract(artifact, [BOB.pubKey, 10n, 1n, CHARLIE.pubKey, 1n, batchId]).getLockingScript();
    expect(script('deadbeef')).toBe(script('00'));
    expect(script('deadbeef')).toBe(script('ff'.repeat(32)));
  });
});
