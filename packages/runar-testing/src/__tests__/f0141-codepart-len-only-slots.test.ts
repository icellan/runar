/**
 * F-0141 (AG-BUG-044): an artifact whose ONLY template slots are
 * `codePartLenSlots` (no `constructorSlots`, no `codeSepIndexSlots`) must
 * still get its `SIZE(_codePart)` length pin patched. Both runar-testing
 * script builders, `TestSmartContract.fromArtifact` (helpers.ts) and
 * `buildLockingScript` (mock-preimage.ts), returned early before the patch
 * step for that shape, so they built a script carrying the template
 * placeholder (00000000), unlike the deploying SDKs.
 *
 * No compiler emits this shape today (the defect is latent). The fixture is a
 * 9-byte script that is only the pin, so the patched value is the script
 * length, 9. TINY_EXPECTED is the Java SDK output for the same artifact; the
 * six other SDK tiers assert the same literal in their own F-0141 tests.
 *
 * Proves: both helpers patch a codePartLenSlots-only artifact.
 * Does not prove: on-chain acceptance (see runar-sdk's
 * f0141-codepart-len-only-slots.test.ts, which deploys and spends).
 */
import { describe, it, expect } from 'vitest';
import type { RunarArtifact } from 'runar-ir-schema';
import { TestSmartContract } from '../helpers.js';
import { buildLockingScript } from '../mock-preimage.js';

const TINY_EXPECTED = '760409000000819c69';

const TINY_ARTIFACT: RunarArtifact = {
  version: 'runar-v1.0.0-rc.1',
  compilerVersion: '1.0.0-rc.1',
  contractName: 'CodePartLenOnly',
  abi: { constructor: { params: [] }, methods: [] },
  script: '760400000000819c69',
  asm: '',
  buildTimestamp: '2026-12-05T00:00:00.000Z',
  codePartLenSlots: [{ byteOffset: 2 }],
};

describe('F-0141: runar-testing patches codePartLenSlots-only artifacts', () => {
  it('TestSmartContract.fromArtifact bakes the code-part length', () => {
    const c = TestSmartContract.fromArtifact(TINY_ARTIFACT, []);
    expect(c.getLockingScriptHex()).toBe(TINY_EXPECTED);
  });

  it('buildLockingScript writes the code-part length', () => {
    expect(buildLockingScript(TINY_ARTIFACT, {}, {})).toBe(TINY_EXPECTED);
  });
});
