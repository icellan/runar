// ---------------------------------------------------------------------------
// #243: tools that build arguments or state outside call() import the SDK's own
// parameter rules from the package root instead of keeping copies that drift.
// ---------------------------------------------------------------------------

import { describe, it, expect } from 'vitest';
import * as RunarSdk from '../index.js';
import { assertFixedWidthValue } from '../state.js';
import { isAutoInjectedWitnessParam, isSdkSuppliedParam } from '../sdk-params.js';

describe('#243: parameter checks exported from the runar-sdk root', () => {
  it('exports the same functions the SDK uses internally', () => {
    expect(RunarSdk.assertFixedWidthValue).toBe(assertFixedWidthValue);
    expect(RunarSdk.isSdkSuppliedParam).toBe(isSdkSuppliedParam);
    expect(RunarSdk.isAutoInjectedWitnessParam).toBe(isAutoInjectedWitnessParam);
  });

  it('assertFixedWidthValue accepts the declared width and refuses any other', () => {
    expect(() => RunarSdk.assertFixedWidthValue('ab'.repeat(33), 'PubKey', 'owner')).not.toThrow();
    expect(() => RunarSdk.assertFixedWidthValue('ab'.repeat(32), 'PubKey', 'owner')).toThrow(
      /owner \(PubKey\) must be exactly 33 bytes of hex, got 32 bytes/,
    );
    expect(() => RunarSdk.assertFixedWidthValue('ab', 'ByteString', 'note')).not.toThrow();
  });

  it('isSdkSuppliedParam separates SDK-supplied params from user args', () => {
    const preimage = { name: 'txPreimage', type: 'SigHashPreimage' };
    expect(RunarSdk.isSdkSuppliedParam(preimage, true)).toBe(true);
    expect(RunarSdk.isSdkSuppliedParam(preimage, false)).toBe(false);
    expect(RunarSdk.isSdkSuppliedParam({ name: '_prevOutScript_0', type: 'ByteString' }, false)).toBe(true);
    expect(RunarSdk.isSdkSuppliedParam({ name: 'sig', type: 'Sig' }, true)).toBe(false);
  });

  it('isAutoInjectedWitnessParam matches only the intent witnesses', () => {
    expect(RunarSdk.isAutoInjectedWitnessParam('_serialisedOutputs')).toBe(true);
    expect(RunarSdk.isAutoInjectedWitnessParam('_changePKH')).toBe(false);
  });
});
