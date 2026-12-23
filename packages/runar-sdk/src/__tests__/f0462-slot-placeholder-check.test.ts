/**
 * F-0462 — `RunarContract` refuses a slot descriptor that does not describe
 * its template, as `resolveSlotLayout` already does.
 *
 * `buildCodeScript` replaced whatever byte sat at each slot offset, so a
 * corrupted or mismatched artifact deployed a script the compiler never
 * produced, with the funds locked in it.
 *
 * Proves: a slot on a non-zero byte, past the end, at a negative or
 * fractional offset, or sharing an offset is refused, for constructor slots
 * and codeSepIndex slots; an honest descriptor still splices.
 * Does not prove: that a slot on some other `00` byte is the right one, or
 * anything about the other SDKs or chain-loaded code scripts.
 */
import { describe, it, expect } from 'vitest';
import { RunarContract } from '../contract.js';
import type { RunarArtifact } from 'runar-ir-schema';

// 0x51 0x00 0xac: the placeholder is at byte 1. 0x0100 puts a `00` byte at 3.
const artifact = (slots: Partial<RunarArtifact>, script = '5100ac') =>
  ({
    version: 'runar-v0.1.0',
    contractName: 'Slots',
    abi: {
      constructor: { params: [{ name: 'a', type: 'bigint' }, { name: 'b', type: 'bigint' }] },
      methods: [{ name: 'spend', params: [], isPublic: true }],
    },
    script,
    ...slots,
  }) as unknown as RunarArtifact;

const lock = (a: RunarArtifact) => new RunarContract(a, [1n, 2n]).getLockingScript();
const ctorSlot = (byteOffset: number, paramIndex = 0) => ({ paramIndex, byteOffset });

describe('F-0462: template slot validation', () => {
  it('splices an honest descriptor', () => {
    expect(lock(artifact({ constructorSlots: [ctorSlot(1)] }))).toBe('5151ac');
  });

  for (const [what, offset] of [['a non-zero byte', 0], ['past the end', 3], ['negative', -2], ['fractional', 0.5]] as const) {
    it(`refuses a constructor slot on ${what}`, () => {
      // Offsets -2 and 0.5 both slice a `00` out of this script.
      expect(() => lock(artifact({ constructorSlots: [ctorSlot(offset)] }, offset < 0 ? '00ac' : '5007ac')))
        .toThrow(/OP_0 placeholder/);
    });
  }

  it('refuses a codeSepIndex slot on a non-zero byte', () => {
    expect(() => lock(artifact({ codeSepIndexSlots: [{ byteOffset: 0, codeSepIndex: 2 }] })))
      .toThrow(/codeSepIndex slot .*OP_0 placeholder/);
  });

  it('refuses two constructor slots at one offset', () => {
    expect(() => lock(artifact({ constructorSlots: [ctorSlot(1, 0), ctorSlot(1, 1)] })))
      .toThrow(/two template slots at byteOffset 1/);
  });

  it('refuses a constructor slot and a codeSepIndex slot at one offset', () => {
    expect(() =>
      lock(artifact({ constructorSlots: [ctorSlot(1)], codeSepIndexSlots: [{ byteOffset: 1, codeSepIndex: 2 }] })),
    ).toThrow(/two template slots at byteOffset 1/);
  });
});
