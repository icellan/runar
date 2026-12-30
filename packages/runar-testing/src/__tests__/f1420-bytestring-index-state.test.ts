import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { computeNewStateAndDataOutputs } from 'runar-sdk';
import type { ANFProgram } from 'runar-ir-schema';
import { runStatefulSpend } from '../oracle/real-crypto-execution.js';

// F-1420: a stateful contract that stores `data[i]`.
//
// The TypeScript SDK's ANF interpreter computes the next state without the
// caller passing `newState`, and the compiled covenant accepts that state on the
// real Spend engine. Where there is no byte at `i` the interpreter throws. The
// other six SDKs pin the same vectors in their own suites; the script's side of
// the refusals is in conformance/negatives/f1420-bytestring-index-parity.test.ts.

const SOURCE = `import { StatefulSmartContract, ByteString } from 'runar-lang';
class ByteStore extends StatefulSmartContract {
  out: bigint;
  constructor(out: bigint) { super(out); this.out = out; }
  public read(data: ByteString, i: bigint) { this.out = data[i]; }
}`;
const FILE = 'ByteStore.runar.ts';
const VALUES = [[0n, 0n], [1n, 127n], [2n, 128n], [3n, 255n]] as const;

describe('F-1420: state written from a ByteString index', () => {
  for (const [i, value] of VALUES) {
    it(`byte ${i} is ${value} in the SDK's state and on chain`, async () => {
      const r = await runStatefulSpend({
        source: SOURCE, fileName: FILE, method: 'read', args: ['007f80ff', i], constructorArgs: [7n], signerKey: 'alice',
      });
      expect(r.vmAccepted, r.vmError).toBe(true);
      expect(r.continuationState?.['out']).toBe(value);
    });
  }

  it('the SDK interpreter throws where the script fails', () => {
    const anf = compile(SOURCE, { fileName: FILE }).artifact!.anf as unknown as ANFProgram;
    for (const [data, i] of [['007f80ff', 4n], ['007f80ff', 5n], ['007f80ff', -1n], ['007f80ff', 4294967296n], ['', 0n]] as const) {
      expect(() => computeNewStateAndDataOutputs(anf, 'read', { out: 7n }, { data, i }, [7n]))
        .toThrow(`index ${i} is outside a ByteString of ${data.length / 2} bytes`);
    }
  });
});
