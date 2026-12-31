import { describe, it, expect } from 'vitest';
import { SmartContract, StatefulSmartContract, assert } from '../runtime/index.js';

// F-1420: `data[i]` on a ByteString in a contract class run as plain TypeScript.
//
// A ByteString is a hex string here, so JavaScript's own `data[0]` is one hex
// digit. The plugin in ../vitest.ts rewrites it to the unsigned value of the
// byte, which throws where the script fails.
//
// TypeScript itself takes no bigint index (TS2538), hence the casts to `any`.
//
// Does not prove: the compiled script, see
// conformance/negatives/f1420-bytestring-index-parity.test.ts.

class Bytes extends StatefulSmartContract {
  cells: bigint[];
  data: string;

  constructor(cells: bigint[] = [10n, 20n], data = '007f80ff') {
    super(cells, data);
    this.cells = cells;
    this.data = data;
  }

  public at(data: any, i: any): any { return data[i]; }
  public own(i: any): any { return this.data[i]; }
  public sum(data: any): any { return data[1n as any] + data[3n as any] * 2n; }
  public isFF(data: any, i: any): any { return data[i] === 255n; }
  public atRaw(data: any): any { return data[(1n >> 1n) as any]; }
  public multiline(data: any): any {
    return data[
      3n as any
    ];
  }
  // A FixedArray keeps its elements, reads and writes.
  public cell(i: any): any { return this.cells[i]; }
  public nested(data: any): any { return data[(this.cells[0n as any]! - 9n) as any]; }
  public store(i: any, v: bigint): void {
    this.cells[i] = v;
    this.cells[i]! += 1n;
    this.cells[i]!++;
  }
  public swap(): void { [this.cells[0], this.cells[1]] = [this.cells[1]!, this.cells[0]!]; }
  public viaCall(m: any, v: any): any { return (this as any)[m](v, 0n); }
}

class Guard extends SmartContract {
  public verify(data: any): void { assert(data[0n as any] < 100n); }
}

describe('F-1420: ByteString index in a contract class', () => {
  const c = new Bytes();

  it('reads the byte unsigned', () => {
    expect([0n, 1n, 2n, 3n].map((i) => c.at('007f80ff', i))).toEqual([0n, 127n, 128n, 255n]);
    expect(c.at('007f80ff', 3)).toBe(255n);
    expect(c.own(2n)).toBe(128n);
    expect(c.sum('007f80ff')).toBe(127n + 510n);
    expect(c.isFF('007f80ff', 3n)).toBe(true);
    expect(c.multiline('007f80ff')).toBe(255n);
    expect(c.nested('007f80ff')).toBe(127n);
    expect(c.viaCall('at', '05')).toBe(5n);
  });

  it('throws where the script fails', () => {
    for (const [data, i] of [['007f80ff', 4n], ['007f80ff', 5n], ['007f80ff', -1n], ['007f80ff', 4294967296n], ['', 0n]] as const) {
      expect(() => c.at(data, i)).toThrow(`index ${i} is outside a ByteString of ${data.length / 2} bytes`);
    }
    expect(() => c.atRaw('0102')).toThrow('non-minimally encoded script number');
    expect(() => new Guard().verify('c8')).toThrow();
    expect(() => new Guard().verify('63')).not.toThrow();
  });

  it('leaves a FixedArray as it is', () => {
    const f = new Bytes();
    expect(f.cell(1n)).toBe(20n);
    f.store(1n, 5n);
    expect(f.cells).toEqual([10n, 7n]);
    f.swap();
    expect(f.cells).toEqual([7n, 10n]);
  });
});
