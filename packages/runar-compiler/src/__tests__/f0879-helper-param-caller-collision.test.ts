/**
 * F-0879 (CL-GAP-307, DYN-8) — a private helper's PARAMETER that collides with
 * a different variable of the caller.
 *
 * The alpha-rename oracles (n007, n016, n046, n079) rename locals, block-scoped
 * names and properties, but none renames a helper's parameter to a name the
 * caller also uses for something else, and the n051 helpers never collide. The
 * defect that lived in that gap made the inlined helper body read the CALLER's
 * same-named variable: `assert(this.h(y)); assert(x === 5n)` with
 * `private h(x)` accepted x=1,y=5 in every tier, while the alpha-renamed
 * spelling `h(z)` rejected it (5169559c77 vs 51697c559c77).
 *
 * Proves, for the TS tier, fold-on and fold-off: for each shape the colliding
 * spelling compiles to the SAME locking script as the alpha-renamed spelling,
 * and the source-semantics interpreter and the compiled script (ScriptVM) each
 * give the expected verdict on every spend row, for BOTH spellings. Does not
 * prove anything about the other six tiers, a helper parameter that is
 * reassigned inside the helper, or the `.runar.py` DYN-22 rebind surface.
 */
import { describe, it, expect } from 'vitest';
// @ts-expect-error vitest resolves this via alias (runar-testing is not a tsc dep of runar-compiler)
import { runDifferentialExecution } from 'runar-testing';
import { compile } from '../index.js';

interface Shape {
  name: string;
  /** `%P%` is the helper's parameter name. */
  src: string;
  colliding: string;
  rows: Array<[bigint, bigint, boolean]>;
}

const SHAPES: Shape[] = [
  {
    name: 'probe: unused helper parameter named like the caller x',
    src: `class Sh extends SmartContract {
  constructor() { super(); }
  private h(%P%: bigint): boolean { return true; }
  public m(x: bigint, y: bigint) {
    assert(this.h(y));
    assert(x === 5n);
  }
}
`,
    colliding: 'x',
    rows: [[5n, 1n, true], [5n, 5n, true], [1n, 5n, false], [0n, 0n, false]],
  },
  {
    name: 'used helper parameter named like the caller x',
    src: `class Sh extends SmartContract {
  constructor() { super(); }
  private h(%P%: bigint): void { assert(%P% > 3n); }
  public m(x: bigint, y: bigint) {
    this.h(y);
    assert(x === 5n);
  }
}
`,
    colliding: 'x',
    rows: [[5n, 4n, true], [5n, 9n, true], [5n, 2n, false], [5n, 3n, false], [1n, 9n, false], [6n, 9n, false]],
  },
  {
    name: 'helper parameter named like the caller y, called with x',
    src: `class Sh extends SmartContract {
  constructor() { super(); }
  private h(%P%: bigint): boolean { return %P% === 7n; }
  public m(x: bigint, y: bigint) {
    assert(this.h(x));
    assert(y === 2n);
  }
}
`,
    colliding: 'y',
    rows: [[7n, 2n, true], [2n, 7n, false], [7n, 7n, false], [2n, 2n, false]],
  },
];

const spell = (s: Shape, param: string) => s.src.replaceAll('%P%', param);

function hexOf(source: string, disableConstantFolding: boolean): string {
  const r = compile(source, { fileName: 'Sh.runar.ts', disableConstantFolding });
  expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
  return r.scriptHex!;
}

describe('F-0879: helper parameter colliding with a caller variable', () => {
  for (const shape of SHAPES) {
    for (const disable of [true, false]) {
      const mode = disable ? 'fold-off' : 'fold-on';
      it(`${shape.name} [${mode}]: alpha-equivalent and executes identically in both spellings`, () => {
        const colliding = spell(shape, shape.colliding);
        const renamed = spell(shape, 'z');
        expect(hexOf(colliding, disable)).toBe(hexOf(renamed, disable));

        for (const [x, y, accepts] of shape.rows) {
          for (const [label, source] of [['colliding', colliding], ['renamed', renamed]] as const) {
            const r = runDifferentialExecution({
              source,
              fileName: 'Sh.runar.ts',
              method: 'm',
              args: [x, y],
              disableConstantFolding: disable,
            });
            const where = `${label} spelling x=${x} y=${y}`;
            expect(r.interpreterAccepted, `interpreter, ${where}`).toBe(accepts);
            expect(r.vmAccepted, `vm, ${where}`).toBe(accepts);
          }
        }
      });
    }
  }
});
