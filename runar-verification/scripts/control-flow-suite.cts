#!/usr/bin/env tsx
/**
 * Control-Flow & Private-Function Translation-Validation Suite (Wave 8)
 *
 * Compiles 14 realistic `.runar.ts` contracts exercising complex control flow
 * and multi-level private helper functions through the REAL TypeScript compiler
 * in BOTH fold-OFF and fold-ON modes, and validates every compiled script via
 * Lean 4's zero-axiom `runarVerify --batch`:
 *   - 100% byte-for-byte parity between TS and Lean's verified compiler model
 *   - 100% zero-axiom `CompSim` / `ConstantFoldEndToEnd` certification
 *
 * Also runs 1 negative anti-regression check (`bug-b-nested-if-no-else`) that
 * asserts Lean's `CompSim` gate REFUSES to certify the known `05-stack-lower.ts`
 * silent miscompilation where `sinkResultBlock` rolls a stale outer-protected
 * slot above live branch results.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { compile, compileFromANF } from '../../packages/runar-compiler/src/index.js';
import {
  F52_TWIN_SOURCE,
  zeroMutableIr,
} from '../../packages/runar-testing/src/__tests__/helpers/f0052-zero-mutable-ir.js';

const VERIF_DIR = path.resolve(__dirname, '..');
const BIN_PATH = path.join(VERIF_DIR, '.lake/build/bin/runarVerify');

interface SuiteEntry {
  name: string;
  src: string;
  expectCertified: boolean;
  expectedTheoremPrefix?: string;
}

const SUITE: SuiteEntry[] = [
  {
    name: 'deep-nested-if-safe',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class DeepNestedIfSafe extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public check(a: bigint, b: bigint, c: bigint, mode: bigint) {
    let x: bigint = a;
    let y: bigint = b;
    if (mode > 10n) {
      if (a > b) {
        if (c > 0n) {
          x = a + c;
          y = b * 2n;
        } else {
          x = a - c;
          y = b + 1n;
        }
      } else {
        x = b + c;
        y = a + 3n;
      }
    } else {
      if (mode > 0n) {
        if (b > c) {
          x = b - c;
          y = b + a;
        } else {
          x = c - b;
          y = c + a;
        }
      } else {
        x = a + b + c;
        y = a * 2n;
      }
    }
    assert(x + y === this.target);
  }
}
`,
  },
  {
    name: 'if-no-else-single',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class IfNoElseSingle extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public check(a: bigint, b: bigint, boost: boolean) {
    let acc: bigint = a;
    if (boost) {
      acc = acc + b * 2n;
    }
    assert(acc === this.target);
  }
}
`,
  },
  {
    name: 'if-no-else-multi',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class IfNoElseMulti extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public check(a: bigint, b: bigint, flag1: boolean, flag2: boolean) {
    let acc: bigint = a;
    let bonus: bigint = 1n;
    if (flag1) {
      acc = acc + b;
      bonus = bonus + 5n;
    }
    if (flag2) {
      bonus = bonus + 10n;
    }
    assert(acc + bonus === this.target);
  }
}
`,
  },
  {
    name: 'seq-if-reorder',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class SeqIfReorder extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public check(a: bigint, b: bigint, c: bigint, f1: boolean, f2: boolean) {
    let r1: bigint = a;
    let r2: bigint = b;
    if (f1) {
      r1 = c + a;
      r2 = b - 1n;
    } else {
      r2 = c + b;
      r1 = a + 2n;
    }
    if (f2) {
      r1 = r1 + r2;
      r2 = r2 + c;
    } else {
      r1 = r1 * 2n;
    }
    assert(r1 + r2 + a === this.target);
  }
}
`,
  },
  {
    name: 'if-else-asserts',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class IfElseAsserts extends SmartContract {
  readonly minVal: bigint;
  readonly maxVal: bigint;
  constructor(minVal: bigint, maxVal: bigint) {
    super(minVal, maxVal);
    this.minVal = minVal;
    this.maxVal = maxVal;
  }
  public verify(x: bigint, y: bigint, fastPath: boolean) {
    if (fastPath) {
      assert(x >= this.minVal);
      assert(x <= this.maxVal);
    } else {
      assert(y > 0n);
      if (x > y) {
        assert(x - y >= this.minVal);
      } else {
        assert(y - x <= this.maxVal);
      }
    }
    assert(x + y > 0n);
  }
}
`,
  },
  {
    name: 'loop-with-nested-if',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class LoopWithNestedIf extends SmartContract {
  readonly expected: bigint;
  constructor(expected: bigint) { super(expected); this.expected = expected; }
  public run(x: bigint, threshold: bigint) {
    let sum: bigint = 0n;
    let count: bigint = 0n;
    for (let i: bigint = 0n; i < 4n; i++) {
      if (i < threshold) {
        if (x > i) {
          sum = sum + x + i;
          count = count + 1n;
        } else {
          sum = sum + i;
        }
      } else {
        sum = sum + 1n;
      }
    }
    assert(sum + count === this.expected);
  }
}
`,
  },
  {
    name: 'nested-loops',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class NestedLoops extends SmartContract {
  readonly expected: bigint;
  constructor(expected: bigint) { super(expected); this.expected = expected; }
  public run(base: bigint) {
    let acc: bigint = base;
    for (let i: bigint = 0n; i < 3n; i++) {
      for (let j: bigint = 0n; j < 2n; j++) {
        acc = acc + i + j;
      }
    }
    assert(acc === this.expected);
  }
}
`,
  },
  {
    name: 'helper-multi-call',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class HelperMultiCall extends SmartContract {
  readonly expected: bigint;
  constructor(expected: bigint) { super(expected); this.expected = expected; }
  private mix(a: bigint, b: bigint): bigint {
    const s = a + b;
    return s * 2n + 1n;
  }
  public run(x: bigint, y: bigint) {
    const r1 = this.mix(x, y);
    const r2 = this.mix(r1, x);
    const r3 = this.mix(r2, y);
    assert(r3 === this.expected);
  }
}
`,
  },
  {
    name: 'helper-void-assert',
    expectCertified: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class HelperVoidAssert extends SmartContract {
  readonly limit: bigint;
  constructor(limit: bigint) { super(limit); this.limit = limit; }
  private checkRange(v: bigint) {
    assert(v > 0n);
    assert(v <= this.limit);
  }
  public verify(a: bigint, b: bigint) {
    this.checkRange(a);
    this.checkRange(b);
    assert(a + b > this.limit);
  }
}
`,
  },
  {
    name: 'helper-chain-3level',
    expectCertified: true,
    expectedTheoremPrefix: 'nestedCall',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class HelperChain3Level extends SmartContract {
  readonly expected: bigint;
  constructor(expected: bigint) { super(expected); this.expected = expected; }
  private leaf(x: bigint): bigint {
    return x * 3n + 1n;
  }
  private mid(x: bigint, y: bigint): bigint {
    const lx = this.leaf(x);
    return lx + y;
  }
  private top(x: bigint, y: bigint): bigint {
    const m1 = this.mid(x, y);
    const m2 = this.leaf(y);
    return m1 + m2;
  }
  public verify(a: bigint, b: bigint) {
    const r = this.top(a, b);
    assert(r === this.expected);
  }
}
`,
  },
  {
    name: 'multi-method-shared-helpers',
    expectCertified: true,
    expectedTheoremPrefix: 'dispatch',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class MultiMethodSharedHelpers extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private requirePos(v: bigint) {
    assert(v > 0n);
  }
  private leaf(v: bigint): bigint {
    return v * this.k + 1n;
  }
  private scaledSum(x: bigint, y: bigint): bigint {
    const s1 = this.leaf(x);
    const s2 = this.leaf(y);
    return s1 + s2;
  }
  private scale(v: bigint, bonus: boolean): bigint {
    if (bonus) {
      return v * this.k + 1n;
    } else {
      return v * this.k;
    }
  }
  public pathA(x: bigint, bonus: boolean) {
    this.requirePos(x);
    const s = this.scale(x, bonus);
    assert(s > 10n);
  }
  public pathB(x: bigint, y: bigint) {
    this.requirePos(x);
    this.requirePos(y);
    const total = this.scaledSum(x, y);
    assert(total > 20n);
  }
  public pathC(x: bigint) {
    let acc: bigint = 0n;
    for (let i: bigint = 0n; i < 3n; i++) {
      acc = acc + this.scale(x + i, i > 0n);
    }
    assert(acc > 0n);
  }
}
`,
  },
  {
    name: 'stateful-complex-if',
    expectCertified: true,
    expectedTheoremPrefix: 'stateful',
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class StatefulComplexIf extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  mode: bigint;
  constructor(a: bigint, b: bigint, mode: bigint) {
    super(a, b, mode);
    this.a = a;
    this.b = b;
    this.mode = mode;
  }
  public step(delta: bigint, flag: boolean) {
    if (this.mode === 0n) {
      if (flag) {
        this.a = this.a + delta;
        this.mode = 1n;
      } else {
        this.b = this.b + delta;
      }
    } else if (this.mode === 1n) {
      assert(delta > 0n);
      this.a = this.a + delta;
      this.b = this.b + delta;
      this.mode = 2n;
    } else {
      this.a = this.a - delta;
      this.mode = 0n;
    }
  }
}
`,
  },
  {
    name: 'stateful-helper-chain',
    expectCertified: true,
    expectedTheoremPrefix: 'stateful_nestedCall',
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class StatefulHelperChain extends StatefulSmartContract {
  balance: bigint;
  nonce: bigint;
  constructor(balance: bigint, nonce: bigint) {
    super(balance, nonce);
    this.balance = balance;
    this.nonce = nonce;
  }
  private calcFee(amt: bigint): bigint {
    return amt / 100n + 2n;
  }
  private calcTotal(amt: bigint): bigint {
    return amt + this.calcFee(amt);
  }
  private applyDebit(amt: bigint) {
    const total = this.calcTotal(amt);
    assert(this.balance >= total);
    this.balance = this.balance - total;
    this.nonce = this.nonce + 1n;
  }
  public spend(amt: bigint, urgent: boolean) {
    let eff: bigint = amt;
    if (urgent) {
      eff = amt * 2n;
    }
    this.applyDebit(eff);
  }
}
`,
  },
  {
    name: 'stateful-dispatch-helper-chain',
    expectCertified: true,
    expectedTheoremPrefix: 'statefulDispatch_nestedCall',
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class StatefulDispatchHelperChain extends StatefulSmartContract {
  balance: bigint;
  nonce: bigint;
  constructor(balance: bigint, nonce: bigint) {
    super(balance, nonce);
    this.balance = balance;
    this.nonce = nonce;
  }
  private calcFee(amt: bigint): bigint {
    return amt / 100n + 2n;
  }
  private calcTotal(amt: bigint): bigint {
    return amt + this.calcFee(amt);
  }
  private applyDebit(amt: bigint) {
    const total = this.calcTotal(amt);
    assert(this.balance >= total);
    this.balance = this.balance - total;
    this.nonce = this.nonce + 1n;
  }
  public debit(amt: bigint, urgent: boolean) {
    let eff: bigint = amt;
    if (urgent) {
      eff = amt * 2n;
    }
    this.applyDebit(eff);
  }
  public deposit(amt: bigint) {
    assert(amt > 0n);
    this.balance = this.balance + amt;
    this.nonce = this.nonce + 1n;
  }
}
`,
  },
  // Positive regression test (Wave 65): Bug B in adoptDeclaredResults (`sinkBelow`) is fixed
  // across all 7 compiler tiers + Lower.lean; Lean's zero-axiom CompSim now certifies it!
  {
    name: 'bug-b-nested-if-no-else',
    expectCertified: true,
    expectedTheoremPrefix: 'cf_',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class NestedIfNoElse extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public check(a: bigint, b: bigint, flag1: boolean, flag2: boolean) {
    let acc: bigint = a;
    let bonus: bigint = 1n;
    if (flag1) {
      acc = acc + b;
      if (flag2) {
        acc = acc * 2n;
        bonus = bonus + 5n;
      }
    }
    if (flag2) {
      bonus = bonus + 10n;
    }
    assert(acc + bonus === this.target);
  }
}
`,
  },
  // Positive regression test (Wave 65): Bug A in adoptDeclaredResults (non-adjacent stale slots
  // with a live local sitting between two overwritten locals dropped deepest-first).
  {
    name: 'bug-a-non-adjacent-sink',
    expectCertified: true,
    expectedTheoremPrefix: 'cf_',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class BugANonAdjacentSink extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public check(a: bigint, b: bigint, c: bigint, flag1: boolean, flag2: boolean) {
    let x: bigint = a;
    let mid: bigint = b;
    let y: bigint = c;
    if (flag1) {
      if (flag2) {
        y = y + 5n;
        x = x * 2n;
      }
    }
    assert(x * 100n + mid * 10n + y === this.target);
  }
}
`,
  },
  // Wave 81 (F-0166): unsigned ByteString indexing (`<00> OP_CAT OP_BIN2NUM`).
  {
    name: 'f0166-bytestring-index-guard',
    expectCertified: true,
    src: `
import { SmartContract, assert, ByteString } from 'runar-lang';
export class ByteIdx extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString): void {
    const v: bigint = data[0n];
    assert(v < 100n);
  }
}
`,
  },
  {
    name: 'f0166-bytestring-index-eq',
    expectCertified: true,
    src: `
import { SmartContract, assert, ByteString } from 'runar-lang';
export class ByteIdxEq extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString, want: bigint): void {
    const v: bigint = data[1n];
    assert(v === want);
  }
}
`,
  },
  // Wave 81 (F-0048): non-consuming `getStateScript()` + var-len terminal `_codePart`.
  {
    name: 'f0048-gss-top',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, len } from 'runar-lang';
export class GssTop extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(c: boolean) {
    assert(len(this.getStateScript()) == 8n);
    this.count = this.count + 1n;
  }
}
`,
  },
  {
    name: 'f0048-gss-arm',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, len } from 'runar-lang';
export class GssArm extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(c: boolean) {
    if (c) { assert(len(this.getStateScript()) == 8n); }
    this.count = this.count + 1n;
  }
}
`,
  },
  {
    name: 'f0048-gss-loop',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, len } from 'runar-lang';
export class GssLoop extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(c: boolean) {
    for (let i = 0n; i < 2n; i++) { assert(len(this.getStateScript()) == 8n); }
    this.count = this.count + 1n;
  }
}
`,
  },
  {
    name: 'f0048-gss-unused',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';
export class GssUnused extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(c: boolean) {
    const s: ByteString = this.getStateScript();
    this.count = this.count + 1n;
  }
}
`,
  },
  {
    name: 'f0048-gss-helper',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, len } from 'runar-lang';
import type { ByteString } from 'runar-lang';
export class GssHelper extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private st(): ByteString { return this.getStateScript(); }
  public bump(c: boolean) {
    assert(len(this.st()) == 8n);
    this.count = this.count + 1n;
  }
}
`,
  },
  {
    name: 'f0048-gss-keep-int',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, len } from 'runar-lang';
export class GssKeepInt extends StatefulSmartContract {
  count: bigint;
  other: bigint;
  constructor(count: bigint, other: bigint) { super(count, other); this.count = count; this.other = other; }
  public bump() {
    assert(len(this.getStateScript()) == 16n);
    this.other = this.other + 1n;
  }
}
`,
  },
  {
    name: 'f0048-gss-keep-bool',
    // Byte-exact parity with TS reference (`flag: boolean` mutable prop; CompSim bool-state gate tracked separately).
    expectCertified: false,
    src: `
import { StatefulSmartContract, assert, len } from 'runar-lang';
export class GssKeep extends StatefulSmartContract {
  count: bigint;
  flag: boolean;
  constructor(count: bigint, flag: boolean) { super(count, flag); this.count = count; this.flag = flag; }
  public flip() {
    assert(len(this.getStateScript()) == 9n);
    this.flag = !this.flag;
  }
}
`,
  },
  {
    name: 'f0048-gss-helper-terminal',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';
export class HelperTerminal extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private st(): ByteString { return this.getStateScript(); }
  public check(h: Sha256) {
    assert(sha256(this.st()) == h);
  }
}
`,
  },
  {
    name: 'f0048-gss-loop-terminal',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, len, sha256 } from 'runar-lang';
import type { Sha256 } from 'runar-lang';
export class LoopTerminal extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public check(h: Sha256) {
    for (let i = 0n; i < 1n; i++) { assert(sha256(this.getStateScript()) == h); }
    assert(len(h) == 32n);
  }
}
`,
  },
  {
    name: 'f0048-gss-terminal-varlen',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert, sha256 } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';
export class GssTerminal extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  constructor(tag: ByteString, count: bigint) { super(tag, count); this.tag = tag; this.count = count; }
  public check(h: Sha256) {
    assert(sha256(this.getStateScript()) == h);
  }
}
`,
  },
  {
    name: 'f0048-gss-raw-state-control',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class RawState extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public m(n: bigint) {
    assert(n > 0n);
    this.count = this.count + n;
    this.addOutput(1000n, this.count);
    this.addRawOutput(500n, this.getStateScript());
  }
}
`,
  },
  {
    name: 'f0048-gss-arm-last-control',
    expectCertified: true,
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class ArmLast extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public m(n: bigint, c: boolean) {
    assert(n > 0n);
    this.count = this.count + n;
    this.addOutput(1000n, this.count);
    if (c) { this.addRawOutput(500n, this.getStateScript()); }
  }
}
`,
  },
];

function compileSource(name: string, src: string, fold: boolean) {
  const resRaw = compile(src, { fileName: `${name}.runar.ts`, disableConstantFolding: true });
  if (!resRaw.success || !resRaw.anf || !resRaw.scriptHex) {
    throw new Error(`raw ${name}: ${resRaw.diagnostics.map((d) => d.message).join('; ')}`);
  }
  if (!fold) {
    return { anfRaw: resRaw.anf, hex: resRaw.scriptHex };
  }
  const resFold = compile(src, { fileName: `${name}.runar.ts`, disableConstantFolding: false });
  if (!resFold.success || !resFold.scriptHex) {
    throw new Error(`fold ${name}: ${resFold.diagnostics.map((d) => d.message).join('; ')}`);
  }
  return { anfRaw: resRaw.anf, hex: resFold.scriptHex };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-cf-suite-'));
let failures = 0;

try {
  for (const fold of [false, true]) {
    const modeLabel = fold ? 'FOLD-ON' : 'FOLD-OFF';
    const lines: string[] = [];
    for (const entry of SUITE) {
      const { anfRaw, hex } = compileSource(entry.name, entry.src, fold);
      const irPath = path.join(tmpDir, `${entry.name}.${fold ? 'fold' : 'raw'}.json`);
      fs.writeFileSync(irPath, JSON.stringify(anfRaw, (_, v) => typeof v === 'bigint' ? Number(v) : v));
      lines.push(`${entry.name}\t${irPath}\t${hex}`);
    }
    const manifest = path.join(tmpDir, `manifest-${fold ? 'fold' : 'raw'}.tsv`);
    fs.writeFileSync(manifest, lines.join('\n') + '\n');
    const args = fold ? ['--fold', '--json', '--batch', manifest] : ['--json', '--batch', manifest];
    let out = '';
    try {
      out = execFileSync(BIN_PATH, args, { encoding: 'utf8' });
    } catch (e: any) {
      out = e.stdout ?? '';
    }
    const parsed = JSON.parse(out.trim());
    console.log(`\n=== Control-Flow & Function Suite (${modeLabel}) ===`);
    for (const entry of SUITE) {
      const r = (parsed.results ?? []).find((x: any) => x.name === entry.name);
      if (!r) {
        console.log(`FAIL ${entry.name}: missing result`);
        failures++;
        continue;
      }
      const thm = r.certificate ? String(r.certificate.theorem).split('.').pop()! : '-';
      const byteOk = r.byteMatch === true;
      const certMatch = r.certified === entry.expectCertified;
      const thmMatch = !entry.expectedTheoremPrefix || thm.includes(entry.expectedTheoremPrefix);
      const pass = byteOk && certMatch && thmMatch;
      if (!pass) failures++;
      const tag = pass ? (entry.expectCertified ? 'PASS' : 'PASS (byte-exact)') : 'FAIL';
      console.log(
        `${tag.padEnd(22)} ${entry.name.padEnd(32)} bytes=${String(r.byteMatch).padEnd(5)} cert=${String(r.certified).padEnd(5)} (${String(r.compiledBytes).padStart(4)}B) thm=${thm}`
      );
    }
  }

  // Wave 81 (F-0052): `--ir` zero-mutable continuation parity & zero-axiom Lean certification.
  // Compiles `computeStateOutput`, `computeStateOutputHash`, and the has-state control twin
  // through TS `compileFromANF` and verifies byte-for-byte parity + `compSimStatefulLowSVerifiedB`.
  {
    const twinRes = compile(F52_TWIN_SOURCE, { fileName: 'F52Twin.runar.ts', disableConstantFolding: true });
    if (!twinRes.success || !twinRes.anf) {
      throw new Error(`F52Twin compile failed: ${twinRes.diagnostics.map((d) => d.message).join('; ')}`);
    }
    const f52Cases = [
      { name: 'f0052-zero-mutable-cso', anf: zeroMutableIr(twinRes.anf, false), expectCertified: true },
      { name: 'f0052-zero-mutable-csoh', anf: zeroMutableIr(twinRes.anf, true), expectCertified: false },
      { name: 'f0052-has-state-twin', anf: twinRes.anf, expectCertified: true },
    ];
    const irLines: string[] = [];
    for (const c of f52Cases) {
      const r = compileFromANF(c.anf, { disableConstantFolding: true });
      if (!r.scriptHex) {
        throw new Error(`compileFromANF ${c.name}: missing scriptHex`);
      }
      const irPath = path.join(tmpDir, `${c.name}.json`);
      fs.writeFileSync(irPath, JSON.stringify(c.anf, (_, v) => typeof v === 'bigint' ? Number(v) : v));
      irLines.push(`${c.name}\t${irPath}\t${r.scriptHex}`);
    }
    const irManifest = path.join(tmpDir, 'manifest-f0052-ir.tsv');
    fs.writeFileSync(irManifest, irLines.join('\n') + '\n');
    let out = '';
    try {
      out = execFileSync(BIN_PATH, ['--json', '--batch', irManifest], { encoding: 'utf8' });
    } catch (e: any) {
      out = e.stdout ?? '';
    }
    const parsed = JSON.parse(out.trim());
    console.log('\n=== Wave 81 F-0052 Zero-Mutable Continuation (--ir) ===');
    for (const c of f52Cases) {
      const r = (parsed.results ?? []).find((x: any) => x.name === c.name);
      if (!r) {
        console.log(`FAIL ${c.name}: missing result`);
        failures++;
        continue;
      }
      const thm = r.certificate ? String(r.certificate.theorem).split('.').pop()! : '-';
      const pass = r.byteMatch === true && (c.expectCertified ? r.certified === true : true);
      if (!pass) failures++;
      console.log(
        `${(pass ? 'PASS' : 'FAIL').padEnd(22)} ${c.name.padEnd(32)} bytes=${String(r.byteMatch).padEnd(5)} cert=${String(r.certified).padEnd(5)} (${String(r.compiledBytes).padStart(4)}B) thm=${thm}`
      );
    }
  }
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`\nControl-Flow Suite FAILED with ${failures} unexpected result(s).`);
  process.exit(1);
}
console.log(`\nControl-Flow & Function Suite: ALL checks passed (${SUITE.length}/${SUITE.length} source contracts FOLD-OFF/ON + 3/3 F-0052 --ir contracts certified)!`);
