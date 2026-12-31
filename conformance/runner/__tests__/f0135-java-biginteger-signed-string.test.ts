import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { ScriptVM } from 'runar-testing';

import { buildSourceTiers, compileHex, judge, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0135 (AG-BUG-039, item 5): `new BigInteger("<signed string>" [, radix])`
// in the .runar.java surface
// ---------------------------------------------------------------------------
//
// java.math.BigInteger(String[, int]) accepts one leading '+' or '-'. The Rust
// tier's Java parser (compilers/rust/src/frontend/parser_java.rs) read the
// string digit by digit, met the sign, gave up, and folded the literal to 0
// with no diagnostic. Measured at 7c76d464f with the real CLIs:
// `assertThat(x == new BigInteger("-100"))` compiled in Rust to `91`
// (OP_NOT, i.e. `x == 0`), so the contract accepted 0 and refused -100. The
// same silent 0 came out for "+7", a signed 77-digit string, "-ff"/16,
// "-101"/2, and for every string that is not a number at all ("", "12a", "-",
// "+-5", " 5") or an out-of-range radix (0, 1, 37, 99). go, python, ruby and
// java fold the signed forms to their value; java refuses every malformed
// string java.math.BigInteger refuses (go, python, ruby accept some, below).
//
// What this file checks, with every available tier's real `source -> hex` CLI:
//   - each tier's script for `assertThat(x == new BigInteger(<arg>))` runs to
//     TRUE on ScriptVM (@bsv/sdk) with x = the value Java's own BigInteger
//     gives <arg> (computed here independently with JS BigInt), and to FALSE
//     with x = 0, x = value + 1 and x = -value. Red on HEAD for rust only.
//   - the -100 case in three positions (assert operand, local, property
//     initializer).
//   - strings java.math.BigInteger rejects are refused (rust: all of them).
//   - control: the script rust emitted at HEAD (`91`) accepts 0 and refuses
//     -100, so the oracle can tell the bug from the fix.
//
// Known open divergences in OTHER tiers, excluded from the strict assertions
// below and NOT fixed by F-0135 (reported to the dispatcher). F-0458 has since
// closed the string-form ones (the signed refusals of zig and ts, "" and " 5"):
// see conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts.
//   - zig: `new BigInteger(s, radix)` used to ignore radix ("100",16 compiled
//     as 100) and refuse hex digits; F-0190 fixed that, so the zig rows of the
//     radix cases now run like every other tier's (locally they fail until
//     compilers/zig/zig-out/bin/runar-zig is rebuilt; CI pins Zig 0.16.0);
//     zig refuses a signed decimal string beyond i64 ("invalid integer",
//     "ParseFailed") -- a refusal, allowed below.
//   - ts: refuses a signed string with a non-10 radix ("Cannot convert 0x-ff",
//     "0x+ff"),
//     allowed below as a refusal; ts compiles new BigInteger("") as 0 and
//     accepts " 5", radix 37 and 99; go accepts radix 37; python and ruby
//     accept " 5". Those tiers are therefore only held to the strings every
//     tier already refuses.
//
// What it does NOT prove: fold modes (the literal is folded at parse time,
// before any optimizer; every checked-in .runar.java was swept through rust
// with fold on and off before/after the fix: no byte moved); a non-literal
// radix argument; the other eight surfaces (none has a `new BigInteger`).

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0135-java-bigint-'));
const SPAWN_TIMEOUT = 240_000;

const BIG = 10n ** 76n + 12345n; // 77 digits, beyond any machine integer

/** [name, constructor arguments as written in Java, value java.math.BigInteger gives them] */
const CASES: [string, string, bigint][] = [
  ['neg100', '"-100"', -100n],
  ['plus7', '"+7"', 7n],
  ['negZero', '"-0"', 0n],
  ['pos100', '"100"', 100n], // control: the unsigned form was always right
  ['negBig77', `"-${BIG}"`, -BIG],
  ['plusBig77', `"+${BIG}"`, BIG],
  ['negHex', '"-ff", 16', -255n],
  ['negHexUpper', '"-FF", 16', -255n],
  ['plusHex', '"+ff", 16', 255n],
  ['hex100', '"100", 16', 256n],
  ['negBin', '"-101", 2', -5n],
  ['negBase36', '"-z", 36', -35n],
];

const RADIX_CASES = new Set(['negHex', 'negHexUpper', 'plusHex', 'hex100', 'negBin', 'negBase36']);

/** (tier, case) pairs where a refusal is tolerated: an open fail-closed gap, never wrong bytes. */
function refusalTolerated(tier: string, name: string): boolean {
  if (tier === 'zig') return name === 'negBig77' || name === 'plusBig77';
  if (tier === 'ts') return ['negHex', 'negHexUpper', 'plusHex', 'negBin', 'negBase36'].includes(name);
  return false;
}

/** Strings java.math.BigInteger rejects that every tier refuses today. */
const REFUSED_BY_ALL = ['"12a"', '"-"', '"+"', '"+-5"', '"--5"', '"5-"', '"ff", 0', '"ff", 1'];
/** Rejected by java.math.BigInteger; rust must refuse, other tiers are open (see header). */
const REFUSED_BY_RUST = ['""', '" 5"', '"ff", 37', '"ff", 99', '"ff", 10'];

function javaSource(arg: string, where: 'assert' | 'local' | 'init'): string {
  const expr = `new BigInteger(${arg})`;
  const field = where === 'init' ? `    @Readonly BigInteger k = ${expr};\n` : '';
  const body =
    where === 'assert'
      ? `assertThat(x == ${expr});`
      : where === 'local'
        ? `BigInteger k = ${expr};\n        assertThat(x == k);`
        : 'assertThat(x == this.k);';
  return `package f0135;

import java.math.BigInteger;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
${field}    Probe() {
        super();
    }

    @Public
    void unlock(BigInteger x) {
        ${body}
    }
}
`;
}

let seq = 0;
function write(src: string): string {
  const dir = join(DIR, `c${seq++}`);
  mkdirSync(dir);
  const path = join(dir, 'Probe.runar.java');
  writeFileSync(path, src);
  return path;
}

/** Bitcoin Script number bytes, independent of every Rúnar tier. */
function scriptNum(n: bigint): number[] {
  if (n === 0n) return [];
  const neg = n < 0n;
  let m = neg ? -n : n;
  const out: number[] = [];
  while (m > 0n) {
    out.push(Number(m & 0xffn));
    m >>= 8n;
  }
  if (out[out.length - 1]! & 0x80) out.push(neg ? 0x80 : 0x00);
  else if (neg) out[out.length - 1]! |= 0x80;
  return out;
}

/** A plain data push of the script number (no small-int opcodes; any push is valid in unlocking). */
function unlockingFor(n: bigint): Uint8Array {
  const b = scriptNum(n);
  if (b.length === 0) return Uint8Array.from([0x00]);
  if (b.length > 75) throw new Error('unexpected push size');
  return Uint8Array.from([b.length, ...b]);
}

const bytesOf = (hex: string): Uint8Array =>
  Uint8Array.from((hex.match(/../g) ?? []).map((x) => parseInt(x, 16)));

const runs = (x: bigint, lockingHex: string): boolean =>
  new ScriptVM().execute(unlockingFor(x), bytesOf(lockingHex)).success;

/** The script accepts exactly `value` among the probes. */
function expectAcceptsOnly(where: string, hex: string, value: bigint): void {
  expect(runs(value, hex), `${where}: refuses x = ${value} (script ${hex.slice(0, 40)})`).toBe(true);
  for (const wrong of new Set([0n, value + 1n, -value])) {
    if (wrong === value) continue;
    expect(runs(wrong, hex), `${where}: accepts x = ${wrong} (script ${hex.slice(0, 40)})`).toBe(false);
  }
}

describe('F-0135: new BigInteger("<signed string>" [, radix]) keeps its value (all 7 tiers, ScriptVM)', () => {
  it('every tier is built (strict in CI, ts + rust locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('ts');
    expect(available.map((t) => t.id)).toContain('rust');
  });

  it('control: the script rust emitted at HEAD for new BigInteger("-100") accepts 0 and refuses -100', () => {
    expect(runs(0n, '91')).toBe(true);
    expect(runs(-100n, '91')).toBe(false);
  });

  for (const [name, arg, value] of CASES) {
    const path = write(javaSource(arg, 'assert'));
    for (const tier of available) {
      it(`${tier.id}: new BigInteger(${arg.length > 30 ? arg.slice(0, 12) + '...' : arg}) is ${name}`, () => {
        if (refusalTolerated(tier.id, name)) {
          const { verdict } = judge(tier, path);
          if (verdict === 'rejected') return;
        }
        const hex = compileHex(tier as Tier, path);
        expectAcceptsOnly(`${tier.id} ${name}`, hex, value);
      }, SPAWN_TIMEOUT);
    }
  }

  for (const where of ['local', 'init'] as const) {
    const path = write(javaSource('"-100"', where));
    for (const tier of available) {
      it(`${tier.id}: new BigInteger("-100") as a ${where === 'init' ? 'property initializer' : 'local'} is -100`, () => {
        expectAcceptsOnly(`${tier.id} ${where}`, compileHex(tier as Tier, path), -100n);
      }, SPAWN_TIMEOUT);
    }
  }

  for (const arg of REFUSED_BY_ALL) {
    const path = write(javaSource(arg, 'assert'));
    for (const tier of available) {
      it(`${tier.id}: new BigInteger(${arg}) is refused`, () => {
        const { verdict } = judge(tier, path);
        expect(verdict, `${tier.id} accepted new BigInteger(${arg})`).toBe('rejected');
      }, SPAWN_TIMEOUT);
    }
  }

  const rust = available.find((t) => t.id === 'rust');
  for (const arg of REFUSED_BY_RUST) {
    it(`rust: new BigInteger(${arg}) is refused with a diagnostic, not compiled as 0`, () => {
      const { verdict, diag } = judge(rust as Tier, write(javaSource(arg, 'assert')));
      expect(verdict, `rust accepted new BigInteger(${arg})`).toBe('rejected');
      expect(diag).toContain("cannot parse 'new BigInteger(");
    }, SPAWN_TIMEOUT);
  }
});
