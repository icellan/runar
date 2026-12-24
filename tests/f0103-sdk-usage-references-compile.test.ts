/**
 * F-0103 (CL-DOC-036, AG-BUG-069): the `examples/sdk-usage/` reference files
 * must be real code against the real contracts and SDKs.
 *
 * The three files (TypeScript, Go, Rust) had drifted from the contracts they
 * document and from the SDKs they claim to use:
 *   - the TS file carried `@ts-nocheck`, which hid calls to Escrow methods
 *     that no longer exist, a 2-argument FungibleToken constructor, and
 *     hand-passed SigHashPreimage arguments the SDK supplies itself;
 *   - the Go file never imported `packages/runar-go`;
 *   - the Rust file hand-assembled locking scripts with the constructor args
 *     in front of the code, and a boolean dispatch tree the compiler does not
 *     emit;
 *   - all three taught `extractLocktime(txPreimage) < this.deadline` for the
 *     Auction (consensus cannot enforce an upper bound on nLockTime) and a
 *     wrong Rabin equation.
 *
 * What this test checks:
 *   1. Each file compiles against the in-tree SDK of its language:
 *      `tsc --noEmit` (examples/sdk-usage/tsconfig.json) and `go vet` (resolved
 *      through the repo go.work) here. For Rust this test only asserts that
 *      the file is wired as the `sdk_usage_rust` `[[example]]` of
 *      `examples/rust`; the compile itself happens in the CI "Rust SDK" job,
 *      whose `cd examples/rust && cargo test` builds every example target. It
 *      is not run here because that crate's cold build is minutes long.
 *   2. Every method name passed to `call` / `prepareCall` is a public method of
 *      the contract whose section it appears in, with the number of user args
 *      the ABI expects (SDK-supplied params excluded, the same rule as
 *      runar-sdk's `isSdkSuppliedParam`), and every constructor call passes
 *      the ABI's constructor arity. Method names are strings and args are
 *      untyped arrays in all three SDKs, so a compiler cannot catch this.
 *   3. None of the specific stale claims the reviewers found survives.
 *
 *   4. The TypeScript and Go references RUN: each deploys and spends all eight
 *      contracts against its tier's MockProvider, which executes every
 *      broadcast's scripts (real signatures, OP_PUSH_TX, covenant hashes).
 *
 * What it does NOT prove: that the Rust reference runs (it is compiled by CI
 * and name/arity-checked here; `cargo run --example sdk_usage_rust` in
 * examples/rust runs it), nor that the prose comments are right beyond the
 * specific stale claims listed below. Python/Zig/Ruby/Java usage references do not
 * exist yet (AG-BUG-069 tail) and are not covered here.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { compile } from 'runar-compiler';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const USAGE_DIR = join(ROOT, 'examples', 'sdk-usage');
const TS_FILE = join(USAGE_DIR, 'sdk-usage-typescript.ts');
const GO_FILE = join(USAGE_DIR, 'sdk-usage-go.go');
const RS_FILE = join(USAGE_DIR, 'sdk-usage-rust.rs');

const CONTRACTS = [
  'examples/ts/p2pkh/P2PKH.runar.ts',
  'examples/ts/escrow/Escrow.runar.ts',
  'examples/ts/stateful-counter/Counter.runar.ts',
  'examples/ts/token-ft/FungibleTokenExample.runar.ts',
  'examples/ts/token-nft/NFTExample.runar.ts',
  'examples/ts/auction/Auction.runar.ts',
  'examples/ts/oracle-price/OraclePriceFeed.runar.ts',
  'examples/ts/covenant-vault/CovenantVault.runar.ts',
];

interface AbiShape {
  ctorArity: number;
  methods: Map<string, number>; // public method -> user-arg count
}

function isSdkSupplied(p: { name: string; type: string }, stateful: boolean): boolean {
  if (p.name.startsWith('_prevOutScript_') || p.name === '_serialisedOutputs') return true;
  return stateful && (
    p.type === 'SigHashPreimage' ||
    p.name === '_changePKH' ||
    p.name === '_changeAmount' ||
    p.name === '_newAmount'
  );
}

function abiOf(rel: string): AbiShape {
  const result = compile(readFileSync(join(ROOT, rel), 'utf8'), { fileName: rel });
  if (!result.artifact) {
    throw new Error(`compile failed for ${rel}: ${result.diagnostics.map((d) => d.message).join('; ')}`);
  }
  const a = result.artifact;
  const stateful = (a.stateFields?.length ?? 0) > 0;
  const methods = new Map<string, number>();
  for (const m of a.abi.methods) {
    if (!m.isPublic) continue;
    methods.set(m.name, m.params.filter((p) => !isSdkSupplied(p, stateful)).length);
  }
  return { ctorArity: a.abi.constructor.params.length, methods };
}

/** Count top-level comma-separated items of the bracketed list opening at `open`. */
function countItems(text: string, open: number): number {
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const stack: string[] = [pairs[text[open]!]!];
  let items = 0;
  let sawToken = false;
  for (let i = open + 1; i < text.length; i++) {
    const c = text[i]!;
    if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      i++;
      while (i < text.length && text[i] !== c) {
        if (text[i] === '\\') i++;
        i++;
      }
      sawToken = true;
      continue;
    }
    if (c in pairs) { stack.push(pairs[c]!); sawToken = true; continue; }
    if (c === stack[stack.length - 1]) {
      stack.pop();
      if (stack.length === 0) return items + (sawToken ? 1 : 0);
      continue;
    }
    if (stack.length === 1 && c === ',') {
      if (sawToken) items++;
      sawToken = false;
      continue;
    }
    if (!/\s/.test(c)) sawToken = true;
  }
  throw new Error(`unterminated list at offset ${open}`);
}

interface Syntax {
  call: RegExp; // group 1 = method name; match ends at the opening bracket
  ctor: RegExp; // match ends at the opening bracket
}

const SYNTAX: Record<string, Syntax> = {
  ts: {
    call: /\.(?:call|prepareCall)\(\s*'(\w+)',\s*\[/g,
    ctor: /new RunarContract\(\s*[\w.]+,\s*\[/g,
  },
  go: {
    call: /\.(?:Call|PrepareCall)\(\s*"(\w+)",\s*\[\]interface\{\}\{/g,
    ctor: /NewRunarContract\(\s*[\w.]+,\s*\[\]interface\{\}\{/g,
  },
  rs: {
    call: /\.(?:call|prepare_call)\(\s*"(\w+)",\s*&\[/g,
    ctor: /RunarContract::new\(\s*[\w.()]+,\s*vec!\[/g,
  },
};

/** Split a file into (contract path, section text) by where each contract is compiled. */
function sections(text: string): Array<{ contract: string; body: string }> {
  const re = /examples\/ts\/[\w-]+\/\w+\.runar\.ts/g;
  const hits = [...text.matchAll(re)];
  return hits.map((m, i) => ({
    contract: m[0],
    body: text.slice(m.index!, i + 1 < hits.length ? hits[i + 1]!.index! : text.length),
  }));
}

function abiDrift(file: string, lang: keyof typeof SYNTAX, abis: Map<string, AbiShape>): string[] {
  const text = readFileSync(file, 'utf8');
  const syn = SYNTAX[lang]!;
  const problems: string[] = [];
  const seenCalls = new Set<string>();
  const seenCtors = new Set<string>();
  for (const { contract, body } of sections(text)) {
    const abi = abis.get(contract);
    if (!abi) { problems.push(`${contract}: not one of the documented contracts`); continue; }
    for (const m of body.matchAll(syn.ctor)) {
      seenCtors.add(contract);
      const n = countItems(body, m.index! + m[0].length - 1);
      if (n !== abi.ctorArity) {
        problems.push(`${contract}: constructor given ${n} args, ABI has ${abi.ctorArity}`);
      }
    }
    for (const m of body.matchAll(syn.call)) {
      seenCalls.add(contract);
      const name = m[1]!;
      const want = abi.methods.get(name);
      if (want === undefined) {
        problems.push(`${contract}: calls '${name}', public methods are [${[...abi.methods.keys()].join(', ')}]`);
        continue;
      }
      const n = countItems(body, m.index! + m[0].length - 1);
      if (n !== want) problems.push(`${contract}: ${name} given ${n} args, ABI expects ${want}`);
    }
  }
  for (const c of CONTRACTS) {
    if (!seenCtors.has(c)) problems.push(`${c}: no constructor call found (section missing?)`);
    if (!seenCalls.has(c)) problems.push(`${c}: no method call found (section missing?)`);
  }
  return problems;
}

/** Claims the reviewers found; each regex names the stale teaching. */
const STALE: Array<[RegExp, string]> = [
  [/@ts-nocheck/, '@ts-nocheck hides type errors'],
  [/releaseBySeller|releaseByArbiter|refundToBuyer|refundByArbiter/, 'deleted Escrow method'],
  [/extractLocktime\([^)]*\)\s*<\s*(this\.)?deadline|locktime\s*<\s*deadline/i, 'upper-bound locktime check is not enforceable'],
  [/s\^2 mod n == m \+ p|sig\^2 mod n == m/i, 'wrong Rabin equation'],
  [/<opPushTxSig>|<sig> <preimage>|Push \[preimage, signature\]|pushes: <preimage> <sig>/, 'spender-pushed OP_PUSH_TX signature (removed by BUG-100)'],
  [/<compiled_code>|args before code/i, 'constructor args placed before the code'],
  [/selector_N|selectors \{:\?\}/, 'nested OP_IF selector dispatch the compiler does not emit'],
];

describe('F-0103: examples/sdk-usage reference files are real code', () => {
  const abis = new Map(CONTRACTS.map((c) => [c, abiOf(c)] as const));

  it('carry none of the stale claims', () => {
    const offenders: string[] = [];
    for (const f of [TS_FILE, GO_FILE, RS_FILE]) {
      const lines = readFileSync(f, 'utf8').split('\n');
      lines.forEach((line, i) => {
        for (const [re, why] of STALE) {
          if (re.test(line)) offenders.push(`${f.slice(ROOT.length + 1)}:${i + 1}: ${why}: ${line.trim()}`);
        }
      });
    }
    expect(offenders).toEqual([]);
  });

  it.each([
    ['ts', TS_FILE],
    ['go', GO_FILE],
    ['rs', RS_FILE],
  ] as const)('%s: method names and arities match the compiled ABIs', (lang, file) => {
    expect(abiDrift(file, lang, abis)).toEqual([]);
  });

  it('TypeScript reference typechecks against the in-tree SDK', () => {
    const r = spawnSync('npx', ['tsc', '--noEmit', '-p', join(USAGE_DIR, 'tsconfig.json')], {
      cwd: ROOT, encoding: 'utf8',
    });
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
  });

  it('TypeScript reference runs end to end against the validating MockProvider', async () => {
    // MockProvider executes every broadcast's scripts (real signatures,
    // OP_PUSH_TX, covenant output hashes), so a section that teaches a wrong
    // call shape fails here, not only on chain.
    const mod = (await import('../examples/sdk-usage/sdk-usage-typescript.ts')) as {
      main: () => Promise<void>;
    };
    const log = console.log;
    const warn = console.warn;
    console.log = () => {};
    console.warn = () => {};
    try {
      await mod.main();
    } finally {
      console.log = log;
      console.warn = warn;
    }
  });

  it('Go reference imports runar-go, passes go vet, and runs', () => {
    const src = readFileSync(GO_FILE, 'utf8');
    expect(src).toMatch(/runar "github\.com\/icellan\/runar\/packages\/runar-go"/);
    const vet = spawnSync('go', ['vet', './sdk-usage-go.go'], { cwd: USAGE_DIR, encoding: 'utf8' });
    expect(vet.error, 'go toolchain not found').toBeUndefined();
    expect(vet.status, `${vet.stdout}\n${vet.stderr}`).toBe(0);
    // ...and runs: every section deploys and spends against the validating
    // runar-go MockProvider.
    const run = spawnSync('go', ['run', './sdk-usage-go.go'], { cwd: USAGE_DIR, encoding: 'utf8' });
    expect(run.status, `${run.stdout}\n${run.stderr}`).toBe(0);
    expect(run.stdout).toContain('All examples completed.');
  });

  it('Rust reference uses runar::sdk and is a compiled [[example]] of examples/rust', () => {
    const src = readFileSync(RS_FILE, 'utf8');
    expect(src).toMatch(/use runar::sdk::/);
    const cargo = readFileSync(join(ROOT, 'examples', 'rust', 'Cargo.toml'), 'utf8');
    expect(cargo).toMatch(
      /\[\[example\]\]\s*\nname = "sdk_usage_rust"\s*\npath = "\.\.\/sdk-usage\/sdk-usage-rust\.rs"/,
    );
  });
});
