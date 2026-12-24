/**
 * Testing-gap remediation plan Phase A2 (reviewer #1, TG-001): machine-checked
 * gate on the always-ack `MockProvider` escape hatches introduced by Phase
 * A1 (`disableBroadcastValidation`, `newAlwaysAckMockProvider`,
 * `{ validateBroadcasts: false }`, `enableBroadcastValidation(false)`).
 *
 * A test file may only use one of those escape hatches if it has a matching
 * entry in `always-ack-allowlist.json`. This keeps the allowlist honest in
 * both directions: it fails on unlisted always-ack usage (someone quietly
 * re-disabling the fund-safety net) AND on stale entries (a file that no
 * longer needs always-ack, or that was deleted) — so the list can only
 * shrink over time, per the plan's success criterion.
 *
 * SCOPE (P1-4): this gate governs `MockProvider` ONLY. A test can still
 * hand-roll an inline `Provider` object whose `broadcast()` acks anything
 * (e.g. `issue-107-broadcaster-injection.test.ts`'s inline broadcaster) —
 * that is real Provider-interface test surface unrelated to `MockProvider`'s
 * C8 validation, and this gate has no visibility into it. Passing this gate
 * means "no unlisted MockProvider always-ack usage", not "every broadcast in
 * this package's test suite is validated".
 *
 * Known gaps (F-0082). Helper tracking covers ONLY named declarations called
 * by name: `function`, `class` (any member), and `const|let|var`, in the same
 * file or imported by a relative `import { .. } from` (named, renamed or
 * namespace). These are NOT tracked, so a file that opts out through them is
 * not flagged:
 *   - default exports (`export default ..` imported under another name),
 *     named re-exports (`export { mk } from './x.js'`) and `export *` barrels;
 *   - dynamic `await import(..)`, and `.mts` / `.cts` files (only `*.ts` is
 *     scanned);
 *   - names built at run time (`'validate' + 'Broadcasts'`), and hand-rolled
 *     providers or subclasses that override `broadcast()` (SCOPE above);
 *   - code inside a template literal's `${..}` (template bodies are skipped
 *     whole), e.g. `` `${p.enableBroadcastValidation(off)}` ``;
 *   - unicode-escaped identifiers, which are not decoded, e.g.
 *     `p.enableBroadcastValidation(off)`.
 * The lexer is hand-written and does not parse JavaScript; what it guarantees
 * is narrower than "fails closed on every mis-lex". The file is flagged rather
 * than trusted when: a '..' / ".." string or a regex literal runs into a
 * newline or the end of the file; a skipped regex body names a hatch; or a `/`
 * after `)` / `}` (lexed as a division) could also start a regex, on the same
 * line, whose body holds a quote, backtick, backslash or `[`, or whose closing
 * `/` is followed by `/` or `*`, i.e. where the two readings disagree about
 * where strings and comments are. Other mis-lexes are not detected.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync, existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const PACKAGE_ROOT = join(__dirname, '../..');
const SRC_DIR = join(PACKAGE_ROOT, 'src');
const ALLOWLIST_PATH = join(__dirname, 'always-ack-allowlist.json');
/** The escape hatches' own implementation (`disableBroadcastValidation()`
 * literally assigns `this.validateBroadcasts = false`, and
 * `newAlwaysAckMockProvider` is its own declaration site) — not a usage
 * site, and scanning it would make the gate permanently un-satisfiable. */
const MOCK_PROVIDER_PATH = join(SRC_DIR, 'providers', 'mock.ts');

// P1-4: match the bare-identifier assignment form (`x.validateBroadcasts =
// false`), not just the constructor-options object-literal form
// (`{ validateBroadcasts: false }`) the original `:` -only pattern missed.
const ALWAYS_ACK_PATTERN =
  /disableBroadcastValidation|newAlwaysAckMockProvider|validateBroadcasts\s*[:=]\s*false|enableBroadcastValidation\(\s*false\s*\)/;

interface AllowlistEntry {
  file: string;
  reason: string;
  category: 'structure-only' | 'negative-api' | 'fixture-shape' | 'pending-a3';
  /** P0-1: required when the file's contents match `FUND_PATH_PATTERN`
   * (i.e. it calls `.deploy(`/`.call(`/`finalizeCall(` somewhere) — a
   * specific explanation of why the always-ack-using test doesn't actually
   * launder an unverified transaction (e.g. it independently re-verifies
   * script rejection via its own `Spend` replay, or the artifact under test
   * can never be script-valid for ANY call so there is no real spend to
   * protect). Prefer fixing the test over adding this field — see the
   * `$comment` on the JSON file. */
  fundPathJustification?: string;
}

interface Allowlist {
  $comment: string;
  entries: AllowlistEntry[];
}

/** P0-1: a real fund-movement call site — `RunarContract.deploy()`,
 * `.call()`, or `.finalizeCall()`. An allowlisted file whose contents match
 * this needs a `fundPathJustification` (the plan's rule that fund-path
 * deploy/call tests must not be allowlisted, machine-checked). */
const FUND_PATH_PATTERN = /\.deploy\(|\.call\(|finalizeCall\(/;

/**
 * P0-1 ratchet: the allowlist may only shrink. Lower this constant whenever
 * an entry is removed; never raise it to make a new addition pass — if a
 * new file genuinely needs always-ack, that is a sign to reconsider the
 * test, not to spend down the ratchet.
 */
const MAX_ALLOWLIST_ENTRIES = 9;

function readAllowlist(): Allowlist {
  return JSON.parse(readFileSync(ALLOWLIST_PATH, 'utf-8')) as Allowlist;
}

// P1-4: every `.ts` file under `src/`, not just `*.test.ts`/`*.spec.ts` — a
// non-test-named helper (e.g. a future `src/__tests__/helpers.ts` exporting
// `makeProvider()`) that quietly disables validation was previously
// invisible to this scan, and so was every test file that imported it.
function listTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...listTsFiles(full));
    } else if (/\.ts$/.test(name)) {
      out.push(full);
    }
  }
  return out;
}

/** Files (repo-package-relative, e.g. "src/__tests__/foo.test.ts") that use
 * at least one always-ack escape hatch. Excludes this audit file itself —
 * it names the escape hatches in prose/regex source, not in a call site,
 * and auditing itself would be a meaningless self-referential entry —
 * and `providers/mock.ts`, the escape hatches' own declaration site. */
// F-0082: the regex alone missed falsy values other than the literal
// `false`, bracket access by name, non-literal arguments to
// `enableBroadcastValidation`, and helpers defined in one file and imported
// by another. The token checks below catch those; ALWAYS_ACK_PATTERN stays so
// the scan is a superset of what it was.
const HATCH_IDENTS = new Set(['disableBroadcastValidation', 'newAlwaysAckMockProvider']);
const FLAG = 'validateBroadcasts';
const ENABLE = 'enableBroadcastValidation';

/** kind: 'i' identifier, 's' string literal, 'p' punctuation. */
interface Tok {
  kind: 'i' | 's' | 'p';
  text: string;
}

/** Keywords after which a `/` starts a regex literal, not a division. */
const REGEX_AFTER = new Set([
  'return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await',
]);

/** Identifiers, string literals and punctuation, with comments and regex
 * literals dropped. `desync` is set when a '..' / ".." string or a regex runs
 * into a newline or the end of the file: the lexer has lost track of where
 * code is, so the caller must treat the file as flagged (fail closed), not
 * trust the tokens after that point. */
function regexReadingHidesCode(src: string, i: number): boolean {
  // read src[i..] as a regex literal, on this line only, as `lex` would
  let inClass = false;
  let j = i + 1;
  while (j < src.length && src[j] !== '\n' && (inClass || src[j] !== '/')) {
    if (src[j] === '\\') j++;
    else if (src[j] === '[') inClass = true;
    else if (src[j] === ']') inClass = false;
    j++;
  }
  if (src[j] !== '/') return false; // no closer on this line: not a regex
  // a quote, backtick, backslash or `[` in the body, or a `/` / `*` right
  // after the closer, is where the division reading opens a string or comment
  return /['"`\\[]/.test(src.slice(i + 1, j)) || src[j + 1] === '/' || src[j + 1] === '*';
}

function lex(src: string): Tok[] & { desync?: boolean } {
  const out: Tok[] & { desync?: boolean } = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    const prev = out[out.length - 1];
    if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (c === '/' && src[i + 1] === '*') {
      const close = src.indexOf('*/', i + 2);
      i = close < 0 ? src.length : close + 2;
    } else if (
      c === '/' &&
      (prev === undefined || (prev.kind === 'p' && !')]}'.includes(prev.text)) || (prev.kind === 'i' && REGEX_AFTER.has(prev.text)))
    ) {
      // regex literal: up to the next unescaped `/` outside a [...] class
      let inClass = false;
      const start = i;
      i++;
      while (i < src.length && src[i] !== '\n' && (inClass || src[i] !== '/')) {
        if (src[i] === '\\') i++;
        else if (src[i] === '[') inClass = true;
        else if (src[i] === ']') inClass = false;
        i++;
      }
      // the regex/division guess can be wrong: never let a skipped body
      // hide a hatch name
      if (src[i] !== '/' || /BroadcastValidation|validateBroadcasts|newAlwaysAckMockProvider/.test(src.slice(start, i))) {
        out.desync = true;
      }
      i++;
      while (i < src.length && /[a-z]/.test(src[i]!)) i++;
    } else if (c === '"' || c === "'" || c === '`') {
      let text = '';
      i++;
      while (i < src.length && src[i] !== c) {
        if (c !== '`' && src[i] === '\n') break;
        if (src[i] === '\\') text += src[i++];
        text += src[i++];
      }
      if (src[i] !== c) out.desync = true;
      i++;
      out.push({ kind: 's', text });
    } else if (/[\w$]/.test(c)) {
      // identifiers and number literals (a number before `/` is a division)
      const start = i;
      while (i < src.length && /[\w$]/.test(src[i]!)) i++;
      out.push({ kind: 'i', text: src.slice(start, i) });
    } else {
      if (c === '/' && prev?.kind === 'p' && ')}'.includes(prev.text) && regexReadingHidesCode(src, i)) {
        // F-0082 r3: a `/` after `)` / `}` is lexed as a division, but it may
        // start a regex. If the regex reading would make the division reading
        // open a string or comment, the two readings disagree about where code
        // is: fail closed.
        out.desync = true;
      }
      if (!/\s/.test(c)) out.push({ kind: 'p', text: c });
      i++;
    }
  }
  return out;
}

const at = (t: Tok[], i: number, kind: Tok['kind'], text: string): boolean =>
  t[i]?.kind === kind && t[i]?.text === text;

/** True when tokens [lo, hi) opt out of broadcast validation by themselves. */
function directHit(t: Tok[], lo: number, hi: number): boolean {
  for (let i = lo; i < hi; i++) {
    const { kind, text } = t[i]!;
    if (kind === 'p') continue;
    if (HATCH_IDENTS.has(text)) return true;
    // `validateBroadcasts` anywhere except `: true` / `= true` ending the
    // expression (so `true && false` is not taken for a literal true)
    const ends = i + 3 >= t.length || [',', ';', '}', ')'].some((p) => at(t, i + 3, 'p', p));
    if (text === FLAG && !((at(t, i + 1, 'p', ':') || at(t, i + 1, 'p', '=')) && at(t, i + 2, 'i', 'true') && ends)) {
      return true;
    }
    // `enableBroadcastValidation` anywhere except `()` / `(true)`
    if (
      text === ENABLE &&
      !(at(t, i + 1, 'p', '(') && (at(t, i + 2, 'p', ')') || (at(t, i + 2, 'i', 'true') && at(t, i + 3, 'p', ')'))))
    ) {
      return true;
    }
  }
  return false;
}

/** `function name(..) { .. }`, `class Name { .. }` and `const|let|var name
 * = ..;` spans -> [lo, hi). A class counts as one helper: any member of it
 * that opts out makes every use of the class name a use of the helper. */
function declarations(t: Tok[]): Map<string, [number, number]> {
  const out = new Map<string, [number, number]>();
  for (let i = 0; i + 1 < t.length; i++) {
    const isFn = (at(t, i, 'i', 'function') || at(t, i, 'i', 'class')) && t[i + 1]!.kind === 'i';
    const isVar =
      (at(t, i, 'i', 'const') || at(t, i, 'i', 'let') || at(t, i, 'i', 'var')) &&
      t[i + 1]!.kind === 'i' &&
      at(t, i + 2, 'p', '=');
    if (!isFn && !isVar) continue;
    let depth = 0;
    let j = i + 2;
    for (; j < t.length; j++) {
      const p = t[j]!.kind === 'p' ? t[j]!.text : '';
      if ('({['.includes(p) && p) depth++;
      else if (')}]'.includes(p) && p) {
        depth--;
        if (isFn && p === '}' && depth === 0) break;
      } else if (isVar && p === ';' && depth === 0) break;
    }
    if (!out.has(t[i + 1]!.text)) out.set(t[i + 1]!.text, [i + 2, Math.min(j + 1, t.length)]);
  }
  return out;
}

/** Local name -> [resolved file, exported name]; namespace imports use '*'. */
function imports(t: Tok[], file: string): Map<string, [string, string]> {
  const out = new Map<string, [string, string]>();
  for (let i = 0; i < t.length; i++) {
    if (!at(t, i, 'i', 'import') && !at(t, i, 'i', 'export')) continue;
    let j = i + 1;
    while (j < t.length && !at(t, j, 'i', 'from') && !at(t, j, 'p', ';')) j++;
    if (!at(t, j, 'i', 'from') || t[j + 1]?.kind !== 's') continue;
    const spec = t[j + 1]!.text;
    if (!spec.startsWith('.')) continue;
    const base = join(dirname(file), spec);
    const target =
      [base.replace(/\.js$/, '.ts'), `${base}.ts`, join(base, 'index.ts')].find((c) => existsSync(c)) ?? base;
    for (let k = i + 1; k < j; k++) {
      if (at(t, k, 'p', '*') && at(t, k + 1, 'i', 'as')) out.set(t[k + 2]!.text, [target, '*']);
      else if (t[k]!.kind === 'i' && !['as', 'type', 'import', 'export'].includes(t[k]!.text)) {
        const local = at(t, k + 1, 'i', 'as') ? t[k + 2]!.text : t[k]!.text;
        if (!at(t, k - 1, 'i', 'as')) out.set(local, [target, t[k]!.text]);
      }
    }
  }
  return out;
}

function filesUsingAlwaysAck(root: string = PACKAGE_ROOT): Set<string> {
  const found = new Set<string>();
  const toks = new Map<string, Tok[]>();
  for (const full of listTsFiles(join(root, 'src'))) {
    if (full === __filename || full === MOCK_PROVIDER_PATH) continue;
    const contents = readFileSync(full, 'utf-8');
    const t = lex(contents);
    if (ALWAYS_ACK_PATTERN.test(contents) || t.desync || directHit(t, 0, t.length)) {
      found.add(relative(root, full));
    }
    toks.set(full, t);
  }

  // Always-ack helpers per file, closed over calls into another such helper:
  // in the same file, or imported (named, renamed or as a namespace).
  const decls = new Map([...toks].map(([f, t]) => [f, declarations(t)] as const));
  const ack = new Map<string, Set<string>>();
  for (const [f, t] of toks) {
    ack.set(f, new Set([...decls.get(f)!].filter(([, [lo, hi]]) => directHit(t, lo, hi)).map(([n]) => n)));
  }
  const uses = (f: string, lo: number, hi: number): boolean => {
    const t = toks.get(f)!;
    const imp = imports(t, f);
    for (let i = lo; i < hi; i++) {
      if (t[i]!.kind !== 'i' || ['function', 'class', 'const', 'let', 'var'].some((k) => at(t, i - 1, 'i', k))) continue;
      if (at(t, i - 1, 'p', '.')) continue;
      const name = t[i]!.text;
      if (ack.get(f)!.has(name) && !at(t, i - 1, 'i', 'import')) return true;
      const src = imp.get(name);
      if (!src) continue;
      const exported = src[1] === '*' && at(t, i + 1, 'p', '.') ? t[i + 2]?.text : src[1];
      if (exported && ack.get(src[0])?.has(exported)) return true;
    }
    return false;
  };
  for (let changed = true; changed; ) {
    changed = false;
    for (const [f, t] of toks) {
      for (const [name, [lo, hi]] of decls.get(f)!) {
        if (!ack.get(f)!.has(name) && uses(f, lo, hi)) {
          ack.get(f)!.add(name);
          changed = true;
        }
      }
      const rel = relative(root, f);
      if (!found.has(rel) && uses(f, 0, t.length)) {
        found.add(rel);
        changed = true;
      }
    }
  }
  return found;
}

describe('always-ack MockProvider allowlist (Phase A2)', () => {
  const allowlist = readAllowlist();
  const listedFiles = new Set(allowlist.entries.map((e) => e.file));
  const actualUsage = filesUsingAlwaysAck();

  it(`allowlist count: ${allowlist.entries.length} (ratchet ceiling ${MAX_ALLOWLIST_ENTRIES})`, () => {
    // eslint-disable-next-line no-console
    console.log(`[always-ack-allowlist] ${allowlist.entries.length} file(s) currently allowlisted`);
    // P0-1: the previous version of this assertion (`>= 0`) was a no-op —
    // it could never fail, so the list could grow without bound with no CI
    // signal. The count must be tracked against a committed ceiling that
    // may only be lowered.
    expect(
      allowlist.entries.length,
      `allowlist grew to ${allowlist.entries.length} entries, above the committed ceiling of ` +
      `${MAX_ALLOWLIST_ENTRIES} — lower MAX_ALLOWLIST_ENTRIES only when removing an entry, ` +
      'never raise it to accommodate a new one',
    ).toBeLessThanOrEqual(MAX_ALLOWLIST_ENTRIES);
  });

  it('no duplicate file entries', () => {
    const seen = new Map<string, number>();
    for (const e of allowlist.entries) {
      seen.set(e.file, (seen.get(e.file) ?? 0) + 1);
    }
    const duplicates = [...seen.entries()].filter(([, count]) => count > 1).map(([file]) => file);
    expect(duplicates, `always-ack-allowlist.json has duplicate entries for: ${duplicates.join(', ')}`).toEqual([]);
  });

  it('every fund-path allowlisted file (calls .deploy()/.call()/finalizeCall()) carries a fundPathJustification', () => {
    const missingJustification = allowlist.entries.filter((e) => {
      if (!existsSync(join(PACKAGE_ROOT, e.file))) return false; // caught by the existence check below
      const contents = readFileSync(join(PACKAGE_ROOT, e.file), 'utf-8');
      return FUND_PATH_PATTERN.test(contents) && !e.fundPathJustification?.trim();
    });
    expect(
      missingJustification.map((e) => e.file),
      'these allowlisted files call .deploy()/.call()/finalizeCall() but have no fundPathJustification — ' +
      'the plan requires fund-path deploy/call tests not be allowlisted without one; add a specific ' +
      'fundPathJustification explaining why the always-ack-using test does not launder an unverified tx, ' +
      'or fix the test to run under default validation instead',
    ).toEqual([]);
  });

  it('every allowlist entry has a non-empty reason and a valid category', () => {
    const bad = allowlist.entries.filter(
      (e) =>
        typeof e.file !== 'string' ||
        e.file.trim() === '' ||
        typeof e.reason !== 'string' ||
        e.reason.trim() === '' ||
        !['structure-only', 'negative-api', 'fixture-shape', 'pending-a3'].includes(e.category),
    );
    expect(bad, `malformed allowlist entries: ${JSON.stringify(bad, null, 2)}`).toEqual([]);
  });

  it('every allowlist entry names a file that exists', () => {
    const missing = allowlist.entries.filter((e) => !existsSync(join(PACKAGE_ROOT, e.file)));
    expect(
      missing.map((e) => e.file),
      'always-ack-allowlist.json has entries pointing at files that no longer exist; remove them',
    ).toEqual([]);
  });

  it('no allowlist entry is stale (the file still uses an always-ack escape hatch)', () => {
    const stale = allowlist.entries.filter((e) => existsSync(join(PACKAGE_ROOT, e.file)) && !actualUsage.has(e.file));
    expect(
      stale.map((e) => e.file),
      'always-ack-allowlist.json has entries for files that no longer use ' +
      'disableBroadcastValidation / newAlwaysAckMockProvider / ' +
      'validateBroadcasts: false / enableBroadcastValidation(false) — remove the entry ' +
      '(the allowlist must only shrink, never carry dead entries)',
    ).toEqual([]);
  });

  it('every file using an always-ack escape hatch is on the allowlist', () => {
    const unlisted = [...actualUsage].filter((f) => !listedFiles.has(f)).sort();
    expect(
      unlisted,
      `Unlisted always-ack usage found:\n${unlisted.map((f) => `  - ${f}`).join('\n')}\n` +
      'Add an entry to always-ack-allowlist.json with a file, reason, and category ' +
      '(structure-only | negative-api | fixture-shape | pending-a3), or fix the test ' +
      'to run under default broadcast validation instead.',
    ).toEqual([]);
  });
});

// F-0082: the scan used to be a regex over each file on its own. Each fixture
// below opts out of broadcast validation without matching it. They are
// written to a temp dir, never into src/, so they cannot trip the real gate.
// The fixtures are only scanned, never compiled.
const BYPASS_FIXTURES: Record<string, string> = {
  // a falsy value that is not the literal `false`
  'src/__tests__/ctor-not-true.test.ts': "const p = new MockProvider('testnet', { validateBroadcasts: !true });\n",
  'src/__tests__/ctor-var.test.ts': "const off = false;\nconst p = new MockProvider('testnet', { validateBroadcasts: off });\n",
  // regression control: the original regex already flags this shape
  'src/__tests__/shorthand.test.ts': "const validateBroadcasts = false;\nconst p = new MockProvider('testnet', { validateBroadcasts });\n",
  // bracket access by name
  'src/__tests__/bracket.test.ts': "const p = new MockProvider('testnet');\n(p as any)['validateBroadcasts'] = false;\n",
  // enableBroadcastValidation with anything but a literal true / no argument
  'src/__tests__/enable-var.test.ts': "const off = false;\nconst p = new MockProvider('testnet');\np.enableBroadcastValidation(off);\n",
  // a helper defined in one file and called from another
  // (CL-GAP-263's setupContractAndDeploy shape) ...
  'src/__tests__/helpers/ack.ts':
    "export const ANSWER = 42;\nexport function makeProvider() {\n  return new MockProvider('testnet', { validateBroadcasts: false });\n}\n",
  'src/__tests__/uses-helper.test.ts': "import { makeProvider } from './helpers/ack.js';\nconst p = makeProvider();\n",
  'src/__tests__/uses-helper-alias.test.ts': "import { makeProvider as mk } from './helpers/ack.js';\nconst p = mk();\n",
  'src/__tests__/uses-helper-ns.test.ts': "import * as ack from './helpers/ack.js';\nconst p = ack.makeProvider();\n",
  'src/__tests__/uses-helper-no-ext.test.ts': "import { makeProvider } from './helpers/ack';\nconst p = makeProvider();\n",
  // subclassing
  'src/__tests__/subclass.test.ts':
    "class Acking extends MockProvider {\n  constructor() {\n    super('testnet', { validateBroadcasts: !1 });\n  }\n}\n",
  // ... and through a second hop
  'src/__tests__/relay.ts': "import { makeProvider } from './helpers/ack.js';\nexport const relay = () => makeProvider();\n",
  'src/__tests__/uses-relay.test.ts': "import { relay } from './relay.js';\nconst p = relay();\n",
  // F-0082 r2: `true` that does not end the expression is not a literal true
  'src/__tests__/true-and-false.test.ts': "const p = new MockProvider('testnet', { validateBroadcasts: true && false });\n",
  'src/__tests__/assign-true-or.test.ts': "const p = new MockProvider('testnet');\n(p as any).validateBroadcasts = true && off;\n",
  // F-0082 r2: lexer desync. A quote inside a regex literal used to open a
  // string that swallowed the rest of the file, so a bypass placed AFTER it
  // was never seen. The regex is now lexed as a regex ...
  'src/__tests__/regex-then-bypass.test.ts':
    "const re = /'/;\nconst p = new MockProvider('testnet');\np.enableBroadcastValidation(off);\n",
  // ... and a quote string the lexer still mis-reads (here a regex after `}`,
  // which it takes for division) runs into a newline, which no '..' / ".."
  // string may contain: the file is flagged as unscannable, not passed.
  'src/__tests__/desync-then-bypass.test.ts':
    "if (a) {}\n/'/.test(s);\nconst p = new MockProvider('testnet');\np.enableBroadcastValidation(off);\n",
  // ... and a `/` mis-read as a regex start (after postfix `++`) must not
  // hide a hatch inside the skipped "regex" body
  'src/__tests__/postfix-then-bypass.test.ts':
    "const p = new MockProvider('testnet');\nconst x = n++ / (p.enableBroadcastValidation(off), 1) / 2;\n",
  // F-0082 r3: a regex after `)` / `}` is still guessed to be a division. When
  // the mis-read string or comment closes again before any newline (or, for a
  // backtick, anywhere later), there is no newline desync, so the ambiguous
  // `/` itself must fail closed. Each of these runs the hatch under Node.
  'src/__tests__/regex-same-line-quote.test.ts':
    "const p = new MockProvider('testnet');\nif (a) {}\n/'/.test(s), p.enableBroadcastValidation(off), /'/.test(s);\n",
  'src/__tests__/regex-backtick.test.ts':
    "const p = new MockProvider('testnet');\nif (a) {}\n/`/.test(s);\np.enableBroadcastValidation(off);\n// `\n",
  'src/__tests__/regex-escaped-slash.test.ts':
    "const p = new MockProvider('testnet');\nif (a) {}\n/a\\//.test(s) || p.enableBroadcastValidation(off);\n",
  'src/__tests__/regex-then-block-comment.test.ts':
    "const p = new MockProvider('testnet');\nif (a) {}\n/a/*2, p.enableBroadcastValidation(off) /* x */;\n",
  // F-0082 r2: helper as an exported class member, and as `var`
  'src/__tests__/helpers/ack-class.ts':
    "export class AckFactory {\n  static make() {\n    return new MockProvider('testnet', { validateBroadcasts: false });\n  }\n}\n",
  'src/__tests__/uses-class-helper.test.ts': "import { AckFactory } from './helpers/ack-class.js';\nconst p = AckFactory.make();\n",
  'src/__tests__/helpers/ack-var.ts': "export var mkVar = () => new MockProvider('testnet', { validateBroadcasts: !1 });\n",
  'src/__tests__/uses-var-helper.test.ts': "import { mkVar } from './helpers/ack-var.js';\nconst p = mkVar();\n",
};

// Negative controls: none of these opt out, so none may be flagged.
const CLEAN_FIXTURES: Record<string, string> = {
  'src/__tests__/clean.test.ts':
    // (the regex above still matches the hatch names in comments, so the
    // comments here name only what the regex does not)
    '// validateBroadcasts named only in a comment\n' +
    "/* enableBroadcastValidation(off) in a block comment */\n" +
    "const url = 'https://example.invalid/x';\n" +
    "const p = new MockProvider('testnet', { validateBroadcasts: true });\n" +
    'p.enableBroadcastValidation();\np.enableBroadcastValidation(true);\n',
  'src/__tests__/uses-clean-name.test.ts': "import { ANSWER } from './helpers/ack.js';\nconst x = ANSWER;\n",
  // regex literals with quotes, division, and a multi-line template literal
  // lex cleanly and are not mistaken for a desync
  'src/__tests__/clean-regex.test.ts':
    "const re = /'\"[a-z/]+/g;\nconst h = a / 2 / b;\nconst t = `line one\nline two`;\n" +
    "const p = new MockProvider('testnet', { validateBroadcasts: true, network: 'x' });\n",
};

describe('always-ack allowlist scan (F-0082)', () => {
  it('flags every bypass shape and no clean file', () => {
    const root = mkdtempSync(join(tmpdir(), 'runar-f0082-'));
    try {
      for (const [rel, body] of Object.entries({ ...BYPASS_FIXTURES, ...CLEAN_FIXTURES })) {
        mkdirSync(dirname(join(root, rel)), { recursive: true });
        writeFileSync(join(root, rel), body);
      }
      const found = filesUsingAlwaysAck(root);
      const missed = Object.keys(BYPASS_FIXTURES).filter((f) => !found.has(f)).sort();
      expect(missed, 'always-ack bypass shapes the gate does not flag').toEqual([]);
      const falseHits = Object.keys(CLEAN_FIXTURES).filter((f) => found.has(f));
      expect(falseHits, 'clean files the gate wrongly flags').toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
