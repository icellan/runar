/**
 * F-0012 — an integration test whose NAME claims a spend, a call, an unlock
 * or a rejection must actually hand a spending transaction to something that
 * executes the locking script.
 *
 * `deploy()` never runs the locking script: the node only validates the
 * funding inputs. A test called "should reject spend with tampered signature"
 * whose body ends at `deploy()` therefore reports green for a rejection that
 * was never attempted. That shape existed in several tiers at once:
 *
 *   - integration/ts/post-quantum-wallet.test.ts — "deploy and spend", "reject
 *     spend with tampered signature", "reject spend with wrong message" all
 *     stopped at deploy.
 *   - integration/ts/sphincs-wallet.test.ts — "deploy with tampered key hash
 *     (for rejection testing)" deployed the UN-tampered hash and tested no
 *     rejection.
 *   - integration/python/test_post_quantum_wallet.py — `test_spend_valid_sig`.
 *   - integration/rust/tests/blake3.rs — `test_blake3_deploy_and_call_compress`.
 *   - integration/rust/tests/message_board.rs — `test_message_board_deploy_and_post`.
 *
 * Proves: statically, for every test in integration/{ts,python,rust,go,zig,
 * ruby,java} whose title carries a claim word (spend / reject / tamper /
 * unlock / call / post, or a contract-method verb: increment / decrement /
 * transfer / burn), the test body — comments and docstrings stripped, so
 * a comment that merely MENTIONS `call()` does not count — either contains a
 * script-executing primitive or calls a same-tier helper that does. It also
 * pins the two prose claims the same finding cluster named (test_wots.py's
 * pointer to a spend that does not exist there; the Rust BLAKE3 IV constant).
 *
 * Does NOT prove: that the spend is the RIGHT spend, that a negative is
 * rejected for the intended reason (that is `expectNodeRejected` and its
 * per-tier peers), or that the tests pass — the per-tier regtest jobs do that.
 * It also says nothing about tests with honest deploy-only names: a contract
 * with no spend coverage at all in a tier is a coverage gap this gate does not
 * see.
 *
 * Known limits of the scanner (all heuristic):
 *   - The claim-word list is finite. Other method verbs (mint, close, bid,
 *     settle, ...) are not gated.
 *   - Block boundaries: a body runs to the next recognised test or helper
 *     start. Arrow-function helpers, `test(...)` and multi-line `it(` are not
 *     starts, so their text is attributed to the preceding test. That errs
 *     toward a false negative (a vacuous test borrowing a neighbour's call).
 *   - Non-recursive: only files directly in each tier directory are scanned.
 *     Tests and helpers in subdirectories (integration/go/helpers,
 *     integration/ts/helpers) are neither gated nor resolved.
 *   - Only leaf titles are read, not `describe` / class / `@Nested` names.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');

interface Tier {
  dir: string;
  file: RegExp;
  /** Start of a test; the last capture group is its title. */
  test: RegExp;
  /** Start of a non-test function; capture group 1 is its name. */
  helper: RegExp;
}

const TIERS: Record<string, Tier> = {
  ts: {
    dir: 'integration/ts',
    file: /\.test\.ts$/,
    test: /^\s*it(?:\.\w+)?\(\s*(['"`])(.*)\1\s*,/,
    helper: /^\s*(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*[(<]/,
  },
  python: {
    dir: 'integration/python',
    file: /^test_.*\.py$/,
    test: /^\s*def (test_\w+)\(/,
    // Module level or class level only: a deeper `def` is a closure of the test
    // around it, and its body belongs to that test.
    helper: /^(?: {4})?def ((?!test_)\w+)\(/,
  },
  rust: {
    dir: 'integration/rust/tests',
    file: /\.rs$/,
    test: /^\s*fn (test_\w+)\(/,
    helper: /^\s*(?:pub\s+)?fn ((?!test_)\w+)\s*[(<]/,
  },
  go: {
    dir: 'integration/go',
    file: /_test\.go$/,
    test: /^func (Test\w+)\(/,
    helper: /^func ((?!Test)\w+)\s*[([]/,
  },
  zig: {
    dir: 'integration/zig/src',
    file: /_test\.zig$/,
    test: /^\s*test "(.*)"/,
    helper: /^\s*(?:pub\s+)?fn (\w+)\(/,
  },
  ruby: {
    dir: 'integration/ruby/spec',
    file: /_spec\.rb$/,
    test: /^\s*it\s+(['"])(.*)\1\s+do/,
    helper: /^\s*def (\w+)/,
  },
  java: {
    dir: 'integration/java/src/test/java/runar/integration',
    file: /Test\.java$/,
    test: /^\s*(?:public\s+)?void (\w+)\(\)/,
    helper: /^\s*(?:(?:private|protected|public|static)\s+)+[\w.<>\[\], ]+\s+(\w+)\([^)]+\)\s*(?:throws [\w, ]+)?\{/,
  },
};

/**
 * Titles that contain a claim word only to DISCLAIM it. Each says in its own
 * words that the spend is not performed, so the name is honest. Exact match;
 * anything new has to be argued onto this list.
 */
const HONEST_DISCLAIMERS = new Set([
  // "... (full spend requires raw tx construction)" — the Ruby SDK's call()
  // cannot build the two-pass / raw-argument unlock; the title says so.
  'deploys and verifies UTXO exists (full spend requires raw tx construction)',
  // TS twin of the above for the hybrid ECDSA + SLH-DSA wallet.
  'should deploy and verify UTXO exists (spend requires raw tx construction)',
]);

/** A title word that claims the locking script was executed. */
const CLAIM = new RegExp(
  '^(' +
    'spend|spends|spent|spending|reject|rejects|rejected|rejection|tamper|tampered|unlock|unlocks|call|calls|called|post|posts' +
    // Contract-method verbs: a title naming the method claims the method ran.
    // Zig `Counter_Increment` deployed, asserted count == 0 and returned.
    '|increment|increments|incremented|decrement|decrements|decremented' +
    '|transfer|transfers|transferred|burn|burns|burned|burnt' +
    ')$',
);

/** Split a title into lower-case words: snake_case, camelCase and prose. */
function words(title: string): string[] {
  return title
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function claims(title: string): boolean {
  const w = words(title);
  return w.some(
    (x, i) =>
      CLAIM.test(x) &&
      !(x === 'post' && w[i + 1] === 'quantum') &&
      // "transfer inscription" names the BSV-20/21 inscription payload
      // ({"op":"transfer"}) written to a fresh output by deploy(). No token
      // UTXO is spent and the title says which artefact it is about.
      !(/^transfers?$/.test(x) && w[i + 1] === 'inscription'),
  );
}

/**
 * Anything that executes a locking script against an unlocking script: an SDK
 * call (which broadcasts), a raw broadcast, a node accept/reject assertion, or
 * an off-chain Script VM run (the Rust `*_offline` WOTS tests).
 */
const EXECUTES = new RegExp(
  [
    String.raw`\.call\(`, // ts / py / rust / ruby / java / zig SDK call
    String.raw`\.Call\(`, // go SDK call
    String.raw`\.call_?with_?\w+\(`, // callWithOptions (java), CallWithWitness (go)
    String.raw`finalize_?call`,
    // Call form only: `broadcastLog`, `broadcast_attempts` or
    // `getBroadcastCount()` on a deploy-only test is not a spend.
    String.raw`\bbroadcast\w*\(`,
    String.raw`sendrawtransaction`,
    String.raw`spend_?contract`,
    String.raw`expect_?node_?rejected`,
    String.raw`assert_?node_?rejected`,
    String.raw`assert_?tx_?(accepted|rejected)`,
    // F-0259 pair: the node refuses one spend, then accepts its control.
    String.raw`(assert|expect)_?only_?change_?\w*rejected`,
    String.raw`script_?vm`,
  ].join('|'),
  'i',
);

function stripComments(src: string, tier: string): string {
  let s = src.replace(/\/\*[\s\S]*?\*\//g, '');
  if (tier === 'python') s = s.replace(/"""[\s\S]*?"""/g, '').replace(/#.*/g, '');
  else if (tier === 'ruby') s = s.replace(/#.*/g, '');
  else s = s.replace(/\/\/.*/g, '');
  return s;
}

interface Block { name: string; line: number; body: string; isTest: boolean }

function blocks(rel: string, tierName: string): Block[] {
  const tier = TIERS[tierName]!;
  const lines = read(rel).split('\n');
  const starts: { name: string; line: number; isTest: boolean }[] = [];
  lines.forEach((l, i) => {
    const t = tier.test.exec(l);
    if (t) {
      let name = t[t.length - 1]!;
      if (tierName === 'java') {
        // The JUnit display name is what the report shows; it claims too.
        for (let k = Math.max(0, i - 3); k < i; k++) {
          const d = /@DisplayName\("(.*)"\)/.exec(lines[k]!);
          if (d) name += ' | ' + d[1];
        }
      }
      starts.push({ name, line: i, isTest: true });
      return;
    }
    const h = tier.helper.exec(l);
    if (h) starts.push({ name: h[1]!, line: i, isTest: false });
  });
  return starts.map((s, n) => ({
    name: s.name,
    line: s.line + 1,
    isTest: s.isTest,
    body: stripComments(
      lines.slice(s.line + 1, n + 1 < starts.length ? starts[n + 1]!.line : lines.length).join('\n'),
      tierName,
    ),
  }));
}

/** True when `body` executes a script itself or via a helper of the same tier. */
function executes(body: string, helpers: Map<string, string>, seen = new Set<string>()): boolean {
  if (EXECUTES.test(body)) return true;
  for (const [name, hBody] of helpers) {
    if (seen.has(name)) continue;
    if (!new RegExp(String.raw`\b${name}\b`).test(body)) continue;
    seen.add(name);
    if (executes(hBody, helpers, seen)) return true;
  }
  return false;
}

interface Claimed { id: string; title: string; ok: boolean }

function scan(): Claimed[] {
  const out: Claimed[] = [];
  for (const [tierName, tier] of Object.entries(TIERS)) {
    // Helpers are resolved across the tier's whole directory: Go test files
    // share one package, and a spend helper defined in a sibling file counts.
    const helpers = new Map<string, string>();
    for (const f of readdirSync(join(ROOT, tier.dir)).filter((x) => tier.file.test(x))) {
      for (const b of blocks(`${tier.dir}/${f}`, tierName)) {
        if (!b.isTest) helpers.set(b.name, (helpers.get(b.name) ?? '') + '\n' + b.body);
      }
    }
    for (const f of readdirSync(join(ROOT, tier.dir)).filter((x) => tier.file.test(x)).sort()) {
      const rel = `${tier.dir}/${f}`;
      const bs = blocks(rel, tierName);
      for (const b of bs) {
        if (!b.isTest || !claims(b.name) || HONEST_DISCLAIMERS.has(b.name)) continue;
        out.push({ id: `${rel}:${b.line}`, title: b.name, ok: executes(b.body, helpers) });
      }
    }
  }
  return out;
}

describe('F-0012 integration tests named for a spend or rejection perform one', () => {
  const claimed = scan();

  it('finds the claiming tests in every tier (parser floor)', () => {
    for (const tier of Object.values(TIERS)) {
      const n = claimed.filter((c) => c.id.startsWith(tier.dir + '/')).length;
      expect(n, `no claiming tests parsed under ${tier.dir}`).toBeGreaterThanOrEqual(5);
    }
  });

  it('the claim matcher reads snake_case, camelCase and prose titles', () => {
    expect(claims('test_blake3_deploy_and_call_compress')).toBe(true);
    expect(claims('TestWOTS_TamperedSig_Rejected')).toBe(true);
    expect(claims('should reject spend with wrong message')).toBe(true);
    expect(claims('test_post_quantum_wallet_deploy')).toBe(false);
    expect(claims('compiles a contract calling verifyWOTS')).toBe(false);
    // Contract-method verbs claim the method ran.
    expect(claims('Counter_Increment')).toBe(true);
    expect(claims('testDecrementBelowZero')).toBe(true);
    expect(claims('should transfer the token to a new owner')).toBe(true);
    expect(claims('burns_the_nft')).toBe(true);
    expect(claims('Counter_Deploy_InitialState')).toBe(false);
    // An inscription payload named "transfer" is not a token transfer.
    expect(claims('BSV20Token_TransferInscription')).toBe(false);
    expect(claims('should create a BSV-21 transfer inscription')).toBe(false);
    expect(claims('TestBSV21_TransferReferencesTokenID')).toBe(true);
  });

  it('a comment that mentions call() is not a spend', () => {
    const body = stripComments('await c.deploy(p, s);\n// the SDK call() cannot do this\n', 'ts');
    expect(executes(body, new Map())).toBe(false);
    expect(executes('helper(t)', new Map([['helper', 'c.call("m", [])']]))).toBe(true);
    // A broadcast counter or log is not a broadcast.
    expect(executes('expect(provider.broadcastLog.length).toBe(1)', new Map())).toBe(false);
    expect(executes('assert provider.broadcast_attempts == 1', new Map())).toBe(false);
    expect(executes('assertEquals(1, provider.getBroadcastCount())', new Map())).toBe(false);
    expect(executes('await provider.broadcast(tx)', new Map())).toBe(true);
    expect(executes('helpers.BroadcastAndMine(txHex)', new Map())).toBe(true);
  });

  it('no test claims a spend / call / rejection while only deploying', () => {
    const vacuous = claimed.filter((c) => !c.ok).map((c) => `${c.id}  ${c.title}`);
    expect(vacuous).toEqual([]);
  });

  /**
   * test_wots.py is deploy-only and tells the reader where the WOTS+ spend
   * lives. Violated when it names test_post_quantum_wallet.py next to the
   * word "spend" while that file (comments and docstrings stripped) contains
   * nothing that executes a script.
   */
  const pointsAtPqSpend = (wots: string) =>
    /spend[\s\S]{0,200}test_post_quantum_wallet\.py|test_post_quantum_wallet\.py[\s\S]{0,200}spend/.test(wots);
  const wotsPointerIsFalse = (wots: string, pq: string) =>
    pointsAtPqSpend(wots) && !EXECUTES.test(stripComments(pq, 'python'));

  it('the test_wots.py pointer matcher goes red on a deploy-only target', () => {
    // The docstring as it stands today must be seen as a pointer, otherwise
    // the pin below cannot fail. If the pointer is ever removed from
    // test_wots.py, drop this assertion together with the pin.
    const wots = read('integration/python/test_wots.py');
    expect(pointsAtPqSpend(wots)).toBe(true);
    // The pre-fix shape of test_post_quantum_wallet.py: deploys, and talks
    // about call() and the spend only in prose.
    const deployOnly = [
      'def test_spend_valid_sig():',
      '    """The two-pass spend is exercised by the Go suite via contract.call()."""',
      '    contract.deploy(provider, signer, DeployOptions(satoshis=10000))',
      '    # full spend requires raw tx construction + broadcast',
      '    assert contract.get_utxo() is not None',
    ].join('\n');
    expect(wotsPointerIsFalse(wots, deployOnly)).toBe(true);
    expect(wotsPointerIsFalse(wots, deployOnly + '\n    assert_node_rejected(provider, tx)\n')).toBe(false);
    // The original wording and a reworded one are both pointers; a docstring
    // that only names the Go test is not.
    expect(pointsAtPqSpend('the full WOTS+ spend is exercised by ``test_post_quantum_wallet.py``')).toBe(true);
    expect(pointsAtPqSpend('see test_post_quantum_wallet.py for the end-to-end spend')).toBe(true);
    expect(pointsAtPqSpend('the spend is TestWOTS_ValidSpend in integration/go/wots_test.go')).toBe(false);
  });

  it('test_wots.py does not point at a WOTS+ spend that test_post_quantum_wallet.py never performs', () => {
    const wots = read('integration/python/test_wots.py');
    const pq = read('integration/python/test_post_quantum_wallet.py');
    expect(wotsPointerIsFalse(wots, pq)).toBe(false);
  });

  it('integration/rust/tests/blake3.rs carries the little-endian BLAKE3 IV', () => {
    const src = read('integration/rust/tests/blake3.rs');
    const iv = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const le = iv
      .map((w) => [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, w >>> 24].map((b) => b.toString(16).padStart(2, '0')).join(''))
      .join('');
    const be = iv.map((w) => w.toString(16).padStart(8, '0')).join('');
    expect(src).toContain(le);
    expect(src).not.toContain(be);
  });
});
