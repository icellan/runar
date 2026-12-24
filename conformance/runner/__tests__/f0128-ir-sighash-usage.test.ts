import { describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile, compileFromANF, loadANFFromJSON } from '../../../packages/runar-compiler/src/index.js';
import { IR_TIER_IDS, Tier, buildIrTiers, compileHex, judge } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

/**
 * F-0128 — the `@sighash` field-usage rules (sighash-validate, issue #123) on
 * the `--ir` path, in all seven tiers.
 *
 * The defect: `--ir` skips the validator, so a public method declaring a
 * relaxed `sigHashType` compiled in every tier even when it read a preimage
 * field that mode zeroes or bound outputs that mode does not commit to:
 * sigHashType 0x42 (NONE|FORKID) with extractOutputHash or a state
 * continuation / add_output, 0xc1 (ALL|ANYONECANPAY|FORKID) with
 * extractHashPrevouts or a companion-input prevout script, 0x43
 * (SINGLE|FORKID) with extractHashSequence, a fixed-index output assertion or
 * two committed outputs. Each such script hands the attacker exactly the
 * transaction part the covenant believed it pinned (the read yields zeros).
 *
 * The corpus (`f0128-ir-sighash-usage-cases.json`): every `refuse` case is the
 * TS lowerer's ANF for a source the frontend refuses under sighash-validate,
 * and must be refused by every tier with its `error` verbatim; every `accept`
 * case is the frontend's ANF for an accepted source (ALL, the default, a sound
 * ANYONECANPAY read, a mutate-only SINGLE continuation, one SINGLE addOutput)
 * and must compile to the same bytes in every tier.
 *
 * What this proves: each tier's IR path applies the source rule set to these
 * shapes (a read reached through a private-method `method_call` included),
 * with one diagnostic, and still accepts the sound modes.
 * What it does NOT prove: anything about a hand-written IR that reproduces
 * extractPrevOutputScript / requireOutputP2PKH under a different parameter
 * name (the rule keys on the `_prevOutScript_<n>` / `_serialisedOutputs`
 * witnesses those intrinsics leave in the ANF), nor a public method with no
 * sigHashType whose private helper carries a relaxed check_preimage
 * sighashFlag (the rule keys on the declared sigHashType, as the source rule
 * keys on the directive). The source path's single-output SINGLE warning has
 * no IR channel and is not raised.
 */

interface Case {
  name: string;
  file: string;
  src: string;
  ir: unknown;
  error: string;
}
const CORPUS = JSON.parse(
  readFileSync(join(__dirname, 'f0128-ir-sighash-usage-cases.json'), 'utf8'),
) as { refuse: Case[]; accept: Array<Omit<Case, 'error'>> };

const DIR = mkdtempSync(join(tmpdir(), 'f0128-ir-sighash-usage-'));
const write = (name: string, ir: unknown): string => {
  const p = join(DIR, `${name}.ir.json`);
  writeFileSync(p, JSON.stringify(ir));
  return p;
};

const TIERS: Tier[] = buildIrTiers();
const available = TIERS.filter((t) => t.cmd !== null);

const tsHex = (ir: unknown): string =>
  compileFromANF(loadANFFromJSON(JSON.stringify(ir)), { disableConstantFolding: true }).scriptHex.toLowerCase();

describe('F-0128: --ir @sighash field-usage rules (all 7 tiers)', () => {
  it('the corpus covers every rule and both directions', () => {
    expect(CORPUS.refuse.map((c) => c.name)).toEqual(
      expect.arrayContaining([
        'none-extract-output-hash',
        'none-add-output',
        'none-state-continuation',
        'acp-extract-hash-prevouts',
        'acp-helper-extract-hash-prevouts',
        'acp-prev-output-script',
        'single-extract-hash-sequence',
        'single-two-add-output',
        'single-require-output-p2pkh',
      ]),
    );
    // The sound NONE shapes must stay accepted, or the NONE rules could be
    // refusing every NONE method.
    expect(CORPUS.accept.map((a) => a.name)).toEqual(
      expect.arrayContaining([
        'single-mutate-only',
        'single-one-add-output',
        'none-checkpreimage-only',
        'none-acp-extract-outpoint',
        'none-stateful-terminal',
      ]),
    );
    const accepted = CORPUS.accept.map((a) => JSON.stringify(a.ir));
    for (const c of CORPUS.refuse) expect(accepted, c.name).not.toContain(JSON.stringify(c.ir));
  });

  it('each corpus source is still refused / accepted by the source compiler', () => {
    for (const c of CORPUS.refuse) {
      const r = compile(c.src, { fileName: c.file });
      const errs = r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);
      expect(r.success, c.name).toBe(false);
      expect(errs.some((e) => e.startsWith('@sighash ')), `${c.name}: ${errs.join(' | ')}`).toBe(true);
    }
    for (const a of CORPUS.accept) expect(compile(a.src, { fileName: a.file }).success, a.name).toBe(true);
  });

  it('the matrix names all seven IR-capable CLI tiers', () => {
    expect([...TIERS.map((t) => t.id)].sort()).toEqual([...IR_TIER_IDS].sort());
  });

  it('every IR-capable tier is built (strict in CI, ">=2" locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const c of CORPUS.refuse) {
    it(`ts (in process) refuses ${c.name} with the shared diagnostic`, () => {
      let message = '<accepted>';
      try {
        tsHex(c.ir);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toBe(c.error);
    });
  }

  for (const a of CORPUS.accept) {
    it(`all tiers compile ${a.name} to the same bytes`, () => {
      const want = tsHex(a.ir);
      expect(want).not.toBe('');
      const input = write(a.name, a.ir);
      for (const tier of available) {
        expect(compileHex(tier, input), `${tier.id} vs ts on ${a.name}`).toBe(want);
      }
    });
  }

  for (const tier of available) {
    for (const c of CORPUS.refuse) {
      it(`${tier.id} refuses ${c.name} with the shared diagnostic`, () => {
        const { verdict, diag } = judge(tier, write(c.name, c.ir));
        expect(verdict, `${tier.id} accepted ${c.name}`).toBe('rejected');
        expect(diag).toContain(c.error);
      });
    }
  }
});
