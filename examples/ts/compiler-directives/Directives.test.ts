import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract, resolveSlotLayout } from 'runar-sdk';

/**
 * R-209 — `@embedAlways` and `@sighash` are real compiler features that had
 * ZERO example usage anywhere: no `examples/`, no conformance fixture, no
 * mention in `docs/`. They were discoverable only by reading the compiler's own
 * unit tests.
 *
 * An example that merely compiles would not be worth much — a directive the
 * compiler silently ignored would also compile. Each case here pins the
 * OBSERVABLE the directive is for, and the last two remove the directive and
 * show the observable goes away, so the example cannot rot into decoration.
 */

const __dirname = dirname(fileURLToPath(import.meta.url));
const FILE = 'Directives.runar.ts';
const source = readFileSync(join(__dirname, FILE), 'utf8');

/** SIGHASH_SINGLE (0x03) | SIGHASH_FORKID (0x40). */
const SINGLE_FORKID = 0x43;

function build(src: string) {
  const r = compile(src, { fileName: FILE });
  expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
  return r;
}

/**
 * F-0690: the ABI method `name`, REQUIRED to be present. `byName.get(x)?.sigHashType`
 * is `undefined` both for a method that carries the default mode (the artifact
 * omits it) and for a method the artifact dropped altogether, so asserting
 * `toBeUndefined()` on it alone accepts an artifact that lost the method.
 */
function abiMethod(r: ReturnType<typeof build>, name: string) {
  const byName = new Map(r.artifact!.abi.methods.map((m) => [m.name, m]));
  const m = byName.get(name);
  expect(m, `the artifact ABI has no method '${name}' (has: ${[...byName.keys()].join(', ')})`).toBeDefined();
  return m!;
}

describe('compiler directives', () => {
  it('@embedAlways keeps a readonly field the body never reads', () => {
    const r = build(source);
    // The observable is `constructorSlots` — the byte offsets the deploy-time
    // values are spliced into — NOT `abi.constructor.params`, which lists the
    // DECLARED signature and keeps the parameter either way. Asserting on the
    // ABI would pass with the directive deleted; the falsification case below
    // is what found that.
    const slots = (r.artifact!.constructorSlots ?? []).map((s) => s.name);
    expect(
      slots,
      'deployTag is referenced by no method, so only the directive gives it a slot',
    ).toContain('deployTag');
  });

  it('and compiles without the DCE warning', () => {
    const r = build(source);
    const dce = r.diagnostics.filter((d) => /eliminated by DCE/.test(d.message));
    expect(dce.map((d) => d.message)).toEqual([]);
  });

  it('@sighash sets the method it annotates, and only that one', () => {
    const r = build(source);
    const byName = new Map(r.artifact!.abi.methods.map((m) => [m.name, m]));
    expect(byName.get('spendSingle')?.sigHashType).toBe(SINGLE_FORKID);
    // The undirected method keeps the default, which the artifact omits.
    expect(byName.get('spendAll')?.sigHashType).toBeUndefined();
    // F-0690: ...but only if it is still THERE; an absent method also reads undefined.
    expect(abiMethod(r, 'spendSingle').sigHashType).toBe(SINGLE_FORKID);
    expect(abiMethod(r, 'spendAll').sigHashType).toBeUndefined();
  });

  it('without @embedAlways the field is eliminated and the compiler says so', () => {
    // The falsification, kept in the example: if this passed with the directive
    // still present, the first case would be proving nothing.
    const stripped = source.replace('  /** @embedAlways */\n', '');
    expect(stripped, 'the directive line did not match, so this case is stale').not.toBe(source);

    const r = compile(stripped, { fileName: FILE });
    expect(r.success).toBe(true);
    const slots = (r.artifact!.constructorSlots ?? []).map((s) => s.name);
    expect(slots, 'deployTag kept its slot without the directive').not.toContain('deployTag');
    // The declared signature is unchanged — which is exactly why the ABI is the
    // wrong thing to assert on.
    expect(r.artifact!.abi.constructor.params.map((p) => p.name)).toContain('deployTag');
    expect(
      r.diagnostics.some((d) => /deployTag.*eliminated by DCE/s.test(d.message)),
      'the compiler dropped the field without warning',
    ).toBe(true);
  });

  it('without @sighash the method falls back to the default mode', () => {
    const stripped = source.replace('  /** @sighash SINGLE|FORKID */\n', '');
    expect(stripped, 'the directive line did not match, so this case is stale').not.toBe(source);

    const r = build(stripped);
    const byName = new Map(r.artifact!.abi.methods.map((m) => [m.name, m]));
    expect(byName.get('spendSingle')?.sigHashType).toBeUndefined();
    // F-0690: the default mode is established on a method that SURVIVED the build.
    expect(abiMethod(r, 'spendSingle').sigHashType).toBeUndefined();
    expect(abiMethod(r, 'spendAll').sigHashType).toBeUndefined();
  });

  // F-0690 mutation proof. A build whose ABI dropped `spendSingle` still reads
  // `byName.get('spendSingle')?.sigHashType === undefined`, i.e. the original
  // assertion accepts it; `abiMethod` must reject it. What this proves: the
  // presence check bites. What it does not prove: anything about which modes
  // the compiler emits (the cases above own that).
  it('a build whose ABI lacks the annotated method fails the default-mode check', () => {
    const cut = source.indexOf('  /** @sighash SINGLE|FORKID */');
    expect(cut, 'the directive line did not match, so this case is stale').toBeGreaterThan(0);
    const dropped = build(source.slice(0, cut) + '}\n');

    const byName = new Map(dropped.artifact!.abi.methods.map((m) => [m.name, m]));
    expect(byName.has('spendSingle')).toBe(false);
    // The pre-F-0690 assertion passes on the broken artifact...
    expect(byName.get('spendSingle')?.sigHashType).toBeUndefined();
    // ...the strengthened one does not.
    expect(() => abiMethod(dropped, 'spendSingle')).toThrow(/no method 'spendSingle'/);
    // And the mixed-mode case's check on the surviving method still holds.
    expect(abiMethod(dropped, 'spendAll').sigHashType).toBeUndefined();
  });
});

// F-1246: the tests above reduce `constructorSlots` to names and check
// `deployTag` membership, which a missing or reordered `pubKeyHash` slot, or a
// `deployTag` slot at the wrong offset, would still satisfy. Here the FULL
// ordered slot lists of both builds are pinned (the sequences documented in
// Directives.runar.ts), and deployment values are spliced in through the SDK
// so the bytes at each resolved slot offset can be read back: the annotated
// build must carry a distinctive tag marker exactly at the `deployTag` slot,
// and the stripped build must carry it nowhere.
// Not proved here: that the slot offsets are right for any other tier (the
// conformance fixtures own cross-tier bytes).
describe('compiler directives — documented slot layout', () => {
  const TAG = 'cafe0123456789'; // distinctive, 7 bytes, not a prefix of the pkh
  const PKH = '11'.repeat(20);
  const args = [PKH, TAG];

  const slotView = (r: ReturnType<typeof build>) =>
    (r.artifact!.constructorSlots ?? []).map((s) => `${s.name}@${s.paramIndex}`);

  /** Hex of the deployed script at each resolved slot value, in slot order. */
  function deployed(r: ReturnType<typeof build>) {
    const artifact = r.artifact as never;
    const script = (new RunarContract(artifact, args).getLockingScript() as string).toLowerCase();
    const layout = resolveSlotLayout(artifact, args);
    return {
      script,
      values: layout.slots.map((sl) => ({
        name: sl.name,
        hex: script.slice(sl.valueByteOffset * 2, (sl.valueByteOffset + sl.valueByteLength) * 2),
      })),
    };
  }

  it('annotated build: [deployTag, pubKeyHash, pubKeyHash], the tag at its own offset', () => {
    const r = build(source);
    // Order matters: the offsets are script positions, ascending.
    expect(slotView(r)).toEqual(['deployTag@1', 'pubKeyHash@0', 'pubKeyHash@0']);
    const offsets = (r.artifact!.constructorSlots ?? []).map((s) => s.byteOffset);
    expect([...offsets].sort((a, b) => a - b)).toEqual(offsets);

    const d = deployed(r);
    expect(d.values.map((v) => v.name)).toEqual(['deployTag', 'pubKeyHash', 'pubKeyHash']);
    expect(d.values[0]!.hex).toBe(TAG);
    expect(d.values[1]!.hex).toBe(PKH);
    expect(d.values[2]!.hex).toBe(PKH);
  });

  it('stripped build: [pubKeyHash, pubKeyHash] and the tag never reaches the script', () => {
    const stripped = source.replace('  /** @embedAlways */\n', '');
    expect(stripped, 'the directive line did not match, so this case is stale').not.toBe(source);
    const r = compile(stripped, { fileName: FILE });
    expect(r.success).toBe(true);

    expect(slotView(r)).toEqual(['pubKeyHash@0', 'pubKeyHash@0']);
    const d = deployed(r);
    expect(d.values.map((v) => v.hex)).toEqual([PKH, PKH]);
    expect(d.script, 'the deployTag value was spliced in without the directive').not.toContain(TAG);
  });
});

// F-1247: `EmbedTags` carries `@embedAlways` on a FixedArray<bigint, 3> whose
// initializer is [7n, 9n, 11n]; `unlock` reads only `tags[1]`. The Ruby spec
// pins the ANNOTATED script only, which would still pass if the optimizer kept
// unused array slots unconditionally. This pairs the annotated build with an
// otherwise identical build with ONLY the directive line removed, under both
// constant-folding settings:
//   annotated -> pushes 7, 9 and 11 (tags__0, tags__1, tags__2 all kept)
//   stripped  -> pushes only the 9 the method reads, the threshold check intact.
// Not proved here: byte parity with the other tiers (conformance fixture
// `embed-always-fixed-array` owns that).
describe('compiler directives — @embedAlways on a FixedArray (EmbedTags)', () => {
  const EMBED_FILE = 'EmbedTags.runar.ts';
  const embedSource = readFileSync(join(__dirname, EMBED_FILE), 'utf8');
  const stripped = embedSource.replace('  /** @embedAlways */\n', '');

  const asmOf = (src: string, disableConstantFolding: boolean) => {
    const r = compile(src, { fileName: EMBED_FILE, disableConstantFolding });
    expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
    return r.artifact!.asm.split(/\s+/);
  };

  it('the directive line matched, so the stripped variant really differs', () => {
    expect(stripped).not.toBe(embedSource);
    expect(stripped).not.toMatch(/^\s*\/\*\* @embedAlways \*\/$/m);
  });

  it.each([
    ['constant folding off', true],
    ['constant folding on', false],
  ])('stripping the directive removes the 7 and 11 pushes (%s)', (_label, disableConstantFolding) => {
    const kept = asmOf(embedSource, disableConstantFolding);
    const dropped = asmOf(stripped, disableConstantFolding);

    // Annotated: all three slots are pushed, in order.
    expect(kept.slice(0, 3)).toEqual(['OP_7', 'OP_9', 'OP_11']);
    // Stripped: neither the 7 nor the 11 is emitted anywhere...
    expect(dropped).not.toContain('OP_7');
    expect(dropped).not.toContain('OP_11');
    // ...and the threshold check against 9 survives, as the first thing the
    // method does (`assert(amount >= tags[1])`).
    expect(dropped.slice(0, 3)).toEqual(['OP_9', 'OP_GREATERTHANOREQUAL', 'OP_VERIFY']);
    expect(kept).toContain('OP_GREATERTHANOREQUAL');
  });
});
