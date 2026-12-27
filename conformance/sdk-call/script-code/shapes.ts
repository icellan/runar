/**
 * F-0204 / F-0250: contracts whose signatures and preimages cover different
 * parts of the locking script, with the `scriptCodeParams` every compiler must
 * record for them. `null` = the field is absent. A method whose part depends on
 * the branch taken gets no entries, so an SDK treats it as before the field.
 *
 * The expected values are written by hand from the statement order: `separator`
 * counts the checkPreimage calls written before the check, -1 is the whole
 * script, -2 is "more than one part on every path".
 *
 * `paths` is the expected `scriptCodePaths` (absent = no field): for a method
 * whose signatures cover different parts, the Sig params checked together,
 * smallest sets only.
 */
export interface ScriptCodeShape {
  name: string;
  source: string;
  expected: Array<[method: string, param: string, separator: number]> | null;
  paths?: Array<[method: string, params: string[]]>;
}

const contract = (name: string, body: string, base = 'SmartContract', extra = ''): string =>
  `import { ${base}, assert, checkSig, checkMultiSig, checkPreimage, extractAmount, asm } from 'runar-lang';
import type { PubKey, Sig, SigHashPreimage, ByteString } from 'runar-lang';
class ${name} extends ${base} {
  readonly owner: PubKey;
  ${extra ? `${extra};\n  ` : ''}constructor(owner: PubKey${extra ? `, ${extra}` : ''}) { super(owner${extra ? `, ${extra.split(':')[0]}` : ''}); this.owner = owner;${extra ? ` this.${extra.split(':')[0]} = ${extra.split(':')[0]};` : ''} }
${body}
}
`;

const S = 'sig: Sig, pre: SigHashPreimage';

export const SCRIPT_CODE_SHAPES: ScriptCodeShape[] = [
  {
    name: 'SigThenPre',
    source: contract('SigThenPre', `  public spend(${S}) { assert(checkSig(sig, this.owner)); assert(checkPreimage(pre)); }`),
    expected: [['spend', 'sig', -1], ['spend', 'pre', 0]],
  },
  {
    name: 'PreThenSig',
    source: contract('PreThenSig', `  public spend(${S}) { assert(checkPreimage(pre)); assert(checkSig(sig, this.owner)); }`),
    expected: [['spend', 'sig', 0], ['spend', 'pre', 0]],
  },
  {
    name: 'Around',
    source: contract('Around', `  public spend(sig: Sig, sig2: Sig, pre: SigHashPreimage) { assert(checkSig(sig, this.owner)); assert(checkPreimage(pre)); assert(checkSig(sig2, this.owner)); }`),
    expected: [['spend', 'sig', -1], ['spend', 'sig2', 0], ['spend', 'pre', 0]],
    paths: [['spend', ['sig', 'sig2']]],
  },
  {
    // F-0250: the first public method has no separator, so the position of a
    // method is not the position of its separator.
    name: 'ThreeM',
    source: contract('ThreeM', `  public a(x: bigint) { assert(x === 7n); }
  public b(pre: SigHashPreimage) { assert(checkPreimage(pre)); assert(extractAmount(pre) > 0n); }
  public c(${S}) { assert(checkPreimage(pre)); assert(checkSig(sig, this.owner)); }
  public d(sig: Sig) { assert(checkSig(sig, this.owner)); }`),
    expected: [['b', 'pre', 0], ['c', 'sig', 1], ['c', 'pre', 1], ['d', 'sig', -1]],
  },
  {
    name: 'MultiSigBefore',
    source: contract('MultiSigBefore', `  public spend(s1: Sig, s2: Sig, pre: SigHashPreimage) { assert(checkMultiSig([s1, s2], [this.owner, this.owner])); assert(checkPreimage(pre)); }`),
    expected: [['spend', 's1', -1], ['spend', 's2', -1], ['spend', 'pre', 0]],
  },
  {
    name: 'MultiSigAfter',
    source: contract('MultiSigAfter', `  public spend(s1: Sig, s2: Sig, pre: SigHashPreimage) { assert(checkPreimage(pre)); assert(checkMultiSig([s1, s2], [this.owner, this.owner])); }`),
    expected: [['spend', 's1', 0], ['spend', 's2', 0], ['spend', 'pre', 0]],
  },
  {
    // Each arm checks both, in opposite orders: every spend needs one digest,
    // but which one depends on the arm.
    name: 'IfOrders',
    source: contract('IfOrders', `  public spend(x: bigint, ${S}) {
    if (x === 1n) { assert(checkSig(sig, this.owner)); assert(checkPreimage(pre)); }
    else { assert(checkPreimage(pre)); assert(checkSig(sig, this.owner)); }
  }`),
    expected: null,
  },
  {
    name: 'IfBothPre',
    source: contract('IfBothPre', `  public spend(x: bigint, pre: SigHashPreimage) {
    if (x === 1n) { assert(checkPreimage(pre)); } else { assert(checkPreimage(pre)); assert(x === 2n); }
  }`),
    expected: null,
  },
  {
    name: 'IfBothPreSig',
    source: contract('IfBothPreSig', `  public spend(x: bigint, ${S}) {
    if (x === 1n) { assert(checkPreimage(pre)); assert(checkSig(sig, this.owner)); }
    else { assert(checkPreimage(pre)); assert(checkSig(sig, this.owner)); assert(x === 2n); }
  }`),
    expected: null,
  },
  {
    // Each param has one part, but which signature is checked depends on the
    // arm. The method without a branch is still recorded.
    name: 'IfSigArms',
    source: contract('IfSigArms', `  public spend(x: bigint, s1: Sig, s2: Sig, pre: SigHashPreimage) {
    if (x === 1n) { assert(checkSig(s1, this.owner)); }
    assert(checkPreimage(pre));
    if (x === 1n) { assert(x > 0n); } else { assert(checkSig(s2, this.owner)); }
  }
  public plain(${S}) { assert(checkSig(sig, this.owner)); assert(checkPreimage(pre)); }`),
    expected: [['plain', 'sig', -1], ['plain', 'pre', 1]],
  },
  {
    // One arm needs two digests, the other needs one.
    name: 'IfOneArm',
    source: contract('IfOneArm', `  public spend(x: bigint, s1: Sig, s2: Sig, pre: SigHashPreimage) {
    if (x === 1n) { assert(checkSig(s1, this.owner)); }
    assert(checkPreimage(pre));
    assert(checkSig(s2, this.owner));
  }`),
    expected: null,
  },
  {
    // Whatever the arm, a spend checks one signature on each side.
    name: 'ArmsThenAfter',
    source: contract('ArmsThenAfter', `  public spend(x: bigint, s1: Sig, s2: Sig, s3: Sig, pre: SigHashPreimage) {
    if (x === 1n) { assert(checkSig(s1, this.owner)); } else { assert(checkSig(s2, this.owner)); }
    assert(checkPreimage(pre));
    assert(checkSig(s3, this.owner));
  }`),
    expected: [['spend', 's1', -1], ['spend', 's2', -1], ['spend', 's3', 0], ['spend', 'pre', 0]],
    paths: [['spend', ['s1', 's3']], ['spend', ['s2', 's3']]],
  },
  {
    // The same with one check of a signature picked by the branch.
    name: 'PickThenAfter',
    source: contract('PickThenAfter', `  public spend(x: bigint, s1: Sig, s2: Sig, s3: Sig, pre: SigHashPreimage) {
    let s = s1;
    if (x === 1n) { s = s2; }
    assert(checkSig(s, this.owner));
    assert(checkPreimage(pre));
    assert(checkSig(s3, this.owner));
  }`),
    expected: [['spend', 's1', -1], ['spend', 's2', -1], ['spend', 's3', 0], ['spend', 'pre', 0]],
    paths: [['spend', ['s1', 's3']], ['spend', ['s2', 's3']]],
  },
  {
    // Exclusive arms on both sides of the separator, and one signature on each
    // side that every spend checks.
    name: 'FourSigs',
    source: contract('FourSigs', `  public spend(x: bigint, s1: Sig, s2: Sig, s3: Sig, s4: Sig, pre: SigHashPreimage) {
    if (x === 1n) { assert(checkSig(s1, this.owner)); }
    assert(checkSig(s3, this.owner));
    assert(checkPreimage(pre));
    if (x === 1n) { assert(x > 0n); } else { assert(checkSig(s2, this.owner)); }
    assert(checkSig(s4, this.owner));
  }`),
    expected: [['spend', 's1', -1], ['spend', 's2', 0], ['spend', 's3', -1], ['spend', 's4', 0], ['spend', 'pre', 0]],
    paths: [['spend', ['s3', 's4']]],
  },
  {
    // With s3 supplied by the caller, one path needs one digest: the whole script's.
    name: 'BeforeThenArms',
    source: contract('BeforeThenArms', `  public spend(x: bigint, s1: Sig, s2: Sig, s3: Sig, pre: SigHashPreimage) {
    assert(checkSig(s1, this.owner));
    assert(checkPreimage(pre));
    if (x === 1n) { assert(checkSig(s2, this.owner)); } else { assert(checkSig(s3, this.owner)); }
  }`),
    expected: [['spend', 's1', -1], ['spend', 's2', 0], ['spend', 's3', 0], ['spend', 'pre', 0]],
    paths: [['spend', ['s1', 's2']], ['spend', ['s1', 's3']]],
  },
  {
    // checkMultiSig checks all of its signatures on the same path.
    name: 'MultiSigThenAfter',
    source: contract('MultiSigThenAfter', `  public spend(s1: Sig, s2: Sig, s3: Sig, pre: SigHashPreimage) {
    assert(checkMultiSig([s1, s2], [this.owner, this.owner]));
    assert(checkPreimage(pre));
    assert(checkSig(s3, this.owner));
  }`),
    expected: [['spend', 's1', -1], ['spend', 's2', -1], ['spend', 's3', 0], ['spend', 'pre', 0]],
    paths: [['spend', ['s1', 's2', 's3']]],
  },
  {
    // 128 paths, more than the compilers list: the one path without a param
    // says that nothing is known.
    name: 'ManyArms',
    source: contract('ManyArms', `  public spend(x: bigint, ${Array.from({ length: 15 }, (_, i) => `s${i}: Sig`).join(', ')}, pre: SigHashPreimage) {
${Array.from({ length: 7 }, (_, i) => `    if (x > ${i}n) { assert(checkSig(s${2 * i}, this.owner)); } else { assert(checkSig(s${2 * i + 1}, this.owner)); }`).join('\n')}
    assert(checkPreimage(pre));
    assert(checkSig(s14, this.owner));
  }`),
    expected: [
      ...Array.from({ length: 14 }, (_, i): [string, string, number] => ['spend', `s${i}`, -1]),
      ['spend', 's14', 0], ['spend', 'pre', 0],
    ],
    paths: [['spend', []]],
  },
  {
    name: 'IfSameSide',
    source: contract('IfSameSide', `  public spend(x: bigint, ${S}) {
    assert(checkPreimage(pre));
    if (x === 1n) { assert(checkSig(sig, this.owner)); } else { assert(x === 2n); }
  }`),
    expected: [['spend', 'sig', 0], ['spend', 'pre', 0]],
  },
  {
    // The signature reaches the check through a local and a private helper.
    name: 'HelperAfter',
    source: contract('HelperAfter', `  private owns(s: Sig): boolean { const t = s; return checkSig(t, this.owner); }
  public spend(${S}) { assert(checkPreimage(pre)); assert(this.owns(sig)); }
  public other(sig: Sig) { assert(this.owns(sig)); }`),
    expected: [['spend', 'sig', 0], ['spend', 'pre', 0], ['other', 'sig', -1]],
  },
  {
    name: 'HelperPreimage',
    source: contract('HelperPreimage', `  private bind(p: SigHashPreimage): void { assert(checkPreimage(p)); }
  public early(${S}) { this.bind(pre); assert(checkSig(sig, this.owner)); }
  public late(${S}) { assert(checkSig(sig, this.owner)); this.bind(pre); assert(extractAmount(pre) > 0n); }`),
    expected: [['early', 'sig', 0], ['early', 'pre', 0], ['late', 'sig', -1], ['late', 'pre', 1]],
  },
  {
    // Either signature may be the one that is checked.
    name: 'Ternary',
    source: contract('Ternary', `  public spend(x: bigint, s1: Sig, s2: Sig, pre: SigHashPreimage) {
    assert(checkPreimage(pre));
    let s = s1;
    if (x === 1n) { s = s2; }
    assert(checkSig(s, this.owner));
  }`),
    expected: [['spend', 's1', 0], ['spend', 's2', 0], ['spend', 'pre', 0]],
  },
  {
    // The signature the check reads is picked inside a loop.
    name: 'LoopAlias',
    source: contract('LoopAlias', `  public spend(x: bigint, s1: Sig, s2: Sig, pre: SigHashPreimage) {
    let s = s1;
    for (let i = 0n; i < 2n; i++) { if (i === x) { s = s2; } }
    assert(checkSig(s, this.owner));
    assert(checkPreimage(pre));
  }`),
    expected: [['spend', 's1', -1], ['spend', 's2', -1], ['spend', 'pre', 0]],
  },
  {
    // A manual checkPreimage in the first method shifts the second method's
    // separator, so this StatefulSmartContract does record the field.
    name: 'StatefulExtraPreimage',
    source: contract('StatefulExtraPreimage', `  public twice(sig: Sig) { assert(checkPreimage(this.txPreimage)); assert(checkSig(sig, this.owner)); }
  public once(sig: Sig) { assert(checkSig(sig, this.owner)); }`, 'StatefulSmartContract'),
    expected: [['twice', 'sig', 1], ['twice', 'txPreimage', -2], ['once', 'sig', 2], ['once', 'txPreimage', 2]],
  },
  {
    name: 'TwoPreimages',
    source: contract('TwoPreimages', '  public spend(a: SigHashPreimage, b: SigHashPreimage) { assert(checkPreimage(a)); assert(checkPreimage(b)); }'),
    expected: [['spend', 'a', 0], ['spend', 'b', 1]],
  },
  {
    name: 'LoopBefore',
    source: contract('LoopBefore', `  public spend(${S}) {
    let n = 0n;
    for (let i = 0n; i < 3n; i++) { n = n + i; }
    assert(n === 3n);
    assert(checkSig(sig, this.owner));
    assert(checkPreimage(pre));
  }`),
    expected: [['spend', 'sig', -1], ['spend', 'pre', 0]],
  },
  {
    // checkPreimage of a ByteString param: the SDK cannot supply it, so the
    // method is left out; the others are still recorded.
    name: 'BytesPreimage',
    source: contract('BytesPreimage', `  public f(pre: ByteString, sig: Sig) { assert(checkPreimage(pre)); assert(checkSig(sig, this.owner)); }
  public g(${S}) { assert(checkSig(sig, this.owner)); assert(checkPreimage(pre)); }`),
    expected: [['g', 'sig', -1], ['g', 'pre', 1]],
  },
  {
    name: 'NoSeparator',
    source: contract('NoSeparator', `  public spend(sig: Sig) { assert(checkSig(sig, this.owner)); }`),
    expected: null,
  },
  {
    // The verbatim bytes hold 0xab, which shifts the separators an SDK counts.
    name: 'RawSeparator',
    source: contract('RawSeparator', `  public spend(${S}) { assert(checkSig(sig, this.owner)); asm({ body: 'ab', in_arity: 0, out_arity: 0 }); assert(checkPreimage(pre)); }`, 'UnsafeSmartContract'),
    expected: null,
  },
  {
    name: 'StatefulOrder',
    source: contract('StatefulOrder', `  public bump(sig: Sig) { assert(checkSig(sig, this.owner)); this.n = this.n + 1n; }
  public stop(sig: Sig) { assert(checkSig(sig, this.owner)); }`, 'StatefulSmartContract', 'n: bigint'),
    expected: null,
  },
];
