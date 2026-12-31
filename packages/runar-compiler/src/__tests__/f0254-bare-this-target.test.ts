import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * F-0254 — on `.runar.py` and `.runar.rb` a source-level `this` is an ordinary
 * name. This tier folded `this.x` into the contract property there, so it
 * compiled `this.count = v` and `this.arr[1]` while other tiers refused them.
 *
 * Proves: each such write and element use is refused in this tier, a scalar
 * read keeps the bytes of the control, and the receiver still works in
 * parentheses. Does not prove: the other tiers (see
 * conformance/negatives/f0254-bare-this-target-parity.test.ts).
 */
const py = (stmt: string) => `from runar import StatefulSmartContract, Bigint, FixedArray, public


class P(StatefulSmartContract):
    count: Bigint
    arr: FixedArray[Bigint, 3] = [0, 0, 0]

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self):
        ${stmt}
`;
const rb = (stmt: string) => `require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint
  prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def go
    ${stmt}
  end
end
`;
const run = (src: string, fileName: string) => {
  const r = compile(src, { fileName });
  return {
    script: r.success ? r.artifact!.script : null,
    errors: r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message).join('\n'),
  };
};

const SENTENCE = 'Invalid assignment target: only a local variable, a parameter, a contract property or an element of a FixedArray property can be assigned.';

describe.each([
  ['P.runar.py', py, 'self.'] as const,
  ['P.runar.rb', rb, '@'] as const,
])('F-0254: bare `this` in %s', (file, wrap, recv) => {
  it.each([`this.count = ${recv}count + 1`, 'this.count += 1'])('refuses `%s`', (stmt) => {
    const r = run(wrap(stmt), file);
    expect(r.script).toBeNull();
    expect(r.errors).toContain(SENTENCE);
  });

  it.each(['this.arr[1] = 5', `${recv}count = this.arr[1]`])('refuses `%s`', (stmt) => {
    expect(run(wrap(stmt), file).script).toBeNull();
    const control = run(wrap(stmt.replace('this.', recv)), file);
    expect(control.errors).toBe('');
    expect(control.script).not.toBeNull();
  });

  it('a scalar read keeps the control bytes', () => {
    const control = run(wrap(`${recv}count = ${recv}count + 1`), file).script;
    expect(control).toBeTruthy();
    expect(run(wrap(`${recv}count = this.count + 1`), file).script).toBe(control);
  });
});

describe('F-0254: the Python receiver', () => {
  it('`(self).count` is still the contract property', () => {
    const control = run(py('self.count = self.count + 1'), 'P.runar.py').script;
    expect(control).toBeTruthy();
    expect(run(py('self.count = (self).count + 1'), 'P.runar.py').script).toBe(control);
  });
});

/** A Sig property may be consumed once, however each use is spelled. */
const AFFINE_PY = `from runar import SmartContract, Sig, PubKey, public, assert_, check_sig


class A(SmartContract):
    sig: Sig
    pk: PubKey

    def __init__(self, sig: Sig, pk: PubKey):
        super().__init__(sig, pk)
        self.sig = sig
        self.pk = pk

    @public
    def unlock(self, a: PubKey):
        assert_(check_sig(FIRST, self.pk))
        assert_(check_sig(SECOND, a))
`;
const AFFINE_RB = `require 'runar'

class A < Runar::SmartContract
  prop :sig, Sig, readonly: true
  prop :pk, PubKey, readonly: true

  def initialize(sig, pk)
    super(sig, pk)
    @sig = sig
    @pk = pk
  end

  runar_public a: PubKey
  def unlock(a)
    assert check_sig(FIRST, @pk)
    assert check_sig(SECOND, a)
  end
end
`;
describe.each([
  ['A.runar.py', AFFINE_PY, 'self.sig'] as const,
  ['A.runar.rb', AFFINE_RB, '@sig'] as const,
])('F-0254: a Sig property read through `this` in %s', (file, src, own) => {
  it.each([['this.sig', 'this.sig'], [own, 'this.sig'], ['this.sig', own]])('refuses `%s` then `%s`', (a, b) => {
    const r = run(src.replace('FIRST', a).replace('SECOND', b), file);
    expect(r.script).toBeNull();
    expect(r.errors).toContain("affine value 'this.sig' has already been consumed");
  });
});
