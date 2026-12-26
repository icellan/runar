import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// F-0254 follow-up — a Sig is affine: a method may consume it once. On .py,
// .rb, .rs, .move, .zig and .go the scalar read `this.sig` is accepted as the
// contract property, but it reaches the type checker as a member read of the
// name `this`, not as a property read, and the affine rule tracked only the
// latter. A Sig property could be consumed twice by spelling one or both uses
// `this.sig`.
//
// What this proves: all seven tiers refuse a second use of the property on
// every one of those surfaces, whichever use is spelled `this.sig`, also
// through a local; and one use through `this` compiles to the control's script
// (the Go tier refuses a bare `this` on .go outright, a stricter answer).
// What it does NOT prove: other affine shapes (loops, branches), which use the
// same origin lookup and are pinned for the ordinary receiver elsewhere.
//
// The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
// (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0254-affine-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

interface Surface { ext: string; own: string; local: (init: string) => string; src: (first: string, second: string, before?: string) => string }

const SURFACES: Surface[] = [
  {
    ext: 'py', own: 'self.sig', local: (i) => `s = ${i}`,
    src: (a, b, pre = '') => `from runar import SmartContract, Sig, PubKey, public, assert_, check_sig


class P(SmartContract):
    sig: Sig
    pk: PubKey

    def __init__(self, sig: Sig, pk: PubKey):
        super().__init__(sig, pk)
        self.sig = sig
        self.pk = pk

    @public
    def unlock(self, a: PubKey, b: Sig):
        ${pre}
        assert_(check_sig(${a}, self.pk))
        assert_(check_sig(${b}, a))
`,
  },
  {
    ext: 'rb', own: '@sig', local: (i) => `s = ${i}`,
    src: (a, b, pre = '') => `require 'runar'

class P < Runar::SmartContract
  prop :sig, Sig, readonly: true
  prop :pk, PubKey, readonly: true

  def initialize(sig, pk)
    super(sig, pk)
    @sig = sig
    @pk = pk
  end

  runar_public a: PubKey, b: Sig
  def unlock(a, b)
    ${pre}
    assert check_sig(${a}, @pk)
    assert check_sig(${b}, a)
  end
end
`,
  },
  {
    ext: 'rs', own: 'self.sig', local: (i) => `let s = ${i};`,
    src: (a, b, pre = '') => `use runar::prelude::*;

#[runar::contract]
pub struct P {
    #[readonly]
    pub sig: Sig,
    #[readonly]
    pub pk: PubKey,
}

impl P {
    pub fn unlock(&self, a: &PubKey, b: &Sig) {
        ${pre}
        assert!(check_sig(&${a}, &self.pk));
        assert!(check_sig(&${b}, a));
    }
}
`,
  },
  {
    ext: 'move', own: 'contract.sig', local: (i) => `let s = ${i};`,
    src: (a, b, pre = '') => `module P {
    resource struct P { sig: Sig, pk: PubKey }

    public fun unlock(contract: &P, a: PubKey, b: Sig) {
        ${pre}
        assert!(checkSig(${a}, contract.pk), 0);
        assert!(checkSig(${b}, a), 0);
    }
}
`,
  },
  {
    ext: 'zig', own: 'self.sig', local: (i) => `const s = ${i};`,
    src: (a, b, pre = '') => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.SmartContract;

    sig: runar.Sig,
    pk: runar.PubKey,

    pub fn init(sig: runar.Sig, pk: runar.PubKey) P {
        return .{ .sig = sig, .pk = pk };
    }

    pub fn unlock(self: *const P, a: runar.PubKey, b: runar.Sig) void {
        ${pre}
        runar.assert(runar.checkSig(${a}, self.pk));
        runar.assert(runar.checkSig(${b}, a));
    }
};
`,
  },
  {
    ext: 'go', own: 'c.Sig', local: (i) => `s := ${i}`,
    src: (a, b, pre = '') => `package contract

import "runar"

type P struct {
	runar.SmartContract
	Sig runar.Sig    \`runar:"readonly"\`
	Pk  runar.PubKey \`runar:"readonly"\`
}

func (c *P) Unlock(a runar.PubKey, b runar.Sig) {
	${pre}
	runar.Assert(runar.CheckSig(${a}, c.Pk))
	runar.Assert(runar.CheckSig(${b}, a))
}
`,
  },
];
const THIS = 'this.sig';

describe.each(SURFACES)('F-0254: an affine property read through `this` on .runar.$ext', ({ ext, own, local, src }) => {
  let n = 0;
  const put = (text: string): string => {
    const p = join(mkdtempSync(join(dir, `${ext}${n++}-`)), `P.runar.${ext}`);
    writeFileSync(p, text);
    return p;
  };
  /** The one tier that refuses a bare `this` on its own surface. */
  const strict = (tier: string) => tier === 'go' && ext === 'go';

  it.each([
    ['this, this', src(THIS, THIS)],
    ['own, this', src(own, THIS)],
    ['this, own', src(THIS, own)],
    ['a local holding it, this', src('s', THIS, local(THIS))],
    ['a local holding it, own', src('s', own, local(THIS))],
    ['own, own (control)', src(own, own)],
  ])('is refused when consumed twice: %s', (_label, text) => {
    const file = put(text);
    const got: Record<string, string> = {};
    for (const t of TIERS) {
      const { verdict, diag } = judge(t, file);
      if (verdict === 'rejected' && (strict(t.id) || /has already been consumed/.test(diag))) continue;
      got[t.id] = verdict === 'accepted' ? 'ACCEPTED' : `another reason: ${diag.slice(0, 160)}`;
    }
    expect(got).toEqual({});
  });

  it('compiles to the control script when consumed once', () => {
    const control = put(src(own, 'b'));
    const once = put(src(THIS, 'b'));
    const want = compileHex(TIERS[0]!, control);
    expect(want).toMatch(/^[0-9a-f]+$/);
    for (const t of TIERS) {
      expect(compileHex(t, control), t.id).toBe(want);
      if (!strict(t.id)) expect(compileHex(t, once), t.id).toBe(want);
    }
  });
});
