import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';
import { parse } from '../passes/01-parse.js';
import { UNTERMINATED_BLOCK_COMMENT } from '../errors.js';

// F-0183 (CL-BUG-142): .runar.rs and .runar.move block comments nest, as in
// rustc and the Move compiler.
//
// Pre-fix, both lexers ended a block comment at the first `*/`. A method
// commented out around an inner comment (`/* x /* y */ <method> */`) was
// lexed as live code and became a public spending entry point; with an
// `assert!(true)` body it compiled to an always-true dispatch arm in every
// tier. An unclosed `/*` was accepted silently.
//
// What this proves: the commented-out `debug` method is not in the parsed
// method list on either surface, nor in the compiled ABI (only `unlock` is);
// boundary shapes (`/*/`, `/**/`, a `/*` inside a line comment) lex as rustc
// does; an unclosed comment is refused with "unterminated block comment" at
// the line and 0-based column of the outermost `/*`, and does not compile.
// What it does not prove: the other six tiers
// (conformance/negatives/f0183-nested-block-comment-parity.test.ts pins those
// against the control contract, fold ON and OFF).

const RS = 'RsNest2.runar.rs';
const MV = 'MvNest.runar.move';

const RS_HEAD = `use runar::prelude::*;
#[runar::contract]
pub struct RsNest2 {
    #[readonly]
    pub pk: PubKey,
}
impl RsNest2 {
    pub fn unlock(&self, sig: &Sig) {
        assert!(check_sig(sig, self.pk));
    }
}
`;

const RS_DEBUG = `impl RsNest2 {
    pub fn debug(&self) {
        assert!(true);
    }
}
`;

const mv = (inner: string) => `module MvNest {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct MvNest {
        pk: PubKey,
    }

    public fun unlock(contract: &MvNest, sig: Sig) {
        assert!(check_sig(sig, contract.pk), 0);
    }
${inner}}
`;

const MV_DEBUG = `    public fun debug(contract: &MvNest) {
        assert!(true, 0);
    }
`;

const HIDDEN: Array<[string, string, string]> = [
  ['rs probe', `${RS_HEAD}/* disabled /* nested */\n${RS_DEBUG}// */\n`, RS],
  ['rs three deep', `${RS_HEAD}/* a /* b /* c */ d */\n${RS_DEBUG}*/\n`, RS],
  ['rs doc comment', `${RS_HEAD}/** doc /* inner */\n${RS_DEBUG}*/\n`, RS],
  ['rs /*/ opens', `${RS_HEAD}/* /*/ */\n${RS_DEBUG}*/\n`, RS],
  ['rs /**/ closed', `/**/${RS_HEAD}/***/\n`, RS],
  ['rs // in block', `${RS_HEAD}/* // */\n`, RS],
  ['move probe', mv(`    /* disabled /* nested */\n${MV_DEBUG}    // */\n`), MV],
  ['move /*/ opens', mv(`    /* /*/ */\n${MV_DEBUG}    */\n`), MV],
];

const UNTERMINATED: Array<[string, string, string, number, number]> = [
  ['rs plain', `${RS_HEAD}/* tail`, RS, 12, 0],
  ['rs one level open', `${RS_HEAD}/* a /* b */\n`, RS, 12, 0],
  ['rs lone opener', `${RS_HEAD}/*`, RS, 12, 0],
  ['rs in a body', RS_HEAD.replace('assert!(check_sig', '/* assert!(check_sig'), RS, 9, 8],
  ['move plain', `${mv('')}/* tail`, MV, 13, 0],
  ['move one level open', `${mv('')}/* a /* b */\n`, MV, 13, 0],
  ['move in a body', mv('').replace('assert!(check_sig', '/* assert!(check_sig'), MV, 10, 8],
];

describe('F-0183: .runar.rs / .runar.move block comments nest', () => {
  for (const [name, src, file] of HIDDEN) {
    it(`hides the commented-out method: ${name}`, () => {
      const r = parse(src, file);
      expect(r.errors.map((e) => e.message)).toEqual([]);
      expect(r.contract!.methods.map((m) => m.name)).toEqual(['unlock']);
      const c = compile(src, { fileName: file });
      expect(c.success, JSON.stringify(c.diagnostics)).toBe(true);
      expect(c.artifact!.abi.methods.filter((m) => m.isPublic).map((m) => m.name)).toEqual(['unlock']);
    });
  }

  it('a /* inside a line comment opens nothing', () => {
    const r = parse(`${RS_HEAD}// /* not an opener\n${RS_DEBUG}`, RS);
    expect(r.errors.map((e) => e.message)).toEqual([]);
    expect(r.contract!.methods.map((m) => m.name)).toEqual(['unlock', 'debug']);
  });

  for (const [name, src, file, line, column] of UNTERMINATED) {
    it(`refuses an unclosed comment: ${name}`, () => {
      const errs = parse(src, file).errors;
      const d = errs.find((e) => e.message === UNTERMINATED_BLOCK_COMMENT);
      expect(d, JSON.stringify(errs)).toBeDefined();
      expect([d!.loc?.line, d!.loc?.column]).toEqual([line, column]);
      expect(compile(src, { fileName: file }).success).toBe(false);
    });
  }
});
