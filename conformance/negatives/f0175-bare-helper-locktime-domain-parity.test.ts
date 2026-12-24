import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO, buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0175 (CL-BUG-081) — the D26 locktime-domain rule, and the #131
 * sequence-guard advisory, follow a private helper called by its BARE name
 * (`h(p)`) exactly as they follow `this.h(p)`.
 *
 * The defect. D26 refuses a lower-bound compare on extractLocktime that no
 * asserted domain pin covers: consensus reads an nLockTime of 500000000 or
 * more as a Unix timestamp, so a block-height gate `lt >= H` passes for any
 * such locktime. The source rule resolved a helper only through
 * `this.h(...)`, while every lowerer resolves a bare `h(...)` against the
 * private methods first (it is how the Solidity, Move, Java, Go, Rust,
 * Python and Zig surfaces spell a helper call). So the audit probe LtBare
 * (rebuilt below: the reviewer's probe file was not kept) compiled at HEAD
 * 2867d1114 in ts, rust, python, zig, ruby and java to one script; only Go
 * refused, late, through its IR backstop and with no source location.
 * Executed on @bsv/sdk Spend at HEAD (the stateful form, height gate 800000,
 * sequence guard present): nLockTime 1700000000 (a timestamp, final at once)
 * PASSED the height gate, the same as nLockTime 800000; 799999 failed. The
 * height gate never held.
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - LtBare and the other bare spellings are refused with the shared D26
 *     sentence: the helper's return compared directly, reversed, under a
 *     conjunct and through a local; a bare helper that does the compare
 *     itself; and the bare call on the .runar.sol, .runar.move,
 *     .runar.java, .runar.py, .runar.go, .runar.rs and .runar.zig surfaces;
 *   - the `this.h(p)` spelling is still refused (control);
 *   - a pinned bare-helper gate (pin on the return, and pin through a local
 *     bound to the return) compiles in every tier to the SAME hex as the
 *     `this.h(p)` spelling of the same contract;
 *   - #131: a pinned bare-helper read with no sequence guard compiles with
 *     the "reads extractLocktime but does not assert extractSequence"
 *     warning in every tier, as the `this.h(p)` spelling does.
 * What it does NOT prove:
 *   - the exploit itself: a refused program has no script to execute. The
 *     Spend run is recorded in the remediation report;
 *   - the corpus rows in locktime-domain-cases.json (bare-helper-*) prove the
 *     TS-surface shapes in each tier's own unit test (source and --ir), and
 *     gk-frontend-parity.test.ts proves them on every CLI; not repeated here;
 *   - .runar.rb: Ruby's bare `h()` already resolves to the helper in every
 *     tier's Ruby parser (refused at HEAD), so it is not a separate case;
 *   - that accepted tracked programs keep their bytes (measured by a sweep
 *     recorded in the remediation report).
 */

const D26 = (m: string) =>
  `method '${m}' compares extractLocktime against a lower bound without pinning the locktime domain: ` +
  'consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime ' +
  'passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < ' +
  '500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate';
const SEQ_WARNING = "reads extractLocktime but does not assert extractSequence is not 0xffffffff";

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0175-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

// The audit probe, rebuilt from its description: a bare helper `h` returning
// extractLocktime, gated by `assert(h(txPreimage) >= 800000n)`.
const LTBARE = `import { SmartContract, assert, checkPreimage, extractLocktime, extractSequence } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';

class LtBare extends SmartContract {
  constructor() {
    super();
  }

  private h(p: SigHashPreimage): bigint {
    return extractLocktime(p);
  }

  public unlock(txPreimage: SigHashPreimage) {
    assert(checkPreimage(txPreimage));
    assert(h(txPreimage) >= 800000n);
    assert(extractSequence(txPreimage) !== 0xffffffffn);
  }
}
`;

/** Stateful TS contract; `body` is the close() body after the signature check. */
const ts = (helpers: string, body: string) => `import { StatefulSmartContract, assert, checkSig, extractLocktime, extractSequence } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class Probe extends StatefulSmartContract {
  readonly owner: PubKey;
  readonly deadline: bigint;
  count: bigint;

  constructor(owner: PubKey, deadline: bigint, count: bigint) {
    super(owner, deadline, count);
    this.owner = owner;
    this.deadline = deadline;
    this.count = count;
  }

${helpers}
  public close(sig: Sig) {
    assert(checkSig(sig, this.owner));
${body}
    this.count = this.count + 1n;
  }
}
`;
const HEIGHT = '  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n';
const SEQ = '    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n';

const SOL = (call: string) => `pragma runar ^0.1.0;

contract Probe is StatefulSmartContract {
    PubKey immutable owner;
    bigint immutable deadline;
    bigint count;

    constructor(PubKey _owner, bigint _deadline, bigint _count) {
        owner = _owner;
        deadline = _deadline;
        count = _count;
    }

    function height() private returns (bigint) {
        return extractLocktime(this.txPreimage);
    }

    function close(Sig sig) public {
        require(checkSig(sig, this.owner));
        require(${call} >= this.deadline);
        require(extractSequence(this.txPreimage) != 4294967295);
        this.count = this.count + 1;
    }
}
`;

const MOVE = (call: string) => `module Probe {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig, extract_locktime, extract_sequence};

    resource struct Probe {
        owner: PubKey,
        deadline: bigint,
        count: &mut bigint,
    }

    fun height(): bigint {
        return extract_locktime(self.tx_preimage);
    }

    public fun close(contract: &mut Probe, sig: Sig) {
        assert!(check_sig(sig, contract.owner), 0);
        assert!(${call} >= contract.deadline, 0);
        assert!(extract_sequence(contract.tx_preimage) != 4294967295, 0);
        contract.count = contract.count + 1;
    }
}
`;

const JAVA = (call: string) => `package p;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.extractLocktime;
import static runar.lang.Builtins.extractSequence;

class Probe extends StatefulSmartContract {
    @Readonly PubKey owner;
    @Readonly Bigint deadline;
    Bigint count;

    Probe(PubKey owner, Bigint deadline, Bigint count) {
        super(owner, deadline, count);
        this.owner = owner;
        this.deadline = deadline;
        this.count = count;
    }

    private Bigint height() {
        return extractLocktime(this.txPreimage);
    }

    @Public
    void close(Sig sig) {
        assertThat(checkSig(sig, this.owner));
        assertThat(${call}.ge(this.deadline));
        assertThat(extractSequence(this.txPreimage).neq(Bigint.of(4294967295L)));
        this.count = this.count.plus(Bigint.ONE);
    }
}
`;

const PY = (call: string) => `from runar import StatefulSmartContract, PubKey, Sig, Bigint, Readonly, public, assert_, check_sig, extract_locktime, extract_sequence


class Probe(StatefulSmartContract):
    owner: Readonly[PubKey]
    deadline: Readonly[Bigint]
    count: Bigint

    def __init__(self, owner: PubKey, deadline: Bigint, count: Bigint):
        super().__init__(owner, deadline, count)
        self.owner = owner
        self.deadline = deadline
        self.count = count

    def _height(self) -> Bigint:
        return extract_locktime(self.tx_preimage)

    @public
    def close(self, sig: Sig):
        assert_(check_sig(sig, self.owner))
        assert_(${call} >= self.deadline)
        assert_(extract_sequence(self.tx_preimage) != 0xffffffff)
        self.count = self.count + 1
`;

const GO = (call: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.StatefulSmartContract
	Owner    runar.PubKey \`runar:"readonly"\`
	Deadline runar.Bigint \`runar:"readonly"\`
	Count    runar.Bigint
}

func (c *Probe) height() runar.Bigint {
	return runar.ExtractLocktime(c.TxPreimage)
}

func (c *Probe) Close(sig runar.Sig) {
	runar.Assert(runar.CheckSig(sig, c.Owner))
	runar.Assert(${call} >= c.Deadline)
	runar.Assert(runar.ExtractSequence(c.TxPreimage) != 0xffffffff)
	c.Count = c.Count + 1
}
`;

const RS = (call: string) => `use runar::prelude::*;

#[runar::stateful_contract]
pub struct Probe {
    #[readonly]
    pub owner: PubKey,
    #[readonly]
    pub deadline: Bigint,
    pub count: Bigint,
    pub tx_preimage: SigHashPreimage,
}

impl Probe {
    fn height(&self) -> Bigint {
        extract_locktime(&self.tx_preimage)
    }

    pub fn close(&mut self, sig: &Sig) {
        assert!(check_sig(sig, &self.owner));
        assert!(${call} >= self.deadline);
        assert!(extract_sequence(&self.tx_preimage) != 4294967295);
        self.count = self.count + 1;
    }
}
`;

const ZIG = (call: string) => `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.StatefulSmartContract;

    owner: runar.PubKey,
    deadline: i64,
    count: i64 = 0,

    pub fn init(owner: runar.PubKey, deadline: i64, count: i64) Probe {
        return .{ .owner = owner, .deadline = deadline, .count = count };
    }

    fn height(self: *const Probe) i64 {
        return runar.extractLocktime(self.txPreimage);
    }

    pub fn close(self: *Probe, ctx: runar.StatefulContext, sig: runar.Sig) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(${call} >= self.deadline);
        runar.assert(runar.extractSequence(ctx.txPreimage) != 4294967295);
        self.count = self.count + 1;
    }
};
`;

interface Case {
  name: string;
  text: string;
  fileName: string;
}

const BAD: Case[] = [
  { name: 'LtBare (audit probe, rebuilt): assert(h(txPreimage) >= 800000n)', text: LTBARE, fileName: 'LtBare.runar.ts' },
  { name: '.runar.ts bare height() >= deadline', text: ts(HEIGHT, '    assert(height() >= this.deadline);\n' + SEQ), fileName: 'Probe.runar.ts' },
  { name: '.runar.ts reversed: deadline < height()', text: ts(HEIGHT, '    assert(this.deadline < height());\n' + SEQ), fileName: 'Probe.runar.ts' },
  { name: '.runar.ts in a conjunct', text: ts(HEIGHT, '    assert(height() >= this.deadline && this.count >= 0n);\n' + SEQ), fileName: 'Probe.runar.ts' },
  { name: '.runar.ts through a local', text: ts(HEIGHT, '    const lt = height();\n    assert(lt >= this.deadline);\n' + SEQ), fileName: 'Probe.runar.ts' },
  {
    name: '.runar.ts nested bare helpers',
    text: ts(HEIGHT + '  private outer(): bigint {\n    return height();\n  }\n', '    assert(outer() >= this.deadline);\n' + SEQ),
    fileName: 'Probe.runar.ts',
  },
  {
    name: '.runar.ts gate inside a bare-called helper',
    text: ts('  private gate(d: bigint): void {\n    assert(extractLocktime(this.txPreimage) >= d);\n  }\n', '    gate(this.deadline);\n' + SEQ),
    fileName: 'Probe.runar.ts',
  },
  { name: '.runar.ts this.height() (control: already refused)', text: ts(HEIGHT, '    assert(this.height() >= this.deadline);\n' + SEQ), fileName: 'Probe.runar.ts' },
  { name: '.runar.sol bare height()', text: SOL('height()'), fileName: 'Probe.runar.sol' },
  { name: '.runar.move bare height()', text: MOVE('height()'), fileName: 'Probe.runar.move' },
  { name: '.runar.java bare height()', text: JAVA('height()'), fileName: 'Probe.runar.java' },
  { name: '.runar.py bare _height()', text: PY('_height()'), fileName: 'Probe.runar.py' },
  { name: '.runar.go bare height()', text: GO('height()'), fileName: 'Probe.runar.go' },
  { name: '.runar.rs bare height()', text: RS('height()'), fileName: 'Probe.runar.rs' },
  { name: '.runar.zig bare height()', text: ZIG('height()'), fileName: 'Probe.runar.zig' },
];

/**
 * Round 2 (review B1). A private helper named like an intrinsic that the ANF
 * lowerer takes BEFORE its private-method lookup (toByteString with a literal
 * argument, super, assert, checkPreimage, extractPrevOutputScript,
 * requireOutputP2PKH, continuationAmount, currentBlockHeight, asm; Java also
 * assertThat) is never emitted when called bare: the intrinsic is. D26 must not
 * compose that helper's body (here: the only domain pin), so the unpinned
 * `this.height() >= this.h` gate is refused, as at HEAD. A bare toByteString
 * with a NON-literal argument is lowered private-first, so its gate is seen.
 */
const LOWERER_FIRST: Case[] = [
  { name: 'B1 private toByteString holding the pin, called bare with a literal', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private toByteString(b: ByteString): ByteString {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return b;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const z = toByteString('00');\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B1 private checkPreimage holding the pin, called bare', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private checkPreimage(b: SigHashPreimage): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    assert(checkPreimage(this.txPreimage));\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B1 private extractPrevOutputScript holding the pin, called bare', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private extractPrevOutputScript(i: bigint, x: ByteString): ByteString {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return x;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const s = extractPrevOutputScript(0n, toByteString('00'));\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B1 private requireOutputP2PKH holding the pin, called bare', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private requireOutputP2PKH(i: bigint, pkh: ByteString, amt: bigint): void {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    requireOutputP2PKH(0n, toByteString('0000000000000000000000000000000000000000'), 1000n);\n    assert(this.height() >= this.h);\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B1 private continuationAmount holding the pin, called bare', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private continuationAmount(): bigint {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return 0n;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    assert(continuationAmount() >= 0n);\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B1 private super holding the pin, called bare', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private super(): void {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    super();\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B1 control: private toByteString with a gate, called bare with a NON-literal (private-first)', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private toByteString(b: ByteString): ByteString {\n    assert(extractLocktime(this.txPreimage) >= this.h);\n    return b;\n  }\n\n  public spend(w: ByteString) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const z = toByteString(w);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
];

/**
 * Round 2 (review B2). The right operand of || / && runs on some paths only,
 * so a pin helper there does not pin every path. The `this.` spelling compiled
 * at HEAD too (pre-existing); the && rows are refused as the --ir rule refuses
 * them (it unions the arms), although an asserted conjunction does run the pin.
 */
const SHORT_CIRCUIT: Case[] = [
  { name: 'B2 const ok = c > 0n || pinb(); bare gate', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const ok = c > 0n || pinb();\n    assert(ok);\n    assert(height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B2 const ok = c > 0n || this.pinb(); this. gate (pre-existing)', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const ok = c > 0n || this.pinb();\n    assert(ok);\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B2 bare pinb() behind ||, this.height() gate', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const ok = c > 0n || pinb();\n    assert(ok);\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B2 bare pinb() behind ||, direct extractLocktime gate', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const ok = c > 0n || pinb();\n    assert(ok);\n    assert(extractLocktime(this.txPreimage) >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B2 assert(c > 0n || pinb())', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    assert(c > 0n || pinb());\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B2 const ok = c > 0n && pinb()', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const ok = c > 0n && pinb();\n    assert(ok);\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'B2 assert(c > 0n && pinb())', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    assert(c > 0n && pinb());\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
];

/** Accepted in every tier with one hex. */
const ACCEPTED: Case[] = [
  { name: 'pin helper as the LEFT operand of || (always runs)', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private pinb(): boolean {\n    assert(extractLocktime(this.txPreimage) < 500000000n);\n    return true;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    assert(pinb() || c > 0n);\n    assert(this.height() >= this.h);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
  { name: 'private currentBlockHeight holding a gate, called bare (the intrinsic is emitted, not the gate)', text: "import { StatefulSmartContract, assert, extractLocktime, extractSequence, toByteString } from 'runar-lang';\nimport type { ByteString, Ripemd160, SigHashPreimage } from 'runar-lang';\n\nclass G extends StatefulSmartContract {\n  readonly h: bigint;\n  count: bigint;\n\n  constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;\n  }\n\n  private height(): bigint {\n    return extractLocktime(this.txPreimage);\n  }\n\n  private currentBlockHeight(): bigint {\n    assert(extractLocktime(this.txPreimage) >= this.h);\n    return 0n;\n  }\n\n  public spend(c: bigint) {\n    assert(extractSequence(this.txPreimage) !== 0xffffffffn);\n    const k = currentBlockHeight();\n    assert(k >= 0n);\n    this.count = this.count + 1n;\n  }\n}\n", fileName: 'Probe.runar.ts' },
];

const PIN = '    assert(height() < 500000000n);\n';
const THIS_PIN = '    assert(this.height() < 500000000n);\n';

/** Accepted pairs: the bare spelling must compile to the `this.` spelling's hex. */
const GOOD: Array<{ name: string; bare: string; dotted: string; warn: boolean }> = [
  {
    name: 'pinned on the return',
    bare: ts(HEIGHT, PIN + '    assert(height() >= this.deadline);\n' + SEQ),
    dotted: ts(HEIGHT, THIS_PIN + '    assert(this.height() >= this.deadline);\n' + SEQ),
    warn: false,
  },
  {
    name: 'pinned through a local bound to the return',
    bare: ts(HEIGHT, '    const lt = height();\n    assert(lt < 500000000n);\n    assert(lt >= this.deadline);\n' + SEQ),
    dotted: ts(HEIGHT, '    const lt = this.height();\n    assert(lt < 500000000n);\n    assert(lt >= this.deadline);\n' + SEQ),
    warn: false,
  },
  {
    name: 'pinned, no sequence guard (#131 advisory)',
    bare: ts(HEIGHT, PIN + '    assert(height() >= this.deadline);\n'),
    dotted: ts(HEIGHT, THIS_PIN + '    assert(this.height() >= this.deadline);\n'),
    warn: true,
  },
];

describe('F-0175: D26 follows a bare-named private helper in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of [...BAD, ...LOWERER_FIRST, ...SHORT_CIRCUIT]) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const want = D26(/public (\w+)\(/.exec(c.text)?.[1] ?? (c.text.includes('unlock(') ? 'unlock' : 'close'));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const r = judge(off ? foldOff(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : 'ACCEPTED';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of ACCEPTED) {
    it(`accepted with one hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      for (const off of [false, true]) {
        const hexes = new Set<string>();
        for (const tier of TIERS) hexes.add(compileHex(off ? foldOff(tier) : tier, path));
        expect(hexes.size, `all tiers agree (fold ${off ? 'off' : 'on'})`).toBe(1);
      }
    }, 900_000);
  }

  for (const c of GOOD) {
    it(`accepted with the this.-spelling hex: ${c.name}`, () => {
      const bare = write(c.bare, 'Probe.runar.ts');
      const dotted = write(c.dotted, 'Probe.runar.ts');
      for (const off of [false, true]) {
        const hexes = new Set<string>();
        const warned: Record<string, boolean> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, bare);
          expect(compileHex(t, dotted), `${tier.id}: bare and this. spellings differ (fold ${off ? 'off' : 'on'})`).toBe(hex);
          hexes.add(hex);
          const r = judge(t, bare);
          expect(r.verdict, `${tier.id}: ${r.diag.slice(-240)}`).toBe('accepted');
          warned[tier.id] = r.diag.includes(SEQ_WARNING);
        }
        expect(hexes.size, `all tiers agree (fold ${off ? 'off' : 'on'})`).toBe(1);
        expect(warned).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, c.warn])));
      }
    }, 900_000);
  }
});

/**
 * Round 2 (review B1) drift guard. Each tier's D26 rule keeps the list of names
 * its ANF lowerer takes as an intrinsic BEFORE the private-method lookup (a
 * shared constant is not used: the lowerers dispatch on these names inline, one
 * `if` each, and routing that dispatch through a constant would touch the
 * lowering). This reads every lowerer's lowerCallExpr from its start to the
 * private-method lookup, collects the bare-identifier names it matches, and
 * requires the tier's D26 list (between the `F-0175 lowerer-first: begin` /
 * `end` markers) to be exactly that set. A new lowerer-first intrinsic fails
 * here until the D26 list names it. It cannot see argument conditions
 * (toByteString counts only with one byte-string literal): those are covered by
 * the LOWERER_FIRST rows above.
 */
describe('F-0175: each tier\'s D26 lowerer-first list matches its ANF lowerer', () => {
  const TIER_FILES: Array<{ id: string; lower: string; start: string; end: string; re: RegExp; rule: string }> = [
    { id: 'ts', lower: 'packages/runar-compiler/src/passes/04-anf-lower.ts', start: 'function lowerCallExpr(', end: 'ctx.isPrivateMethod(callee.name)', re: /callee\.kind === 'identifier' && callee\.name === '(\w+)'/g, rule: 'packages/runar-compiler/src/passes/locktime-domain.ts' },
    { id: 'go', lower: 'compilers/go/frontend/anf_lower.go', start: 'func (ctx *lowerCtx) lowerCallExpr(', end: 'ctx.isPrivateMethod(id.Name)', re: /\(Identifier\); ok && \w+\.Name == "(\w+)"/g, rule: 'compilers/go/frontend/locktime_domain.go' },
    { id: 'rust', lower: 'compilers/rust/src/frontend/anf_lower.rs', start: 'fn lower_call_expr(', end: 'ctx.is_private_method(name)', re: /\bname == "(\w+)"/g, rule: 'compilers/rust/src/frontend/locktime_domain.rs' },
    { id: 'python', lower: 'compilers/python/runar_compiler/frontend/anf_lower.py', start: 'def _lower_call_expr(', end: 'self._is_private_method(callee.name)', re: /isinstance\(callee, Identifier\) and callee\.name == "(\w+)"/g, rule: 'compilers/python/runar_compiler/frontend/locktime_domain.py' },
    { id: 'ruby', lower: 'compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb', start: 'def _lower_call_expr(', end: '_is_private_method(callee.name)', re: /callee\.is_a\?\(Identifier\) && callee\.name == "(\w+)"/g, rule: 'compilers/ruby/lib/runar_compiler/frontend/locktime_domain.rb' },
    { id: 'java', lower: 'compilers/java/src/main/java/runar/compiler/passes/AnfLower.java', start: 'private String lowerCallExpr(', end: 'isPrivateMethod(id3.name())', re: /"(\w+)"\.equals\(\w+\.name\(\)\)/g, rule: 'compilers/java/src/main/java/runar/compiler/passes/LocktimeDomain.java' },
    { id: 'zig', lower: 'compilers/zig/src/passes/anf_lower.zig', start: 'fn lowerCallExpr(', end: '// Check if callee is a contract method', re: /eql\(u8, c\.callee, "(\w+)"\)/g, rule: 'compilers/zig/src/passes/locktime_domain.zig' },
  ];
  const region = (text: string, start: string, end: string, where: string): string => {
    const a = text.indexOf(start);
    const b = a < 0 ? -1 : text.indexOf(end, a);
    if (a < 0 || b < 0) throw new Error(`${where}: markers not found (${start} .. ${end})`);
    return text.slice(a, b);
  };
  for (const f of TIER_FILES) {
    it(`${f.id}: D26 list == lowerer-first names`, () => {
      const lower = region(readFileSync(join(REPO, f.lower), 'utf8'), f.start, f.end, f.lower);
      const fromLowerer = new Set([...lower.matchAll(f.re)].map((m) => m[1]!).filter((n) => n !== 'this'));
      const rule = region(readFileSync(join(REPO, f.rule), 'utf8'), 'F-0175 lowerer-first: begin', 'F-0175 lowerer-first: end', f.rule);
      const fromRule = new Set([...rule.matchAll(/["'](\w+)["']/g)].map((m) => m[1]!));
      expect(fromLowerer.size).toBeGreaterThanOrEqual(9);
      expect([...fromRule].sort()).toEqual([...fromLowerer].sort());
    });
  }
});
