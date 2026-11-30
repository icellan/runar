package frontend

// F-0025: the verifyRabinSig key-provenance rule (F-286) and the key-write
// rule (N-205) must count a private helper called as a bare `check(...)`.
//
// ANF lowering resolves a bare identifier callee that names a private method
// to that method, exactly like `this.check(...)`. The rule collected call
// sites only for the `this.` spellings, so a helper reached once as
// `this.check(..., this.pk)` and once as bare `check(..., n)` with `n` a
// spending-method argument compiled: the spender picks the modulus (n = 1,
// sig = 0 passes on chain) and forges any oracle message.
//
// What this proves: the Go tier's validator treats a bare site as a call
// site: the attack shape, its ordering / alias / helper-chain variants and
// the N-205 key-write variant are refused with the shared diagnostics, and a
// helper reached only by bare calls that all pass a property is accepted.
// What it does NOT prove: the other tiers (each has its own F-0025 test; no
// cross-tier fixture exists for this shape), the forged spend itself, or the
// --ir path, where both spellings are already the same method_call node.

import (
	"strings"
	"testing"
)

const f0025Outer = f286Helper + `
  private outer(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return check(m, s, p, k);
  }`

func TestF0025_RabinBareHelperCall_Refused(t *testing.T) {
	p := ", n: RabinPubKey"
	cases := []struct{ name, src string }{
		{"reported attack: this.check(prop) plus bare check(param)", f286Wrap(p, "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, n));", f286Helper)},
		{"bare site first", f286Wrap(p, "    assert(check(msg, sig, padding, n));\n    assert(this.check(msg, sig, padding, this.pk));", f286Helper)},
		{"only a bare site, fed a parameter", f286Wrap(p, "    assert(check(msg, sig, padding, n));", f286Helper)},
		{"bare site fed a local alias of a parameter", f286Wrap(p, "    const k = n;\n    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, k));", f286Helper)},
		{"bare site inside a helper chain", f286Wrap(p, "    assert(this.check(msg, sig, padding, this.pk));\n    assert(this.outer(msg, sig, padding, n));", f0025Outer)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if errs := f286Errors(t, c.src, "C.runar.ts"); !f286Has(errs) {
				t.Errorf("expected F-286 refusal, got errors: %v", errs)
			}
		})
	}
}

func TestF0025_RabinBareHelperCall_Accepted(t *testing.T) {
	cases := []struct{ name, src string }{
		{"only bare sites, all fed a property", f286Wrap("", "    assert(check(msg, sig, padding, this.pk));", f286Helper)},
		{"this-call and bare call, both fed a property", f286Wrap("", "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, this.pk2));", f286Helper)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if errs := f286Errors(t, c.src, "C.runar.ts"); len(errs) != 0 {
				t.Errorf("expected no errors, got: %v", errs)
			}
		})
	}
}

func TestF0025_RabinBareHelperCall_KeyWrite(t *testing.T) {
	src := `
import { StatefulSmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

class C extends StatefulSmartContract {
  key: RabinPubKey;

  constructor(key: RabinPubKey) {
    super(key);
    this.key = key;
  }

  public settle(msg: ByteString, sig: RabinSig, padding: ByteString) {
    assert(verifyRabinSig(msg, sig, padding, this.key));
  }

  public rotate(n: RabinPubKey) {
    this.setKey(this.key);
    setKey(n);
  }

  private setKey(k: RabinPubKey): void {
    this.key = k;
  }
}
`
	want := "verifyRabinSig public key property 'key' may only be assigned a contract property or a literal"
	errs := f286Errors(t, src, "C.runar.ts")
	for _, e := range errs {
		if strings.Contains(e, want) {
			return
		}
	}
	t.Errorf("expected N-205 key-write refusal, got errors: %v", errs)
}
