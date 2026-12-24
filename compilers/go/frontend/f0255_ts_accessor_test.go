package frontend

// F-0255 / F-0193: on .runar.ts a get/set accessor is not a contract method.
// This tier used to take it for one: `public get open() { assert(true); }`
// became a second spending entry point (76009c637500ac67519d5168, an OP_TRUE
// arm), and a private getter a helper `this.k()` could call (TS refuses).
//
// What this proves: the Go frontend drops every accessor (get, set, static,
// with or without a body), keeps the methods around it, and refuses a
// `public` one with the shared text; a directive on an accessor is reported
// as lost, as in TS. What it does NOT prove: the other tiers (their own
// suites and conformance/negatives/f0193-ts-class-member-skip-parity.test.ts,
// which also compares the scripts), or anything on chain.

import (
	"strings"
	"testing"
)

const f0255Head = "import { SmartContract, assert, checkSig } from 'runar-lang';\n" +
	"import type { PubKey, Sig } from 'runar-lang';\n" +
	"export class Escrow extends SmartContract {\n" +
	"  readonly a: PubKey;\n" +
	"  readonly b: PubKey;\n" +
	"  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }\n" +
	"  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n"
const f0255Refund = "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n"

func f0255Src(extra string) string { return f0255Head + extra + f0255Refund + "}\n" }

func TestF0255_AccessorsAreNotMethods(t *testing.T) {
	for _, extra := range []string{
		"  get parties(): PubKey { return this.a; }\n",
		"  set parties(v: PubKey) { }\n",
		"  get p(): bigint { return 1n; }\n  set p(v: bigint) { }\n",
		"  private get k(): bigint { return 1n; }\n",
		"  static get k(): bigint { return 1n; }\n",
		"  get k(): bigint;\n",
	} {
		res := ParseSource([]byte(f0255Src(extra)), "Escrow.runar.ts")
		for _, e := range res.Errors {
			t.Errorf("%q: unexpected error: %s", extra, e.Message)
		}
		if res.Contract == nil {
			t.Fatalf("%q: no contract", extra)
		}
		var got []string
		for _, m := range res.Contract.Methods {
			got = append(got, m.Name+":"+m.Visibility)
		}
		if strings.Join(got, ",") != "release:public,refund:public" {
			t.Errorf("%q: methods %v, want release:public,refund:public", extra, got)
		}
	}
}

func TestF0255_PublicAccessorRefused(t *testing.T) {
	want := "accessor 'open' is declared public: a get/set accessor is not a contract method " +
		"and never a spending entry point; declare a public method instead"
	for _, extra := range []string{
		"  public get open() { assert(true); }\n",
		"  public set open(v: bigint) { assert(v > 0n); }\n",
	} {
		res := ParseSource([]byte(f0255Src(extra)), "Escrow.runar.ts")
		found := false
		for _, e := range res.Errors {
			if e.Message == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: want %q, got %v", extra, want, res.Errors)
		}
	}
}

func TestF0255_DirectiveOnAccessorIsLost(t *testing.T) {
	res := ParseSource([]byte(f0255Src("  /** @sighash ALL|FORKID */\n  get k(): PubKey { return this.b; }\n")), "Escrow.runar.ts")
	for _, e := range res.Errors {
		if strings.Contains(e.Message, "@sighash directive is not attached to any method") {
			return
		}
	}
	t.Errorf("want a lost-directive error, got %v", res.Errors)
}
