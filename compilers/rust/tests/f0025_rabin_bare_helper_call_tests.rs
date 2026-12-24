//! F-0025 — the verifyRabinSig key-provenance rule (F-286) and the key-write
//! rule (N-205) must count a private helper called as a bare `check(...)`.
//!
//! ANF lowering resolves a bare identifier callee that names a private method
//! to that method, exactly like `this.check(...)`. The rule collected call
//! sites only for the `this.` spellings, so a helper reached once as
//! `this.check(..., this.pk)` and once as bare `check(..., n)` with `n` a
//! spending-method argument compiled: the spender picks the modulus (`n = 1`,
//! `sig = 0` passes on chain) and forges any oracle message.
//!
//! What this proves: the Rust tier's validator treats a bare site as a call
//! site: the attack shape, its ordering / alias / helper-chain variants and
//! the N-205 key-write variant are refused with the shared diagnostics, and a
//! helper reached only by bare calls that all pass a property is accepted.
//! What it does NOT prove: the other tiers (each has its own F-0025 test; no
//! cross-tier fixture exists for this shape), the forged spend itself, or the
//! `--ir` path, where both spellings are already the same `method_call` node.

use runar_compiler_rust::frontend::parser::parse_source;
use runar_compiler_rust::frontend::validator::validate;

const MSG: &str = "verifyRabinSig public key (4th argument) must be a contract property or a literal; \
a spender-supplied Rabin modulus lets anyone forge a signature";

fn errors(src: &str) -> Vec<String> {
    let parsed = parse_source(src, Some("C.runar.ts"));
    assert!(parsed.errors.is_empty(), "unexpected parse errors: {:?}", parsed.errors);
    let contract = parsed.contract.expect("expected a contract node");
    validate(&contract).errors.iter().map(|d| d.message.clone()).collect()
}

const HELPER: &str = "
  private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return verifyRabinSig(m, s, p, k);
  }";

const OUTER: &str = "
  private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return verifyRabinSig(m, s, p, k);
  }
  private outer(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return check(m, s, p, k);
  }";

fn wrap(extra_params: &str, body: &str, extra_methods: &str) -> String {
    format!(
        "import {{ SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig }} from 'runar-lang';

class C extends SmartContract {{
  readonly pk: RabinPubKey;
  readonly pk2: RabinPubKey;

  constructor(pk: RabinPubKey, pk2: RabinPubKey) {{
    super(pk, pk2);
    this.pk = pk;
    this.pk2 = pk2;
  }}

  public settle(msg: ByteString, sig: RabinSig, padding: ByteString{}) {{
{}
  }}
{}
}}
",
        extra_params, body, extra_methods
    )
}

#[test]
fn f0025_refuses_spender_modulus_through_a_bare_helper_call() {
    let p = ", n: RabinPubKey";
    let cases: Vec<(&str, String)> = vec![
        (
            "reported attack: this.check(prop) plus bare check(param)",
            wrap(p, "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, n));", HELPER),
        ),
        (
            "bare site first",
            wrap(p, "    assert(check(msg, sig, padding, n));\n    assert(this.check(msg, sig, padding, this.pk));", HELPER),
        ),
        ("only a bare site, fed a parameter", wrap(p, "    assert(check(msg, sig, padding, n));", HELPER)),
        (
            "bare site fed a local alias of a parameter",
            wrap(
                p,
                "    const k = n;\n    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, k));",
                HELPER,
            ),
        ),
        (
            "bare site inside a helper chain",
            wrap(p, "    assert(this.check(msg, sig, padding, this.pk));\n    assert(this.outer(msg, sig, padding, n));", OUTER),
        ),
    ];
    for (label, src) in cases {
        let errs = errors(&src);
        assert!(errs.iter().any(|e| e.contains(MSG)), "{}: expected F-286 refusal, got {:?}", label, errs);
    }
}

#[test]
fn f0025_accepts_bare_helper_calls_fed_a_property() {
    let cases: Vec<(&str, String)> = vec![
        ("only bare sites, all fed a property", wrap("", "    assert(check(msg, sig, padding, this.pk));", HELPER)),
        (
            "this-call and bare call, both fed a property",
            wrap("", "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, this.pk2));", HELPER),
        ),
    ];
    for (label, src) in cases {
        let errs = errors(&src);
        assert!(errs.is_empty(), "{}: expected no errors, got {:?}", label, errs);
    }
}

#[test]
fn f0025_refuses_key_write_through_a_bare_helper_call() {
    let src = "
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
";
    let errs = errors(src);
    assert!(
        errs.iter().any(|e| e.contains("verifyRabinSig public key property 'key' may only be assigned a contract property or a literal")),
        "expected N-205 key-write refusal, got {:?}",
        errs
    );
}
