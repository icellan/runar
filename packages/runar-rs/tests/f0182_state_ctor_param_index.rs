//! F-0182 (CL-BUG-125): a mutable state field's deploy-time value must come
//! from the constructor argument the compiler declares in
//! `stateFields[].ctorParamIndex`.
//!
//! `stateFields[].index` is the declaration position among ALL properties
//! (initialized ones included), so it is not a constructor-argument position
//! once an initialized property precedes the field. Before the fix this SDK
//! read `constructor_args[index]`: `readonly fee = 10n; count; readonly limit`
//! deployed with (1, 99) put count = 99 on chain, and the Own contract below
//! put the BACKUP key in the `owner` state slot.
//!
//! What this proves: the Rust compiler declares `index` / `ctorParamIndex`
//! for the four reviewer shapes plus an initializer overridden by a
//! constructor parameter (Dflt) and a FixedArray field preceding the seeded
//! field (Arr); `RunarContract::new` seeds state, and so the deployed locking
//! script's state section, from `ctorParamIndex` for all six; an artifact
//! whose field carries neither initialValue nor a valid ctorParamIndex (or
//! both, or a FixedArray with no initialValue) is refused, a non-integer
//! ctorParamIndex is refused at load; and `from_utxo` still restores a legacy
//! artifact (no ctorParamIndex) from its deployed script.
//!
//! What it does not prove: the other six SDKs, a real node, or the executed
//! owner/backup spend (the Rust `bsv-sdk` interpreter refuses this covenant's
//! OP_2MUL under its pre-Chronicle policy, see n258, so the spend is not run
//! here; the Go and TS tiers execute it).

use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{RunarContract, SdkValue, Utxo};

const HEADER: &str =
    "import { StatefulSmartContract, assert, checkSig, PubKey, Sig, FixedArray } from 'runar-lang';\n";

fn source(name: &str) -> &'static str {
    match name {
        "Idx" => r#"export class Idx extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}"#,
        "Own" => r#"export class Own extends StatefulSmartContract {
  readonly tag: bigint = 7n;
  owner: PubKey;
  readonly backup: PubKey;
  n: bigint = 0n;
  constructor(owner: PubKey, backup: PubKey) { super(owner, backup); this.owner = owner; this.backup = backup; }
  public take(sig: Sig) { assert(checkSig(sig, this.owner)); this.n = this.n + 1n; }
}"#,
        "Ren" => r#"export class Ren extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(c: bigint, l: bigint) { super(c, l); this.count = c; this.limit = l; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}"#,
        "Crs" => r#"export class Crs extends StatefulSmartContract {
  readonly limit: bigint;
  count: bigint;
  constructor(count: bigint, x: bigint) { super(count, x); this.limit = count; this.count = x; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}"#,
        "Dflt" => r#"export class Dflt extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint = 5n;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}"#,
        "Arr" => r#"export class Arr extends StatefulSmartContract {
  slots: FixedArray<bigint, 2> = [0n, 0n];
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; this.slots[0] = this.count; assert(this.count <= this.limit); }
}"#,
        _ => unreachable!(),
    }
}

/// The artifact as JSON, exactly as the Rust compiler writes it.
fn artifact_json(name: &str) -> serde_json::Value {
    let src = format!("{HEADER}{}", source(name));
    let a = runar_compiler_rust::compile_from_source_str(&src, Some(&format!("{name}.runar.ts")))
        .unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
    serde_json::to_value(&a).unwrap()
}

fn load(v: serde_json::Value) -> RunarArtifact {
    serde_json::from_value(v).expect("load artifact")
}

fn artifact(name: &str) -> RunarArtifact {
    load(artifact_json(name))
}

const COUNT_ONE_TAIL: &str = "6a0100000000000000";

fn key_a() -> String {
    format!("02{}", "11".repeat(32))
}
fn key_b() -> String {
    format!("03{}", "22".repeat(32))
}

fn ints(a: i64, b: i64) -> Vec<SdkValue> {
    vec![SdkValue::Int(a), SdkValue::Int(b)]
}

fn panic_message(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let err = std::panic::catch_unwind(f).expect_err("expected a panic, got none");
    if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = err.downcast_ref::<&str>() {
        s.to_string()
    } else {
        "<non-string panic>".to_string()
    }
}

fn assert_refused(art: RunarArtifact, args: Vec<SdkValue>, want: &str) {
    let msg = panic_message(move || {
        let _ = RunarContract::new(art, args);
    });
    assert!(msg.contains(want), "panic {msg:?} does not contain {want:?}");
}

#[test]
fn compiler_declares_ctor_param_index() {
    // name -> [(field, index, ctorParamIndex)]
    let want: &[(&str, &[(&str, u64, Option<u64>)])] = &[
        ("Idx", &[("count", 1, Some(0)), ("_spentOutpointHash", 3, None)]),
        ("Own", &[("owner", 1, Some(0)), ("n", 3, None), ("_spentOutpointHash", 4, None)]),
        ("Ren", &[("count", 1, Some(0)), ("_spentOutpointHash", 3, None)]),
        ("Crs", &[("count", 1, Some(1)), ("_spentOutpointHash", 2, None)]),
        ("Dflt", &[("count", 1, Some(0)), ("_spentOutpointHash", 3, None)]),
        ("Arr", &[("slots", 0, None), ("count", 2, Some(0)), ("_spentOutpointHash", 4, None)]),
    ];
    for (name, fields) in want {
        let json = artifact_json(name);
        let sfs = json["stateFields"].as_array().expect("stateFields");
        assert_eq!(sfs.len(), fields.len(), "{name}: state field count");
        for (field, index, cpi) in fields.iter() {
            let sf = sfs.iter().find(|f| f["name"] == *field).unwrap_or_else(|| panic!("{name}.{field} missing"));
            assert_eq!(sf["index"].as_u64(), Some(*index), "{name}.{field} index");
            assert_eq!(sf.get("ctorParamIndex").map(|v| v.as_u64().expect("integer")), *cpi, "{name}.{field} ctorParamIndex");
        }
        // Serialized right after `index`, as the TS/Go artifacts do. Checked
        // on the emitted text: serde_json::Value does not keep key order.
        let src = format!("{HEADER}{}", source(name));
        let text = serde_json::to_string(
            &runar_compiler_rust::compile_from_source_str(&src, Some(&format!("{name}.runar.ts"))).unwrap(),
        )
        .unwrap();
        for (field, index, cpi) in fields.iter() {
            if let Some(cpi) = cpi {
                let want = format!("\"name\":\"{field}\",\"type\":\"bigint\",\"index\":{index},\"ctorParamIndex\":{cpi}");
                let want_pk = format!("\"name\":\"{field}\",\"type\":\"PubKey\",\"index\":{index},\"ctorParamIndex\":{cpi}");
                assert!(text.contains(&want) || text.contains(&want_pk), "{name}.{field}: ctorParamIndex not right after index");
            }
        }
    }
}

#[test]
fn seeds_from_ctor_param_index() {
    let cases: Vec<(&str, Vec<SdkValue>, String)> = vec![
        ("Idx", ints(1, 99), COUNT_ONE_TAIL.to_string()),
        ("Ren", ints(1, 99), COUNT_ONE_TAIL.to_string()),
        // Crossed: parameter "count" seeds limit, parameter "x" seeds count.
        ("Crs", ints(99, 1), COUNT_ONE_TAIL.to_string()),
        ("Dflt", ints(1, 99), COUNT_ONE_TAIL.to_string()),
        // State order: slots[0], slots[1], count.
        ("Arr", ints(1, 99), format!("6a{}0100000000000000", "00".repeat(16))),
        // PubKey state is serialized raw; n = 0 follows it.
        (
            "Own",
            vec![SdkValue::Bytes(key_a()), SdkValue::Bytes(key_b())],
            format!("6a{}0000000000000000", key_a()),
        ),
    ];
    for (name, args, tail) in cases {
        // Every one ends with the hidden `_spentOutpointHash`, zero at deploy.
        let tail = format!("{tail}{}", "00".repeat(32));
        let ls = RunarContract::new(artifact(name), args).get_locking_script();
        assert!(
            ls.ends_with(&tail),
            "{name}: locking script tail ...{}, want suffix {tail}",
            &ls[ls.len().saturating_sub(tail.len())..]
        );
    }
}

#[test]
fn refuses_undeclared_argument() {
    let mut legacy = artifact("Idx");
    legacy.state_fields.as_mut().unwrap()[0].ctor_param_index = None;
    assert_refused(legacy, ints(1, 99), "state field 'count' of Idx has neither initialValue nor ctorParamIndex");

    for bad in [-1i64, 2] {
        let mut a = artifact("Idx");
        a.state_fields.as_mut().unwrap()[0].ctor_param_index = Some(bad);
        assert_refused(
            a,
            ints(1, 99),
            &format!("state field 'count' of Idx has ctorParamIndex {bad}, which is not a constructor argument position (0..1)"),
        );
    }

    let mut both = artifact("Idx");
    both.state_fields.as_mut().unwrap()[0].initial_value = Some(serde_json::json!(0));
    assert_refused(both, ints(1, 99), "state field 'count' of Idx carries both initialValue and ctorParamIndex");

    let mut arr_both = artifact("Arr");
    arr_both.state_fields.as_mut().unwrap()[0].ctor_param_index = Some(0);
    assert_refused(arr_both, ints(1, 99), "state field 'slots' of Arr carries both initialValue and ctorParamIndex");

    let mut arr = artifact("Arr");
    arr.state_fields.as_mut().unwrap()[0].initial_value = None;
    assert_refused(arr, ints(1, 99), "FixedArray state field 'slots' of Arr has no array initialValue");
}

#[test]
fn non_integer_ctor_param_index_refused_at_load() {
    for bad in [serde_json::json!(1.5), serde_json::json!("0")] {
        let mut v = artifact_json("Idx");
        v["stateFields"][0]["ctorParamIndex"] = bad.clone();
        assert!(
            serde_json::from_value::<RunarArtifact>(v).is_err(),
            "artifact with ctorParamIndex {bad} loaded without error"
        );
    }
}

#[test]
fn from_utxo_restores_legacy_artifact() {
    let deployed = RunarContract::new(artifact("Idx"), ints(1, 99)).get_locking_script();
    let mut legacy = artifact("Idx");
    legacy.state_fields.as_mut().unwrap()[0].ctor_param_index = None;
    let c = RunarContract::from_utxo(
        legacy,
        &Utxo { txid: "00".repeat(32), output_index: 0, satoshis: 1000, script: deployed },
    )
    .expect("from_utxo");
    assert_eq!(c.state().get("count"), Some(&SdkValue::Int(1)));
}
