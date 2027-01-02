//! #244: the SDK keeps `stateFields[].invariant`. Only a literal `true` sets
//! it; an absent flag (an older artifact, or a field that may change) reads as
//! `false`.

use runar_lang::sdk::types::StateField;

#[test]
fn state_field_invariant_is_loaded() {
    let fields: Vec<StateField> = serde_json::from_str(
        r#"[{"name":"keep","type":"bigint","index":0,"ctorParamIndex":0,"invariant":true},
            {"name":"n","type":"bigint","index":1,"ctorParamIndex":1}]"#,
    )
    .unwrap();
    assert!(fields[0].invariant);
    assert!(!fields[1].invariant);
}
