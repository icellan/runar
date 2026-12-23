//! F-0450 (CL-BUG-302): `serialize_state` flattened a grouped FixedArray value
//! without looking at its shape. `[[1,2,3],[4]]` in a 2x2 field has four leaves,
//! so it was written as `[[1,2],[3,4]]`, and any other count changed the length
//! of the state section.
//!
//! Proves: a value whose length differs from the declared one at any depth is
//! refused (a panic, like the other `serialize_state` refusals), naming the
//! element. Does NOT prove: that a well-shaped state is the one the method
//! expects.

use std::collections::HashMap;

use runar_lang::sdk::state::serialize_state;
use runar_lang::sdk::types::StateField;
use runar_lang::sdk::SdkValue::{self, Array, Int};

fn serialize(grid: SdkValue) -> Result<String, String> {
    let field: StateField = serde_json::from_value(serde_json::json!({
        "name": "grid", "type": "FixedArray<FixedArray<bigint, 2>, 2>", "index": 0,
        "fixedArray": {
            "elementType": "FixedArray<bigint, 2>", "length": 2,
            "syntheticNames": ["grid__0__0", "grid__0__1", "grid__1__0", "grid__1__1"],
        },
    }))
    .unwrap();
    let values = HashMap::from([("grid".to_string(), grid)]);
    std::panic::catch_unwind(|| serialize_state(&[field], &values))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_default())
}

fn grid(rows: &[&[i64]]) -> SdkValue {
    Array(rows.iter().map(|r| Array(r.iter().map(|n| Int(*n)).collect())).collect())
}

#[test]
fn f0450_misshaped_grids_are_refused() {
    for (value, message) in [
        (grid(&[&[1, 2, 3], &[4, 5]]), "\"grid[0]\" must have 2 elements, got 3"),
        (grid(&[&[1, 2, 3], &[4]]), "\"grid[0]\" must have 2 elements, got 3"),
        (grid(&[&[1, 2], &[3]]), "\"grid[1]\" must have 2 elements, got 1"),
        (grid(&[&[1, 2], &[3, 4], &[5, 6]]), "\"grid\" must have 2 elements, got 3"),
        (Array(vec![Int(1), Int(2)]), "\"grid[0]\" must be an array of 2 elements"),
        (Int(7), "\"grid\" must be an array of 2 elements"),
    ] {
        let err = serialize(value).expect_err(message);
        assert!(err.contains(message), "{err}");
    }
}

#[test]
fn f0450_the_declared_shape_is_accepted() {
    let want = "0100000000000000020000000000000003000000000000000400000000000000";
    assert_eq!(serialize(grid(&[&[1, 2], &[3, 4]])).as_deref(), Ok(want));
}
