//! F-0671 (CL-BUG-483): the Rust `.sol` parser stamped a property's
//! `source_location` AFTER it had consumed the whole declaration (type, name,
//! initializer and the `;`), so `loc()` returned the position of the NEXT token
//! and every diagnostic anchored on a property pointed at the following
//! declaration. For the mutable-property refusal in a `SmartContract` the other
//! tiers (TS, Go, Python, Ruby, Java) name the line of the declaration itself.
//!
//! What this proves: the refusal for a mutable property names the line and
//! column where that property's declaration starts, whether the next token is
//! on the next line, after blank lines, or is the constructor; and a property
//! that is itself on a later line is reported on that line.
//! What it does NOT prove: the columns for properties introduced with a leading
//! `immutable`, or the other six tiers (compared by hand with the probe in the
//! finding; their positions are the reference, not asserted here).

use runar_compiler_rust::compile_from_source_str;

fn refusal(source: &str, file: &str) -> String {
    match compile_from_source_str(source, Some(file)) {
        Ok(_) => panic!("{} unexpectedly compiled:\n{}", file, source),
        Err(e) => e,
    }
}

// Line 5 is the mutable property; line 6 is blank; line 7 starts the constructor.
const MUT1_LINES: &[&str] = &[
    "pragma runar ^0.1.0;",
    "",
    "contract Mut1 is SmartContract {",
    "    int immutable a;",
    "    int x;",
    "",
    "    constructor(int _a, int _x) {",
    "        a = _a;",
    "        x = _x;",
    "    }",
    "",
    "    function check(int v) public {",
    "        require(v == a);",
    "    }",
    "}",
];

#[test]
fn mutable_property_refusal_names_the_declaration_line() {
    let err = refusal(&MUT1_LINES.join("\n"), "Mut1.runar.sol");
    assert!(
        err.contains("property 'x' in SmartContract must be readonly"),
        "unexpected diagnostic: {}",
        err
    );
    assert!(
        err.contains("Mut1.runar.sol:5:4:"),
        "F-0671: the diagnostic must name the property's own Mut1.runar.sol:5:4, not the next declaration: {}",
        err
    );
}

// The property directly before the constructor with no blank line between
// them, and the offending property is the one on line 4.
const MUTW_LINES: &[&str] = &[
    "pragma runar ^0.1.0;",
    "",
    "contract MutW is SmartContract {",
    "    int x;",
    "    constructor(int _x) {",
    "        x = _x;",
    "    }",
    "",
    "    function check(int v) public {",
    "        require(v == x);",
    "    }",
    "}",
];

#[test]
fn mutable_property_followed_by_constructor_names_its_own_line() {
    let err = refusal(&MUTW_LINES.join("\n"), "MutW.runar.sol");
    assert!(
        err.contains("property 'x' in SmartContract must be readonly"),
        "unexpected diagnostic: {}",
        err
    );
    assert!(
        err.contains("MutW.runar.sol:4:4:"),
        "F-0671: expected MutW.runar.sol:4:4 (the declaration), got: {}",
        err
    );
}
