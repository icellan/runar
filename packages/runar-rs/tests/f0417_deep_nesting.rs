//! F-0417 (CL-BUG-103): collecting a path's opcodes recursed once per nested
//! OP_IF, so a hostile script of a few tens of kilobytes overflowed the stack.
//!
//! Proves: OP_IF OP_ELSE nested 20000 deep is analyzed, and the two paths that
//! differ in their first choice end at the right depths.

use runar_lang::analyzer::analyze_script;

#[test]
fn deeply_nested_branches_do_not_overflow_the_stack() {
    let n = 20_000;
    let script = format!("{}51{}", "6367".repeat(n), "68".repeat(n));
    let r = analyze_script(&script).unwrap();
    assert_eq!(r.paths.len(), 256);
    // Path 0 takes every ELSE and reaches OP_1; path 1 takes the first THEN.
    assert_eq!(r.paths[0].stack_depth_at_end, 1);
    assert_eq!(r.paths[1].stack_depth_at_end, 0);
}
