//! Rúnar Compiler (Rust) — library root.
//!
//! Full compilation pipeline:
//!   - IR consumer mode: accepts ANF IR JSON, emits Bitcoin Script.
//!   - Source mode: compiles `.runar.ts` source files through all passes.

pub mod artifact;
pub mod codegen;
pub mod frontend;
pub mod invariant_state;
pub mod ir;
pub mod refusal;
pub mod script_code_params;
mod stateful_scaffold;

use artifact::{assemble_artifact, RunarArtifact};
use codegen::emit::emit;
use codegen::optimizer::optimize_stack_ops_with_locs;
use codegen::stack::lower_to_stack;
use ir::loader::{load_ir, load_ir_from_str};

use std::path::Path;

// ---------------------------------------------------------------------------
// Pass guards (R-224)
// ---------------------------------------------------------------------------

/// Run one compiler pass with the same panic discipline passes 4 and 5 already
/// had: a panic raised inside it becomes an `Err` carrying the payload, and the
/// default panic hook's "thread 'main' panicked at src/…" banner never reaches
/// the user.
///
/// Before R-224 only passes 4 and 5 were wrapped. Passes 1, 2, 3, 3b, 4.25 and
/// 4.5 ran bare, so an `unreachable!()` / `unwrap()` inside any of them —
/// `frontend::expand_fixed_arrays` alone holds a dozen — would unwind straight
/// out of the compiler: a crash report for a library embedder, and for the CLI
/// a backtrace invitation instead of a diagnostic. The Go / TS / Python / Zig /
/// Ruby / Java tiers all turn a pass-level panic into a diagnostic; this makes
/// the Rust tier do it for EVERY pass rather than for two of them.
///
/// This is a containment boundary, not a licence to panic: no source is known
/// to reach one of those sites today.
fn guarded_pass<T>(prefix: &str, f: impl FnOnce() -> T) -> Result<T, refusal::Refusal> {
    refusal::catch_refusal(prefix, || {
        #[cfg(test)]
        test_panic_point(prefix);
        f()
    })
}

// Test-only panic injection for `guarded_pass`.
//
// Every guard in this file is a catch-all for a site no input is known to
// reach, so the only way to test that the guard is actually THERE is to raise
// a panic at the boundary on purpose. `#[cfg(test)]`, so release builds carry
// neither the check nor the thread-local.
#[cfg(test)]
thread_local! {
    static PANIC_IN_PASS: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn test_panic_point(prefix: &str) {
    let armed = PANIC_IN_PASS.with(|c| c.borrow().as_deref() == Some(prefix));
    if armed {
        panic!("injected pass panic");
    }
}

/// Options controlling the compilation pipeline.
#[derive(Debug, Clone)]
pub struct CompileOptions {
    /// When true, skip the constant-folding optimisation pass.
    pub disable_constant_folding: bool,
    /// Stop compilation after the parse pass (pass 1).
    pub parse_only: bool,
    /// Stop compilation after the validate pass (pass 2).
    pub validate_only: bool,
    /// Stop compilation after the type-check pass (pass 3).
    pub typecheck_only: bool,
    /// Bake property values into the locking script (replaces OP_0 placeholders).
    /// Keys are property names; values are JSON values (string, number, bool).
    pub constructor_args: std::collections::HashMap<String, serde_json::Value>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            disable_constant_folding: false,
            parse_only: false,
            validate_only: false,
            typecheck_only: false,
            constructor_args: std::collections::HashMap::new(),
        }
    }
}

/// Validate `constructor_args` shape/keys, bake them into the ANF, then verify
/// no referenced readonly property is left unbaked. Returns a list of error
/// messages (empty = OK). Mirrors the TypeScript `validateConstructorArgsShape`
/// + `findUnbakedReferencedReadonly` pair in
/// `packages/runar-compiler/src/index.ts` (PR #113, fix 1).
///
/// The no-args path returns no errors and mutates nothing — byte-identical to
/// the previous behaviour.
///
/// Check (a) — "positional array" reject — is structurally N/A for the Rust
/// tier: `constructor_args` is a `HashMap<String, serde_json::Value>`, already
/// name-keyed, so no positional array can reach this typed API. Kept as a
/// documented no-op to stay 1:1 with the dynamically-typed tiers.
fn apply_constructor_args(
    program: &mut ir::ANFProgram,
    args: &std::collections::HashMap<String, serde_json::Value>,
) -> Vec<String> {
    if args.is_empty() {
        return Vec::new();
    }

    // (b) Unknown-key reject — every key must name a contract property.
    let prop_name_set: std::collections::HashSet<&str> =
        program.properties.iter().map(|p| p.name.as_str()).collect();
    let mut shape_errors: Vec<String> = Vec::new();
    // F-266: sorted, not `args.keys()` — HashMap order is randomised per map,
    // which made this refusal text change from one compile to the next.
    let mut keys: Vec<&String> = args.keys().collect();
    keys.sort();
    for key in keys {
        if !prop_name_set.contains(key.as_str()) {
            let prop_names: Vec<&str> =
                program.properties.iter().map(|p| p.name.as_str()).collect();
            shape_errors.push(format!(
                "constructorArgs key '{}' does not match any property of contract '{}' \
                 (properties: [{}]). Nothing would be baked for this key.",
                key,
                program.contract_name,
                prop_names.join(", ")
            ));
        }
    }
    // (d) Value kind / width check (F-101), in property declaration order.
    for prop in &program.properties {
        if let Some(val) = args.get(&prop.name) {
            if let Some(msg) = constructor_arg_type_error(&prop.name, &prop.prop_type, val) {
                shape_errors.push(msg);
            }
        }
    }
    if !shape_errors.is_empty() {
        return shape_errors;
    }

    // Bake.
    for prop in &mut program.properties {
        if let Some(val) = args.get(&prop.name) {
            prop.initial_value = Some(val.clone());
        }
    }

    // (c) Unbaked-referenced-readonly reject.
    find_unbaked_referenced_readonly(program)
}

/// F-101: the diagnostic for a `constructor_args` value that does not match
/// its property's declared type, or `None` when it matches. Stack lowering
/// pushes whatever it is handed — `true` as OP_1, `42` as a 1-byte number, a
/// 6-byte hex string as a 6-byte push — so without this a wrong-typed value
/// where a 20-byte hash belongs compiles cleanly into an unspendable script.
/// Message text is shared verbatim with the TypeScript reference
/// (`constructorArgTypeError` in packages/runar-compiler/src/index.ts).
///
/// "Integer" is what `ir::parse_const_value` reads as one: an integral JSON
/// number or a `"<digits>n"` decimal-bigint string.
fn constructor_arg_type_error(
    name: &str,
    prop_type: &str,
    val: &serde_json::Value,
) -> Option<String> {
    use serde_json::Value;
    use std::str::FromStr;
    let is_int = match val {
        Value::Number(n) => num_bigint::BigInt::from_str(&n.to_string()).is_ok(),
        Value::String(s) => ir::is_decimal_bigint_literal(s),
        _ => false,
    };
    let hex_len = match val {
        Value::String(s)
            if !is_int && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Some(s.len() / 2)
        }
        _ => None,
    };
    let (expected, ok) = if frontend::typecheck::is_bigint_subtype(prop_type) {
        ("an integer".to_string(), is_int)
    } else if prop_type == "boolean" {
        ("a boolean".to_string(), matches!(val, Value::Bool(_)))
    } else if frontend::typecheck::is_bytestring_subtype(prop_type) {
        match codegen::stack::constructor_slot_value_bytes(prop_type) {
            Some(w) => (
                format!("exactly {} bytes of hex", w),
                hex_len == Some(w as usize),
            ),
            None => ("a hex string".to_string(), hex_len.is_some()),
        }
    } else {
        return Some(format!(
            "constructorArgs value for property '{}' ({}) cannot be baked: \
             unsupported property type.",
            name, prop_type
        ));
    };
    if ok {
        return None;
    }
    let got = match (val, hex_len) {
        (Value::Bool(_), _) => "a boolean".to_string(),
        _ if is_int => "an integer".to_string(),
        (_, Some(n)) => format!("{} bytes of hex", n),
        (Value::String(_), None) => "a non-hex string".to_string(),
        _ => "an unsupported value".to_string(),
    };
    Some(format!(
        "constructorArgs value for property '{}' ({}) must be {}, got {}. \
         Baking it would silently put the wrong value in the locking script.",
        name, prop_type, expected, got
    ))
}

/// After baking `constructor_args`, find readonly properties that are
/// REFERENCED by at least one method body but still have no baked
/// `initial_value`. Such properties would be emitted as OP_0 placeholders,
/// making the compiled script fail opaquely at runtime.
fn find_unbaked_referenced_readonly(program: &ir::ANFProgram) -> Vec<String> {
    let referenced = collect_referenced_props(program);
    let mut errors = Vec::new();
    for prop in &program.properties {
        if prop.readonly && prop.initial_value.is_none() && referenced.contains(&prop.name) {
            errors.push(format!(
                "readonly property '{}' is referenced by a method but has no value after \
                 baking constructorArgs — the emitted script would carry an OP_0 placeholder \
                 that fails at runtime. Provide '{}' in constructorArgs (or give the property \
                 an initializer).",
                prop.name, prop.name
            ));
        }
    }
    errors
}

/// Collect the property names actually referenced by method bodies.
///
/// The raw ANF may load properties that are ultimately dead; only after
/// dead-binding elimination do the surviving `load_prop` nodes reflect real
/// references. DCE is a pure function, so running it here on a probe copy does
/// not perturb the main pipeline. The constructor's `super(...)` call
/// references every property but is never emitted as script code, so it is
/// excluded.
fn collect_referenced_props(program: &ir::ANFProgram) -> std::collections::HashSet<String> {
    let probe = frontend::dce::eliminate_dead_code(program.clone());
    let mut referenced = std::collections::HashSet::new();
    for method in &probe.methods {
        if method.name == "constructor" {
            continue;
        }
        collect_load_prop_refs(&method.body, &mut referenced);
    }
    referenced
}

/// Recursively collect `load_prop` property names from ANF bindings.
fn collect_load_prop_refs(
    bindings: &[ir::ANFBinding],
    out: &mut std::collections::HashSet<String>,
) {
    for binding in bindings {
        match &binding.value {
            ir::ANFValue::LoadProp { name, .. } => {
                out.insert(name.clone());
            }
            ir::ANFValue::If { then, else_branch, .. } => {
                collect_load_prop_refs(then, out);
                collect_load_prop_refs(else_branch, out);
            }
            ir::ANFValue::Loop { body, .. } => {
                collect_load_prop_refs(body, out);
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// CompileResult — rich compilation output (mirrors TypeScript CompileResult)
// ---------------------------------------------------------------------------

/// Rich compilation result that collects ALL diagnostics from ALL passes
/// and returns partial results as they become available.
///
/// Unlike the `Result<RunarArtifact, String>` API, `CompileResult` never
/// returns an error — all errors are captured in the `diagnostics` vector.
pub struct CompileResult {
    /// The parsed AST (available after pass 1 — parse).
    pub contract: Option<frontend::ast::ContractNode>,
    /// The A-Normal Form IR (available after pass 4 — ANF lowering).
    pub anf: Option<ir::ANFProgram>,
    /// ALL diagnostics from ALL passes (errors + warnings).
    pub diagnostics: Vec<frontend::diagnostic::Diagnostic>,
    /// True only if there are no error-severity diagnostics.
    pub success: bool,
    /// The final compiled artifact (available if compilation succeeds).
    pub artifact: Option<RunarArtifact>,
    /// The hex-encoded Bitcoin Script (available if compilation succeeds).
    pub script_hex: Option<String>,
    /// The human-readable ASM (available if compilation succeeds).
    pub script_asm: Option<String>,
}

impl CompileResult {
    fn new() -> Self {
        Self {
            contract: None,
            anf: None,
            diagnostics: Vec::new(),
            success: false,
            artifact: None,
            script_hex: None,
            script_asm: None,
        }
    }

    fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(|d| d.severity == frontend::diagnostic::Severity::Error)
    }
}

/// F-217: `parse_only` / `validate_only` / `typecheck_only` are honored only
/// by `compile_from_source_str_with_result` (and `compile_from_source_with_result`),
/// which collects diagnostics into a `CompileResult` and can represent
/// "stopped successfully after an earlier pass, no artifact yet" as a value.
///
/// The plain `Result<RunarArtifact, String>` / `Result<ir::ANFProgram, String>`
/// entry points below cannot represent that outcome — there is no `Ok` value
/// to return after stopping before an artifact (or, for the IR-producing
/// entry points, before the ANF) exists. Before this fix they silently never
/// checked these fields and ran every later pass anyway, so whether the
/// option did anything depended on which return type the caller happened to
/// pick rather than on the option itself. Reject explicitly instead, before
/// any pass runs, and name the dedicated API that does honor it.
fn reject_unsupported_stop_after_pass_options(opts: &CompileOptions) -> Result<(), String> {
    let set: Vec<&str> = [
        ("parse_only", opts.parse_only),
        ("validate_only", opts.validate_only),
        ("typecheck_only", opts.typecheck_only),
    ]
    .into_iter()
    .filter_map(|(name, v)| if v { Some(name) } else { None })
    .collect();
    if set.is_empty() {
        return Ok(());
    }
    Err(format!(
        "CompileOptions.{} is not supported by this API: it would stop before an artifact exists, \
         and this API has no way to return a value for that. Use compile_from_source_str_with_result \
         (or compile_from_source_with_result), which honors this option and reports partial success via \
         CompileResult.",
        set.join(" / ")
    ))
}

/// Compile from an ANF IR JSON file on disk.
pub fn compile_from_ir(path: &Path) -> Result<RunarArtifact, String> {
    compile_from_ir_with_options(path, &CompileOptions::default())
}

/// Compile from an ANF IR JSON file on disk, with options.
pub fn compile_from_ir_with_options(path: &Path, opts: &CompileOptions) -> Result<RunarArtifact, String> {
    let program = load_ir(path)?;
    compile_from_program_with_options(&program, &ir_input_options(opts))
}

/// Compile from an ANF IR JSON string.
pub fn compile_from_ir_str(json_str: &str) -> Result<RunarArtifact, String> {
    compile_from_ir_str_with_options(json_str, &CompileOptions::default())
}

/// Compile from an ANF IR JSON string, with options.
pub fn compile_from_ir_str_with_options(json_str: &str, opts: &CompileOptions) -> Result<RunarArtifact, String> {
    let program = load_ir_from_str(json_str)?;
    compile_from_program_with_options(&program, &ir_input_options(opts))
}

/// Force the ANF constant-folding pass off when compiling already-lowered ANF
/// IR (the `--ir` path). The ANF fold is a source-pipeline optimization;
/// re-running it on pre-lowered IR rewrites `bin_op`s to constants but leaves
/// the now-dead operand bindings in place (fold does no dead-binding
/// elimination), which stack-lowering then emits as wasteful push+drop
/// sequences — diverging from both the fold-OFF goldens and the Zig tier,
/// whose `compileFromIR` never folds IR input (compilers/zig/src/main.zig).
/// Folding stays enabled on the source path (`compile_from_source`).
fn ir_input_options(opts: &CompileOptions) -> CompileOptions {
    CompileOptions { disable_constant_folding: true, ..opts.clone() }
}

/// Compile from a `.runar.ts` source file on disk.
pub fn compile_from_source(path: &Path) -> Result<RunarArtifact, String> {
    compile_from_source_with_options(path, &CompileOptions::default())
}

/// Compile from a `.runar.ts` source file on disk, with options.
pub fn compile_from_source_with_options(path: &Path, opts: &CompileOptions) -> Result<RunarArtifact, String> {
    let source = std::fs::read_to_string(path)
        .map_err(|e| format!("reading source file: {}", e))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "contract.ts".to_string());
    compile_from_source_str_with_options(&source, Some(&file_name), opts)
}

/// Compile from a `.runar.ts` source string.
pub fn compile_from_source_str(
    source: &str,
    file_name: Option<&str>,
) -> Result<RunarArtifact, String> {
    compile_from_source_str_with_options(source, file_name, &CompileOptions::default())
}

/// Compile from a `.runar.ts` source string, with options.
pub fn compile_from_source_str_with_options(
    source: &str,
    file_name: Option<&str>,
    opts: &CompileOptions,
) -> Result<RunarArtifact, String> {
    // N-285: prime the catch_refusal install here too, so a single-threaded
    // caller who never read refusal::init's doc still gets the one-time
    // install done before the first guarded pass runs below.
    refusal::init();
    reject_unsupported_stop_after_pass_options(opts)?;

    // Pass 1: Parse (auto-selects parser based on file extension)
    let parse_result = guarded_pass("parse", || frontend::parser::parse_source(source, file_name))
        .map_err(|e| e.message)?;
    if !parse_result.errors.is_empty() {
        let error_msgs: Vec<String> = parse_result.errors.iter().map(|e| e.to_string()).collect();
        return Err(format!("Parse errors:\n  {}", error_msgs.join("\n  ")));
    }

    let contract = parse_result
        .contract
        .ok_or_else(|| "No contract found in source file".to_string())?;

    // Pass 2: Validate
    let validation = guarded_pass("validate", || frontend::validator::validate(&contract))
        .map_err(|e| e.message)?;
    if !validation.errors.is_empty() {
        return Err(format!(
            "Validation errors:\n  {}",
            validation.error_strings().join("\n  ")
        ));
    }
    for w in &validation.warnings {
        eprintln!("Validation warning: {}", w);
    }

    // D25: carry the effective continuation sighash (resolved in pass 2 on a
    // copy) into typecheck and ANF lowering (continuation_binding.rs).
    let mut contract = contract;
    frontend::continuation_binding::resolve_continuation_binding(&mut contract);

    // Pass 3: Type-check
    let tc_result = guarded_pass("type check", || frontend::typecheck::typecheck(&contract))
        .map_err(|e| e.message)?;
    if !tc_result.errors.is_empty() {
        return Err(format!(
            "Type-check errors:\n  {}",
            tc_result.error_strings().join("\n  ")
        ));
    }

    // Pass 3b: Expand fixed-size array properties into scalar siblings.
    let expand_result = guarded_pass("expand fixed arrays", || {
        // D25: a bound contract gains its hidden spent-outpoint field here
        // (after typecheck, so user-facing arity rules never see it).
        frontend::expand_fixed_arrays::expand_fixed_arrays(
            &frontend::continuation_binding::inject_continuation_binding(&contract),
        )
    })
    .map_err(|e| e.message)?;
    if !expand_result.errors.is_empty() {
        let error_msgs: Vec<String> = expand_result
            .errors
            .iter()
            .map(|e| e.format_message())
            .collect();
        return Err(format!(
            "Expand-fixed-arrays errors:\n  {}",
            error_msgs.join("\n  ")
        ));
    }
    let contract = expand_result.contract;

    // Pass 4: ANF Lower (catch panics)
    let mut anf_program = frontend::anf_lower::try_lower_to_anf(&contract)?;
    ir::loader::check_terminal_asserts(&anf_program)?;

    // Bake constructor args into ANF properties (validated first).
    let arg_errors = apply_constructor_args(&mut anf_program, &opts.constructor_args);
    if !arg_errors.is_empty() {
        return Err(format!(
            "constructorArgs errors:\n  {}",
            arg_errors.join("\n  ")
        ));
    }

    // Pass 4.25: Constant folding (optional)
    if !opts.disable_constant_folding {
        anf_program = guarded_pass("constant folding", || {
            frontend::constant_fold::fold_constants_and_prune(&anf_program)
        })
        .map_err(|e| e.message)?;
    }

    // Pass 4.5: EC optimization. Delegates internally to frontend::dce
    // for dead-binding cleanup after any EC rewrite.
    let anf_program =
        guarded_pass("ec optimization", || frontend::anf_optimize::optimize_ec(anf_program))
            .map_err(|e| e.message)?;

    // Passes 5-6: Backend (stack lowering + emit)
    // Constant folding already ran above; skip it in compile_from_program.
    let backend_opts = CompileOptions { disable_constant_folding: true, ..Default::default() };
    compile_program_checked(&anf_program, &backend_opts, false)
}

/// Compile from a `.runar.ts` source file to ANF IR only (passes 1-4).
pub fn compile_source_to_ir(path: &Path) -> Result<ir::ANFProgram, String> {
    compile_source_to_ir_with_options(path, &CompileOptions::default())
}

/// Compile from a `.runar.ts` source file to ANF IR only (passes 1-4), with options.
pub fn compile_source_to_ir_with_options(path: &Path, opts: &CompileOptions) -> Result<ir::ANFProgram, String> {
    compile_source_to_ir_collecting_warnings(path, opts).map(|(program, _)| program)
}

/// `compile_source_to_ir_with_options`, plus the warning-severity diagnostics
/// that function has to discard: the validator's warnings and the issue-#109
/// DCE notice, the same set `compile_from_source_with_result` reports.
///
/// F-220: the CLI's `--emit-ir` used the plain function, so every warning
/// (the H2 locktime-bypass advisory among them) was dropped on that path.
pub fn compile_source_to_ir_collecting_warnings(
    path: &Path,
    opts: &CompileOptions,
) -> Result<(ir::ANFProgram, Vec<frontend::diagnostic::Diagnostic>), String> {
    let source = std::fs::read_to_string(path)
        .map_err(|e| format!("reading source file: {}", e))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "contract.ts".to_string());
    compile_source_str_to_ir_collecting_warnings(&source, Some(&file_name), opts)
}

/// Compile from a `.runar.ts` source string to ANF IR only (passes 1-4).
pub fn compile_source_str_to_ir(
    source: &str,
    file_name: Option<&str>,
) -> Result<ir::ANFProgram, String> {
    compile_source_str_to_ir_with_options(source, file_name, &CompileOptions::default())
}

/// Compile from a `.runar.ts` source string to ANF IR only (passes 1-4), with options.
pub fn compile_source_str_to_ir_with_options(
    source: &str,
    file_name: Option<&str>,
    opts: &CompileOptions,
) -> Result<ir::ANFProgram, String> {
    compile_source_str_to_ir_collecting_warnings(source, file_name, opts).map(|(program, _)| program)
}

/// String form of `compile_source_to_ir_collecting_warnings` (F-220).
pub fn compile_source_str_to_ir_collecting_warnings(
    source: &str,
    file_name: Option<&str>,
    opts: &CompileOptions,
) -> Result<(ir::ANFProgram, Vec<frontend::diagnostic::Diagnostic>), String> {
    // N-285: see compile_from_source_str_with_options.
    refusal::init();
    reject_unsupported_stop_after_pass_options(opts)?;

    let parse_result = guarded_pass("parse", || frontend::parser::parse_source(source, file_name))
        .map_err(|e| e.message)?;
    if !parse_result.errors.is_empty() {
        let error_msgs: Vec<String> = parse_result.errors.iter().map(|e| e.to_string()).collect();
        return Err(format!("Parse errors:\n  {}", error_msgs.join("\n  ")));
    }

    let contract = parse_result
        .contract
        .ok_or_else(|| "No contract found in source file".to_string())?;

    let validation = guarded_pass("validate", || frontend::validator::validate(&contract))
        .map_err(|e| e.message)?;
    if !validation.errors.is_empty() {
        return Err(format!(
            "Validation errors:\n  {}",
            validation.error_strings().join("\n  ")
        ));
    }

    // D25: see compile_from_source_str_with_options.
    let mut contract = contract;
    frontend::continuation_binding::resolve_continuation_binding(&mut contract);

    let tc_result = guarded_pass("type check", || frontend::typecheck::typecheck(&contract))
        .map_err(|e| e.message)?;
    if !tc_result.errors.is_empty() {
        return Err(format!(
            "Type-check errors:\n  {}",
            tc_result.error_strings().join("\n  ")
        ));
    }

    // Pass 3b: Expand fixed-size array properties into scalar siblings.
    let expand_result = guarded_pass("expand fixed arrays", || {
        // D25: a bound contract gains its hidden spent-outpoint field here
        // (after typecheck, so user-facing arity rules never see it).
        frontend::expand_fixed_arrays::expand_fixed_arrays(
            &frontend::continuation_binding::inject_continuation_binding(&contract),
        )
    })
    .map_err(|e| e.message)?;
    if !expand_result.errors.is_empty() {
        let error_msgs: Vec<String> = expand_result
            .errors
            .iter()
            .map(|e| e.format_message())
            .collect();
        return Err(format!(
            "Expand-fixed-arrays errors:\n  {}",
            error_msgs.join("\n  ")
        ));
    }
    let expanded_contract = expand_result.contract;

    // Pass 4: ANF Lower (catch panics)
    let mut anf_program = frontend::anf_lower::try_lower_to_anf(&expanded_contract)?;
    ir::loader::check_terminal_asserts(&anf_program)?;

    // Bake constructor args into ANF properties (validated first).
    let arg_errors = apply_constructor_args(&mut anf_program, &opts.constructor_args);
    if !arg_errors.is_empty() {
        return Err(format!(
            "constructorArgs errors:\n  {}",
            arg_errors.join("\n  ")
        ));
    }

    // Pass 4.25: Constant folding (optional)
    if !opts.disable_constant_folding {
        anf_program = guarded_pass("constant folding", || {
            frontend::constant_fold::fold_constants_and_prune(&anf_program)
        })
        .map_err(|e| e.message)?;
    }

    let anf_program =
        guarded_pass("ec optimization", || frontend::anf_optimize::optimize_ec(anf_program))
            .map_err(|e| e.message)?;

    // Same warning set, from the same (pre-expansion AST, post-EC-opt ANF)
    // pair, as compile_from_source_str_with_result.
    let mut warnings = validation.warnings;
    warnings.extend(embed_always_dce_warnings(&contract, &anf_program));
    Ok((anf_program, warnings))
}

/// Run only the parse + validate passes on a source string.
/// Returns `(errors, warnings)`. Exposed for testing warnings.
pub fn frontend_validate(source: &str, file_name: Option<&str>) -> (Vec<String>, Vec<String>) {
    let parse_result = frontend::parser::parse_source(source, file_name);
    if !parse_result.errors.is_empty() {
        return (parse_result.error_strings(), vec![]);
    }
    let contract = match parse_result.contract {
        Some(c) => c,
        None => return (vec!["No contract found".to_string()], vec![]),
    };
    let result = frontend::validator::validate(&contract);
    (result.error_strings(), result.warning_strings())
}

/// F-107: a readonly property may only be written in the constructor
/// ("cannot assign to readonly property"), and an `update_prop` must name a
/// declared property. Walks every non-constructor method at every nesting
/// depth (`if` arms, `loop` bodies). Port of Go F-004 `checkNoReadonlyWrites`
/// (compilers/go/compiler/ir_frontend_rules.go), diagnostics verbatim.
fn check_ir_no_readonly_writes(program: &ir::ANFProgram) -> Result<(), String> {
    let readonly: std::collections::HashMap<&str, bool> = program
        .properties
        .iter()
        .map(|p| (p.name.as_str(), p.readonly))
        .collect();
    for m in program.methods.iter().filter(|m| m.name != "constructor") {
        check_no_readonly_writes(&m.body, &m.name, &readonly)?;
    }
    Ok(())
}

fn check_no_readonly_writes(
    bindings: &[ir::ANFBinding],
    method_name: &str,
    readonly: &std::collections::HashMap<&str, bool>,
) -> Result<(), String> {
    for b in bindings {
        match &b.value {
            ir::ANFValue::UpdateProp { name, .. } => match readonly.get(name.as_str()) {
                None => {
                    return Err(format!(
                        "IR validation: method '{}' assigns to undeclared property '{}'",
                        method_name, name
                    ))
                }
                Some(true) => {
                    return Err(format!(
                        "IR validation: cannot assign to readonly property '{}' in method '{}'. readonly properties may only be assigned in the constructor; a later load_prop would read the assigned value instead of the one baked into the locking script",
                        name, method_name
                    ))
                }
                Some(false) => {}
            },
            ir::ANFValue::If { then, else_branch, .. } => {
                check_no_readonly_writes(then, method_name, readonly)?;
                check_no_readonly_writes(else_branch, method_name, readonly)?;
            }
            ir::ANFValue::Loop { body, .. } => {
                check_no_readonly_writes(body, method_name, readonly)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// F-0171: a binding NAMED like a compiler-injected parameter is how a write
/// to that parameter lowers (`txPreimage = fake` binds `txPreimage`), and
/// every later `load_param` of it then reads the binding, the auto-injected
/// continuation check included. No lowering mints one. Port of the TS
/// reference's rule in `assertIrParentClassRules`, diagnostic verbatim.
fn check_ir_no_injected_param_bindings(program: &ir::ANFProgram, stateful: bool) -> Result<(), String> {
    fn walk(bindings: &[ir::ANFBinding], method_name: &str, stateful: bool) -> Result<(), String> {
        for b in bindings {
            if frontend::validator::is_injected_param_name(&b.name, stateful) {
                return Err(format!(
                    "IR validation: method '{}': cannot assign to compiler-injected parameter '{}'; it is read-only",
                    method_name, b.name
                ));
            }
            match &b.value {
                ir::ANFValue::If { then, else_branch, .. } => {
                    walk(then, method_name, stateful)?;
                    walk(else_branch, method_name, stateful)?;
                }
                ir::ANFValue::Loop { body, .. } => walk(body, method_name, stateful)?,
                _ => {}
            }
        }
        Ok(())
    }
    for m in &program.methods {
        walk(&m.body, &m.name, stateful)?;
    }
    Ok(())
}

/// N-265: `--ir` skips `frontend::validator`'s `check_no_recursion`, which
/// enforces both the call-graph cycle rule and N-180's `MAX_CALL_DEPTH` (128)
/// bound. Stack lowering (codegen/stack.rs's `inline_method_call`) inlines
/// every `method_call` to a private method by lowering its body in place,
/// with no cycle or depth guard, so a self/mutually-recursive method
/// recurses the host call stack until it aborts, and an acyclic chain past
/// the bound recurses it just as deep. Ported from Go's F-071
/// `checkIRNoRecursion` (compilers/go/compiler/ir_frontend_rules.go), made
/// iterative there too under this item, and extended with N-180's depth
/// bound — Go's existing IR-path check was cycle-only.
///
/// Two passes, cycles checked before depth (a cyclic graph has no finite
/// depth to measure), both iterative (explicit stack, no host recursion):
///   1. `assert_ir_no_cycle` — the exact "hit" a recursive depth-first
///      search would report the moment it finds a back edge: a method
///      strictly ON the cycle, not every caller that merely reaches it.
///   2. `assert_ir_call_depth_bound` — once known acyclic, a plain
///      longest-path walk, refusing the first method (declaration order)
///      whose inlining depth exceeds MAX_CALL_DEPTH.
fn check_ir_no_recursion(program: &ir::ANFProgram) -> Result<(), String> {
    fn collect_calls(bindings: &[ir::ANFBinding], out: &mut Vec<String>) {
        for b in bindings {
            if let ir::ANFValue::MethodCall { method, .. } = &b.value {
                out.push(method.clone());
            }
            match &b.value {
                ir::ANFValue::If { then, else_branch, .. } => {
                    collect_calls(then, out);
                    collect_calls(else_branch, out);
                }
                ir::ANFValue::Loop { body, .. } => collect_calls(body, out),
                _ => {}
            }
        }
    }

    let mut callees: std::collections::HashMap<&str, Vec<String>> = std::collections::HashMap::new();
    for m in &program.methods {
        if m.name == "constructor" {
            continue;
        }
        let mut calls = Vec::new();
        collect_calls(&m.body, &mut calls);
        callees.insert(m.name.as_str(), calls);
    }

    assert_ir_no_cycle(&program.methods, &callees)?;
    assert_ir_call_depth_bound(&program.methods, &callees)
}

/// Iterative (explicit-stack), three-state DFS over the IR `method_call`
/// graph. Declaration order only decides which root the search starts from;
/// the reported name is whichever back edge is found first — matches Go
/// F-071's former host-recursive `visit` closure byte for byte.
fn assert_ir_no_cycle(
    methods: &[ir::ANFMethod],
    callees: &std::collections::HashMap<&str, Vec<String>>,
) -> Result<(), String> {
    const UNVISITED: u8 = 0;
    const ON_STACK: u8 = 1;
    const DONE: u8 = 2;
    let mut state: std::collections::HashMap<&str, u8> = std::collections::HashMap::new();

    struct Frame<'a> {
        name: &'a str,
        next: usize,
    }

    for m in methods {
        let root = m.name.as_str();
        if root == "constructor" || *state.get(root).unwrap_or(&UNVISITED) != UNVISITED {
            continue;
        }
        let mut stack: Vec<Frame> = vec![Frame { name: root, next: 0 }];
        state.insert(root, ON_STACK);
        while !stack.is_empty() {
            let idx = stack.len() - 1;
            let name = stack[idx].name;
            let next = stack[idx].next;
            let calls = callees.get(name);
            let calls_len = calls.map(|c| c.len()).unwrap_or(0);
            if next >= calls_len {
                state.insert(name, DONE);
                stack.pop();
                continue;
            }
            let callee: &str = &calls.unwrap()[next];
            stack[idx].next += 1;
            if !callees.contains_key(callee) {
                continue;
            }
            match *state.get(callee).unwrap_or(&UNVISITED) {
                ON_STACK => {
                    return Err(format!(
                        "IR validation: recursion detected: method '{}' calls itself directly or indirectly. Private methods are inlined at every call site, so a cyclic call graph has no finite lowering",
                        callee
                    ));
                }
                UNVISITED => {
                    state.insert(callee, ON_STACK);
                    stack.push(Frame { name: callee, next: 0 });
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Iterative longest-path walk over the (by this point known-acyclic) IR
/// call graph, no host recursion: a method's call depth is 0 if it calls no
/// contract method, else 1 + the largest call depth among the methods it
/// calls. Private methods are inlined at every call site, so this is the
/// inlining depth. Refuses the first method (declaration order) past
/// `MAX_CALL_DEPTH`, with the diagnostic every tier shares.
fn assert_ir_call_depth_bound(
    methods: &[ir::ANFMethod],
    callees: &std::collections::HashMap<&str, Vec<String>>,
) -> Result<(), String> {
    struct Frame<'a> {
        name: &'a str,
        next: usize,
        depth: usize,
    }
    let mut depth: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut done: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for m in methods {
        let root = m.name.as_str();
        if root == "constructor" || done.contains(root) {
            continue;
        }
        let mut stack: Vec<Frame> = vec![Frame { name: root, next: 0, depth: 0 }];
        while !stack.is_empty() {
            let idx = stack.len() - 1;
            let name = stack[idx].name;
            let next = stack[idx].next;
            let calls = callees.get(name);
            let calls_len = calls.map(|c| c.len()).unwrap_or(0);
            if next < calls_len {
                let callee: &str = &calls.unwrap()[next];
                stack[idx].next += 1;
                if !callees.contains_key(callee) {
                    continue;
                }
                if done.contains(callee) {
                    let d = 1 + depth.get(callee).copied().unwrap_or(0);
                    if d > stack[idx].depth {
                        stack[idx].depth = d;
                    }
                } else {
                    stack.push(Frame { name: callee, next: 0, depth: 0 });
                }
                continue;
            }
            let finished_depth = stack[idx].depth;
            done.insert(name);
            depth.insert(name, finished_depth);
            stack.pop();
            if let Some(parent) = stack.last_mut() {
                let d = 1 + finished_depth;
                if d > parent.depth {
                    parent.depth = d;
                }
            }
        }
    }

    for m in methods {
        if m.name == "constructor" {
            continue;
        }
        let d = depth.get(m.name.as_str()).copied().unwrap_or(0);
        if d > frontend::input_limits::MAX_CALL_DEPTH {
            return Err(format!(
                "IR validation: {}",
                frontend::input_limits::call_depth_message(&m.name)
            ));
        }
    }
    Ok(())
}

/// N-087: the source validator's parentClass rules, which `--ir` never ran. A
/// SmartContract property declared readonly:false got no constructor slot, so
/// `update_prop owner = x; assert(owner == x)` compiled to 76767b8777, which any
/// key spends. Checked in this order, with the diagnostics all seven tiers share
/// (conformance/negatives/ir-parent-class-cases.json): (1) SmartContract /
/// UnsafeSmartContract properties must be readonly; (2) stateful-only nodes
/// require StatefulSmartContract; (3) raw_script (asm) requires
/// UnsafeSmartContract. An absent parentClass (IR older than F-038) is inferred
/// fail-closed: StatefulSmartContract only from a stateful-only node, else
/// UnsafeSmartContract from a raw_script, else SmartContract. Returns the
/// (declared or inferred) parentClass.
fn check_ir_parent_class_rules(program: &ir::ANFProgram) -> Result<String, String> {
    fn stateful_only_kind(v: &ir::ANFValue) -> Option<&'static str> {
        match v {
            ir::ANFValue::AddOutput { .. } => Some("add_output"),
            ir::ANFValue::AddRawOutput { .. } => Some("add_raw_output"),
            ir::ANFValue::AddDataOutput { .. } => Some("add_data_output"),
            ir::ANFValue::GetStateScript { .. } => Some("get_state_script"),
            ir::ANFValue::DeserializeState { .. } => Some("deserialize_state"),
            _ => None,
        }
    }
    fn walk(bindings: &[ir::ANFBinding], f: &mut dyn FnMut(&ir::ANFValue) -> Result<(), String>) -> Result<(), String> {
        for b in bindings {
            f(&b.value)?;
            match &b.value {
                ir::ANFValue::If { then, else_branch, .. } => {
                    walk(then, f)?;
                    walk(else_branch, f)?;
                }
                ir::ANFValue::Loop { body, .. } => walk(body, f)?,
                _ => {}
            }
        }
        Ok(())
    }
    let (mut has_stateful, mut has_raw) = (false, false);
    for m in &program.methods {
        walk(&m.body, &mut |v| {
            has_stateful |= stateful_only_kind(v).is_some();
            has_raw |= matches!(v, ir::ANFValue::RawScript { .. });
            Ok(())
        })?;
    }
    let pc: &str = if !program.parent_class.is_empty() {
        &program.parent_class
    } else if has_stateful {
        "StatefulSmartContract"
    } else if has_raw {
        "UnsafeSmartContract"
    } else {
        "SmartContract"
    };
    if pc != "StatefulSmartContract" {
        if let Some(p) = program.properties.iter().find(|p| !p.readonly) {
            return Err(format!(
                "IR validation: Property '{}' in {} must be readonly. Use StatefulSmartContract for mutable state.",
                p.name, pc
            ));
        }
    }
    for m in &program.methods {
        walk(&m.body, &mut |v| match stateful_only_kind(v) {
            Some(kind) if pc != "StatefulSmartContract" => Err(format!(
                "IR validation: '{}' in method '{}' is only available in StatefulSmartContract; got {}",
                kind, m.name, pc
            )),
            _ => Ok(()),
        })?;
    }
    for m in &program.methods {
        walk(&m.body, &mut |v| match v {
            ir::ANFValue::RawScript { .. } if pc != "UnsafeSmartContract" => Err(format!(
                "IR validation: 'raw_script' in method '{}' is only available in contracts extending UnsafeSmartContract; got {}",
                m.name, pc
            )),
            _ => Ok(()),
        })?;
    }
    Ok(pc.to_string())
}

/// Compile a parsed ANF program to a Rúnar artifact.
pub fn compile_from_program(program: &ir::ANFProgram) -> Result<RunarArtifact, String> {
    compile_from_program_with_options(program, &CompileOptions::default())
}

/// Compile a parsed ANF program to a Rúnar artifact, with options.
pub fn compile_from_program_with_options(program: &ir::ANFProgram, opts: &CompileOptions) -> Result<RunarArtifact, String> {
    compile_program_checked(program, opts, true)
}

/// D15: `preimage_rules_apply` re-derives D9 / GK-GAP-010 / D14 on the ANF for
/// every program that did not come through this tier's own frontend (which
/// already enforced them on the AST). The source path passes false: its ANF
/// can nest far deeper than any IR input (N-264), and the rules are proven
/// there already. It has run the EC optimizer too, so that is skipped as well.
fn compile_program_checked(program: &ir::ANFProgram, opts: &CompileOptions, preimage_rules_apply: bool) -> Result<RunarArtifact, String> {
    // N-285: see compile_from_source_str_with_options.
    refusal::init();
    reject_unsupported_stop_after_pass_options(opts)?;

    // F-0090: a program that did not come from this tier's frontend is held to
    // the IR loader's program rules first, in the loader's order, so a
    // caller-built program is refused exactly as the same program read from
    // an IR file is (the loader path runs them twice; they are pure checks).
    // The float-syntax (N-131), required-fields (N-069, which also carries the
    // value rules: check_preimage sighashFlag set, flag vs the method's
    // declared sigHashType, bindingVariant, the parentClass enum, non-empty
    // identifiers) and reserved-name walks read JSON, so they run over the
    // program's own serialization (the shape the loader reads), with the
    // loader's own functions and diagnostics. The size and nesting bounds are
    // not run: they guard the JSON decoder, which this path never enters.
    if preimage_rules_apply {
        let json = serde_json::to_string(program).map_err(|e| format!("IR validation: {e}"))?;
        if let Some(e) = ir::input_limits::assert_no_json_floats(json.as_bytes()) {
            return Err(e.to_string());
        }
        ir::required_fields::assert_required_ir_fields(&json)?;
        ir::loader::assert_no_reserved_ir_names(&json)?;
        ir::loader::validate_ir(program)?;
    }

    // N-265: the source validator's `check_no_recursion` (cycle rule + N-180's
    // MAX_CALL_DEPTH bound) never runs on the `--ir` path either. Stack
    // lowering (codegen/stack.rs's `inline_method_call`) inlines every
    // `method_call` to a private method by lowering its body in place, with
    // no cycle or depth guard, so a self/mutually-recursive method recurses
    // the host call stack until it aborts, and an acyclic chain past the
    // bound recurses it just as deep. Checked before the parentClass rules
    // below, same order as Go's F-004 `checkIRFrontendRules`.
    check_ir_no_recursion(program)?;

    // F-107: the source validator's readonly-write rule, re-asserted on every
    // program that reaches this entry point (the `--ir` path never runs the
    // validator). Same check and wording as Go F-004's checkIRFrontendRules.
    let parent_class = check_ir_parent_class_rules(program)?;
    check_ir_no_readonly_writes(program)?;
    // F-0171: see check_ir_no_injected_param_bindings.
    check_ir_no_injected_param_bindings(program, parent_class == "StatefulSmartContract")?;
    // N-101: a StatefulSmartContract (declared or inferred) must carry exactly
    // the scaffolding the frontend injects. See stateful_scaffold.rs.
    if parent_class == "StatefulSmartContract" {
        stateful_scaffold::check_ir_stateful_scaffolding(program)?;
    }
    // D15: D9 / GK-GAP-010 / D14 re-derived on the ANF (shared rule and
    // diagnostics, 7 tiers; see ir/preimage_rules.rs). After the scaffolding
    // check, as in the TS reference, so a malformed stateful prologue keeps
    // its own N-101 diagnostic.
    if preimage_rules_apply {
        // D18: IR input skips typecheck's dropped-continuation rule (see
        // ir/continuation_rules.rs). The source path proved it in typecheck,
        // and its ANF can nest past what a recursive walk should take (N-264).
        if parent_class == "StatefulSmartContract" {
            ir::continuation_rules::assert_no_dropped_continuation(program)?;
        }
        ir::preimage_rules::assert_preimage_rules(program)?;
        // D26: IR input skips typecheck's locktime-domain rule (stateless and
        // stateful programs alike); see frontend/locktime_domain.rs.
        frontend::locktime_domain::assert_ir_locktime_domain(program)?;
        // F-0128: IR input skips the validator's @sighash field-usage rules
        // (#123); see ir/sighash_usage.rs.
        ir::sighash_usage::assert_ir_sighash_usage(program, &parent_class)?;
        // D25: a StatefulSmartContract's continuations must be bound to their
        // input (SINGLE, or the hidden spent-outpoint field); checked last
        // among the IR frontend rules so every earlier, more specific
        // diagnostic keeps precedence. See stateful_scaffold.rs.
        if parent_class == "StatefulSmartContract" {
            stateful_scaffold::check_ir_continuation_binding(program)?;
        }
        // F-0164 S2: every operand names an earlier binding on its path
        // (ir/ref_scope.rs). Last among the IR rules, so every earlier one
        // keeps its own diagnostic. S1 runs after stack lowering below.
        ir::ref_scope::assert_ir_ref_scope(program)?;
    }

    let mut program = program.clone();
    // F-0631: an inferred StatefulSmartContract is proven by its own nodes, so
    // keep it. Without it a contract with no mutable property got an artifact
    // with no parentClass, anf or isTerminal, and the SDK signed the wrong
    // scriptCode. The other two inferred classes are guesses and stay absent.
    if program.parent_class.is_empty() && parent_class == "StatefulSmartContract" {
        program.parent_class = parent_class;
    }

    // F-103: bake constructor args (validated first) on the IR / direct-program
    // entry points too, as the TS `compileFromANF` does. The source pipelines
    // bake before calling here and pass empty args, so this is a no-op for them.
    let arg_errors = apply_constructor_args(&mut program, &opts.constructor_args);
    if !arg_errors.is_empty() {
        return Err(format!(
            "constructorArgs errors:\n  {}",
            arg_errors.join("\n  ")
        ));
    }

    // Pass 4.25: Constant folding (optional, in case we receive unoptimized ANF from IR)
    if !opts.disable_constant_folding {
        program = guarded_pass("constant folding", || {
            frontend::constant_fold::fold_constants_and_prune(&program)
        })
        .map_err(|e| e.message)?;
    }

    // Pass 4.5: EC optimization (in case we receive unoptimized ANF from IR).
    // Delegates internally to frontend::dce for dead-binding cleanup after any
    // EC rewrite; with no rewrite, no DCE runs (F-219).
    // F-0251: the source path has already run it. A second pass can rewrite
    // what the first one's cleanup exposed, and then this route's script
    // differs from the CLI route's and from every other tier's.
    let optimized = if preimage_rules_apply {
        guarded_pass("ec optimization", || frontend::anf_optimize::optimize_ec(program))
            .map_err(|e| e.message)?
    } else {
        program
    };

    // Pass 5: Stack lowering
    let mut stack_methods = lower_to_stack(&optimized)?;
    // F-0164 S1: unique property names, after lowering so a refusal lowering
    // raises (an unknown builtin such as bn254MultiPairing3) keeps its message.
    if preimage_rules_apply {
        ir::ref_scope::assert_ir_unique_property_names(&optimized)?;
        // F-0408: no PubKey parameter is copied while its width gate is left out.
        codegen::stack::assert_ir_pubkey_width_gates(&optimized)?;
        // F-0987: no local stands in for a property.
        ir::ref_scope::assert_ir_local_names(&optimized)?;
        ir::ref_scope::assert_ir_method_call_objects(&optimized)?;
        // S5: no property write is missing from its if's results.
        ir::ref_scope::assert_ir_if_results(&optimized)?;
    }

    // Peephole optimization — runs on Stack IR before emission. Uses the
    // source-loc-preserving variant so the artifact's sourceMap survives
    // the pass: each collapsed peephole window keeps the source location of
    // its head input op.
    for method in &mut stack_methods {
        let (new_ops, new_locs) = optimize_stack_ops_with_locs(&method.ops, &method.source_locs);
        method.ops = new_ops;
        method.source_locs = new_locs;
    }

    // Pass 6: Emit
    let emit_result = guarded_pass("emit", || emit(&stack_methods))
        .map_err(|e| e.message)??;

    let artifact = assemble_artifact(
        &optimized,
        &emit_result.script_hex,
        &emit_result.script_asm,
        emit_result.constructor_slots,
        emit_result.code_sep_index_slots,
        emit_result.code_part_len_slots,
        emit_result.code_separator_index,
        emit_result.code_separator_indices,
        true, // include ANF IR for SDK state auto-computation
        emit_result.source_map,
        emit_result.raw_script_spans,
        &stack_methods,
    )?;
    Ok(artifact)
}

// ---------------------------------------------------------------------------
// CompileResult API — collect all diagnostics, return partial results
// ---------------------------------------------------------------------------

/// Issue #109: warn when DCE strips an un-annotated readonly field. Such a
/// field carries no compile-time value (no initializer) and is referenced by
/// no method, so it is eliminated from the locking script entirely —
/// silently dropping deploy-time metadata an author may intend to recover
/// from the on-chain script later. `@embedAlways` fields were forced back in
/// during ANF lowering, so they are "referenced" here and never warn.
///
/// `contract` is the pre-expansion AST; `anf_program` is the ANF after
/// constant folding and EC optimization.
fn embed_always_dce_warnings(
    contract: &frontend::ast::ContractNode,
    anf_program: &ir::ANFProgram,
) -> Vec<frontend::diagnostic::Diagnostic> {
    let referenced = collect_referenced_props(anf_program);
    contract
        .properties
        .iter()
        .filter(|prop| {
            prop.readonly
                && !prop.embed_always
                && prop.initializer.is_none()
                && !referenced.contains(&prop.name)
        })
        .map(|prop| {
            frontend::diagnostic::Diagnostic::warning(
                format!(
                    "readonly field '{}' is not referenced in any method body and may \
                     be eliminated by DCE; mark it with the embedAlways directive to preserve it in \
                     the on-chain script",
                    prop.name
                ),
                Some(prop.source_location.clone()),
            )
        })
        .collect()
}

/// Compile from a source string, collecting ALL diagnostics from ALL passes
/// and returning partial results as they become available.
///
/// Unlike `compile_from_source_str_with_options`, this function never returns
/// an error — all errors are captured in `CompileResult.diagnostics`.
pub fn compile_from_source_str_with_result(
    source: &str,
    file_name: Option<&str>,
    opts: &CompileOptions,
) -> CompileResult {
    use frontend::diagnostic::Diagnostic;

    // N-285: see compile_from_source_str_with_options.
    refusal::init();

    let mut result = CompileResult::new();

    // Pass 1: Parse (auto-selects parser based on file extension)
    let parse_result =
        match guarded_pass("parse", || frontend::parser::parse_source(source, file_name)) {
            Ok(r) => r,
            Err(e) => {
                result.diagnostics.push(Diagnostic::error(e.message, e.loc));
                return result;
            }
        };
    result.diagnostics.extend(parse_result.errors);
    result.contract = parse_result.contract;

    if result.has_errors() || result.contract.is_none() {
        if result.contract.is_none() && !result.has_errors() {
            result.diagnostics.push(Diagnostic::error(
                "No contract found in source file",
                None,
            ));
        }
        return result;
    }

    if opts.parse_only {
        result.success = !result.has_errors();
        return result;
    }

    // Pass 2: Validate
    let contract = result.contract.as_ref().unwrap();
    let validation = match guarded_pass("validate", || frontend::validator::validate(contract)) {
        Ok(v) => v,
        Err(e) => {
            result.diagnostics.push(Diagnostic::error(e.message, e.loc));
            return result;
        }
    };
    result.diagnostics.extend(validation.errors);
    result.diagnostics.extend(validation.warnings);

    if result.has_errors() {
        return result;
    }

    if opts.validate_only {
        result.success = !result.has_errors();
        return result;
    }

    // D25: carry the effective continuation sighash (resolved in pass 2 on a
    // copy) into typecheck and ANF lowering (continuation_binding.rs).
    if let Some(c) = result.contract.as_mut() {
        frontend::continuation_binding::resolve_continuation_binding(c);
    }
    let contract = result.contract.as_ref().unwrap();

    // Pass 3: Type-check
    let tc_result = match guarded_pass("type check", || frontend::typecheck::typecheck(contract)) {
        Ok(t) => t,
        Err(e) => {
            result.diagnostics.push(Diagnostic::error(e.message, e.loc));
            return result;
        }
    };
    result.diagnostics.extend(tc_result.errors);

    if result.has_errors() {
        return result;
    }

    if opts.typecheck_only {
        result.success = !result.has_errors();
        return result;
    }

    // Pass 3b: Expand fixed-size array properties into scalar siblings.
    let expand_result = match guarded_pass("expand fixed arrays", || {
        // D25: a bound contract gains its hidden spent-outpoint field here.
        frontend::expand_fixed_arrays::expand_fixed_arrays(
            &frontend::continuation_binding::inject_continuation_binding(contract),
        )
    }) {
        Ok(r) => r,
        Err(e) => {
            result.diagnostics.push(Diagnostic::error(e.message, e.loc));
            return result;
        }
    };
    if !expand_result.errors.is_empty() {
        result.diagnostics.extend(expand_result.errors);
    }
    if result.has_errors() {
        return result;
    }
    let expanded_contract = expand_result.contract;
    // Switch the working contract over to the expanded form. Downstream
    // passes operate on this owned clone; the previously-borrowed `contract`
    // reference from `result.contract.as_ref()` is no longer used below.
    let contract = &expanded_contract;
    // Keep result.contract as the pre-expansion AST (mirrors TS spike).

    // Pass 4: ANF lowering (catch panics)
    let mut anf_program = match frontend::anf_lower::try_lower_to_anf(contract) {
        Ok(program) => program,
        Err(e) => {
            // R-138: the refusal carries the statement it died on.
            result.diagnostics.push(Diagnostic::error(e.message.clone(), e.loc.clone()));
            return result;
        }
    };
    if let Err(msg) = ir::loader::check_terminal_asserts(&anf_program) {
        result.diagnostics.push(Diagnostic::error(msg, None));
        return result;
    }

    // Bake constructor args into ANF properties (validated first).
    let arg_errors = apply_constructor_args(&mut anf_program, &opts.constructor_args);
    if !arg_errors.is_empty() {
        for msg in arg_errors {
            result.diagnostics.push(Diagnostic::error(msg, None));
        }
        return result;
    }

    // Pass 4.25: Constant folding (optional)
    if !opts.disable_constant_folding {
        anf_program = match guarded_pass("constant folding", || {
            frontend::constant_fold::fold_constants_and_prune(&anf_program)
        }) {
            Ok(p) => p,
            Err(e) => {
                result.diagnostics.push(Diagnostic::error(e.message, e.loc));
                return result;
            }
        };
    }

    // Pass 4.5: EC optimization (delegates internally to frontend::dce after
    // any EC rewrite; with no rewrite, no DCE runs — F-219)
    anf_program =
        match guarded_pass("ec optimization", || frontend::anf_optimize::optimize_ec(anf_program)) {
            Ok(p) => p,
            Err(e) => {
                result.diagnostics.push(Diagnostic::error(e.message, e.loc));
                return result;
            }
        };
    result.anf = Some(anf_program.clone());

    if let Some(contract_ast) = result.contract.as_ref() {
        result
            .diagnostics
            .extend(embed_always_dce_warnings(contract_ast, &anf_program));
    }

    // Pass 5: Stack lowering (catch panics)
    let stack_result = guarded_pass("stack lowering", || lower_to_stack(&anf_program));

    let mut stack_methods = match stack_result {
        Ok(Ok(methods)) => methods,
        Ok(Err(e)) => {
            // R-138: the refusal carries the ANF binding's source location.
            // The message already begins "stack lowering: " — `catch_refusal`
            // adds the prefix — so do NOT add it again here; that double prefix
            // is what the old `format!` produced.
            let loc = e.loc.clone();
            result.diagnostics.push(Diagnostic::error(e.message.clone(), loc));
            return result;
        }
        Err(e) => {
            result.diagnostics.push(Diagnostic::error(e.message, e.loc));
            return result;
        }
    };

    // Peephole optimization — the SAME source-loc-preserving variant the
    // primary path uses.
    //
    // R-166: this path used to call the plain `optimize_stack_ops` and then
    // blank every location when the op count changed:
    //
    //     if new_ops.len() != method.source_locs.len() {
    //         method.source_locs = vec![None; new_ops.len()];
    //     }
    //
    // The peephole almost always changes the count — a two-line contract goes
    // 8 ops -> 3 — so the fallback fired on essentially every compile and this
    // tier emitted an EMPTY source map for every contract. Measured against the
    // peers on a contract with no crypto in it at all:
    //
    // ```text
    // go 2 mappings   ts 2   python 3   ruby 3   rust 0
    // ```
    //
    // The CLI's `--source` route lands here, not on the primary path, so
    // `--emit-source-map` wrote `{"mappings": []}` for everything. The
    // loc-preserving variant keeps each collapsed window's head location, which
    // is what the primary path already did.
    for method in &mut stack_methods {
        let (new_ops, new_locs) = optimize_stack_ops_with_locs(&method.ops, &method.source_locs);
        method.ops = new_ops;
        method.source_locs = new_locs;
    }

    // Pass 6: Emit (catch panics)
    let emit_result_outer = guarded_pass("emit", || emit(&stack_methods));

    match emit_result_outer {
        Ok(Ok(emit_result)) => {
            let anf_ref = result.anf.as_ref().unwrap();
            let artifact = assemble_artifact(
                anf_ref,
                &emit_result.script_hex,
                &emit_result.script_asm,
                emit_result.constructor_slots,
                emit_result.code_sep_index_slots,
                emit_result.code_part_len_slots,
                emit_result.code_separator_index,
                emit_result.code_separator_indices,
                true,
                emit_result.source_map,
                emit_result.raw_script_spans,
        &stack_methods,
            );
            match artifact {
                Ok(a) => {
                    result.script_hex = Some(emit_result.script_hex);
                    result.script_asm = Some(emit_result.script_asm);
                    result.artifact = Some(a);
                }
                Err(e) => {
                    result.diagnostics.push(Diagnostic::error(e, None));
                }
            }
        }
        Ok(Err(e)) => {
            result.diagnostics.push(Diagnostic::error(
                format!("emit: {}", e),
                None,
            ));
        }
        Err(e) => {
            result.diagnostics.push(Diagnostic::error(e.message, e.loc));
        }
    }

    result.success = !result.has_errors();
    result
}

/// Compile from a source file on disk, collecting ALL diagnostics.
pub fn compile_from_source_with_result(
    path: &Path,
    opts: &CompileOptions,
) -> CompileResult {
    use frontend::diagnostic::Diagnostic;

    let source = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            let mut result = CompileResult::new();
            result.diagnostics.push(Diagnostic::error(
                format!("reading source file: {}", e),
                None,
            ));
            return result;
        }
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "contract.ts".to_string());
    compile_from_source_str_with_result(&source, Some(&file_name), opts)
}

// ---------------------------------------------------------------------------
// R-224: every pass is behind a guard
// ---------------------------------------------------------------------------

#[cfg(test)]
mod pass_guard_tests {
    use super::*;

    /// A contract that reaches every pass: it parses, validates, type-checks,
    /// survives fixed-array expansion, folds a constant, runs the EC/DCE
    /// optimiser, lowers to stack and emits.
    const SRC: &str = r#"
import { StatefulSmartContract, assert } from 'runar-lang';

class Guarded extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public bump(step: bigint) {
    assert(step > 0n);
    this.count = this.count + step + (2n * 3n);
    this.addOutput(1000n, this.count);
  }
}
"#;

    fn arm(pass: &str) {
        PANIC_IN_PASS.with(|c| *c.borrow_mut() = Some(pass.to_string()));
    }

    fn disarm() {
        PANIC_IN_PASS.with(|c| *c.borrow_mut() = None);
    }

    /// Control: with nothing armed the contract compiles. If this ever fails,
    /// the two tests below are vacuous.
    #[test]
    fn control_contract_compiles() {
        disarm();
        let artifact = compile_from_source_str(SRC, Some("Guarded.runar.ts"))
            .expect("control contract must compile");
        assert!(!artifact.script.is_empty(), "control produced an empty script");
    }

    /// A panic raised inside ANY frontend pass on the primary `Result` path
    /// comes back as an `Err`, prefixed with the pass that raised it — never as
    /// an unwind out of the compiler.
    #[test]
    fn primary_path_guards_every_pass() {
        for pass in [
            "parse",
            "validate",
            "type check",
            "expand fixed arrays",
            "constant folding",
            "ec optimization",
            "emit",
        ] {
            arm(pass);
            let outcome = compile_from_source_str(SRC, Some("Guarded.runar.ts"));
            disarm();
            let err = outcome.expect_err(&format!("pass '{}' swallowed the injected panic", pass));
            assert!(
                err.starts_with(pass),
                "pass '{}' reported through the wrong guard: {}",
                pass,
                err
            );
            assert!(
                err.contains("injected pass panic"),
                "pass '{}' lost the panic payload: {}",
                pass,
                err
            );
        }
    }

    /// Same, for the diagnostic-collecting entry point the CLI's `--source`
    /// route uses. Pass 5 and pass 6 are reachable here too.
    #[test]
    fn diagnostic_path_guards_every_pass() {
        for pass in [
            "parse",
            "validate",
            "type check",
            "expand fixed arrays",
            "constant folding",
            "ec optimization",
            "stack lowering",
            "emit",
        ] {
            arm(pass);
            let result = compile_from_source_str_with_result(
                SRC,
                Some("Guarded.runar.ts"),
                &CompileOptions::default(),
            );
            disarm();
            assert!(
                !result.success,
                "pass '{}' swallowed the injected panic and reported success",
                pass
            );
            let joined = result
                .diagnostics
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                joined.contains("injected pass panic"),
                "pass '{}' lost the panic payload: {}",
                pass,
                joined
            );
            assert!(
                joined.contains(pass),
                "pass '{}' reported through the wrong guard: {}",
                pass,
                joined
            );
        }
    }
}
