//! Rúnar Compiler (Rust) — CLI entry point.
//!
//! Supports two modes:
//!   --ir <path>     Compile from ANF IR JSON to Bitcoin Script
//!   --source <path> Compile from .runar.ts source to Bitcoin Script (full pipeline)

use clap::Parser;
use runar_compiler_rust::ir::{ANFBinding, ANFProgram, ANFValue};
use std::path::{Component, Path, PathBuf};
use std::process;

mod debug_subcommand;

/// The name an artifact or IR gives its source file: POSIX, never absolute, and
/// never climbing out of the project, so it is the same on every machine
/// (GAP-011, F-0445). Relative to the nearest directory above the source with a
/// pnpm-workspace.yaml, else the nearest with a package.json or .git. Without
/// either: the path as typed when it is relative and stays below the working
/// directory, else the file name.
fn source_file_name(typed: &Path) -> String {
    let mut abs = PathBuf::new();
    for part in std::env::current_dir().unwrap_or_default().join(typed).components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                abs.pop();
            }
            _ => abs.push(part),
        }
    }
    let ancestors = || abs.ancestors().skip(1);
    let project = ancestors()
        .find(|d| d.join("pnpm-workspace.yaml").exists())
        .or_else(|| ancestors().find(|d| d.join("package.json").exists() || d.join(".git").exists()));

    let mut below = PathBuf::new();
    let mut stays_below = !typed.is_absolute();
    for part in typed.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => stays_below &= below.pop(),
            _ => below.push(part),
        }
    }
    let name = match project.and_then(|d| abs.strip_prefix(d).ok()) {
        Some(rel) => rel,
        None if stays_below => &below,
        None => Path::new(abs.file_name().unwrap_or_default()),
    };
    name.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/")
}

/// Give every source location in the ANF the name `name`. The library only sees
/// the file name of the source, so the path has to come from `--source`.
fn rename_ir_sources(program: &mut ANFProgram, name: &str) {
    fn walk(bindings: &mut [ANFBinding], name: &str) {
        for b in bindings {
            if let Some(loc) = &mut b.source_loc {
                loc.file = name.to_string();
            }
            match &mut b.value {
                ANFValue::If { then, else_branch, .. } => {
                    walk(then, name);
                    walk(else_branch, name);
                }
                ANFValue::Loop { body, .. } => walk(body, name),
                _ => {}
            }
        }
    }
    for m in &mut program.methods {
        walk(&mut m.body, name);
    }
}

/// Rúnar Compiler (Rust implementation)
#[derive(Parser, Debug)]
#[command(name = "runar-compiler-rust")]
#[command(about = "Compile Rúnar contracts to Bitcoin Script")]
struct Args {
    /// Path to ANF IR JSON file; trusted input only: the checks on it do not catch every unsafe program
    #[arg(long)]
    ir: Option<PathBuf>,

    /// Path to .runar.ts source file
    #[arg(long)]
    source: Option<PathBuf>,

    /// Output artifact path (default: stdout)
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// Output only the script hex (no artifact JSON)
    #[arg(long)]
    hex: bool,

    /// Output only the script ASM (no artifact JSON)
    #[arg(long)]
    asm: bool,

    /// Output only the ANF IR JSON (requires --source)
    #[arg(long)]
    emit_ir: bool,

    /// Write the ANF IR JSON (same bytes as --emit-ir) to this path and
    /// CONTINUE compiling, so one process can hand back both the IR and the
    /// script hex. Requires --source. Used by the conformance runner's
    /// single-spawn mode (`--source X --hex --emit-ir-to Y`).
    #[arg(long)]
    emit_ir_to: Option<PathBuf>,

    /// Stop after parse + validate; print "parser ok" and exit 0 on success
    /// (requires --source). Used by the conformance runner's --parser-only
    /// universal-frontend coverage check.
    #[arg(long)]
    parse_only: bool,

    /// Disable the ANF constant folding pass (no-op when using --ir; constant folding is always disabled when reading pre-lowered ANF IR)
    #[arg(long)]
    disable_constant_folding: bool,

    /// After a successful compile, write artifact.sourceMap JSON to this path.
    #[arg(long)]
    emit_source_map: Option<PathBuf>,

    /// Omit the sourceMap key from the artifact (mutually exclusive with
    /// --emit-source-map). The artifact carries one by default.
    #[arg(long)]
    no_source_map: bool,

    /// Verify compiled script byte-for-byte with Lean 4 `runarVerify` and attach leanCertificate
    #[arg(long)]
    verify_lean: bool,

    /// Like --verify-lean, but fail closed if canonical-ctor template fallback is needed
    #[arg(long)]
    verify_lean_direct: bool,
}

fn find_runar_verify_bin() -> Option<PathBuf> {
    if let Ok(from_env) = std::env::var("RUNAR_VERIFY_BIN") {
        if !from_env.is_empty() {
            let p = PathBuf::from(from_env);
            return if p.exists() { Some(p) } else { None };
        }
    }
    let mut cur = std::env::current_dir().ok()?;
    loop {
        let cand = cur.join("runar-verification").join(".lake").join("build").join("bin").join("runarVerify");
        if cand.exists() {
            return Some(cand);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn verify_with_lean(
    anf_json: &str,
    script_hex: &str,
    fold_on: bool,
    require_direct: bool,
) -> Result<runar_compiler_rust::artifact::LeanCertificate, String> {
    use sha2::{Digest, Sha256};

    let verify_bin = find_runar_verify_bin().ok_or_else(|| {
        "Lean verifier binary `runarVerify` not found. Build it with `cd runar-verification && lake build runarVerify` or set RUNAR_VERIFY_BIN.".to_string()
    })?;

    let unique = format!(
        "runar-rs-lean-verify-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create temp dir: {}", e))?;
    let ir_path = tmp_dir.join("contract.ir.json");
    let hex_path = tmp_dir.join("script.hex");
    let result = (|| -> Result<runar_compiler_rust::artifact::LeanCertificate, String> {
        std::fs::write(&ir_path, anf_json).map_err(|e| format!("write IR: {}", e))?;
        std::fs::write(&hex_path, script_hex).map_err(|e| format!("write hex: {}", e))?;
        let mut cmd = std::process::Command::new(&verify_bin);
        if fold_on {
            cmd.arg("--fold");
        }
        if require_direct {
            cmd.arg("--require-direct");
        }
        cmd.arg("--json").arg(&ir_path).arg(&hex_path);
        let output = cmd.output().map_err(|e| format!("runarVerify spawn failed: {}", e))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let last_line = stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .ok_or_else(|| format!("runarVerify failed: {}", stderr.trim()))?;
        let parsed: serde_json::Value =
            serde_json::from_str(last_line).map_err(|e| format!("parse runarVerify JSON: {}", e))?;
        if !output.status.success() || parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let err_msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("runarVerify rejected compilation");
            return Err(format!("Lean verification failed: {}", err_msg));
        }
        for gate in ["byteMatch", "certified", "cleanStack", "minimalData", "fullWrapper", "activePinAligned"] {
            if parsed.get(gate).and_then(|v| v.as_bool()) != Some(true) {
                return Err(format!("Lean verification hardening gate failed: {} !== true", gate));
            }
        }
        let cert = parsed
            .get("certificate")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "Lean verification returned missing certificate".to_string())?;
        let theorem = cert
            .get("theorem")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Lean verification returned empty theorem".to_string())?
            .to_string();
        let deployment = cert.get("deployment").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let fold = cert.get("fold").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let axioms = cert.get("compilerAxioms").and_then(|v| v.as_i64()).unwrap_or(-1);
        let nd = cert.get("nativeDecideInTCB").and_then(|v| v.as_bool()).unwrap_or(true);
        if axioms != 0 || nd {
            return Err(format!("Lean verification trust-base failure: compilerAxioms={} nativeDecideInTCB={}", axioms, nd));
        }
        let raw_bytes = hex::decode(script_hex).map_err(|e| format!("decode script hex: {}", e))?;
        let sha_hex = hex::encode(Sha256::digest(&raw_bytes));
        Ok(runar_compiler_rust::artifact::LeanCertificate {
            theorem,
            deployment,
            fold,
            compiler_axioms: axioms,
            native_decide_in_tcb: nd,
            script_sha256: Some(sha_hex),
        })
    })();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result
}

fn main() {
    // N-285: install the catch_refusal panic-suppressing hook now, on this
    // (the only) thread, before any subcommand or compile pass runs — the
    // one install this process will ever do, done at a moment with no
    // concurrency to race it. See runar_compiler_rust::refusal::init.
    runar_compiler_rust::refusal::init();

    // Subcommand dispatch: if the first positional looks like a subcommand
    // (not a flag), route it to its handler. Mirrors the Go compiler's
    // approach so adding modes like `debug` does not require restructuring
    // the legacy flag-based source/IR entry points.
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() > 1 && !raw_args[1].starts_with('-') {
        if raw_args[1] == "debug" {
            match debug_subcommand::run(&raw_args[2..]) {
                Ok(true) => return,
                // Script failed: the verdict is already on stdout (F-221).
                Ok(false) => process::exit(1),
                Err(e) => {
                    eprintln!("debug: {}", e);
                    process::exit(1);
                }
            }
        }
        // Unknown positional: fall through to clap, which will emit a
        // standard usage error.
    }

    let args = Args::parse();

    let opts = runar_compiler_rust::CompileOptions {
        disable_constant_folding: args.disable_constant_folding,
        ..Default::default()
    };

    // N-445: refuse the contradictory pair rather than silently dropping one.
    if args.no_source_map && args.emit_source_map.is_some() {
        eprintln!("--no-source-map and --emit-source-map are mutually exclusive");
        process::exit(1);
    }

    if args.ir.is_none() && args.source.is_none() {
        eprintln!("Error: must provide --ir or --source flag.");
        eprintln!();
        eprintln!("Usage:");
        eprintln!("  runar-compiler-rust --ir <path>     Compile from ANF IR JSON (trusted input only)");
        eprintln!("  runar-compiler-rust --source <path>  Compile from .runar.ts source");
        eprintln!();
        eprintln!("Options:");
        eprintln!("  --output <path>  Write output to file (default: stdout)");
        eprintln!("  --hex            Output only script hex");
        eprintln!("  --asm            Output only script ASM");
        eprintln!("  --emit-ir        Output only ANF IR JSON (requires --source)");
        eprintln!("  --emit-ir-to <p> Write ANF IR JSON to <p> and keep compiling (requires --source)");
        eprintln!("  --no-source-map  Omit the sourceMap key from the artifact");
        process::exit(1);
    }

    // N-220: --source and --ir are mutually exclusive input modes (Go F-183,
    // Ruby F-335). Previously --source was run and --ir silently ignored.
    if args.ir.is_some() && args.source.is_some() {
        eprintln!("Error: --source and --ir are mutually exclusive; pass exactly one");
        process::exit(1);
    }

    // Handle --parse-only: read source, run parse + validate, emit
    // "parser ok" on success or diagnostics + non-zero exit on failure.
    // Used by the universal parser-coverage assertion.
    if args.parse_only {
        let source_path = match &args.source {
            Some(p) => p,
            None => {
                eprintln!("--parse-only requires --source");
                process::exit(1);
            }
        };
        let source = match std::fs::read_to_string(source_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("read source: {}", e);
                process::exit(1);
            }
        };
        let file_name_str = source_path.to_string_lossy();
        let (errors, warnings) = runar_compiler_rust::frontend_validate(&source, Some(&file_name_str));
        for w in &warnings {
            eprintln!("warning: {}", w);
        }
        if !errors.is_empty() {
            for e in &errors {
                eprintln!("parse error: {}", e);
            }
            process::exit(1);
        }
        println!("parser ok");
        return;
    }

    // Handle --emit-ir: dump ANF IR JSON, then exit — UNLESS --emit-source-map
    // was also requested. The source map is only populated by the full
    // compile (stack-lowering + emit), which this IR-only snapshot never
    // runs, so an unconditional return here used to silently drop the
    // --emit-source-map file with no diagnostic (F-255, same bug as Go's
    // F-183). When --emit-source-map is also set we fall through — the same
    // way --emit-ir-to already does — into the normal compile below so the
    // source map gets populated and written; emit_ir_handled then stops us
    // before the final hex/asm/artifact output, since --emit-ir's contract
    // is "stdout carries only the IR".
    let mut emit_ir_handled = false;
    if args.emit_ir {
        let source_path = match &args.source {
            Some(p) => p,
            None => {
                eprintln!("--emit-ir requires --source");
                process::exit(1);
            }
        };
        match runar_compiler_rust::compile_source_to_ir_collecting_warnings(source_path, &opts) {
            Ok((mut program, warnings)) => {
                rename_ir_sources(&mut program, &source_file_name(source_path));
                match serde_json::to_string_pretty(&program) {
                    Ok(json) => println!("{}", json),
                    Err(e) => {
                        eprintln!("JSON serialization error: {}", e);
                        process::exit(1);
                    }
                }
                if args.emit_source_map.is_none() {
                    // F-220: this early return skips the full compile, which is
                    // where warnings are otherwise printed, so print them here.
                    // When --emit-source-map is set we fall through and the
                    // full compile prints them; printing here too would print
                    // each one twice.
                    for w in &warnings {
                        eprintln!("warning: {}", w);
                    }
                    return;
                }
                emit_ir_handled = true;
            }
            Err(e) => {
                eprintln!("Compilation error: {}", e);
                process::exit(1);
            }
        }
    }

    // Handle --emit-ir-to: write the SAME bytes --emit-ir would print to a
    // file, then fall through to the normal compile below. The conformance
    // runner uses this to collect IR + hex from a single spawn.
    if let Some(ref ir_path) = args.emit_ir_to {
        let source_path = match &args.source {
            Some(p) => p,
            None => {
                eprintln!("--emit-ir-to requires --source");
                process::exit(1);
            }
        };
        match runar_compiler_rust::compile_source_to_ir_with_options(source_path, &opts) {
            Ok(mut program) => {
                rename_ir_sources(&mut program, &source_file_name(source_path));
                match serde_json::to_string_pretty(&program) {
                    Ok(json) => {
                        if let Some(parent) = ir_path.parent() {
                            if !parent.as_os_str().is_empty() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                        }
                        if let Err(e) = std::fs::write(ir_path, format!("{}\n", json)) {
                            eprintln!("Error writing IR: {}", e);
                            process::exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("JSON serialization error: {}", e);
                        process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("Compilation error: {}", e);
                process::exit(1);
            }
        }
    }

    let mut artifact = if let Some(ref source_path) = args.source {
        // R-237: go through the result-bearing API so advisory diagnostics reach
        // the operator. `compile_from_source_with_options` returns
        // Result<RunarArtifact, String> — one value, with nowhere to put a
        // warning — so the issue-#109 notice for a readonly field DCE drops was
        // computed by this tier and then thrown away at the CLI boundary. Four
        // tiers printed it and this one did not. Same shape as R-162 in the Go
        // tier.
        let result = runar_compiler_rust::compile_from_source_with_result(source_path, &opts);
        for d in &result.diagnostics {
            if d.severity == runar_compiler_rust::frontend::diagnostic::Severity::Warning {
                eprintln!("warning: {}", d);
            }
        }
        match result.artifact {
            Some(a) if result.success => a,
            _ => {
                for d in &result.diagnostics {
                    if d.severity == runar_compiler_rust::frontend::diagnostic::Severity::Error {
                        eprintln!("Compilation error: {}", d);
                    }
                }
                process::exit(1);
            }
        }
    } else {
        let ir_path = args.ir.as_ref().unwrap();
        match runar_compiler_rust::compile_from_ir_with_options(&ir_path, &opts) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Compilation error: {}", e);
                process::exit(1);
            }
        }
    };

    // N-445: --no-source-map drops the sourceMap key from the artifact.
    if args.no_source_map {
        artifact.source_map = None;
    }

    if let Some(source) = &args.source {
        let name = source_file_name(source);
        for m in artifact.source_map.iter_mut().flat_map(|sm| &mut sm.mappings) {
            m.source_file = name.clone();
        }
        if let Some(anf) = &mut artifact.anf {
            rename_ir_sources(anf, &name);
        }
    }

    // --emit-source-map: write the artifact's sourceMap field as canonical
    // JSON ({"mappings":[...]}) to the requested path. Always emit the
    // wrapper object so downstream tooling sees a uniform shape even when
    // the underlying mapping table is empty.
    if let Some(sm_path) = &args.emit_source_map {
        let payload = match &artifact.source_map {
            Some(sm) => serde_json::to_string_pretty(sm),
            None => Ok("{\n  \"mappings\": []\n}".to_string()),
        };
        match payload {
            Ok(s) => {
                if let Some(parent) = sm_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                if let Err(e) = std::fs::write(sm_path, format!("{}\n", s)) {
                    eprintln!("Error writing source map: {}", e);
                    process::exit(1);
                }
                eprintln!("Source map written to {}", sm_path.display());
            }
            Err(e) => {
                eprintln!("Source map serialization error: {}", e);
                process::exit(1);
            }
        }
    }

    // --emit-ir already printed the IR above; having fallen through only to
    // populate and write the source map, stop here rather than also print
    // the full hex/asm/artifact output.
    if emit_ir_handled {
        return;
    }

    if args.verify_lean || args.verify_lean_direct {
        let anf_json = if let Some(ref ir_path) = args.ir {
            match std::fs::read_to_string(ir_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Lean verification error reading IR: {}", e);
                    process::exit(1);
                }
            }
        } else if let Some(ref source_path) = args.source {
            // Wave 92: Always extract the pre-fold ANF IR directly from source so
            // `--verify-lean` works for both stateless contracts (where `artifact.anf`
            // is omitted) and Fold-ON builds (`runarVerify --fold` folds pre-fold IR).
            let mut ir_opts = opts.clone();
            ir_opts.disable_constant_folding = true;
            match runar_compiler_rust::compile_source_to_ir_collecting_warnings(source_path, &ir_opts) {
                Ok((program, _)) => match serde_json::to_string(&program) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Lean verification error serializing ANF: {}", e);
                        process::exit(1);
                    }
                },
                Err(e) => {
                    eprintln!("Lean verification error extracting ANF IR: {}", e);
                    process::exit(1);
                }
            }
        } else if let Some(ref anf) = artifact.anf {
            match serde_json::to_string(anf) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Lean verification error serializing ANF: {}", e);
                    process::exit(1);
                }
            }
        } else {
            eprintln!("Lean verification error: ANF IR not available");
            process::exit(1);
        };
        let fold_on = args.source.is_some() && !args.disable_constant_folding;
        match verify_with_lean(&anf_json, &artifact.script, fold_on, args.verify_lean_direct) {
            Ok(cert) => {
                eprintln!(
                    "Lean 4 verified: {} ({}, {}, compilerAxioms={})",
                    cert.theorem, cert.deployment, cert.fold, cert.compiler_axioms
                );
                artifact.lean_certificate = Some(cert);
            }
            Err(e) => {
                eprintln!("{}", e);
                process::exit(1);
            }
        }
    }

    // Determine output content
    let output = if args.hex {
        artifact.script.clone()
    } else if args.asm {
        artifact.asm.clone()
    } else {
        match serde_json::to_string_pretty(&artifact) {
            Ok(json) => json,
            Err(e) => {
                eprintln!("JSON serialization error: {}", e);
                process::exit(1);
            }
        }
    };

    // Write output
    if let Some(output_path) = args.output {
        if let Err(e) = std::fs::write(&output_path, &output) {
            eprintln!("Error writing output: {}", e);
            process::exit(1);
        }
        eprintln!("Output written to {}", output_path.display());
    } else {
        println!("{}", output);
    }
}
