const std = @import("std");

fn createConfiguredRootModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    frontend_module: *std.Build.Module,
    bsvz_module: *std.Build.Module,
) *std.Build.Module {
    const root_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    root_module.addImport("runar_frontend", frontend_module);
    root_module.addImport("bsvz", bsvz_module);
    return root_module;
}

/// A copy of `source` in which the operators of every `.runar.zig` contract have
/// Script semantics (F-0199). Native tests of a contract must be built from the
/// copy. In a project that depends on this package:
///
///     const runar_dep = b.dependency("runar_zig", .{ ... });
///     const src = @import("runar_zig").scriptOperators(
///         b, runar_dep.path("src/script_operators_rewrite.zig"), b.path("src"));
///     // .root_source_file = src.path(b, "my_test.zig")
pub fn scriptOperators(b: *std.Build, rewriter: std.Build.LazyPath, source: std.Build.LazyPath) std.Build.LazyPath {
    const run = b.addRunArtifact(b.addExecutable(.{
        .name = "runar-script-operators",
        .root_module = b.createModule(.{ .root_source_file = rewriter, .target = b.graph.host }),
    }));
    run.addDirectoryArg(source);
    // The build system does not see which files the tool reads.
    run.has_side_effects = true;
    return run.addOutputDirectoryArg("contracts");
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // F-0022: the compiler frontend lives outside this package
    // (`build.zig.zon` `.paths`), so a `zig fetch` copy does not carry it.
    // Pointing `runar_frontend` at the missing file made every consumer build
    // fail, frontend user or not. A fetched copy gets a stand-in that is a
    // compile error on first use instead: the SDK builds, and
    // `compileCheckSource` / `compileCheckFile` refuse at build time.
    const has_compiler_frontend = blk: {
        const frontend_path = b.pathFromRoot("../../compilers/zig/src/frontend_api.zig");
        const file = b.build_root.handle.openFile(b.graph.io, frontend_path, .{}) catch break :blk false;
        file.close(b.graph.io);
        break :blk true;
    };
    const frontend_module = b.createModule(.{
        .root_source_file = if (has_compiler_frontend)
            b.path("../../compilers/zig/src/frontend_api.zig")
        else
            b.path("src/frontend_unavailable.zig"),
        .target = target,
        .optimize = optimize,
    });
    const bsvz_dep = b.dependency("bsvz", .{
        .target = target,
        .optimize = optimize,
    });
    const bsvz_module = bsvz_dep.module("bsvz");

    const root_module = createConfiguredRootModule(
        b,
        target,
        optimize,
        frontend_module,
        bsvz_module,
    );

    const runar_module = b.addModule("runar", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    runar_module.addImport("runar_frontend", frontend_module);
    runar_module.addImport("bsvz", bsvz_module);

    const tests = b.addTest(.{
        .root_module = root_module,
        .test_runner = .{ .path = b.path("src/test_runner.zig"), .mode = .simple },
    });
    const run_tests = b.addRunArtifact(tests);

    const test_step = b.step("test", "Run runar-zig tests");
    test_step.dependOn(&run_tests.step);

    // ── N-173 panic-text probe (used by builtins_n173_panic_text_test.zig) ──
    // A Zig `@panic` aborts the whole process, so the only way to assert on a
    // panic's exact text is out-of-process: the test spawns this binary and
    // checks its stderr. It only needs builtins.zig + bsvz, like the other
    // CLI shims below.
    const n173_panic_probe_module = b.createModule(.{
        .root_source_file = b.path("src/builtins_n173_panic_probe.zig"),
        .target = target,
        .optimize = optimize,
    });
    n173_panic_probe_module.addImport("bsvz", bsvz_module);
    const n173_panic_probe_exe = b.addExecutable(.{
        .name = "runar-n173-panic-probe",
        .root_module = n173_panic_probe_module,
    });
    const install_n173_panic_probe = b.addInstallArtifact(n173_panic_probe_exe, .{});
    run_tests.step.dependOn(&install_n173_panic_probe.step);

    // ── F-0199 Script semantics for contract operators ──
    // A Zig panic ends the process, so the test runs every row of the shared
    // operator table in a probe built from the rewritten fixture contract.
    const script_ops_module = b.createModule(.{
        .root_source_file = scriptOperators(
            b,
            b.path("src/script_operators_rewrite.zig"),
            b.path("src/fixtures/script_operators"),
        ).path(b, "ScriptOps.script.zig"),
        .target = target,
        .optimize = optimize,
    });
    script_ops_module.addImport("runar", runar_module);
    const f0199_probe_module = b.createModule(.{
        .root_source_file = b.path("src/script_operators_f0199_probe.zig"),
        .target = target,
        .optimize = optimize,
    });
    f0199_probe_module.addImport("runar", runar_module);
    f0199_probe_module.addImport("ScriptOps", script_ops_module);
    const f0199_options = b.addOptions();
    f0199_options.addOptionPath("probe", b.addExecutable(.{
        .name = "runar-f0199-script-operators-probe",
        .root_module = f0199_probe_module,
    }).getEmittedBin());
    const f0199_test_module = b.createModule(.{
        .root_source_file = b.path("src/script_operators_f0199_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    f0199_test_module.addImport("options", f0199_options.createModule());
    f0199_test_module.addImport("ScriptOps", script_ops_module);
    const run_f0199_test = b.addRunArtifact(b.addTest(.{
        .root_module = f0199_test_module,
        .test_runner = .{ .path = b.path("src/test_runner.zig"), .mode = .simple },
    }));
    const f0199_step = b.step("script-operators", "Run the shared operator table through rewritten contract operators (F-0199)");
    f0199_step.dependOn(&run_f0199_test.step);
    test_step.dependOn(&run_f0199_test.step);

    // ── F-0007 non-test compileCheckFile probe ──
    // `compileCheckFile` read through `std.testing.io`, which is a
    // `@compileError` outside a test binary, so the exported helper could not
    // be called from any application. Every existing test of it is itself a
    // test binary and so could not notice. This builds an ordinary executable
    // against the PUBLIC `runar` module and runs it on a real contract; a
    // non-zero exit (or a failure to compile) fails `zig build test`.
    const f0007_probe_module = b.createModule(.{
        .root_source_file = b.path("src/compile_check_f0007_probe.zig"),
        .target = target,
        .optimize = optimize,
    });
    f0007_probe_module.addImport("runar", runar_module);
    const f0007_probe_exe = b.addExecutable(.{
        .name = "runar-f0007-compile-check-probe",
        .root_module = f0007_probe_module,
    });
    const run_f0007_probe = b.addRunArtifact(f0007_probe_exe);
    run_f0007_probe.addFileArg(b.path("../../examples/zig/p2pkh/P2PKH.runar.zig"));
    run_f0007_probe.expectExitCode(0);
    const f0007_probe_step = b.step("compile-check-nontest", "Call compileCheckFile from a non-test executable (F-0007)");
    f0007_probe_step.dependOn(&run_f0007_probe.step);
    test_step.dependOn(&run_f0007_probe.step);

    // ── F-0022 standalone-fetch check ──
    // Every in-repo consumer reaches this package by path, where
    // `../../compilers` resolves and `.paths` is never applied, so none of
    // them could notice that a fetched copy did not build. This test fetches
    // the package for real into a scratch project and builds against it; see
    // src/standalone_fetch_f0022_test.zig.
    const f0022_test = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/standalone_fetch_f0022_test.zig"),
            .target = target,
            .optimize = optimize,
        }),
        .test_runner = .{ .path = b.path("src/test_runner.zig"), .mode = .simple },
    });
    const run_f0022_test = b.addRunArtifact(f0022_test);
    run_f0022_test.setEnvironmentVariable("RUNAR_ZIG_EXE", b.graph.zig_exe);
    run_f0022_test.setEnvironmentVariable("RUNAR_ZIG_PKG_DIR", b.pathFromRoot("."));
    // The scratch directory lives outside this package (a scratch project
    // inside it would be staged into itself) and is named after this build
    // root, so two checkouts running the test at once do not share it.
    run_f0022_test.setEnvironmentVariable(
        "RUNAR_ZIG_WORK_DIR",
        b.graph.global_cache_root.join(b.allocator, &.{ "tmp", b.fmt("runar-zig-f0022-{x}", .{
            std.hash.Wyhash.hash(0, b.pathFromRoot(".")),
        }) }) catch @panic("OOM"),
    );
    run_f0022_test.has_side_effects = true;
    const f0022_step = b.step("standalone-fetch-check", "Build against a real zig fetch copy of this package (F-0022)");
    f0022_step.dependOn(&run_f0022_test.step);
    test_step.dependOn(&run_f0022_test.step);

    // ── Analyzer CLI executable (used by tools/analyzer-runner/zig.sh) ──
    const analyzer_cli_module = b.createModule(.{
        .root_source_file = b.path("src/analyzer_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    const analyzer_exe = b.addExecutable(.{
        .name = "runar-analyzer",
        .root_module = analyzer_cli_module,
    });
    const install_analyzer = b.addInstallArtifact(analyzer_exe, .{});
    const analyzer_step = b.step("analyzer", "Build the runar-analyzer CLI executable");
    analyzer_step.dependOn(&install_analyzer.step);

    // ── canonicalise CLI shim (cross-tier canonicalJson differential fuzzer) ──
    // conformance/fuzzer/canonical-json-differential.ts shells out to this
    // binary. It only needs sdk_envelope.zig + std, so it gets a bare module
    // with no extra imports.
    const canonicalise_cli_module = b.createModule(.{
        .root_source_file = b.path("src/canonicalise_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    const canonicalise_exe = b.addExecutable(.{
        .name = "runar-canonicalise",
        .root_module = canonicalise_cli_module,
    });
    const install_canonicalise = b.addInstallArtifact(canonicalise_exe, .{});
    const canonicalise_step = b.step("canonicalise", "Build the runar-canonicalise CLI shim");
    canonicalise_step.dependOn(&install_canonicalise.step);

    // ── N-190 codegen compile-check ──
    // `sdk_codegen_conformance_test.zig` only ever asserted the generated
    // SDK wrapper CONTAINS certain substrings — the gap that let `fromTxId`
    // emit a call to a Provider method that doesn't exist. This step
    // actually compiles (and runs) the generated wrapper: `codegen_check_gen`
    // builds a fixture artifact, calls the real `generateZig`, appends a
    // `test` block exercising `fromTxId`, and prints it to stdout; that
    // output becomes `codegen_check_module`'s root source, importing
    // "runar-zig" (the exact name generated code itself uses) -> `root_module`.
    const codegen_check_gen_module = b.createModule(.{
        .root_source_file = b.path("src/sdk_codegen_compile_check_gen.zig"),
        .target = target,
        .optimize = optimize,
    });
    codegen_check_gen_module.addImport("runar-zig", root_module);
    const codegen_check_gen_exe = b.addExecutable(.{
        .name = "runar-zig-codegen-check-gen",
        .root_module = codegen_check_gen_module,
    });
    const run_codegen_check_gen = b.addRunArtifact(codegen_check_gen_exe);
    const generated_wrapper_src = run_codegen_check_gen.captureStdOut(.{ .basename = "generated_wrapper.zig" });

    const codegen_check_module = b.createModule(.{
        .root_source_file = generated_wrapper_src,
        .target = target,
        .optimize = optimize,
    });
    codegen_check_module.addImport("runar-zig", root_module);
    const codegen_check_test = b.addTest(.{
        .root_module = codegen_check_module,
        .test_runner = .{ .path = b.path("src/test_runner.zig"), .mode = .simple },
    });
    const run_codegen_check_test = b.addRunArtifact(codegen_check_test);
    const codegen_check_step = b.step("codegen-compile-check", "Compile + run a dynamically generated SDK wrapper's fromTxId against the real Provider (N-190)");
    codegen_check_step.dependOn(&run_codegen_check_test.step);
    test_step.dependOn(&run_codegen_check_test.step);
}
