const std = @import("std");

fn createRunarModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    frontend_module: *std.Build.Module,
    bsvz_module: *std.Build.Module,
) *std.Build.Module {
    const runar_module = b.createModule(.{
        .root_source_file = b.path("../../packages/runar-zig/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    runar_module.addImport("runar_frontend", frontend_module);
    runar_module.addImport("bsvz", bsvz_module);
    return runar_module;
}

/// A copy of a directory in which the operators of every `.runar.zig` contract
/// have Script semantics (F-0199); see packages/runar-zig/README.md.
fn scriptOperators(b: *std.Build, source: std.Build.LazyPath) std.Build.LazyPath {
    const run = b.addRunArtifact(b.addExecutable(.{
        .name = "runar-script-operators",
        .root_module = b.createModule(.{
            .root_source_file = b.path("../../packages/runar-zig/src/script_operators_rewrite.zig"),
            .target = b.graph.host,
        }),
    }));
    run.addDirectoryArg(source);
    // The build system does not see which files the tool reads.
    run.has_side_effects = true;
    return run.addOutputDirectoryArg("contracts");
}

fn createExampleModule(
    b: *std.Build,
    path: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    runar_module: *std.Build.Module,
) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = path,
        .target = target,
        .optimize = optimize,
    });
    module.addImport("runar", runar_module);
    return module;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const frontend_module = b.createModule(.{
        .root_source_file = b.path("../../compilers/zig/src/frontend_api.zig"),
        .target = target,
        .optimize = optimize,
    });
    const bsvz_dep = b.dependency("bsvz", .{
        .target = target,
        .optimize = optimize,
    });
    const bsvz_module = bsvz_dep.module("bsvz");

    const runar_module = createRunarModule(b, target, optimize, frontend_module, bsvz_module);

    const examples = scriptOperators(b, b.path("."));

    // F-1165: the end2end PriceBet contract lives outside this directory (its own
    // standalone project is not run by CI), so it is exposed to the probe as a
    // module rather than imported by a path above this build's root.
    const price_bet_module = createExampleModule(b, scriptOperators(b, b.path("../end2end-example/zig")).path(b, "PriceBet.script.zig"), target, optimize, runar_module);
    const assert_probe_module = createExampleModule(b, examples.path(b, "assert_probe.zig"), target, optimize, runar_module);
    assert_probe_module.addImport("price_bet_example", price_bet_module);
    const assert_probe = b.addExecutable(.{
        .name = "assert_probe",
        .root_module = assert_probe_module,
    });
    b.installArtifact(assert_probe);

    // F-0689: hand the tests the probe THIS build produced instead of letting
    // them assume it was installed at zig-out/bin (a --prefix install, or a
    // stale probe left at the default path, would otherwise decide what runs).
    const probe_options = b.addOptions();
    probe_options.addOptionPath("assert_probe_path", assert_probe.getEmittedBin());
    const tests_module = createExampleModule(b, examples.path(b, "examples_test.zig"), target, optimize, runar_module);
    tests_module.addImport("build_options", probe_options.createModule());
    const tests = b.addTest(.{
        .root_module = tests_module,
    });

    const run_tests = b.addRunArtifact(tests);
    run_tests.step.dependOn(b.getInstallStep());
    const test_step = b.step("test", "Run Zig example tests");
    test_step.dependOn(&run_tests.step);
}
