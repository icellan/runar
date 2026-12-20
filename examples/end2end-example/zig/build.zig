const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const frontend_module = b.createModule(.{
        .root_source_file = b.path("../../../compilers/zig/src/frontend_api.zig"),
        .target = target,
        .optimize = optimize,
    });
    const bsvz_dep = b.dependency("bsvz", .{
        .target = target,
        .optimize = optimize,
    });
    const bsvz_module = bsvz_dep.module("bsvz");

    const runar_module = b.createModule(.{
        .root_source_file = b.path("../../../packages/runar-zig/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    runar_module.addImport("runar_frontend", frontend_module);
    runar_module.addImport("bsvz", bsvz_module);

    // F-1165: a failing `runar.assert` is a panic, so the rejection cases run in
    // a probe executable the tests spawn (same arrangement as
    // examples/zig/build.zig). The tests get the path of the probe THIS build
    // produced.
    const probe_module = b.createModule(.{
        .root_source_file = b.path("assert_probe.zig"),
        .target = target,
        .optimize = optimize,
    });
    probe_module.addImport("runar", runar_module);
    const assert_probe = b.addExecutable(.{
        .name = "assert_probe",
        .root_module = probe_module,
    });
    b.installArtifact(assert_probe);
    const probe_options = b.addOptions();
    probe_options.addOptionPath("assert_probe_path", assert_probe.getEmittedBin());

    const test_module = b.createModule(.{
        .root_source_file = b.path("price_bet_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_module.addImport("runar", runar_module);
    test_module.addImport("build_options", probe_options.createModule());

    const tests = b.addTest(.{ .root_module = test_module });
    const run_tests = b.addRunArtifact(tests);
    run_tests.step.dependOn(b.getInstallStep());

    const test_step = b.step("test", "Run PriceBet end-to-end tests");
    test_step.dependOn(&run_tests.step);
}
