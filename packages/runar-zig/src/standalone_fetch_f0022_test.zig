//! F-0022 (AG-BUG-010 item 3): the package must build from a standalone
//! `zig fetch` copy.
//!
//! `build.zig` wired the `runar_frontend` import of the public `runar` module
//! to `../../compilers/zig/src/frontend_api.zig`. That file is outside the
//! package: `build.zig.zon`'s `.paths` is `build.zig`, `build.zig.zon`, `src`,
//! so a fetched copy does not carry it and EVERY consumer build died with
//!
//!     error: failed to check cache: 'compilers/zig/src/frontend_api.zig' file_hash FileNotFound
//!
//! whether or not it used the frontend. No in-repo consumer could notice:
//! they all reach the package by path, where `../../compilers` resolves and
//! `.paths` is never applied.
//!
//! This test does a real fetch. It stages the package directory, minus the
//! build outputs `.zig-cache`, `zig-out` and `zig-pkg`, into a scratch
//! directory with no `compilers/` tree near it, runs `zig fetch --save` on the
//! staged copy (which applies `.paths`) from a scratch project, then builds
//! two ordinary, non-test executables against the fetched `runar` module.
//! The staging is only there so the fetch does not read gigabytes of build
//! cache that other build steps are writing to; it removes nothing `.paths`
//! would keep.
//!
//! Proves:
//!   - a fetched copy builds and runs an SDK-only executable;
//!   - in a fetched copy `compileCheckSource` is a compile error that names
//!     the cause, i.e. the missing frontend fails closed at build time and is
//!     never replaced by something that answers "valid".
//! Does NOT prove:
//!   - that `compileCheckSource` / `compileCheckFile` WORK from a fetched
//!     copy. They do not: the compiler frontend is not shipped in the package.
//!     Shipping it is a packaging decision this fix does not make;
//!   - anything about the generated-wrapper, `std.testing.io` or memory-safety
//!     parts of AG-BUG-010 (items 1, 2 and 4);
//!   - that the release tarball URL in the README resolves.
//!
//! Needs `RUNAR_ZIG_EXE`, `RUNAR_ZIG_PKG_DIR` and `RUNAR_ZIG_WORK_DIR` (a
//! scratch directory OUTSIDE this package), which `build.zig` sets for the
//! `standalone-fetch-check` step, and the `bsvz` dependency in the global
//! Zig cache (it is there once this package has been built).

const std = @import("std");

const consumer_zon =
    \\.{
    \\    .name = .f0022_app,
    \\    .version = "0.0.0",
    \\    .fingerprint = 0xd3cce1c62c538c7e,
    \\    .dependencies = .{},
    \\    .paths = .{ "build.zig", "build.zig.zon", "src" },
    \\}
    \\
;

const consumer_build =
    \\const std = @import("std");
    \\
    \\pub fn build(b: *std.Build) void {
    \\    const target = b.standardTargetOptions(.{});
    \\    const optimize = b.standardOptimizeOption(.{});
    \\    const runar = b.dependency("runar_zig", .{ .target = target, .optimize = optimize }).module("runar");
    \\
    \\    inline for (.{ "sdk", "check" }) |name| {
    \\        const module = b.createModule(.{
    \\            .root_source_file = b.path("src/" ++ name ++ ".zig"),
    \\            .target = target,
    \\            .optimize = optimize,
    \\        });
    \\        module.addImport("runar", runar);
    \\        const exe = b.addExecutable(.{ .name = name, .root_module = module });
    \\        const run = b.addRunArtifact(exe);
    \\        run.expectExitCode(0);
    \\        b.step(name, "").dependOn(&run.step);
    \\    }
    \\}
    \\
;

const consumer_sdk =
    \\const std = @import("std");
    \\const runar = @import("runar");
    \\
    \\pub fn main() !void {
    \\    // RIPEMD160(SHA256("abc")), from the SDK's real hash.
    \\    const expected = [_]u8{
    \\        0xbb, 0x1b, 0xe9, 0x8c, 0x14, 0x24, 0x44, 0xd7, 0xa5, 0x6a,
    \\        0xa3, 0x98, 0x1c, 0x39, 0x42, 0xa9, 0x78, 0xe4, 0xdc, 0x33,
    \\    };
    \\    if (!std.mem.eql(u8, runar.hash160("abc"), &expected)) return error.WrongHash;
    \\}
    \\
;

const consumer_check =
    \\const std = @import("std");
    \\const runar = @import("runar");
    \\
    \\pub fn main(init: std.process.Init) !void {
    \\    const result = try runar.compileCheckSource(init.gpa, "", "X.runar.zig");
    \\    defer result.deinit(init.gpa);
    \\}
    \\
;

/// Build outputs at the top of the package directory. None is in `.paths`.
const not_staged = [_][]const u8{ ".zig-cache", "zig-out", "zig-pkg" };

fn stagePackage(allocator: std.mem.Allocator, io: std.Io, pkg_dir: []const u8, dest: std.Io.Dir) !void {
    var source = try std.Io.Dir.cwd().openDir(io, pkg_dir, .{ .iterate = true });
    defer source.close(io);
    var walker = try source.walkSelectively(allocator);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                const skip = entry.depth() == 1 and for (not_staged) |name| {
                    if (std.mem.eql(u8, entry.basename, name)) break true;
                } else false;
                if (skip) continue;
                try dest.createDirPath(io, entry.path);
                try walker.enter(io, entry);
            },
            .file => try entry.dir.copyFile(entry.basename, dest, entry.path, io, .{}),
            else => return error.UnexpectedEntryInPackage,
        }
    }
}

const Run = struct {
    ok: bool,
    stderr: []u8,
};

fn zig(allocator: std.mem.Allocator, io: std.Io, app_dir: []const u8, args: []const []const u8) !Run {
    const zig_exe = std.testing.environ.getPosix("RUNAR_ZIG_EXE") orelse return error.MissingRunarZigExe;

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(allocator);
    try argv.append(allocator, zig_exe);
    try argv.appendSlice(allocator, args);

    const result = try std.process.run(allocator, io, .{
        .argv = argv.items,
        .cwd = .{ .path = app_dir },
        .stderr_limit = .limited(4 * 1024 * 1024),
        .stdout_limit = .limited(1024 * 1024),
    });
    allocator.free(result.stdout);
    return .{
        .ok = switch (result.term) {
            .exited => |code| code == 0,
            else => false,
        },
        .stderr = result.stderr,
    };
}

test "F-0022: a standalone zig fetch copy of the package builds; compileCheck fails closed there" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const pkg_dir = std.testing.environ.getPosix("RUNAR_ZIG_PKG_DIR") orelse return error.MissingRunarZigPkgDir;

    const work_dir = std.testing.environ.getPosix("RUNAR_ZIG_WORK_DIR") orelse return error.MissingRunarZigWorkDir;

    const cwd = std.Io.Dir.cwd();
    try cwd.deleteTree(io, work_dir);
    const app_dir = try std.fs.path.join(allocator, &.{ work_dir, "app" });
    defer allocator.free(app_dir);
    try cwd.createDirPath(io, app_dir);
    var app = try cwd.openDir(io, app_dir, .{});
    defer app.close(io);
    try app.createDirPath(io, "src");
    try app.writeFile(io, .{ .sub_path = "build.zig.zon", .data = consumer_zon });
    try app.writeFile(io, .{ .sub_path = "build.zig", .data = consumer_build });
    try app.writeFile(io, .{ .sub_path = "src/sdk.zig", .data = consumer_sdk });
    try app.writeFile(io, .{ .sub_path = "src/check.zig", .data = consumer_check });

    const staged_dir = try std.fs.path.join(allocator, &.{ work_dir, "pkg" });
    defer allocator.free(staged_dir);
    try cwd.createDirPath(io, staged_dir);
    {
        var staged = try cwd.openDir(io, staged_dir, .{});
        defer staged.close(io);
        try stagePackage(allocator, io, pkg_dir, staged);
    }

    // A real fetch: only the files `.paths` names reach the consumer.
    const fetch = try zig(allocator, io, app_dir, &.{ "fetch", "--save=runar_zig", staged_dir });
    defer allocator.free(fetch.stderr);
    if (!fetch.ok) {
        std.debug.print("zig fetch failed:\n{s}\n", .{fetch.stderr});
        return error.FetchFailed;
    }

    // The fetched copy must not have the compiler tree where `build.zig`
    // looks for it, or this test would be checking the in-repo layout again.
    const sees_compiler_tree = if (app.access(io, "compilers", .{})) |_| true else |_| false;
    if (sees_compiler_tree) return error.ConsumerSeesCompilerTree;

    const sdk = try zig(allocator, io, app_dir, &.{ "build", "sdk" });
    defer allocator.free(sdk.stderr);
    if (!sdk.ok) {
        std.debug.print("SDK-only executable did not build from the fetched copy:\n{s}\n", .{sdk.stderr});
        return error.StandaloneBuildFailed;
    }

    const check = try zig(allocator, io, app_dir, &.{ "build", "check" });
    defer allocator.free(check.stderr);
    if (check.ok) return error.CompileCheckBuiltWithoutFrontend;
    const expected = "the Runar compiler frontend is not part of the fetched runar-zig package";
    if (std.mem.indexOf(u8, check.stderr, expected) == null) {
        std.debug.print("compileCheckSource failed for the wrong reason:\n{s}\n", .{check.stderr});
        return error.WrongCompileError;
    }

    // Kept on failure, for inspection; the next run clears it either way.
    try cwd.deleteTree(io, work_dir);
}
