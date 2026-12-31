//! F-0445 (CL-BUG-284): the artifact carried the absolute path of the source,
//! in sourceMap and in the ANF's sourceLoc. Only the --emit-source-map file was
//! made repo-relative.
//!
//! Proves: compiling an absolute path inside the repository writes an artifact
//! that names the repo-relative path and never the directory above it, and a
//! relative path is named the same way.
//!
//! The binary is resolved via `RUNAR_ZIG_BIN`, falling back to
//! `zig-out/bin/runar-zig` relative to CWD (`compilers/zig`).

const std = @import("std");
const testing = std.testing;

const rel = "examples/ts/stateful-counter/Counter.runar.ts";

fn resolveZigBinary() []const u8 {
    if (std.testing.environ.getPosix("RUNAR_ZIG_BIN")) |bin| return bin;
    return "zig-out/bin/runar-zig";
}

test "the artifact carries no absolute source path" {
    const allocator = testing.allocator;
    const io = testing.io;
    const root = try std.Io.Dir.cwd().realPathFileAlloc(io, "../..", allocator);
    defer allocator.free(root);
    const source = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ root, rel });
    defer allocator.free(source);

    // `source`, and the same file relative to this directory.
    try expectNamed(allocator, io, root, source);
    try expectNamed(allocator, io, root, "../../" ++ rel);
}

fn expectNamed(allocator: std.mem.Allocator, io: std.Io, root: []const u8, source: []const u8) !void {
    const result = try std.process.run(allocator, io, .{
        .argv = &.{ resolveZigBinary(), "--source", source },
        .stdout_limit = .limited(10 * 1024 * 1024),
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);
    switch (result.term) {
        .exited => |code| try testing.expectEqual(@as(@TypeOf(code), 0), code),
        else => return error.CompilerAbnormalExit,
    }

    try testing.expect(std.mem.indexOf(u8, result.stdout, root) == null);
    try testing.expect(std.mem.indexOf(u8, result.stdout, "\"sourceFile\":\"" ++ rel ++ "\"") != null);
    try testing.expect(std.mem.indexOf(u8, result.stdout, "\"sourceLoc\":{\"file\":\"" ++ rel ++ "\"") != null);
}
