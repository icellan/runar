// F-0007 test support: a NON-TEST executable that calls the exported
// `compileCheckFile` on a contract file.
//
// `compileCheckFile` used to read its file through `std.testing.io`, which
// Zig 0.16 declares as
//
//     pub const io = if (builtin.is_test) io_instance.io() else @compileError("not testing");
//
// so the function only ever compiled inside a test binary. Every in-package
// test of it runs under the test runner and therefore could not see that an
// application, CLI or build tool calling the documented helper does not build
// at all. This binary is that application: `zig build test` builds it WITHOUT
// test mode and runs it against a real contract (see build.zig).
//
// What it proves: `runar.compileCheckFile` compiles and returns `ok()` for a
// valid contract when the caller is an ordinary executable supplying its own
// `std.Io`.
// What it does not prove: anything about the diagnostics for invalid
// contracts (covered by the in-package `compileCheckSource` tests), nor that
// the package builds from a standalone `zig fetch` copy (AG-BUG-010 item 3).
//
// argv[1] = path to a valid `.runar.*` contract. Exit 0 iff the check is ok.

const std = @import("std");
const runar = @import("runar");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    var args_iter = std.process.Args.Iterator.init(init.minimal.args);
    _ = args_iter.next();
    const file_path = args_iter.next() orelse {
        std.debug.print("usage: runar-f0007-compile-check-probe <contract>\n", .{});
        std.process.exit(2);
    };

    const result = try runar.compileCheckFile(allocator, init.io, file_path);
    defer result.deinit(allocator);

    if (!result.ok()) {
        for (result.messages) |message| {
            std.debug.print("compile-check {s}: {s}\n", .{ file_path, message });
        }
        std.process.exit(1);
    }
}
