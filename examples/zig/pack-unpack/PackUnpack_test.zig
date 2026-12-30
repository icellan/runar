const std = @import("std");
const root = @import("../examples_test.zig");
const PackUnpack = @import("PackUnpack.runar.zig").PackUnpack;

test "compile-check PackUnpack.runar.zig" {
    const name = "PackUnpack.runar.zig";
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(name), name);
    try root.runar.compileCheckFile(std.testing.allocator, "pack-unpack/" ++ name);
}

test "PackUnpack packs to the minimal encoding and unpacks any width" {
    const c = PackUnpack.init(&.{0xaa});
    c.checkPack(5, &.{ 0x05, 0xaa });
    c.checkPack(0, &.{0xaa});
    c.checkPack(-128, &.{ 0x80, 0x80, 0xaa });
    c.checkUnpack(&.{ 0x05, 0x00 }, 5);
}
