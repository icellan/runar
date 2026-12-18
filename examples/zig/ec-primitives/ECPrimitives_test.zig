const std = @import("std");
const root = @import("../examples_test.zig");
const runar = @import("runar");
const ECPrimitives = @import("ECPrimitives.runar.zig").ECPrimitives;

// ECPrimitives.runar.zig exercises EC builtins (`ecAdd`, `ecMul`, ...) on
// `runar.Point` operands. Besides the Rúnar frontend coverage below, the last
// test calls every method natively (F-0784): Zig analyses a method body only
// when something calls it, and a compile-check never does, so a body that is
// not valid native Zig (the old `compressed == expected` on two slices) stayed
// hidden until then.

fn contractPath(comptime basename: []const u8) []const u8 {
    return "ec-primitives/" ++ basename;
}

test "compile-check ECPrimitives.runar.zig (source)" {
    try root.runar.compileCheckSource(
        std.testing.allocator,
        @embedFile("ECPrimitives.runar.zig"),
        "ECPrimitives.runar.zig",
    );
}

test "compile-check ECPrimitives.runar.zig (file)" {
    try root.runar.compileCheckFile(
        std.testing.allocator,
        contractPath("ECPrimitives.runar.zig"),
    );
}

test "ECPrimitives real contract covers the EC helper surface natively" {
    const point = runar.ecMulGen(3);
    const other = runar.ecMulGen(5);
    const contract = ECPrimitives.init(point);

    contract.checkX(runar.ecPointX(point));
    contract.checkY(runar.ecPointY(point));
    contract.checkOnCurve();

    const neg = runar.ecNegate(point);
    contract.checkNegateY(runar.ecPointY(neg));
    contract.checkModReduce(17, 5, 2);

    const added = runar.ecAdd(point, other);
    contract.checkAdd(other, runar.ecPointX(added), runar.ecPointY(added));

    const doubled = runar.ecMul(point, 2);
    contract.checkMul(2, runar.ecPointX(doubled), runar.ecPointY(doubled));

    const mul_gen = runar.ecMulGen(9);
    contract.checkMulGen(9, runar.ecPointX(mul_gen), runar.ecPointY(mul_gen));

    contract.checkMakePoint(7, 11, 7, 11);
    contract.checkEncodeCompressed(runar.ecEncodeCompressed(point));
    contract.checkMulIdentity();
    contract.checkNegateRoundtrip();
    contract.checkAddOnCurve(other);
    contract.checkMulGenOnCurve(7);
}
