// NEGATIVE FIXTURE (F-0717): `_ = a == self.k;` discards a comparison. Zig
// refuses the same statement without `_ =`; both lose the check.
const runar = @import("runar");

pub const ZigUnusedCondition = struct {
    pub const Contract = runar.SmartContract;

    k: i64,

    pub fn init(k: i64) ZigUnusedCondition {
        return .{ .k = k };
    }

    pub fn unlock(self: *const ZigUnusedCondition, a: i64) void {
        _ = a == self.k;
        runar.assert(a > 0);
    }
};
