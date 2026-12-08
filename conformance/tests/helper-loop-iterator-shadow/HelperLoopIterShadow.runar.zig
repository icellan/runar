const runar = @import("runar");

// HelperLoopIterShadow -- a private helper whose loop iterator is named like a
// local of the public method that calls it (F-0165). See
// HelperLoopIterShadow.runar.ts.
pub const HelperLoopIterShadow = struct {
    pub const Contract = runar.SmartContract;

    pub fn init() HelperLoopIterShadow {
        return .{};
    }

    fn sumIs(n: i64) bool {
        var s: i64 = 0;
        var i: i64 = 0;
        while (i < 1) : (i += 1) {
            s = s + i;
        }
        return s == n;
    }

    pub fn liveLocal(self: *const HelperLoopIterShadow, a: i64, b: i64, ex: i64) void {
        _ = self;
        var i: i64 = a;
        i = i + 1;
        runar.assert(sumIs(b));
        runar.assert(i == ex);
    }

    pub fn deadLocal(self: *const HelperLoopIterShadow, a: i64, b: i64, ex: i64) void {
        _ = self;
        const i: i64 = a;
        runar.assert(i == ex);
        runar.assert(sumIs(b));
    }
};
