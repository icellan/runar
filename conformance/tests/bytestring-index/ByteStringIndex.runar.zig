const runar = @import("runar");

// ByteStringIndex -- data[i] on a ByteString is the unsigned value of the byte
// at index i, and fails when there is no such byte (F-1420). Zig indexes with a
// usize, hence the casts. See ByteStringIndex.runar.ts.
pub const ByteStringIndex = struct {
    pub const Contract = runar.StatefulSmartContract;

    last: i64 = 0,

    pub fn init(last: i64) ByteStringIndex {
        return .{ .last = last };
    }

    fn byteAt(data: runar.ByteString, i: i64) i64 {
        return data[@intCast(i)];
    }

    pub fn store(self: *ByteStringIndex, data: runar.ByteString, i: i64) void {
        self.last = data[@intCast(i)];
    }

    pub fn check(self: *ByteStringIndex, data: runar.ByteString, i: i64, first: i64, value: i64) void {
        _ = self;
        runar.assert(data[0] == first);
        runar.assert(byteAt(data, i) == value);
    }

    pub fn sumFirst(self: *ByteStringIndex, data: runar.ByteString, total: i64) void {
        _ = self;
        var sum: i64 = 0;
        var i: i64 = 0;
        while (i < 3) : (i += 1) {
            sum = sum + data[@intCast(i)];
        }
        runar.assert(sum == total);
    }
};
