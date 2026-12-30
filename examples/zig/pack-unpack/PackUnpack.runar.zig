const runar = @import("runar");

// PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
// See the `.runar.ts` port for the rationale.
pub const PackUnpack = struct {
    pub const Contract = runar.SmartContract;

    suffix: runar.ByteString,

    pub fn init(suffix: runar.ByteString) PackUnpack {
        return .{ .suffix = suffix };
    }

    pub fn checkPack(self: *const PackUnpack, n: i64, expected: runar.ByteString) void {
        runar.assert(runar.bytesEq(runar.cat(runar.pack(n), self.suffix), expected));
    }

    pub fn checkUnpack(self: *const PackUnpack, data: runar.ByteString, expected: i64) void {
        _ = self;
        runar.assert(runar.unpack(data) == expected);
    }
};
