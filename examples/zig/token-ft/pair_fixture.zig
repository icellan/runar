//! Two independent FungibleToken UTXOs for the merge tests (F-1152, F-1154,
//! F-1156, F-1157): each one's continuation locking script is derived from its
//! OWN state (shared 204-byte code body, then its own 49-byte tail), carried as
//! output 0 of its own 253-output parent transaction, and spent at
//! hash256(parent):0. Shared by FungibleTokenExample_test.zig and
//! assert_probe.zig so the in-process cases and the out-of-process rejection
//! probes run the same bytes.
const std = @import("std");
const runar = @import("runar");

pub const script_len = 255;
pub const parent_len = 2587;

pub fn script(primary: i64, merge: i64) [script_len]u8 {
    // 2-byte prologue (OP_NOP OP_CODESEPARATOR), 204-byte code body, then the
    // 49-byte (owner, balance, mergeBalance) state tail.
    var s = [_]u8{0x51} ** script_len;
    s[0] = 0x61;
    s[1] = 0xab;
    @memcpy(s[206..239], runar.ALICE.pubKey);
    std.mem.writeInt(i64, s[239..247], primary, .little);
    std.mem.writeInt(i64, s[247..255], merge, .little);
    return s;
}

/// version, one empty-script input, output-count fd/fd00, output zero carrying
/// `s`, 252 zero-value empty-script outputs, locktime: a complete 253-output
/// serialization.
pub fn parent(s: *const [script_len]u8) [parent_len]u8 {
    var p = [_]u8{0} ** parent_len;
    std.mem.writeInt(i32, p[0..4], 2, .little);
    p[4] = 1;
    @memset(p[42..46], 0xff);
    p[46] = 0xfd;
    p[47] = 0xfd;
    p[48] = 0x00;
    std.mem.writeInt(i64, p[49..57], 1, .little);
    p[57] = 0xfd;
    p[58] = 0xff;
    p[59] = 0x00;
    @memcpy(p[60..315], s[0..]);
    return p;
}

pub const Prepared = struct {
    /// the spending input's own locking script (its scriptCode is my_script[2..])
    my_script: [script_len]u8,
    my_outpoint: [36]u8,
    other_parent: [parent_len]u8,
    all_prevouts: [72]u8,
    other_total: i64,
};

/// Merge fixture from one input's perspective. `me_first` says whether the
/// spending input is first in allPrevouts. `other_code_differs` flips one byte
/// of the companion's code body (a different token contract) and nothing else.
pub fn prepare(
    me_primary: i64,
    me_merge: i64,
    other_primary: i64,
    other_merge: i64,
    me_first: bool,
    other_code_differs: bool,
) Prepared {
    const my_script = script(me_primary, me_merge);
    var other_script = script(other_primary, other_merge);
    if (other_code_differs) other_script[2] = 0x52;

    const my_parent = parent(&my_script);
    const other_parent = parent(&other_script);

    var my_outpoint = [_]u8{0} ** 36;
    var other_outpoint = [_]u8{0} ** 36;
    @memcpy(my_outpoint[0..32], runar.hash256(my_parent[0..]));
    @memcpy(other_outpoint[0..32], runar.hash256(other_parent[0..]));

    var all_prevouts: [72]u8 = undefined;
    if (me_first) {
        @memcpy(all_prevouts[0..36], my_outpoint[0..]);
        @memcpy(all_prevouts[36..72], other_outpoint[0..]);
    } else {
        @memcpy(all_prevouts[0..36], other_outpoint[0..]);
        @memcpy(all_prevouts[36..72], my_outpoint[0..]);
    }

    return .{
        .my_script = my_script,
        .my_outpoint = my_outpoint,
        .other_parent = other_parent,
        .all_prevouts = all_prevouts,
        .other_total = other_primary + other_merge,
    };
}
