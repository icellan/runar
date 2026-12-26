// F-0451, Zig side: artifact names in generated source, and token discovery
// without constructor slots.

const std = @import("std");
const types = @import("sdk_types.zig");
const codegen = @import("sdk_codegen.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const TokenWallet = @import("sdk_token_wallet.zig").TokenWallet;

fn generate(names: [5][]const u8) !void {
    const allocator = std.testing.allocator;
    var ctor_params = [_]types.ABIParam{.{ .name = names[1], .type_name = "bigint" }};
    var method_params = [_]types.ABIParam{.{ .name = names[3], .type_name = "bigint" }};
    var methods = [_]types.ABIMethod{.{ .name = names[2], .params = &method_params, .is_public = true }};
    var state_fields = [_]types.StateField{.{ .name = names[4], .type_name = "bigint" }};
    const artifact = types.RunarArtifact{
        .allocator = allocator,
        .contract_name = names[0],
        .abi = .{ .constructor = .{ .params = &ctor_params }, .methods = &methods },
        .state_fields = &state_fields,
    };
    const src = try codegen.generateZig(allocator, &artifact);
    allocator.free(src);
}

test "F-0451: generateZig refuses a name that is not an identifier" {
    const good = [5][]const u8{ "Vault", "owner", "spend", "_x1", "count" };
    try generate(good);
    for ([_][]const u8{ "X = 1;\npub fn evil() void {}\nconst Y", "a\"); evil(\"", "a b", "a\n", "1a", "$x" }) |bad| {
        for (0..5) |i| {
            var names = good;
            names[i] = bad;
            try std.testing.expectError(error.InvalidIdentifier, generate(names));
        }
    }
}

fn discover(
    script: []const u8,
    cs_slots: []types.CodeSepIndexSlot,
    len_slots: []types.CodePartLenSlot,
    deployed: []const u8,
) !usize {
    const allocator = std.testing.allocator;
    var signer = signer_mod.MockSigner.init(null, null);
    const addr = try signer.signer().getAddress(allocator);
    defer allocator.free(addr);
    var provider = provider_mod.MockProvider.init(allocator, "testnet");
    defer provider.deinit();
    try provider.addUtxo(addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 1000, .script = deployed });
    var state_fields = [_]types.StateField{.{ .name = "", .type_name = "", .index = 0 }};
    const artifact = types.RunarArtifact{
        .allocator = allocator,
        .contract_name = "Token",
        .script = script,
        .state_fields = &state_fields,
        .code_sep_index_slots = cs_slots,
        .code_part_len_slots = len_slots,
    };
    var wallet = TokenWallet.init(allocator, &artifact, provider.provider(), signer.signer());
    const found = try wallet.getUtxos(allocator);
    defer {
        for (found) |*u| {
            var mu = u.*;
            mu.deinit(allocator);
        }
        allocator.free(found);
    }
    return found.len;
}

test "F-0451: TokenWallet finds an instance without constructor slots" {
    // codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
    var cs_slots = [_]types.CodeSepIndexSlot{.{ .byte_offset = 2, .code_sep_index = 1 }};
    try std.testing.expectEqual(@as(usize, 1), try discover("76a900ac", &cs_slots, &.{}, "76a951ac6a0100"));
    try std.testing.expectEqual(@as(usize, 0), try discover("76a900ac", &cs_slots, &.{}, "76a951ad6a0100"));
    // The deployed code part is 8 bytes long.
    var len_slots = [_]types.CodePartLenSlot{.{ .byte_offset = 3 }};
    try std.testing.expectEqual(@as(usize, 1), try discover("76a90400000000ac", &.{}, &len_slots, "76a90408000000ac6a0100"));
    try std.testing.expectEqual(@as(usize, 0), try discover("76a90400000000ac", &.{}, &len_slots, "76a90408000000ad6a0100"));
}
