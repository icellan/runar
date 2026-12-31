//! F-0166 / F-1420: ByteString indexing `data[i]` (a READ) is the unsigned value
//! of the byte at `i`, typed `bigint`. This tier used to refuse it, having no
//! `__array_access` codegen.
//!
//! Proves: the compiled bytes are the ones the TS, Go, Rust, Python, Ruby and
//! Java tests pin, and a byte is not a ByteString. Does not prove execution;
//! conformance/negatives/f1420-bytestring-index-parity.test.ts runs the same
//! bytes on the Spend engine.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

fn source(comptime type_name: []const u8) []const u8 {
    return
    \\import { SmartContract, assert, ByteString } from 'runar-lang';
    \\
    \\export class ByteIdx extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public check(data: ByteString): void {
    \\
    ++ "    const v: " ++ type_name ++
        \\ = data[0n];
        \\    assert(v < 100n);
        \\  }
        \\}
    ;
}

test "F-0166: ByteString index reads one unsigned byte" {
    const result = try compiler_api.compileSource(std.testing.allocator, source("bigint"), "ByteIdx.runar.ts");
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("007f77517f7501007e8101649f", result.script_hex);
}

test "F-1420: a byte is not a ByteString" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    try std.testing.expectError(
        error.TypeCheckFailed,
        compiler_api.compileSource(std.testing.allocator, source("ByteString"), "ByteIdx.runar.ts"),
    );
}
