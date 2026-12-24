//! F-0166: ByteString indexing `data[i]` (a READ) used to decode the byte with
//! a bare signed OP_BIN2NUM in TS/Go/Rust/Python, so 0x80..0xff read as
//! -0..-127 on chain. Those four tiers now read it unsigned. The Zig tier has
//! no `__array_access` codegen, so it must keep REFUSING the construct rather
//! than emit a script: this pins that fail-closed refusal.
//!
//! Proves: compileSource fails with error.StackLowerFailed (no script is
//! produced). Does not prove anything about a future Zig codegen for the read.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const SOURCE =
    \\import { SmartContract, assert, ByteString } from 'runar-lang';
    \\
    \\export class ByteIdx extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public check(data: ByteString): void {
    \\    const v: bigint = data[0n];
    \\    assert(v < 100n);
    \\  }
    \\}
;

test "F-0166: ByteString index read is refused (no unsigned-decode codegen in Zig)" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    try std.testing.expectError(
        error.StackLowerFailed,
        compiler_api.compileSource(std.testing.allocator, SOURCE, "ByteIdx.runar.ts"),
    );
}
