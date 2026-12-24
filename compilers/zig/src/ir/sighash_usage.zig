//! F-0128: the `@sighash` field-usage rules (passes/sighash_validate.zig,
//! issue #123) on the `--ir` path.
//!
//! IR input skips the validator, so a public method declaring a relaxed
//! `sigHashType` compiled even when it read a preimage field that mode zeroes
//! or bound outputs that mode does not commit to. The rules are re-derived on
//! the ANF in the source rule order, with diagnostics shared verbatim by all
//! seven tiers (TS reference: packages/runar-compiler/src/passes/
//! ir-sighash-usage.ts, which documents the ANF reading of each source usage
//! and what the ANF cannot carry).
//!
//! Per public method that declares a sigHashType, walking its body at every
//! depth and into each private method a `method_call` reaches:
//!   hashPrevouts read    call extractHashPrevouts
//!   hashSequence read    call extractHashSequence
//!   hashOutputs read     call extractOutputHash / extractOutputs
//!   prevout-script bind  load_param _prevOutScript_<digits>
//!   output assertion     load_param _serialisedOutputs
//!   state / data outputs add_output, add_raw_output / add_data_output, counted
//!                        in the public method's own body only (a delegated
//!                        output intrinsic keeps N-055's diagnostic)
//!   state continuation   StatefulSmartContract and stateful_scaffold.hasContinuation

const std = @import("std");
const types = @import("types.zig");
const required_fields = @import("required_fields.zig");
const stateful_scaffold = @import("stateful_scaffold.zig");

pub const Error = error{ SighashUsageViolation, OutOfMemory };

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn isPrevOutScriptWitness(name: []const u8) bool {
    const prefix = "_prevOutScript_";
    if (!std.mem.startsWith(u8, name, prefix) or name.len == prefix.len) return false;
    for (name[prefix.len..]) |c| {
        if (c < '0' or c > '9') return false;
    }
    return true;
}

const Scan = struct {
    hash_prevouts: ?[]const u8 = null,
    hash_sequence: ?[]const u8 = null,
    hash_outputs: ?[]const u8 = null,
    prevout_script: usize = 0,
    output_asserts: usize = 0,
    state_outputs: usize = 0,
    data_outputs: usize = 0,
};

fn private(methods: []const types.ANFMethod, name: []const u8) ?*const types.ANFMethod {
    for (methods) |*t| {
        if (t.is_public or eql(t.name, "constructor")) continue;
        if (eql(t.name, name)) return t;
    }
    return null;
}

fn walk(
    alloc: std.mem.Allocator,
    methods: []const types.ANFMethod,
    bindings: []const types.ANFBinding,
    in_helper: bool,
    visiting: *std.ArrayListUnmanaged([]const u8),
    scan: *Scan,
) Error!void {
    for (bindings) |b| {
        switch (b.value) {
            .call => |c| {
                if (eql(c.func, "extractHashPrevouts")) {
                    if (scan.hash_prevouts == null) scan.hash_prevouts = c.func;
                } else if (eql(c.func, "extractHashSequence")) {
                    if (scan.hash_sequence == null) scan.hash_sequence = c.func;
                } else if (eql(c.func, "extractOutputHash") or eql(c.func, "extractOutputs")) {
                    if (scan.hash_outputs == null) scan.hash_outputs = c.func;
                }
            },
            .load_param => |lp| {
                if (isPrevOutScriptWitness(lp.name)) scan.prevout_script += 1;
                if (eql(lp.name, "_serialisedOutputs")) scan.output_asserts += 1;
            },
            .add_output, .add_raw_output => {
                if (!in_helper) scan.state_outputs += 1;
            },
            .add_data_output => {
                if (!in_helper) scan.data_outputs += 1;
            },
            .method_call => |mc| {
                if (private(methods, mc.method)) |t| {
                    const on_stack = for (visiting.items) |n| {
                        if (eql(n, t.name)) break true;
                    } else false;
                    if (!on_stack) {
                        try visiting.append(alloc, t.name);
                        try walk(alloc, methods, t.body, true, visiting, scan);
                        _ = visiting.pop();
                    }
                }
            },
            .@"if" => |v| {
                try walk(alloc, methods, v.then, in_helper, visiting, scan);
                try walk(alloc, methods, v.@"else", in_helper, visiting, scan);
            },
            .loop => |v| try walk(alloc, methods, v.body, in_helper, visiting, scan),
            else => {},
        }
    }
}

const P = "IR validation: method '{s}' declares sigHashType {d}";

fn methodViolation(alloc: std.mem.Allocator, methods: []const types.ANFMethod, m: types.ANFMethod, stateful: bool) Error!bool {
    const mode = m.sighash_type orelse return false;
    const base = mode & 0x1f;
    const acp = (mode & 0x80) != 0;
    var scan: Scan = .{};
    var visiting: std.ArrayListUnmanaged([]const u8) = .empty;
    defer visiting.deinit(alloc);
    try walk(alloc, methods, m.body, false, &visiting, &scan);
    const needs_continuation = stateful and (stateful_scaffold.hasContinuation(alloc, methods, m.body) catch return error.OutOfMemory);

    if (acp) {
        if (scan.hash_prevouts) |f| {
            required_fields.setDiag(P ++ ": '{s}' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set", .{ m.name, mode, f });
            return true;
        }
        if (scan.prevout_script > 0) {
            required_fields.setDiag(P ++ ": 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY zeroes hashPrevouts, so the input set is unconstrained", .{ m.name, mode });
            return true;
        }
    }
    if (!(base == 0x01 and !acp)) {
        if (scan.hash_sequence) |f| {
            required_fields.setDiag(P ++ ": '{s}' reads hashSequence, which every mode other than SIGHASH_ALL zeroes", .{ m.name, mode, f });
            return true;
        }
    }
    if (base == 0x02) {
        if (needs_continuation) {
            required_fields.setDiag(P ++ ": the method binds a state continuation through hashOutputs, but NONE commits to no outputs", .{ m.name, mode });
            return true;
        }
        if (scan.hash_outputs) |f| {
            required_fields.setDiag(P ++ ": '{s}' reads hashOutputs, which NONE zeroes", .{ m.name, mode, f });
            return true;
        }
        if (scan.output_asserts > 0) {
            required_fields.setDiag(P ++ ": 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs", .{ m.name, mode });
            return true;
        }
        const n = scan.state_outputs + scan.data_outputs;
        if (n > 0) {
            required_fields.setDiag(P ++ ": the method emits {d} output(s), but NONE commits to no outputs", .{ m.name, mode, n });
            return true;
        }
    }
    if (base == 0x03) {
        if (scan.output_asserts > 0) {
            required_fields.setDiag(P ++ ": 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to the output at this input's index", .{ m.name, mode });
            return true;
        }
        const mutate_only = needs_continuation and scan.state_outputs == 0 and scan.data_outputs == 0;
        const state_outputs: usize = if (scan.state_outputs > 0) scan.state_outputs else if (needs_continuation) 1 else 0;
        const committed = state_outputs + scan.data_outputs;
        if (!mutate_only and committed > 1) {
            required_fields.setDiag(P ++ ": SINGLE commits only to the output at this input's index, but the method binds {d} outputs", .{ m.name, mode, committed });
            return true;
        }
    }
    return false;
}

/// Refuses the first public method (declaration order) with a `@sighash`
/// field-usage violation (error.SighashUsageViolation, message in the
/// required_fields diagnostic channel). `stateful` is whether the declared or
/// inferred parentClass is StatefulSmartContract.
pub fn check(alloc: std.mem.Allocator, methods: []const types.ANFMethod, stateful: bool) Error!void {
    for (methods) |m| {
        if (!m.is_public or eql(m.name, "constructor")) continue;
        if (try methodViolation(alloc, methods, m, stateful)) return error.SighashUsageViolation;
    }
}
