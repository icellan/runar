//! F-0260 / F-0769: a local declaration without an initializer is refused,
//! as the TS reference refuses it ("Variable 'fee' must have an initializer",
//! spec/grammar.md's VariableDeclaration production), with a `file:line:col`
//! prefix.
//!
//! Before the fix this tier defaulted the local to 0 on .runar.move
//! (`let fee: Int;`), .runar.sol (`int fee;`) and .runar.py (bare annotation
//! `fee: Bigint`), so `assert(paid >= fee)` compiled to `paid >= 0` (hex
//! 00a2690000a0); on .runar.go `var fee runar.Int` reached ANF with no
//! binding and failed late with an unlocated error (or, assigned before use,
//! compiled); on .runar.ts it was refused with a generic "expected assign".
//!
//! What this proves: `compiler_api.parseSource` refuses each shape with the
//! shared text at the declaration's line on .ts, .move, .sol, .go and .py,
//! and accepts the same contracts written with an initializer (and a .sol
//! contract PROPERTY without one).
//! What it does NOT prove: end-to-end compiles or the other tiers (see
//! conformance/negatives/f0260-uninitialised-local-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

fn ts(work: std.mem.Allocator, decl: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import {{ SmartContract, assert }} from 'runar-lang';
        \\class U extends SmartContract {{
        \\  readonly t: bigint;
        \\  constructor(t: bigint) {{ super(t); this.t = t; }}
        \\  public verify(paid: bigint): void {{
        \\    {s}
        \\    assert(paid >= fee);
        \\  }}
        \\}}
        \\
    , .{decl});
}

fn move(work: std.mem.Allocator, decl: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\module U {{
        \\    use runar::types::{{Int}};
        \\    struct U {{ t: Int, }}
        \\    public fun verify(contract: &U, paid: Int) {{
        \\        {s}
        \\        assert!(paid >= fee, 0);
        \\    }}
        \\}}
        \\
    , .{decl});
}

fn sol(work: std.mem.Allocator, decl: []const u8, props: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\pragma runar ^0.1.0;
        \\contract U is SmartContract {{
        \\    int immutable t;{s}
        \\    constructor(int _t) {{ t = _t; }}
        \\    function verify(int paid) public {{
        \\        {s}
        \\        require(paid >= fee);
        \\    }}
        \\}}
        \\
    , .{ props, decl });
}

fn go(work: std.mem.Allocator, decl: []const u8) ![]const u8 {
    // Go source is tab-indented; a Zig multiline literal cannot hold a tab.
    return std.fmt.allocPrint(work, "package contract\n\n" ++
        "import runar \"github.com/icellan/runar/packages/runar-go\"\n\n" ++
        "type U struct {{\n\trunar.SmartContract\n\tT runar.Int `runar:\"readonly\"`\n}}\n\n" ++
        "func (c *U) Verify(paid runar.Int) {{\n\t{s}\n\trunar.Assert(paid >= fee)\n}}\n", .{decl});
}

fn py(work: std.mem.Allocator, decl: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\from runar import SmartContract, Bigint, public, assert_
        \\
        \\class U(SmartContract):
        \\    t: Bigint
        \\
        \\    def __init__(self, t: Bigint):
        \\        super().__init__(t)
        \\        self.t = t
        \\
        \\    @public
        \\    def verify(self, paid: Bigint):
        \\        {s}
        \\        assert_(paid >= fee)
        \\
    , .{decl});
}

fn expectRefused(work: std.mem.Allocator, file: []const u8, src: []const u8, name: []const u8, line: usize) !void {
    const want = try std.fmt.allocPrint(work, "Variable '{s}' must have an initializer", .{name});
    const prefix = try std.fmt.allocPrint(work, "{s}:{d}:", .{ file, line });
    const r = compiler_api.parseSource(work, src, file);
    for (r.errors) |e| {
        if (std.mem.endsWith(u8, e, want) and std.mem.startsWith(u8, e, prefix)) return;
    }
    std.debug.print("{s}: want '{s}{s}', got {d} errors:\n", .{ file, prefix, want, r.errors.len });
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.TestUnexpectedResult;
}

fn expectAccepted(work: std.mem.Allocator, file: []const u8, src: []const u8) !void {
    const r = compiler_api.parseSource(work, src, file);
    if (r.errors.len != 0 or r.contract == null) {
        std.debug.print("{s}: unexpected refusal:\n", .{file});
        for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
}

test "F-0260: a .runar.java for-initializer without one is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const w = arena.allocator();
    const java = struct {
        fn src(a: std.mem.Allocator, init: []const u8) ![]const u8 {
            return std.fmt.allocPrint(a,
                \\package runar.examples.u;
                \\
                \\import runar.lang.SmartContract;
                \\import runar.lang.annotations.Public;
                \\import runar.lang.annotations.Readonly;
                \\import runar.lang.types.Bigint;
                \\
                \\import static runar.lang.Builtins.assertThat;
                \\
                \\class U extends SmartContract {{
                \\    @Readonly Bigint t;
                \\    U(Bigint t) {{
                \\        super(t);
                \\        this.t = t;
                \\    }}
                \\    @Public
                \\    void verify(Bigint paid) {{
                \\        Bigint s = Bigint.of(0);
                \\        for (Bigint i{s}; i.lt(Bigint.of(2)); i = i.plus(Bigint.of(1))) {{ s = s.plus(i); }}
                \\        assertThat(paid.ge(s));
                \\    }}
                \\}}
                \\
            , .{init});
        }
    };
    // The .runar.java surface keeps its own wording (parse_java.zig's
    // statement-position refusal), as in every other tier's Java parser.
    const r = compiler_api.parseSource(w, try java.src(w, ""), "U.runar.java");
    var hit = false;
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, "local variable 'i' must have an initializer") != null) hit = true;
    }
    if (!hit) {
        for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    try expectAccepted(w, "U.runar.java", try java.src(w, " = Bigint.of(0)"));
}

test "F-0260: an uninitialised local is refused on .ts/.move/.sol/.go/.py" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const w = arena.allocator();

    // Round 2 (review S1): no `;` (legal TypeScript) and the `!` spelling.
    for ([_][]const u8{ "let fee: bigint;", "let fee;", "var fee: bigint;", "const fee: bigint;", "let fee: bigint;\n    fee = paid;", "let fee: bigint", "let fee!: bigint;" }) |d|
        try expectRefused(w, "U.runar.ts", try ts(w, d), "fee", 6);
    try expectRefused(w, "U.runar.ts", try ts(w, "for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;"), "i", 6);
    try expectAccepted(w, "U.runar.ts", try ts(w, "let fee: bigint = 0n;"));

    for ([_][]const u8{ "let fee: Int;", "let fee;", "let mut fee: Int;" }) |d|
        try expectRefused(w, "U.runar.move", try move(w, d), "fee", 5);
    try expectAccepted(w, "U.runar.move", try move(w, "let fee: Int = 0;"));

    for ([_][]const u8{ "int fee;", "int fee;\n        fee = paid;" }) |d|
        try expectRefused(w, "U.runar.sol", try sol(w, d, ""), "fee", 6);
    try expectRefused(w, "U.runar.sol", try sol(w, "bool ok;\n        int fee = 0;", ""), "ok", 6);
    try expectAccepted(w, "U.runar.sol", try sol(w, "int fee = 0;", ""));
    // A Solidity for-initializer without `= start` used to unroll from 0 here.
    try expectRefused(w, "U.runar.sol", try sol(w, "for (int i; i < 2; i++) { }\n        int fee = 0;", ""), "i", 6);
    try expectAccepted(w, "U.runar.sol", try sol(w, "for (int i = 0; i < 2; i++) { }\n        int fee = 0;", ""));
    // Round 2 (review B1): the `let` / `const` for-initializer spellings.
    try expectRefused(w, "U.runar.sol", try sol(w, "for (let i; i < 2; i++) { }\n        int fee = 0;", ""), "i", 6);
    try expectRefused(w, "U.runar.sol", try sol(w, "for (const i; i < 2; i++) { }\n        int fee = 0;", ""), "i", 6);
    try expectAccepted(w, "U.runar.sol", try sol(w, "int fee = 0;", " int count;"));

    // F-0769: located refusal at parse, not a late unlocated ANF error.
    try expectRefused(w, "U.runar.go", try go(w, "var fee runar.Int"), "fee", 11);
    try expectRefused(w, "U.runar.go", try go(w, "var fee runar.Int\n\tfee = paid"), "fee", 11);
    try expectAccepted(w, "U.runar.go", try go(w, "var fee runar.Int = 0"));

    try expectRefused(w, "U.runar.py", try py(w, "fee: Bigint"), "fee", 12);
    try expectRefused(w, "U.runar.py", try py(w, "fee: Bigint\n        fee = paid"), "fee", 12);
    try expectRefused(w, "U.runar.py", try py(w, "fee = paid\n        fee: Bigint"), "fee", 13);
    try expectAccepted(w, "U.runar.py", try py(w, "fee: Bigint = 0"));
}
