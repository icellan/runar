const std = @import("std");
const builtin = @import("builtin");
const woc_mod = @import("sdk_woc_provider.zig");
const gorilla_mod = @import("sdk_gorillapool.zig");
const rpc_mod = @import("sdk_rpc_provider.zig");
const provider_mod = @import("sdk_provider.zig");

// ---------------------------------------------------------------------------
// Production HTTP transports for runar-zig SDK providers.
//
// Each provider (WhatsOnChain, GorillaPool, RPC) accepts a pluggable
// HttpTransport callback. This module ships two concrete implementations:
//
//   CurlHttpTransport — wraps the system `curl` binary through
//     std.process.spawn, which under zig 0.16 requires a runtime std.Io
//     instance. The transport owns a std.Io.Threaded backend so callers
//     don't need to manage Io plumbing themselves. curl handles TLS,
//     redirects, timeouts, and basic auth with minimal zig-side code,
//     which makes it the most robust production path today.
//
//   StdHttpTransport — wraps std.http.Client over the same Threaded Io
//     backend. Pure-zig path. Suitable for platforms where zig 0.16's
//     TLS client is mature (Linux, macOS). Certificates come from
//     std.crypto.Certificate.Bundle.
//
// Both transports expose `wocTransport()`, `gorillaTransport()`, and
// `rpcTransport()` converter methods that return the provider-specific
// HttpTransport struct wired with `ctx` pointed back at the parent.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// CurlHttpTransport
// ---------------------------------------------------------------------------

pub const CurlHttpTransport = struct {
    allocator: std.mem.Allocator,
    threaded: *std.Io.Threaded,

    pub fn init(allocator: std.mem.Allocator) !*CurlHttpTransport {
        const threaded = try allocator.create(std.Io.Threaded);
        errdefer allocator.destroy(threaded);
        threaded.* = std.Io.Threaded.init(allocator, .{});
        errdefer threaded.deinit();

        const self = try allocator.create(CurlHttpTransport);
        self.* = .{ .allocator = allocator, .threaded = threaded };
        return self;
    }

    pub fn deinit(self: *CurlHttpTransport) void {
        self.threaded.deinit();
        const a = self.allocator;
        a.destroy(self.threaded);
        a.destroy(self);
    }

    // Nothing a caller supplies may reach curl's command line (F-0006).
    // Any local user can read another process's argv (`ps`), so `-u
    // user:pass` published the node's RPC credentials; and curl interprets
    // its arguments, so `-d <body>` turned a body starting with `@` into
    // "upload this local file" and a URL starting with `-` into a flag.
    //
    // argv therefore holds only the constant flags below. The URL, headers,
    // credentials and body are written to curl's stdin as a config file
    // (`-K -`), where every value is a quoted string curl does not
    // reinterpret: `data-raw` sends its value verbatim (unlike `data` /
    // `data-binary`, which still expand a leading `@`), and `url` is always
    // a URL.
    //
    // Limit: curl caps one config line at 10 MB (since 8.2.0; lower before),
    // so an escaped body beyond that is refused by curl, which exits
    // non-zero without sending anything, and surfaces here as a transport
    // error. Use StdHttpTransport for larger payloads.
    // GET has no "-f": that folds every HTTP error status into exit 22 and
    // hides which one it was. "-w %{http_code}" instead appends the
    // three-digit status to stdout, and wocGet decides from it: 2xx is the
    // body, 404 is NotFound, anything else is NetworkError (F-0155).
    const get_argv = [_][]const u8{
        "curl",              "-sS", "-w",
        "%{http_code}",      "--connect-timeout", "10",
        "--max-time",        "60",  "-K",
        "-",
    };
    const post_argv = [_][]const u8{
        "curl",              "-sS", "-f",
        "--connect-timeout", "10",  "--max-time",  "60",
        "-X",                "POST",
        "-K",                "-",
    };
    // No "-f": a node answers a JSON-RPC error (a refused tx) with HTTP
    // 500 and the error in the body, which RPCProvider must read.
    const rpc_argv = [_][]const u8{
        "curl",              "-sS",
        "--connect-timeout", "10",  "--max-time",   "60",
        "-X",                "POST",
        "-K",                "-",
    };

    /// Appends `name = "value"\n` to a curl config, escaping `value` with the
    /// only sequences curl's quoted-parameter syntax defines (`\\`, `\"`,
    /// `\n`, `\r`, `\t`), so a value can neither close its quotes nor start a
    /// new config line. A NUL byte cannot be represented in a config file and
    /// is refused rather than silently truncated.
    fn appendConfig(
        out: *std.ArrayList(u8),
        allocator: std.mem.Allocator,
        name: []const u8,
        value: []const u8,
    ) !void {
        try out.appendSlice(allocator, name);
        try out.appendSlice(allocator, " = \"");
        for (value) |c| switch (c) {
            0 => return error.InvalidRequest,
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '"' => try out.appendSlice(allocator, "\\\""),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => try out.append(allocator, c),
        };
        try out.appendSlice(allocator, "\"\n");
    }

    /// Builds the stdin config for one request. `body == null` is a GET.
    fn buildConfig(
        allocator: std.mem.Allocator,
        url: []const u8,
        headers: []const []const u8,
        body: ?[]const u8,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try appendConfig(&out, allocator, "url", url);
        for (headers) |h| try appendConfig(&out, allocator, "header", h);
        if (body) |b| try appendConfig(&out, allocator, "data-raw", b);
        return out.toOwnedSlice(allocator);
    }

    fn runCurl(
        self: *CurlHttpTransport,
        allocator: std.mem.Allocator,
        argv: []const []const u8,
    ) ![]u8 {
        return self.runCurlStdin(allocator, argv, null);
    }

    /// Runs curl, feeding `stdin_data` (a `-K -` config) to its stdin, and
    /// returns its stdout. std.process.run cannot do this: it hardcodes the
    /// child's stdin to `.ignore`.
    fn runCurlStdin(
        self: *CurlHttpTransport,
        allocator: std.mem.Allocator,
        argv: []const []const u8,
        stdin_data: ?[]const u8,
    ) ![]u8 {
        const io = self.threaded.io();
        var child = std.process.spawn(io, .{
            .argv = argv,
            .stdin = if (stdin_data != null) .pipe else .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        }) catch return error.NetworkError;
        defer child.kill(io);

        // curl reads the whole config before it connects or prints anything,
        // so writing it all up front cannot deadlock against the output
        // pipes. If curl dies first the write fails with BrokenPipe rather
        // than killing this process: std.Io.Threaded ignores SIGPIPE.
        if (stdin_data) |data| {
            const stdin = child.stdin.?;
            child.stdin = null;
            defer stdin.close(io);
            stdin.writeStreamingAll(io, data) catch return error.NetworkError;
        }

        var multi_reader_buffer: std.Io.File.MultiReader.Buffer(2) = undefined;
        var multi_reader: std.Io.File.MultiReader = undefined;
        multi_reader.init(allocator, io, multi_reader_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
        defer multi_reader.deinit();

        // No size limit on the response: raw transactions and UTXO lists
        // are routinely larger than any fixed cap.
        while (multi_reader.fill(64, .none)) |_| {} else |err| switch (err) {
            error.EndOfStream => {},
            else => return error.NetworkError,
        }
        multi_reader.checkAnyError() catch return error.NetworkError;

        const term = child.wait(io) catch return error.NetworkError;
        switch (term) {
            .exited => |code| if (code != 0) return error.NetworkError,
            else => return error.NetworkError,
        }
        return multi_reader.toOwnedSlice(0) catch error.OutOfMemory;
    }

    fn wocGet(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
    ) provider_mod.ProviderError![]u8 {
        const self: *CurlHttpTransport = @ptrCast(@alignCast(ctx));
        const config = buildConfig(allocator, url, &.{}, null) catch |err| switch (err) {
            error.OutOfMemory => return provider_mod.ProviderError.OutOfMemory,
            else => return provider_mod.ProviderError.NetworkError,
        };
        defer allocator.free(config);
        const out = self.runCurlStdin(allocator, &get_argv, config) catch |err| switch (err) {
            error.OutOfMemory => return provider_mod.ProviderError.OutOfMemory,
            else => return provider_mod.ProviderError.NetworkError,
        };
        defer allocator.free(out);
        // stdout is the body followed by the status from `-w %{http_code}`.
        if (out.len < 3) return provider_mod.ProviderError.NetworkError;
        const body_len = out.len - 3;
        const code = std.fmt.parseInt(u16, out[body_len..], 10) catch return provider_mod.ProviderError.NetworkError;
        if (code == 404) return provider_mod.ProviderError.NotFound;
        if (code < 200 or code >= 300) return provider_mod.ProviderError.NetworkError;
        return allocator.dupe(u8, out[0..body_len]) catch provider_mod.ProviderError.OutOfMemory;
    }

    fn wocPost(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        content_type: []const u8,
        body: []const u8,
    ) provider_mod.ProviderError![]u8 {
        const self: *CurlHttpTransport = @ptrCast(@alignCast(ctx));
        const header = std.fmt.allocPrint(allocator, "Content-Type: {s}", .{content_type}) catch return provider_mod.ProviderError.OutOfMemory;
        defer allocator.free(header);
        const config = buildConfig(allocator, url, &.{header}, body) catch |err| switch (err) {
            error.OutOfMemory => return provider_mod.ProviderError.OutOfMemory,
            else => return provider_mod.ProviderError.NetworkError,
        };
        defer allocator.free(config);
        return self.runCurlStdin(allocator, &post_argv, config) catch provider_mod.ProviderError.NetworkError;
    }

    pub fn wocTransport(self: *CurlHttpTransport) woc_mod.HttpTransport {
        return .{ .ctx = @ptrCast(self), .get = wocGet, .post = wocPost };
    }

    pub fn gorillaTransport(self: *CurlHttpTransport) gorilla_mod.HttpTransport {
        return .{ .ctx = @ptrCast(self), .get = wocGet, .post = wocPost };
    }

    fn rpcPost(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        user: []const u8,
        pass: []const u8,
        body: []const u8,
    ) rpc_mod.RPCError![]u8 {
        const self: *CurlHttpTransport = @ptrCast(@alignCast(ctx));
        // The credentials travel as a ready-made Basic header inside the
        // stdin config, never as `-u user:pass` on argv. Base64 also means
        // no byte of the password needs config escaping.
        const userpass = std.fmt.allocPrint(allocator, "{s}:{s}", .{ user, pass }) catch return rpc_mod.RPCError.OutOfMemory;
        defer allocator.free(userpass);
        const b64_buf = allocator.alloc(u8, std.base64.standard.Encoder.calcSize(userpass.len)) catch return rpc_mod.RPCError.OutOfMemory;
        defer allocator.free(b64_buf);
        const auth_header = std.fmt.allocPrint(allocator, "Authorization: Basic {s}", .{std.base64.standard.Encoder.encode(b64_buf, userpass)}) catch return rpc_mod.RPCError.OutOfMemory;
        defer allocator.free(auth_header);
        const config = buildConfig(allocator, url, &.{ auth_header, "Content-Type: application/json" }, body) catch |err| switch (err) {
            error.OutOfMemory => return rpc_mod.RPCError.OutOfMemory,
            else => return rpc_mod.RPCError.TransportError,
        };
        defer allocator.free(config);
        // curl takes http_proxy even for localhost, and an http proxy would
        // see the credentials (F-0073). https goes through a tunnel.
        if (!std.ascii.startsWithIgnoreCase(url, "https://")) {
            const direct = std.fmt.allocPrint(allocator, "{s}noproxy = \"*\"\n", .{config}) catch return rpc_mod.RPCError.OutOfMemory;
            defer allocator.free(direct);
            return self.runCurlStdin(allocator, &rpc_argv, direct) catch rpc_mod.RPCError.TransportError;
        }
        return self.runCurlStdin(allocator, &rpc_argv, config) catch rpc_mod.RPCError.TransportError;
    }

    pub fn rpcTransport(self: *CurlHttpTransport) rpc_mod.HttpTransport {
        return .{ .ctx = @ptrCast(self), .post = rpcPost };
    }
};

// ---------------------------------------------------------------------------
// StdHttpTransport — pure-zig HTTP transport wrapping std.http.Client.
// ---------------------------------------------------------------------------

pub const StdHttpTransport = struct {
    allocator: std.mem.Allocator,
    threaded: *std.Io.Threaded,
    client: *std.http.Client,

    pub fn init(allocator: std.mem.Allocator) !*StdHttpTransport {
        const threaded = try allocator.create(std.Io.Threaded);
        errdefer allocator.destroy(threaded);
        threaded.* = std.Io.Threaded.init(allocator, .{});
        errdefer threaded.deinit();

        const client = try allocator.create(std.http.Client);
        errdefer allocator.destroy(client);
        client.* = .{ .allocator = allocator, .io = threaded.io() };
        errdefer client.deinit();

        const self = try allocator.create(StdHttpTransport);
        self.* = .{ .allocator = allocator, .threaded = threaded, .client = client };
        return self;
    }

    pub fn deinit(self: *StdHttpTransport) void {
        self.client.deinit();
        self.allocator.destroy(self.client);
        self.threaded.deinit();
        self.allocator.destroy(self.threaded);
        const a = self.allocator;
        a.destroy(self);
    }

    fn doFetch(
        self: *StdHttpTransport,
        allocator: std.mem.Allocator,
        method: std.http.Method,
        url: []const u8,
        payload: ?[]const u8,
        extra_headers: []const std.http.Header,
        allow_server_error: bool,
    ) ![]u8 {
        var buf: std.Io.Writer.Allocating = .init(allocator);
        defer buf.deinit();
        const res = try self.client.fetch(.{
            .location = .{ .url = url },
            .method = method,
            .payload = payload,
            .extra_headers = extra_headers,
            .response_writer = &buf.writer,
        });
        const code: u16 = @intFromEnum(res.status);
        // F-0155: a 404 is distinguishable; wocGet maps it to NotFound, every
        // other caller still treats it as a failure.
        if (code == 404) return error.HttpNotFound;
        // A JSON-RPC node answers an error (a refused tx) with HTTP 500 and
        // the error in the body; the RPC caller reads it.
        if ((code < 200 or code >= 300) and !(allow_server_error and code == 500)) return error.NetworkError;
        return buf.toOwnedSlice();
    }

    fn wocGet(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
    ) provider_mod.ProviderError![]u8 {
        const self: *StdHttpTransport = @ptrCast(@alignCast(ctx));
        return self.doFetch(allocator, .GET, url, null, &.{}, false) catch |err| switch (err) {
            error.OutOfMemory => provider_mod.ProviderError.OutOfMemory,
            error.HttpNotFound => provider_mod.ProviderError.NotFound,
            else => provider_mod.ProviderError.NetworkError,
        };
    }

    fn wocPost(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        content_type: []const u8,
        body: []const u8,
    ) provider_mod.ProviderError![]u8 {
        const self: *StdHttpTransport = @ptrCast(@alignCast(ctx));
        const headers = [_]std.http.Header{.{ .name = "Content-Type", .value = content_type }};
        return self.doFetch(allocator, .POST, url, body, &headers, false) catch |err| switch (err) {
            error.OutOfMemory => provider_mod.ProviderError.OutOfMemory,
            else => provider_mod.ProviderError.NetworkError,
        };
    }

    pub fn wocTransport(self: *StdHttpTransport) woc_mod.HttpTransport {
        return .{ .ctx = @ptrCast(self), .get = wocGet, .post = wocPost };
    }

    pub fn gorillaTransport(self: *StdHttpTransport) gorilla_mod.HttpTransport {
        return .{ .ctx = @ptrCast(self), .get = wocGet, .post = wocPost };
    }

    fn rpcPost(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        user: []const u8,
        pass: []const u8,
        body: []const u8,
    ) rpc_mod.RPCError![]u8 {
        const self: *StdHttpTransport = @ptrCast(@alignCast(ctx));
        var joined_buf: [512]u8 = undefined;
        const joined = std.fmt.bufPrint(&joined_buf, "{s}:{s}", .{ user, pass }) catch return rpc_mod.RPCError.OutOfMemory;
        const b64_len = std.base64.standard.Encoder.calcSize(joined.len);
        const b64_buf = allocator.alloc(u8, b64_len) catch return rpc_mod.RPCError.OutOfMemory;
        defer allocator.free(b64_buf);
        const b64 = std.base64.standard.Encoder.encode(b64_buf, joined);
        const auth_header = std.fmt.allocPrint(allocator, "Basic {s}", .{b64}) catch return rpc_mod.RPCError.OutOfMemory;
        defer allocator.free(auth_header);
        const headers = [_]std.http.Header{
            .{ .name = "Content-Type", .value = "application/json" },
            .{ .name = "Authorization", .value = auth_header },
        };
        return self.doFetch(allocator, .POST, url, body, &headers, true) catch |err| switch (err) {
            error.OutOfMemory => rpc_mod.RPCError.OutOfMemory,
            else => rpc_mod.RPCError.TransportError,
        };
    }

    pub fn rpcTransport(self: *StdHttpTransport) rpc_mod.HttpTransport {
        return .{ .ctx = @ptrCast(self), .post = rpcPost };
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn liveHttpEnabled() bool {
    // std.testing.environ is the test runner's pre-populated env block; it
    // avoids a libc dependency that std.c.getenv would force the build to
    // link. Only referenced from a test block so the testing module is
    // always available where this is called from.
    const v = std.testing.environ.getPosix("RUN_LIVE_HTTP") orelse return false;
    return std.mem.eql(u8, v, "1");
}

test "CurlHttpTransport init and deinit round-trip" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    try testing.expect(@intFromPtr(t.threaded) != 0);
}

test "CurlHttpTransport converters produce HttpTransport structs" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    const woc = t.wocTransport();
    const g = t.gorillaTransport();
    const r = t.rpcTransport();
    try testing.expect(woc.ctx == @as(*anyopaque, @ptrCast(t)));
    try testing.expect(g.ctx == @as(*anyopaque, @ptrCast(t)));
    try testing.expect(r.ctx == @as(*anyopaque, @ptrCast(t)));
}

test "CurlHttpTransport.runCurl exits cleanly with --version" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    const argv = [_][]const u8{ "curl", "--version" };
    const out = try t.runCurl(testing.allocator, &argv);
    defer testing.allocator.free(out);
    try testing.expect(std.mem.indexOf(u8, out, "curl ") != null);
}

test "StdHttpTransport init and deinit round-trip" {
    const t = try StdHttpTransport.init(testing.allocator);
    defer t.deinit();
    try testing.expect(@intFromPtr(t.client) != 0);
    try testing.expect(@intFromPtr(t.threaded) != 0);
}

test "StdHttpTransport converters produce HttpTransport structs" {
    const t = try StdHttpTransport.init(testing.allocator);
    defer t.deinit();
    const woc = t.wocTransport();
    const g = t.gorillaTransport();
    const r = t.rpcTransport();
    try testing.expect(woc.ctx == @as(*anyopaque, @ptrCast(t)));
    try testing.expect(g.ctx == @as(*anyopaque, @ptrCast(t)));
    try testing.expect(r.ctx == @as(*anyopaque, @ptrCast(t)));
}

/// Live-GET target, from RUN_LIVE_HTTP_BASE (CI points it at the local echo
/// server, integration/mock-http, N-485); defaults to httpbin.org for manual
/// runs. The response body must contain the base URL's host[:port].
fn liveBase() []const u8 {
    return std.testing.environ.getPosix("RUN_LIVE_HTTP_BASE") orelse "https://httpbin.org";
}

fn liveHost(base: []const u8) []const u8 {
    const after_scheme = if (std.mem.indexOf(u8, base, "://")) |i| base[i + 3 ..] else base;
    const end = std.mem.indexOfScalar(u8, after_scheme, '/') orelse after_scheme.len;
    return after_scheme[0..end];
}

test "CurlHttpTransport live GET hits httpbin" {
    if (!liveHttpEnabled()) return error.SkipZigTest;
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    const woc = t.wocTransport();
    const url = try std.fmt.allocPrint(testing.allocator, "{s}/get", .{liveBase()});
    defer testing.allocator.free(url);
    const body = try woc.get(woc.ctx, testing.allocator, url);
    defer testing.allocator.free(body);
    try testing.expect(std.mem.indexOf(u8, body, liveHost(liveBase())) != null);
}

test "StdHttpTransport live GET hits httpbin" {
    if (!liveHttpEnabled()) return error.SkipZigTest;
    const t = try StdHttpTransport.init(testing.allocator);
    defer t.deinit();
    const woc = t.wocTransport();
    const url = try std.fmt.allocPrint(testing.allocator, "{s}/get", .{liveBase()});
    defer testing.allocator.free(url);
    const body = try woc.get(woc.ctx, testing.allocator, url);
    defer testing.allocator.free(body);
    try testing.expect(std.mem.indexOf(u8, body, liveHost(liveBase())) != null);
}

// ---------------------------------------------------------------------------
// F-0006: CurlHttpTransport must not put credentials or request bodies on the
// curl command line.
//
// The stub below is a real loopback HTTP listener, so these tests drive the
// real `curl` binary end to end with no RUN_LIVE_HTTP gate: a skipped test
// would prove nothing about what curl actually transmits.
// ---------------------------------------------------------------------------

const F0006Stub = struct {
    const filler_len: usize = 70_000; // response tail; total response > 64 KiB
    const net = std.Io.net;

    io: std.Io,
    server: net.Server,
    conns: usize,
    /// When set, the stub lists every process's argv (`ps`) WHILE curl is
    /// blocked waiting for the response, and records whether this needle is
    /// visible in it. That is exactly the view another local user has.
    ps_needle: ?[]const u8 = null,

    // Results, read by the test only after the thread is joined.
    handled: usize = 0,
    ps_ran: bool = false,
    /// Positive control: `ps` really did show the curl child's argv.
    ps_saw_curl: bool = false,
    ps_leak: bool = false,
    auth_buf: [256]u8 = undefined,
    auth_len: usize = 0,

    fn listen(io: std.Io, conns: usize) !F0006Stub {
        var addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(0) };
        return .{ .io = io, .server = try addr.listen(io, .{}), .conns = conns };
    }

    fn port(self: *const F0006Stub) u16 {
        return self.server.socket.address.getPort();
    }

    fn filler(i: usize) u8 {
        return 'a' + @as(u8, @intCast(i % 26));
    }

    fn headerValue(head: []const u8, name: []const u8) ?[]const u8 {
        var it = std.mem.splitSequence(u8, head, "\r\n");
        while (it.next()) |line| {
            if (line.len > name.len and line[name.len] == ':' and std.ascii.eqlIgnoreCase(line[0..name.len], name))
                return std.mem.trim(u8, line[name.len + 1 ..], " ");
        }
        return null;
    }

    fn run(self: *F0006Stub) void {
        var i: usize = 0;
        while (i < self.conns) : (i += 1) {
            const stream = self.server.accept(self.io) catch return;
            defer stream.close(self.io);
            self.serve(stream) catch continue;
            self.handled += 1;
        }
    }

    fn serve(self: *F0006Stub, stream: net.Stream) !void {
        const gpa = std.heap.page_allocator;
        const rbuf = try gpa.alloc(u8, 1 << 20);
        defer gpa.free(rbuf);
        var sr = stream.reader(self.io, rbuf);
        const r = &sr.interface;

        while (std.mem.indexOf(u8, r.buffered(), "\r\n\r\n") == null) try r.fillMore();
        const head_len = std.mem.indexOf(u8, r.buffered(), "\r\n\r\n").? + 4;
        const body_len = if (headerValue(r.buffered()[0..head_len], "Content-Length")) |v|
            try std.fmt.parseInt(usize, v, 10)
        else
            0;
        while (r.buffered().len < head_len + body_len) try r.fillMore();
        const head = r.buffered()[0..head_len];
        const body = r.buffered()[head_len .. head_len + body_len];

        if (headerValue(head, "Authorization")) |v| {
            self.auth_len = @min(v.len, self.auth_buf.len);
            @memcpy(self.auth_buf[0..self.auth_len], v[0..self.auth_len]);
        }

        if (self.ps_needle) |needle| {
            const res = try std.process.run(gpa, self.io, .{ .argv = &.{ "ps", "-axww", "-o", "args=" } });
            defer gpa.free(res.stdout);
            defer gpa.free(res.stderr);
            self.ps_ran = res.term == .exited and res.term.exited == 0 and res.stdout.len > 0;
            self.ps_saw_curl = std.mem.indexOf(u8, res.stdout, "--connect-timeout 10 --max-time 60") != null;
            self.ps_leak = std.mem.indexOf(u8, res.stdout, needle) != null;
        }

        // Echo the body exactly as received, then a deterministic tail.
        var wbuf: [4096]u8 = undefined;
        var sw = stream.writer(self.io, &wbuf);
        const w = &sw.interface;
        try w.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{body.len + filler_len});
        try w.writeAll(body);
        var n: usize = 0;
        while (n < filler_len) : (n += 1) try w.writeByte(filler(n));
        try w.flush();
    }

    /// Unblocks a stub still parked in accept() (the transport failed before
    /// connecting), so a failing test reports instead of hanging in join().
    fn unblock(self: *F0006Stub) void {
        var i: usize = 0;
        while (i < self.conns) : (i += 1) {
            var addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(self.port()) };
            const s = addr.connect(self.io, .{ .mode = .stream }) catch return;
            s.close(self.io);
        }
    }

    /// Asserts `resp` is `body` exactly as sent, followed by the intact tail.
    fn expectEcho(resp: []const u8, body: []const u8) !void {
        try testing.expectEqual(body.len + filler_len, resp.len);
        try testing.expectEqualSlices(u8, body, resp[0..body.len]);
        for (resp[body.len..], 0..) |c, n| if (c != filler(n)) return error.ResponseTailCorrupted;
    }
};

// Proves: (1) an RPC body that begins with `@/path` is transmitted as those
// literal bytes, not as the contents of the local file; (2) while curl is
// running and its argv is visible to `ps`, the RPC password appears in no
// process's argv; (3) the credentials still reach the server as HTTP Basic
// auth; (4) a response larger than 64 KiB comes back intact.
//
// Does not prove: anything about StdHttpTransport, TLS, or timeouts; that the
// password is absent from curl's process memory or environment; behaviour on
// a host without `ps` (the test fails there rather than passing unchecked).
test "F-0006: CurlHttpTransport rpc post keeps credentials and @file bodies off curl argv" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    const io = t.threaded.io();

    const pass = "F0006-s3cr3t-pw";
    const body = "@/etc/hosts";

    var stub = try F0006Stub.listen(io, 1);
    defer stub.server.deinit(io);
    stub.ps_needle = pass;
    const thread = try std.Thread.spawn(.{}, F0006Stub.run, .{&stub});
    var joined = false;
    defer if (!joined) {
        stub.unblock();
        thread.join();
    };

    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/", .{stub.port()});
    defer testing.allocator.free(url);

    const rpc = t.rpcTransport();
    const resp = try rpc.post(rpc.ctx, testing.allocator, url, "f0006user", pass, body);
    defer testing.allocator.free(resp);
    thread.join();
    joined = true;

    try testing.expectEqual(@as(usize, 1), stub.handled);
    // (1) + (4): the server received the literal "@/etc/hosts", and the
    // >64 KiB response is intact.
    try F0006Stub.expectEcho(resp, body);
    // (2) the password was not visible to `ps` during the request.
    // `ps_saw_curl` is the positive control: without it a `ps` that cannot
    // see the curl child would make the leak check vacuous.
    try testing.expect(stub.ps_ran);
    try testing.expect(stub.ps_saw_curl);
    try testing.expect(!stub.ps_leak);
    // (3) base64("f0006user:F0006-s3cr3t-pw")
    try testing.expectEqualStrings("Basic ZjAwMDZ1c2VyOkYwMDA2LXMzY3IzdC1wdw==", stub.auth_buf[0..stub.auth_len]);
}

// Proves: wocPost/gorilla post bodies survive byte-for-byte when they start
// with `@`, start with a dash, or contain quotes, backslashes, tabs, CR and
// LF, including a 40 KiB body made only of such bytes.
//
// Does not prove: bodies containing a NUL byte are deliverable (they are
// refused; see the next test); or delivery of a body whose escaped form
// exceeds curl's config-line cap (10 MB since curl 8.2.0). The large body is
// kept small enough to pass on older curl builds with a lower cap.
test "F-0006: CurlHttpTransport woc post sends hostile bodies verbatim" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    const io = t.threaded.io();

    const big = try testing.allocator.alloc(u8, 40_000);
    defer testing.allocator.free(big);
    for (big, 0..) |*c, n| c.* = "@-\"\\ \t\r\n{}:=#x"[n % 14];

    const bodies = [_][]const u8{
        "@/etc/hosts",
        "--output /dev/null",
        "{\"k\":\"a\\\\b\"}\r\n\tline2 = # \\n \\",
        "",
        big,
    };

    var stub = try F0006Stub.listen(io, bodies.len);
    defer stub.server.deinit(io);
    const thread = try std.Thread.spawn(.{}, F0006Stub.run, .{&stub});
    var joined = false;
    defer if (!joined) {
        stub.unblock();
        thread.join();
    };

    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/tx", .{stub.port()});
    defer testing.allocator.free(url);

    const woc = t.wocTransport();
    for (bodies) |body| {
        const resp = try woc.post(woc.ctx, testing.allocator, url, "text/plain", body);
        defer testing.allocator.free(resp);
        try F0006Stub.expectEcho(resp, body);
    }
    thread.join();
    joined = true;
    try testing.expectEqual(bodies.len, stub.handled);
}

// Proves: a NUL byte, which a curl config file cannot carry, is refused
// before curl is started (no listener exists on the URL's port), instead of
// being truncated into a different request; and that no caller-supplied byte
// is ever placed on argv, because every argv this transport uses is a
// compile-time constant.
test "F-0006: CurlHttpTransport refuses a NUL body and keeps argv constant" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    const rpc = t.rpcTransport();
    try testing.expectError(
        rpc_mod.RPCError.TransportError,
        rpc.post(rpc.ctx, testing.allocator, "http://127.0.0.1:1/", "u", "p", "a\x00b"),
    );

    const cfg = try CurlHttpTransport.buildConfig(testing.allocator, "-o/tmp/x", &.{"H: \"v\"\r\nX: y"}, "@f\n\"\\");
    defer testing.allocator.free(cfg);
    try testing.expectEqualStrings(
        "url = \"-o/tmp/x\"\nheader = \"H: \\\"v\\\"\\r\\nX: y\"\ndata-raw = \"@f\\n\\\"\\\\\"\n",
        cfg,
    );
    inline for (.{ CurlHttpTransport.get_argv, CurlHttpTransport.post_argv, CurlHttpTransport.rpc_argv }) |argv| {
        try testing.expectEqualStrings("-K", argv[argv.len - 2]);
        try testing.expectEqualStrings("-", argv[argv.len - 1]);
    }
}

// ---------------------------------------------------------------------------
// F-0155 (AG-BUG-071): WhatsOnChainProvider.getContractUtxo maps NotFound to
// null ("no contract UTXO"), but neither production transport ever returned
// NotFound: curl ran with `-f`, which folds every HTTP error into exit 22, and
// StdHttpTransport turned every non-2xx status into NetworkError. A genuine
// HTTP 404 therefore surfaced as a generic error.
//
// Proves, for BOTH real transports against a loopback stub (no
// RUN_LIVE_HTTP gate): a real HTTP 404 on the listing is null; a 500 for a
// script hash containing the digits 404, and a 500 whose body says "404 not
// found", are NetworkError (the status decides, not URL or body text); an
// empty 200 listing is null; a refused connection for such a script hash is
// NetworkError.
//
// Does not prove: TLS, redirects, or what the live WoC API answers.
// ---------------------------------------------------------------------------

const F0155Stub = struct {
    const net = std.Io.net;

    io: std.Io,
    server: net.Server,
    status_line: []const u8,
    body: []const u8,

    fn listen(io: std.Io, status_line: []const u8, body: []const u8) !F0155Stub {
        var addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(0) };
        return .{ .io = io, .server = try addr.listen(io, .{}), .status_line = status_line, .body = body };
    }

    fn port(self: *const F0155Stub) u16 {
        return self.server.socket.address.getPort();
    }

    /// Serves exactly one request with the fixed status and body.
    fn run(self: *F0155Stub) void {
        const stream = self.server.accept(self.io) catch return;
        defer stream.close(self.io);
        var rbuf: [8192]u8 = undefined;
        var sr = stream.reader(self.io, &rbuf);
        const r = &sr.interface;
        while (std.mem.indexOf(u8, r.buffered(), "\r\n\r\n") == null) r.fillMore() catch return;
        var wbuf: [1024]u8 = undefined;
        var sw = stream.writer(self.io, &wbuf);
        const w = &sw.interface;
        w.print("HTTP/1.1 {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ self.status_line, self.body.len }) catch return;
        w.writeAll(self.body) catch return;
        w.flush() catch return;
    }

    /// Unblocks a stub still parked in accept() (the transport failed before
    /// connecting), so a failing test reports instead of hanging in join().
    fn unblock(self: *F0155Stub) void {
        var addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(self.port()) };
        const s = addr.connect(self.io, .{ .mode = .stream }) catch return;
        s.close(self.io);
    }
};

const F0155_HASH_404 = "ab404cd000000000000000000000000000000000000000000000000000000000";
const F0155_HASH_PLAIN = "ab00000000000000000000000000000000000000000000000000000000000000";

/// One getContractUtxo call through `transport` against a stub answering
/// `status_line` + `body`.
fn f0155Probe(
    io: std.Io,
    transport: woc_mod.HttpTransport,
    status_line: []const u8,
    body: []const u8,
    script_hash: []const u8,
) !bool {
    var stub = try F0155Stub.listen(io, status_line, body);
    defer stub.server.deinit(io);
    const thread = try std.Thread.spawn(.{}, F0155Stub.run, .{&stub});
    var joined = false;
    defer if (!joined) {
        stub.unblock();
        thread.join();
    };

    const base = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{stub.port()});
    defer testing.allocator.free(base);
    var woc = woc_mod.WhatsOnChainProvider.init(testing.allocator, .mainnet);
    woc.base_url = base;
    woc.setTransport(transport);
    const got = try woc.provider().getContractUtxo(testing.allocator, script_hash);
    thread.join();
    joined = true;
    return got == null;
}

fn f0155Expect(io: std.Io, transport: woc_mod.HttpTransport) !void {
    // A genuine HTTP 404 is "no contract UTXO".
    try testing.expect(try f0155Probe(io, transport, "404 Not Found", "Not Found", F0155_HASH_404));
    // An empty 200 listing is also null.
    try testing.expect(try f0155Probe(io, transport, "200 OK", "[]", F0155_HASH_404));
    // A 500 is an error even when the URL or the body contains "404".
    try testing.expectError(
        provider_mod.ProviderError.NetworkError,
        f0155Probe(io, transport, "500 Internal Server Error", "Internal Server Error", F0155_HASH_404),
    );
    try testing.expectError(
        provider_mod.ProviderError.NetworkError,
        f0155Probe(io, transport, "500 Internal Server Error", "upstream said 404 not found", F0155_HASH_PLAIN),
    );
    // A refused connection (no HTTP status at all) is an error.
    var woc = woc_mod.WhatsOnChainProvider.init(testing.allocator, .mainnet);
    woc.base_url = "http://127.0.0.1:1";
    woc.setTransport(transport);
    try testing.expectError(
        provider_mod.ProviderError.NetworkError,
        woc.provider().getContractUtxo(testing.allocator, F0155_HASH_404),
    );
}

test "F-0155: CurlHttpTransport maps HTTP 404 to NotFound and other statuses to NetworkError" {
    const t = try CurlHttpTransport.init(testing.allocator);
    defer t.deinit();
    try f0155Expect(t.threaded.io(), t.wocTransport());
}

test "F-0155: StdHttpTransport maps HTTP 404 to NotFound and other statuses to NetworkError" {
    const t = try StdHttpTransport.init(testing.allocator);
    defer t.deinit();
    try f0155Expect(t.threaded.io(), t.wocTransport());
}

// A transport that fails before it ever connects (curl missing, an
// `http_proxy` without a `no_proxy` for 127.0.0.1) leaves the F-0155 stub
// parked in accept(). Proves the probe then reports the transport's error
// promptly instead of hanging in thread.join().
//
// Does not prove: anything about either real transport; the two F-0155 tests
// above cover those.
const F0155FailingTransport = struct {
    fn get(_: *anyopaque, _: std.mem.Allocator, _: []const u8) provider_mod.ProviderError![]u8 {
        return provider_mod.ProviderError.NetworkError;
    }
    fn post(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8, _: []const u8) provider_mod.ProviderError![]u8 {
        return provider_mod.ProviderError.NetworkError;
    }
};

test "F-0155: probe reports a transport that fails before connecting instead of hanging" {
    const t = try StdHttpTransport.init(testing.allocator);
    defer t.deinit();
    var dummy: u8 = 0;
    const transport: woc_mod.HttpTransport = .{
        .ctx = @ptrCast(&dummy),
        .get = F0155FailingTransport.get,
        .post = F0155FailingTransport.post,
    };
    try testing.expectError(
        provider_mod.ProviderError.NetworkError,
        f0155Probe(t.threaded.io(), transport, "404 Not Found", "Not Found", F0155_HASH_404),
    );
}
