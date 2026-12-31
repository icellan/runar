package runar.lang.sdk;

import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Bitcoin-Core / SV-Node compatible JSON-RPC {@link Provider}. Parity with
 * {@code packages/runar-go/rpc_provider.go} {@code RPCProvider}.
 *
 * <p>Methods used:
 * <ul>
 *     <li>{@code listunspent} for {@link #listUtxos(String)}</li>
 *     <li>{@code sendrawtransaction} for {@link #broadcastRaw(String)}</li>
 *     <li>{@code getrawtransaction} (verbose) for {@link #getUtxo(String, int)}</li>
 *     <li>{@code generate} / {@code generatetoaddress} for regtest auto-mining</li>
 * </ul>
 *
 * <p>Authentication is HTTP Basic over the {@code Authorization} header.
 * Failures (transport, non-2xx, JSON-RPC error envelope) raise
 * {@link ProviderException}.
 */
public final class RPCProvider implements Provider {

    private final String url;
    private final String user;
    private final String pass;
    private final String network;
    private final boolean autoMine;
    private final HttpTransport transport;
    private final AtomicLong rpcId = new AtomicLong();

    /** Standard provider — defaults to {@code "testnet"}, no auto-mine. */
    public RPCProvider(String url, String user, String pass) {
        this(url, user, pass, "testnet", false, HttpTransport.jdkDefault());
    }

    /** Regtest convenience — auto-mines 1 block after every broadcast. */
    public static RPCProvider regtest(String url, String user, String pass) {
        return new RPCProvider(url, user, pass, "regtest", true, HttpTransport.jdkDefault());
    }

    // Package-private full constructor so tests can inject a fake transport.
    RPCProvider(String url, String user, String pass, String network, boolean autoMine, HttpTransport transport) {
        if (url == null || url.isEmpty()) throw new IllegalArgumentException("RPCProvider: url is required");
        if (user == null) throw new IllegalArgumentException("RPCProvider: user is required");
        if (pass == null) throw new IllegalArgumentException("RPCProvider: pass is required");
        this.url = url;
        this.user = user;
        this.pass = pass;
        this.network = (network == null || network.isEmpty()) ? "testnet" : network;
        this.autoMine = autoMine;
        this.transport = transport == null ? HttpTransport.jdkDefault() : transport;
    }

    @Override
    public String getNetwork() {
        return network;
    }

    public boolean isAutoMine() {
        return autoMine;
    }

    // ------------------------------------------------------------------
    // Provider
    // ------------------------------------------------------------------

    @Override
    public List<UTXO> listUtxos(String address) {
        Object result = rpcCall("listunspent",
            List.of(0L, 9_999_999L, List.of(address)));
        if (!(result instanceof List<?> entries)) {
            throw new ProviderException("listunspent: expected JSON array, got " + typeName(result));
        }
        List<UTXO> utxos = new ArrayList<>(entries.size());
        for (Object e : entries) {
            Map<String, Object> u = Json.asObject(e);
            String txid = Json.asString(u.get("txid"));
            int vout = Json.asInt(u.get("vout"));
            long sats = btcToSatoshis(u.get("amount"));
            String script = u.get("scriptPubKey") == null ? "" : Json.asString(u.get("scriptPubKey"));
            utxos.add(new UTXO(txid, vout, sats, script == null ? "" : script));
        }
        // DoS-bound: reject pathological scripts at the provider boundary.
        for (UTXO u : utxos) {
            if (u.scriptHex() == null || u.scriptHex().isEmpty()) continue;
            ScriptSizeExceededError.assertScriptHexUnderLimit(
                u.scriptHex(), InputLimits.MAX_SCRIPT_BYTES,
                "RPCProvider.listUtxos(" + address + ")"
            );
        }
        // F-0198: only a bare P2PKH is funding.
        utxos.removeIf(u -> !ScriptUtils.isBareP2PKHScript(u.scriptHex()));
        return utxos;
    }

    @Override
    public String broadcastRaw(String txHex) {
        if (txHex == null || txHex.isEmpty()) {
            throw new IllegalArgumentException("RPCProvider.broadcastRaw: txHex is required");
        }
        Object result = rpcCall("sendrawtransaction", List.of(txHex));
        if (!(result instanceof String txid)) {
            throw new ProviderException("sendrawtransaction: expected JSON string, got " + typeName(result));
        }
        if (autoMine) {
            try {
                mine(1);
            } catch (ProviderException pe) {
                // Mining failure is non-fatal — the tx was already broadcast.
                throw new ProviderException(
                    "broadcast succeeded (txid " + txid + ") but auto-mine failed: " + pe.getMessage(), pe);
            }
        }
        return txid;
    }

    @Override
    public UTXO getUtxo(String txid, int vout) {
        Object result;
        try {
            // verbose=1 so we get a structured response with vout values + scripts.
            result = rpcCall("getrawtransaction", List.of(txid, 1L));
        } catch (ProviderException pe) {
            // Not-found-style errors from the node should map to null, mirroring
            // MockProvider semantics. Anything else propagates.
            String msg = pe.getMessage() == null ? "" : pe.getMessage().toLowerCase();
            if (msg.contains("no such") || msg.contains("not found") || msg.contains("-5")) {
                return null;
            }
            throw pe;
        }
        Map<String, Object> raw = Json.asObject(result);
        Object voutArr = raw.get("vout");
        // F-0596: a reply with no vout array is malformed, not "no such output".
        if (!(voutArr instanceof List<?> outputs)) {
            throw new ProviderException("getrawtransaction " + txid + ": expected a vout array, got "
                + typeName(voutArr));
        }
        if (vout < 0 || vout >= outputs.size()) return null;
        // F-0596: the reply must describe the transaction that was asked about.
        if (!txid.equals(raw.get("txid"))) {
            throw new ProviderException("getrawtransaction " + txid + ": reply names txid "
                + raw.get("txid"));
        }
        Map<String, Object> out = Json.asObject(outputs.get(vout));
        // F-0596: a reply with no value or no scriptPubKey.hex is malformed, not
        // an output worth 0 sats locked by an empty script.
        if (out.get("value") == null) {
            throw new ProviderException("getrawtransaction " + txid + ": output " + vout + " carries no value");
        }
        long sats = btcToSatoshis(out.get("value"));
        String script = null;
        if (out.get("scriptPubKey") instanceof Map<?, ?> sp) {
            Object hex = ((Map<?, ?>) sp).get("hex");
            if (hex instanceof String s) script = s;
        }
        if (script == null) {
            throw new ProviderException(
                "getrawtransaction " + txid + ": output " + vout + " carries no scriptPubKey.hex");
        }
        // F-0596: getrawtransaction describes every output of the transaction,
        // spent ones included. gettxout (mempool included) answers null for an
        // outpoint that is spent or not in the UTXO set.
        Object unspent = rpcCall("gettxout", List.of(txid, (long) vout, Boolean.TRUE));
        if (unspent == null) {
            return null;
        }
        if (!(unspent instanceof Map<?, ?>)) {
            throw new ProviderException("gettxout " + txid + ":" + vout + ": expected JSON object or null, got "
                + typeName(unspent));
        }
        if (!script.isEmpty()) {
            ScriptSizeExceededError.assertScriptHexUnderLimit(
                script, InputLimits.MAX_SCRIPT_BYTES,
                "RPCProvider.getUtxo(" + txid + ":" + vout + ")"
            );
        }
        return new UTXO(txid, vout, sats, script);
    }

    /**
     * Fetches the raw (non-verbose) transaction hex by txid. Mirrors
     * the Go SDK's {@code GetRawTransaction}.
     */
    public String getRawTransaction(String txid) {
        Object result = rpcCall("getrawtransaction", List.of(txid, 0L));
        if (!(result instanceof String s)) {
            throw new ProviderException("getrawtransaction: expected JSON string, got " + typeName(result));
        }
        return s;
    }

    // ------------------------------------------------------------------
    // JSON-RPC plumbing (package-private for tests)
    // ------------------------------------------------------------------

    /** localhost, 127.0.0.0/8 or [::1], and an optional port. */
    private static final Pattern LOOPBACK_AUTHORITY = Pattern.compile(
        "(?:localhost|127(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}"
            + "|\\[(?:::1|(?:0{1,4}:){7}0{0,3}1)\\])(?::[0-9]*)?",
        Pattern.CASE_INSENSITIVE);

    /**
     * Refuses to send the user and password over plain http, which is not
     * encrypted, to any host but a loopback one (F-0073). Everything before the
     * first {@code /} counts as the host, so a {@code ?}, {@code #}, backslash
     * or {@code @} in it cannot hide another host.
     *
     * <p>Not a {@link ProviderException}: {@link #getUtxo} reads some of those
     * as "no such output".
     */
    private static void checkRpcUrl(String url, boolean hasCredentials) {
        int i = url.indexOf("://");
        String scheme = i < 0 ? "http" : url.substring(0, i).toLowerCase(Locale.ROOT);
        String rest = i < 0 ? url : url.substring(i + 3);
        int slash = rest.indexOf('/');
        String authority = slash < 0 ? rest : rest.substring(0, slash);
        if (authority.indexOf('@') >= 0) {
            throw new IllegalArgumentException("RPCProvider: refusing a node URL with credentials in the URL; "
                + "pass user and password to RPCProvider instead");
        }
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new IllegalArgumentException("RPCProvider: unsupported URL scheme '" + scheme
                + "://' (only http:// and https:// are supported)");
        }
        if (scheme.equals("http") && hasCredentials && !LOOPBACK_AUTHORITY.matcher(authority).matches()) {
            throw new IllegalArgumentException("RPCProvider: refusing to send RPC credentials over plaintext http to "
                + "non-loopback host '" + authority + "'; use an https:// URL or tunnel the node to localhost");
        }
    }

    Object rpcCall(String method, List<?> params) {
        checkRpcUrl(url, !user.isEmpty() || !pass.isEmpty());
        long id = rpcId.incrementAndGet();
        String body = encodeRpcRequest(id, method, params);
        Map<String, String> headers = new HashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Authorization", "Basic " +
            Base64.getEncoder().encodeToString((user + ":" + pass).getBytes()));

        HttpTransport.Response resp = transport.send("POST", url, headers, body);
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            // SV-Node returns 500 for errors with a JSON-RPC envelope body — try to
            // parse and surface the inner message rather than the raw status code.
            String inner = tryExtractRpcError(resp.body());
            if (inner != null) {
                throw new ProviderException("rpc " + method + ": " + inner, resp.statusCode());
            }
            throw new ProviderException(
                "rpc " + method + " HTTP " + resp.statusCode() + ": " + truncate(resp.body(), 256),
                resp.statusCode());
        }
        Object parsed;
        try {
            parsed = Json.parse(resp.body());
        } catch (RuntimeException re) {
            throw new ProviderException(
                "rpc " + method + " response parse error: " + re.getMessage()
                    + " (body: " + truncate(resp.body(), 256) + ")", re);
        }
        Map<String, Object> envelope = Json.asObject(parsed);
        Object err = envelope.get("error");
        if (err != null) {
            Map<String, Object> em = Json.asObject(err);
            int code = em.get("code") == null ? 0 : Json.asInt(em.get("code"));
            String msg = em.get("message") == null ? "" : Json.asString(em.get("message"));
            throw new ProviderException("rpc error " + code + ": " + msg);
        }
        return envelope.get("result");
    }

    private static String tryExtractRpcError(String body) {
        if (body == null || body.isEmpty()) return null;
        try {
            Object parsed = Json.parse(body);
            if (!(parsed instanceof Map<?, ?> m)) return null;
            Object err = m.get("error");
            if (!(err instanceof Map<?, ?> em)) return null;
            Object msg = em.get("message");
            return msg instanceof String s ? s : null;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    static String encodeRpcRequest(long id, String method, List<?> params) {
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("jsonrpc", "1.0");
        req.put("id", "runar-" + id);
        req.put("method", method);
        req.put("params", params == null ? List.of() : params);
        return JsonWriter.write(req);
    }

    private void mine(int n) {
        try {
            rpcCall("generate", List.of((long) n));
            return;
        } catch (ProviderException ignored) {
            // Older nodes may not support `generate`; fall through to
            // generatetoaddress with a freshly-minted address.
        }
        Object addrResult = rpcCall("getnewaddress", List.of());
        if (!(addrResult instanceof String addr)) {
            throw new ProviderException("getnewaddress: expected JSON string, got " + typeName(addrResult));
        }
        rpcCall("generatetoaddress", List.of((long) n, addr));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static long btcToSatoshis(Object amount) {
        if (amount == null) return 0L;
        if (amount instanceof Double d) return Math.round(d * 1e8);
        if (amount instanceof Long l) return l * 100_000_000L;
        if (amount instanceof Integer i) return ((long) i) * 100_000_000L;
        if (amount instanceof java.math.BigInteger bi) return bi.longValueExact() * 100_000_000L;
        if (amount instanceof String s) {
            // Some nodes serialize amounts as strings to preserve precision.
            return Math.round(Double.parseDouble(s) * 1e8);
        }
        throw new ProviderException("expected numeric BTC amount, got " + typeName(amount));
    }

    private static String typeName(Object v) {
        return v == null ? "null" : v.getClass().getSimpleName();
    }

    static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "...";
    }
}
