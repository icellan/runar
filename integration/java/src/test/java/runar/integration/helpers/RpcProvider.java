package runar.integration.helpers;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import runar.lang.sdk.Provider;
import runar.lang.sdk.UTXO;

/**
 * {@link Provider} implementation backed by a Bitcoin SV regtest node
 * (SV Node; the Java suite does not run on Teranode). Used only by the integration tests — parity
 * with the Python {@code RPCProvider}, Rust {@code RpcProvider}, and Go
 * {@code BatchRPCProvider}.
 *
 * <p>The Java SDK ships {@link runar.lang.sdk.MockProvider} for unit
 * tests but does not yet include an on-chain RPC provider (M8 scope);
 * this test-only helper fills the gap until the SDK adds one natively.
 *
 * <p>Auto-mining: calling {@link #broadcastRaw} triggers a single-block
 * mine so subsequent UTXO lookups see the broadcast tx. A failed mine is
 * an error carrying the broadcast txid, never a silent success.
 */
public final class RpcProvider implements Provider {

    private final RpcClient rpc;
    private final boolean autoMine;

    /**
     * Number of times the SDK actually handed a transaction to the node.
     *
     * <p>Negative tests assert on this. Without it, {@code assertThrows} is
     * ambiguous: the SDK throws the same {@code RuntimeException} for a
     * build-time refusal, a UTXO-fetch failure and a consensus rejection, so a
     * negative test can pass green while the transaction under attack was never
     * constructed. The count alone does not pin the rejection to the node
     * either: an ACCEPTED tx whose confirming mine fails also throws (GK-BUG-004)
     * after an attempt. {@link NodeRejection#assertNodeRejected} reads
     * {@link #broadcastLog()} for that.
     */
    private int broadcastAttempts;

    public RpcProvider(RpcClient rpc) {
        this(rpc, true);
    }

    public RpcProvider(RpcClient rpc, boolean autoMine) {
        this.rpc = rpc;
        this.autoMine = autoMine;
    }

    public RpcClient rpc() { return rpc; }

    @Override
    public String getNetwork() { return "regtest"; }

    /** How many transactions the SDK has handed to the node through this provider. */
    public int broadcastAttempts() { return broadcastAttempts; }

    /** What one {@link #broadcastRaw} came to. */
    public enum BroadcastKind {
        /** sendrawtransaction returned a txid and the confirming mine (if any) succeeded. */
        ACCEPTED,
        /**
         * sendrawtransaction ACCEPTED the tx, then the auto-mine failed
         * (GK-BUG-004). broadcastRaw throws, but the node took the spend: this
         * is not a rejection.
         */
        ACCEPTED_MINE_FAILED,
        /** The node refused the tx at sendrawtransaction; {@code detail} is its message. */
        NODE_REJECTED,
        /** Anything else (transport, malformed reply): the node never ruled on it. */
        OTHER,
    }

    /** One entry per {@link #broadcastRaw} call, in order. */
    public record BroadcastOutcome(BroadcastKind kind, String detail) {}

    private final List<BroadcastOutcome> broadcastLog = new ArrayList<>();

    /** Every broadcast's outcome so far; index i is attempt i+1. */
    public List<BroadcastOutcome> broadcastLog() { return List.copyOf(broadcastLog); }

    private static final String NODE_REFUSAL_PREFIX = "RPC sendrawtransaction: ";

    /** RPC_INVALID_ADDRESS_OR_KEY: "No such mempool or blockchain transaction". */
    private static final int RPC_NOT_FOUND = -5;

    @Override
    public List<UTXO> listUtxos(String address) {
        // listunspent — SV Node with a wallet-imported address. A failure here
        // (unreachable node, RPC error) propagates: reporting "no UTXOs" for a
        // node we could not ask turns every transport fault into a misleading
        // "insufficient funds" downstream (GK-BUG-003). The Java suite does
        // not run on Teranode (wallet-less); Teranode integration is Go-only.
        String result = rpc.call("listunspent", 0L, 9_999_999L, List.of(address));
        Object parsed = new JsonReader(result).readValue();
        if (!(parsed instanceof List<?> arr)) {
            // F-0586: a non-array reply is a malformed answer, not "no UTXOs".
            throw new RpcClient.RpcException("listunspent: expected an array, got " + result);
        }
        List<UTXO> out = new ArrayList<>();
        for (Object item : arr) {
            if (!(item instanceof Map<?, ?> m)) continue;
            String txid = (String) m.get("txid");
            Number voutN = (Number) m.get("vout");
            if (txid == null || voutN == null) continue;
            // "amount" is BTC on SV Node (float), satoshis on Teranode (int).
            long sats = satoshisFromAmount(m.get("amount"));
            String script = (String) m.get("scriptPubKey");
            if (script == null) continue;
            out.add(new UTXO(txid, voutN.intValue(), sats, script));
        }
        return out;
    }

    @Override
    public String broadcastRaw(String txHex) {
        // Count the ATTEMPT, before the node can reject it — that is precisely
        // what separates a consensus rejection from an SDK-side failure.
        broadcastAttempts++;
        int sizeBytes = txHex == null ? 0 : txHex.length() / 2;
        System.out.println("[runar-integration] tx broadcast: " + sizeBytes + " bytes");
        String result;
        try {
            result = rpc.call("sendrawtransaction", txHex);
        } catch (RuntimeException e) {
            // RpcClient reports a node-side refusal as "RPC <method>: <message>";
            // a transport failure as "<method>: <io message>".
            String msg = String.valueOf(e.getMessage());
            broadcastLog.add(msg.startsWith(NODE_REFUSAL_PREFIX)
                ? new BroadcastOutcome(BroadcastKind.NODE_REJECTED, msg.substring(NODE_REFUSAL_PREFIX.length()))
                : new BroadcastOutcome(BroadcastKind.OTHER, msg));
            throw e;
        }
        // sendrawtransaction returns a bare JSON string (the txid).
        String txid = result.trim();
        if (txid.startsWith("\"") && txid.endsWith("\"")) {
            txid = txid.substring(1, txid.length() - 1);
        }
        if (autoMine) {
            try {
                rpc.mine(1);
            } catch (RuntimeException e) {
                // GK-BUG-004: the tx is in the mempool but the confirming block
                // never came; returning the txid would report a confirmation
                // that did not happen. Same message as the Java SDK RPCProvider.
                String msg = "broadcast succeeded (txid " + txid + ") but auto-mine failed: " + e.getMessage();
                broadcastLog.add(new BroadcastOutcome(BroadcastKind.ACCEPTED_MINE_FAILED, msg));
                throw new RpcClient.RpcException(msg, e);
            }
        }
        broadcastLog.add(new BroadcastOutcome(BroadcastKind.ACCEPTED, txid));
        return txid;
    }

    @Override
    public UTXO getUtxo(String txid, int vout) {
        // R3-JAVA-GETUTXO: this caught every exception and returned null, so an
        // unreachable node, a node-side RPC failure or a malformed reply all
        // read as "no such outpoint". Only the node's own not-found answer may
        // be empty; everything else propagates.
        String result;
        try {
            // Verbose mode: SV Node accepts bool `true`, Teranode accepts int `1`.
            Object verboseFlag = rpc.isTeranode() ? Integer.valueOf(1) : Boolean.TRUE;
            result = rpc.call("getrawtransaction", txid, verboseFlag);
        } catch (RpcClient.RpcException e) {
            if (e.rpcCode() != null && e.rpcCode() == RPC_NOT_FOUND) return null;
            throw e;
        }
        Object parsed = new JsonReader(result).readValue();
        if (!(parsed instanceof Map<?, ?> m) || !(m.get("vout") instanceof List<?> voutList)) {
            throw new RpcClient.RpcException("getrawtransaction " + txid + ": expected a verbose transaction object, got " + result);
        }
        // The transaction exists but has no such output: genuinely not found.
        if (vout < 0 || vout >= voutList.size()) return null;
        Object voutItem = voutList.get(vout);
        String script = null;
        Object value = null;
        if (voutItem instanceof Map<?, ?> vm) {
            value = vm.get("value");
            if (vm.get("scriptPubKey") instanceof Map<?, ?> spkMap && spkMap.get("hex") instanceof String s) {
                script = s;
            }
        }
        if (script == null || !(value instanceof Number)) {
            throw new RpcClient.RpcException("getrawtransaction " + txid + ": output " + vout
                + " carries no value / scriptPubKey.hex: " + voutItem);
        }
        // F-0586: getrawtransaction knows every transaction ever mined, spent
        // outputs included. gettxout (mempool included) answers null for an
        // outpoint that is spent or not in the UTXO set: that is "no such UTXO".
        String unspent = rpc.call("gettxout", txid, vout, Boolean.TRUE);
        if ("null".equals(unspent.trim())) return null;
        long sats = satoshisFromAmount(value);
        return new UTXO(txid, vout, sats, script);
    }

    @Override
    public long getFeeRate() {
        // BSV default: 100 sat/KB. Regtest mempool accepts anything > 1, but
        // 100 keeps the rendered txs aligned with the other SDK test suites.
        return 100L;
    }

    /**
     * Fetches the raw (non-verbose) transaction hex by txid. Mirrors
     * Go {@code GetRawTransaction} / Python {@code get_raw_transaction}.
     */
    public String getRawTransaction(String txid) {
        Object verboseFlag = rpc.isTeranode() ? Integer.valueOf(0) : Boolean.FALSE;
        String result = rpc.call("getrawtransaction", txid, verboseFlag);
        String hex = result.trim();
        if (hex.startsWith("\"") && hex.endsWith("\"") && hex.length() >= 2) {
            hex = hex.substring(1, hex.length() - 1);
        }
        return hex;
    }

    private static long satoshisFromAmount(Object amount) {
        if (amount == null) return 0L;
        if (amount instanceof Number n) {
            double d = n.doubleValue();
            // SV Node returns BTC decimals (e.g. 50.0); Teranode returns satoshis (e.g. 5000000000).
            // Heuristic: a value >= 1e6 is taken as satoshis (1,000,000 BTC is far above
            // anything the funding path sees). The converse is a known limit: a Teranode
            // amount below 1e6 satoshis would be misread as BTC. Values taken as BTC are
            // ROUNDED, not truncated (0.00007 * 1e8 is 6999.999... in floating point).
            if (d >= 1_000_000d) {
                return (long) d;
            }
            return Math.round(d * 1e8);
        }
        return 0L;
    }
}
