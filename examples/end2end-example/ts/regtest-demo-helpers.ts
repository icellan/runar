/**
 * Pure helpers shared by regtest-demo.ts and regtest-demo-settle.ts.
 *
 * Kept free of readline, fetch and process state so they can be tested
 * offline (regtest-demo-helpers.test.ts); the demos themselves need a live
 * regtest node.
 */
import { generatePrimeSync } from 'node:crypto';

// ---------------------------------------------------------------------------
// Price prompt (settle demo)
// ---------------------------------------------------------------------------

/** Smallest price the PriceBet contract accepts (it requires a positive price). */
export const MIN_PRICE = 1n;
/** Largest price the demo offers. */
export const MAX_PRICE = 100000n;
/** Answer that cancels the bet instead of choosing a price. */
export const CANCEL_PRICE = -1n;

/**
 * Parse one line typed at the price prompt. Returns the cancel sentinel (-1n),
 * a whole price in [MIN_PRICE, MAX_PRICE], or null for anything else: blank
 * input (which `Number('')` would turn into 0), zero, fractions, exponents,
 * hex, signs other than the bare -1, and out-of-range values.
 */
export function parsePriceAnswer(answer: string): bigint | null {
  const text = answer.trim();
  if (!/^(-1|[0-9]+)$/.test(text)) return null;
  const n = BigInt(text);
  if (n === CANCEL_PRICE) return n;
  if (n < MIN_PRICE || n > MAX_PRICE) return null;
  return n;
}

/**
 * Ask until the answer parses. `ask` shows the question and resolves with the
 * typed line; `onInvalid` is told why each rejected line was refused. Nothing
 * downstream (the oracle signer) runs until this resolves.
 */
export async function readPrice(
  ask: (question: string) => Promise<string>,
  onInvalid: (message: string) => void,
): Promise<bigint> {
  const question = `Enter the price between ${MIN_PRICE} and ${MAX_PRICE}, or ${CANCEL_PRICE} to cancel the bet: `;
  for (;;) {
    const parsed = parsePriceAnswer(await ask(question));
    if (parsed !== null) return parsed;
    onInvalid(`Invalid input. Enter a whole number between ${MIN_PRICE} and ${MAX_PRICE}, or ${CANCEL_PRICE}.`);
  }
}

/**
 * Sign exactly the price the user entered. `sign` is called once, with that
 * price; if it throws, the error names the price and is rethrown, so the demo
 * stops instead of attesting a different one. The compiled PriceBet accepts an
 * honest signature over any price, whatever the SHA-256 digest's last byte
 * (the verifier normalises the digest to an unsigned number), so no price needs
 * to be skipped or replaced.
 */
export function signExactPrice<S>(price: bigint, sign: (price: bigint) => S): { price: bigint; signature: S } {
  try {
    return { price, signature: sign(price) };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`The oracle cannot sign price ${price}: ${reason}. Not substituting a different price.`);
  }
}

// ---------------------------------------------------------------------------
// Confirmation assertion
// ---------------------------------------------------------------------------

/**
 * Refuse to carry on unless `getrawtransaction` reported at least one
 * confirmation. Returns the count. The demos print "confirmed" only after
 * this passes.
 */
export function requireConfirmed(what: string, txid: string, confirmations: number | undefined | null): number {
  if (typeof confirmations !== 'number' || !Number.isInteger(confirmations) || confirmations < 1) {
    throw new Error(
      `${what} ${txid} is not confirmed after mining (confirmations: ${String(confirmations)}); ` +
        'the node did not include it in a block',
    );
  }
  return confirmations;
}

// ---------------------------------------------------------------------------
// Mining with the generate -> generatetoaddress compatibility fallback
// ---------------------------------------------------------------------------

/** A JSON-RPC error reply, keeping the numeric code that the message alone loses. */
export class RpcError extends Error {
  readonly method: string;
  readonly code: number | undefined;

  readonly status: number | undefined;

  constructor(method: string, error: { code?: number; message: string }, status?: number) {
    super(
      status === undefined
        ? `RPC ${method}: ${error.message}`
        : `RPC ${method} failed (HTTP ${status}): ${error.message}`,
    );
    this.name = 'RpcError';
    this.method = method;
    this.code = error.code;
    this.status = status;
  }
}

/**
 * Turn one JSON-RPC HTTP reply into its result or a thrown error. bitcoind and
 * the SV node answer an RPC error with a non-2xx status (500, and 404 for
 * "method not found") plus the JSON error object in the body, so the body is
 * decoded BEFORE the status is judged: a JSON error object becomes an RpcError
 * carrying its code. Only a body that is not JSON, or has no error object (an
 * empty 401, a 502 gateway page), becomes a plain Error with status and text.
 */
export function decodeRpcResponse(method: string, status: number, text: string): unknown {
  const ok = status >= 200 && status < 300;
  let json: { result?: unknown; error?: { code?: unknown; message?: unknown } | null } | undefined;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === 'object') json = parsed as typeof json;
  } catch {
    json = undefined;
  }
  const err = json?.error;
  if (err !== null && err !== undefined && typeof err === 'object') {
    throw new RpcError(
      method,
      {
        code: typeof err.code === 'number' ? err.code : undefined,
        message: typeof err.message === 'string' ? err.message : JSON.stringify(err),
      },
      ok ? undefined : status,
    );
  }
  if (!ok || json === undefined) {
    throw new Error(`RPC ${method} failed (HTTP ${status}): ${text}`);
  }
  return json.result;
}

/** bitcoind RPC_METHOD_NOT_FOUND. */
const RPC_METHOD_NOT_FOUND = -32601;
/** bitcoind RPC_METHOD_DEPRECATED (what Bitcoin Core 0.18-0.21 answers for `generate`). */
const RPC_METHOD_DEPRECATED = -32;

/** True only for the node's "this command is not supported" replies. */
export function isUnsupportedCommand(err: unknown): boolean {
  return err instanceof RpcError && (err.code === RPC_METHOD_NOT_FOUND || err.code === RPC_METHOD_DEPRECATED);
}

/**
 * Mine `nBlocks` with `generate`; only when the node says it does not support
 * that command, use getnewaddress + generatetoaddress. Every other failure
 * (HTTP 401, a transport error, "warming up", ...) is rethrown unchanged
 * instead of being buried under whatever the fallback then does.
 */
export async function mineBlocks(
  rpc: (method: string, params?: unknown[]) => Promise<unknown>,
  nBlocks = 1,
): Promise<void> {
  try {
    await rpc('generate', [nBlocks]);
  } catch (err) {
    if (!isUnsupportedCommand(err)) throw err;
    const addr = (await rpc('getnewaddress')) as string;
    await rpc('generatetoaddress', [nBlocks, addr]);
  }
}

// ---------------------------------------------------------------------------
// Transaction plan and checks
// ---------------------------------------------------------------------------

export interface PlannedOutput {
  satoshis: number;
  script: string;
}

/**
 * The funding transaction's outputs: the contract takes `stake`, half from each
 * party, and whatever a party's UTXO holds above that half goes back to that
 * party instead of to the miner. Refuses a UTXO smaller than its half.
 */
export function fundingOutputs(
  aliceSats: number,
  bobSats: number,
  stake: number,
  scripts: { contract: string; alice: string; bob: string },
): PlannedOutput[] {
  const half = stake / 2;
  const outputs: PlannedOutput[] = [{ satoshis: stake, script: scripts.contract }];
  for (const [who, sats, script] of [
    ['Alice', aliceSats, scripts.alice],
    ['Bob', bobSats, scripts.bob],
  ] as const) {
    if (sats < half) throw new Error(`${who}'s UTXO holds ${sats} sats, less than the ${half} sats stake`);
    if (sats > half) outputs.push({ satoshis: sats - half, script });
  }
  return outputs;
}

/** Refuse to report success unless the node's outputs are exactly the planned ones. */
export function requireOutputs(
  what: string,
  planned: readonly PlannedOutput[],
  vout: ReadonlyArray<{ value: number; n: number; scriptPubKey: { hex: string } }>,
): void {
  const actual = [...vout]
    .sort((a, b) => a.n - b.n)
    .map((v) => `${Math.round(v.value * 1e8)}:${v.scriptPubKey.hex}`);
  const want = planned.map((o) => `${o.satoshis}:${o.script}`);
  if (actual.join() !== want.join()) {
    throw new Error(`${what} outputs differ from the plan: planned [${want.join(', ')}], on chain [${actual.join(', ')}]`);
  }
}

/** Stop before building the spend when the oracle's own signature does not check. */
export function requireAttestation(computed: bigint, expected: bigint): void {
  if (computed !== expected) {
    throw new Error('Offline Rabin check failed: (sig^2 + padding) mod n does not match SHA256(msg)');
  }
}

// ---------------------------------------------------------------------------
// Oracle key
// ---------------------------------------------------------------------------

export interface RabinKeyPair {
  p: bigint;
  q: bigint;
  n: bigint;
}

/** Two fresh 1024-bit Blum primes (3 mod 4): a 2048-bit modulus. Never print p or q. */
export function generateRabinKeyPair(): RabinKeyPair {
  const blum = () => generatePrimeSync(1024, { add: 4n, rem: 3n, bigint: true });
  const p = blum();
  let q = blum();
  while (q === p) q = blum();
  return { p, q, n: p * q };
}
