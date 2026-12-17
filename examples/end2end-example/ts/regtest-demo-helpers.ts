/**
 * Pure helpers shared by regtest-demo.ts and regtest-demo-settle.ts.
 *
 * Kept free of readline, fetch and process state so they can be tested
 * offline (regtest-demo-helpers.test.ts); the demos themselves need a live
 * regtest node.
 */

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
