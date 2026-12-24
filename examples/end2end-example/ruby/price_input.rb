# frozen_string_literal: true

PRICE_CANCEL = -1
PRICE_MIN    = 1
PRICE_MAX    = 100_000

# Parse one price answer (a prompt line or the CLI argument). Returns -1 (cancel),
# a whole price in PRICE_MIN..PRICE_MAX, or nil for anything else: nil, blank
# input, zero, fractions, exponents, hex, signs other than the bare -1 and
# out-of-range values.
def parse_price_answer(text)
  text = text.to_s.strip
  return nil unless text.match?(/\A(-1|[0-9]+)\z/)

  n = Integer(text, 10)
  return n if n == PRICE_CANCEL
  return nil if n < PRICE_MIN || n > PRICE_MAX

  n
end

# Sign exactly the price the user entered. The block is called once, with that
# price. If it raises, the error names the price and the demo stops instead of
# attesting a different one. The compiled PriceBet accepts an honest signature
# over any price whatever the SHA-256 digest's last byte (the verifier
# normalises the digest to an unsigned number), so no price needs to be skipped
# or replaced.
#
# @return [Hash] { price:, signature: }
def sign_exact_price(price)
  { price: price, signature: yield(price) }
rescue StandardError => e
  raise "The oracle cannot sign price #{price}: #{e.message}. Not substituting a different price."
end
