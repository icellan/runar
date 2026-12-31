# frozen_string_literal: true

require 'openssl'

# The P-256 / P-384 point builtins a contract calls (F-0721).
#
# A point is hex of x || y, big-endian, and all zero bytes are the point at
# infinity. Every operation raises ArgumentError where the compiled script aborts
# (packages/runar-compiler/src/passes/p256-p384-codegen.ts): a wrong length or a
# coordinate >= p, a `mul` operand that is neither on the curve nor infinity
# (R-157), and a doubling at y = 0 (N-252). `add`, `negate` and
# `encode_compressed` do not check that a point is on the curve, as the script
# does not. `on_curve` is a predicate: it answers false and never raises.
module Runar
  class NistPoint
    def initialize(name, openssl_name, size)
      @name = name
      @size = size
      group = OpenSSL::PKey::EC::Group.new(openssl_name)
      @order = group.order.to_i
      generator = group.generator.to_octet_string(:uncompressed).unpack1('H*')[2..]
      @generator = generator.scan(/.{#{2 * size}}/).map { |h| h.to_i(16) }
      # y^2 = x^3 - 3x + b on both curves; p and b follow from the named group.
      @p = { 'p256' => 2**256 - 2**224 + 2**192 + 2**96 - 1,
             'p384' => 2**384 - 2**128 - 2**96 + 2**32 - 1 }.fetch(name)
      x, y = @generator
      @b = (y * y - x * x * x + 3 * x) % @p
    end

    def add(a, b)
      p1 = decode('add', a)
      p2 = decode('add', b)
      if p1 && p1 == p2 && p1[1].zero?
        raise ArgumentError, "#{@name}_add: cannot double a point with y = 0 (the tangent is vertical)"
      end

      encode(sum(p1, p2))
    end

    def mul(point, k)
      p1 = decode('mul', point)
      if p1 && !on_curve(point)
        raise ArgumentError, "#{@name}_mul: point is neither on the curve nor the point at infinity"
      end

      encode(p1 && multiply(p1, k))
    end

    def mul_gen(k)
      encode(multiply(@generator, k))
    end

    def negate(point)
      x, y = decode('negate', point)
      encode(x && [x, -y % @p])
    end

    def on_curve(point)
      x, y = decode('on_curve', point)
      !x.nil? && ((y * y - (x * x * x - 3 * x + @b)) % @p).zero?
    rescue ArgumentError
      false
    end

    def encode_compressed(point)
      x, y = decode('encode_compressed', point) || [0, 0]
      (y.odd? ? '03' : '02') + hex(x)
    end

    private

    def hex(value)
      value.to_s(16).rjust(2 * @size, '0')
    end

    def encode(point)
      (point || [0, 0]).map { |v| hex(v) }.join
    end

    # [x, y], or nil for the point at infinity.
    def decode(operation, point)
      bytes = Builtins._decode_hex("#{@name}_#{operation}", point)
      if bytes.bytesize != 2 * @size
        raise ArgumentError, "#{@name}_#{operation}: point must be #{2 * @size} bytes, got #{bytes.bytesize}"
      end

      x, y = [bytes.byteslice(0, @size), bytes.byteslice(@size, @size)].map { |b| b.unpack1('H*').to_i(16) }
      if x >= @p || y >= @p
        raise ArgumentError, "#{@name}_#{operation}: point coordinate is not a canonical field element " \
                             '(x and y must be < p)'
      end
      x.zero? && y.zero? ? nil : [x, y]
    end

    def sum(a, b)
      return b if a.nil?
      return a if b.nil?
      return nil if a[0] == b[0] && a[1] != b[1]

      num, den = a == b ? [3 * a[0] * a[0] - 3, 2 * a[1]] : [b[1] - a[1], b[0] - a[0]]
      slope = num * den.pow(@p - 2, @p) % @p
      x = (slope * slope - a[0] - b[0]) % @p
      [x, (slope * (a[0] - x) - a[1]) % @p]
    end

    def multiply(point, k)
      k %= @order
      result = nil
      while k.positive?
        result = sum(result, point) if k.odd?
        point = sum(point, point)
        k >>= 1
      end
      result
    end

    P256 = new('p256', 'prime256v1', 32)
    P384 = new('p384', 'secp384r1', 48)
  end
end
