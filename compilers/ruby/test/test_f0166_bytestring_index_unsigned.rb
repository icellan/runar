# frozen_string_literal: true

# F-0166 / F-1420: ByteString indexing `data[i]` (a READ) is the unsigned value
# of the byte at `i`, typed `bigint`. This tier used to refuse it, having no
# `__array_access` codegen.
#
# Proves: the fold-ON and fold-OFF bytes are the ones the TS, Go, Rust, Python,
# Java and Zig tests pin, and a byte is not a ByteString. Does not prove
# execution; conformance/negatives/f1420-bytestring-index-parity.test.ts runs the
# same bytes on the Spend engine.

require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class F0166ByteStringIndexUnsignedTest < Minitest::Test
  RUBY_CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)

  def compile(type, *flags)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'ByteIdx.runar.ts')
      File.write(path, <<~TS)
        import { SmartContract, assert, ByteString } from 'runar-lang';

        export class ByteIdx extends SmartContract {
          readonly k: bigint;
          constructor(k: bigint) { super(k); this.k = k; }
          public check(data: ByteString): void {
            const v: #{type} = data[0n];
            assert(v < 100n);
          }
        }
      TS
      Open3.capture3(RbConfig.ruby, RUBY_CLI, '--source', path, '--hex', *flags)
    end
  end

  def test_bytestring_index_reads_one_unsigned_byte
    [[], ['--disable-constant-folding']].each do |flags|
      stdout, stderr, status = compile('bigint', *flags)
      assert_equal 0, status.exitstatus, stderr
      assert_equal '007f77517f7501007e8101649f', stdout.strip
    end
  end

  def test_a_byte_is_not_a_bytestring
    stdout, stderr, status = compile('ByteString')
    refute_equal 0, status.exitstatus
    assert_includes stderr, 'bigint'
    assert_empty stdout.strip
  end
end
