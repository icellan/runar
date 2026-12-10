# frozen_string_literal: true

# F-0166: ByteString indexing `data[i]` (a READ) used to decode the byte with a
# bare signed OP_BIN2NUM in TS/Go/Rust/Python, so 0x80..0xff read as -0..-127
# on chain. Those four tiers now read it unsigned. The Ruby tier carries no
# `__array_access` codegen at all, so it must keep REFUSING the construct
# rather than emit anything: this pins that refusal (fail-closed), so a later
# port cannot silently reintroduce the signed decode here.
#
# Proves: the Ruby CLI exits non-zero, names `__array_access`, and prints no
# script. Does not prove: anything about a future Ruby codegen for the read.

require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class F0166ByteStringIndexReadRefusedTest < Minitest::Test
  RUBY_CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)

  SOURCE = <<~TS
    import { SmartContract, assert, ByteString } from 'runar-lang';

    export class ByteIdx extends SmartContract {
      readonly k: bigint;
      constructor(k: bigint) { super(k); this.k = k; }
      public check(data: ByteString): void {
        const v: bigint = data[0n];
        assert(v < 100n);
      }
    }
  TS

  def test_bytestring_index_read_is_refused
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'ByteIdx.runar.ts')
      File.write(path, SOURCE)
      stdout, stderr, status = Open3.capture3(RbConfig.ruby, RUBY_CLI, '--source', path, '--hex')
      out = stdout + stderr
      refute_equal 0, status.exitstatus, "ByteString index read compiled in Ruby:\n#{out}"
      assert_includes out, '__array_access'
      refute_match(/\A\s*[0-9a-f]{8,}\s*\z/, stdout, 'a refused compile must print no script hex')
    end
  end
end
