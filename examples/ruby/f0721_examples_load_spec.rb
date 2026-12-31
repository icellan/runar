# frozen_string_literal: true

require 'json'
require 'ripper'
require_relative 'spec_helper'

# F-0721: some example contracts could not be loaded, or called a builtin that the
# Ruby runtime does not define, and no test said so. Each example is loaded here in
# a module of its own, and each bare name it calls must be a method of its class.
module F0721
  ROOT = File.expand_path('../..', __dir__)
  EXAMPLES = Dir[File.join(__dir__, '**', '*.runar.rb')].sort.freeze

  # The Baby Bear extension field is a proof-system primitive, which the project
  # scopes to the Go tier; the Ruby runtime has the base field only.
  GO_SCOPED = /\Abb_ext4_/

  def self.load_example(file)
    space = const_set("Example#{EXAMPLES.index(file)}", Module.new)
    load(file, space)
    space.constants.map { |c| space.const_get(c) }
         .find { |c| c.is_a?(Class) && c < Runar::SmartContract }
  end

  def self.contract(path)
    @contracts ||= {}
    @contracts[path] ||= load_example(File.join(__dir__, path))
  end

  def self.called_names(node, out = [])
    return out unless node.is_a?(Array)

    out << node[1][1] if %i[vcall fcall command].include?(node[0]) && node[1].is_a?(Array)
    node.each { |child| called_names(child, out) }
    out
  end
end

RSpec.describe 'F-0721: Ruby example contracts run natively' do
  F0721::EXAMPLES.each do |file|
    path = file.delete_prefix("#{__dir__}/")
    it "#{path} loads and calls only defined builtins" do
      klass = F0721.contract(path)
      expect(klass).not_to be_nil
      missing = F0721.called_names(Ripper.sexp(File.read(file))).uniq.reject do |name|
        klass.method_defined?(name) || klass.private_method_defined?(name) ||
          klass.respond_to?(name, true) || name.match?(F0721::GO_SCOPED)
      end
      expect(missing).to eq([])
    end
  end

  %w[p256 p384].each do |curve|
    # The witnesses are the spends executed on the compiled script.
    it "#{curve} primitives accept and refuse the spends the script does" do
      witness = JSON.parse(File.read("#{F0721::ROOT}/conformance/witnesses/real-crypto/#{curve}-primitives.json"))
      klass = F0721.contract("#{curve}-primitives/#{curve.upcase}Primitives.runar.rb")
      value = ->(text) { text.end_with?('n') ? Integer(text.delete_suffix('n')) : text.delete_prefix('0x') }
      expected_point = value.call(witness['constructorArgs']['expectedPoint'])

      outcomes = witness['spends'].map do |spend|
        name = spend['method'].gsub(/[A-Z]/) { |c| "_#{c.downcase}" }
        run = -> { klass.new(expected_point).public_send(name, *spend['args'].map(&value)) }
        spend['expect'] == 'accept' ? run.call : expect(&run).to(raise_error(StandardError))
        spend['expect']
      end
      expect(outcomes.uniq).to match_array(%w[accept reject])
    end
  end

  it 'runs the byte builtins' do
    c = F0721.contract('byte-builtins/ByteBuiltins.runar.rb').new('', '')
    c.check_split('aabbcc', 1, 'bbcc')
    c.check_split('aabbcc', 3, '')
    c.check_int2_str(-5, 2, '0580')
    expect { c.check_split('aabbcc', 4, '') }.to raise_error(ArgumentError, /split/)
    expect { c.check_split('aabbcc', -1, 'cc') }.to raise_error(ArgumentError, /split/)
  end

  it 'gives each instance its own FixedArray, and refuses an index outside it' do
    klass = F0721.contract('fixed-array-write/ArrayWrite.runar.rb')
    c = klass.new
    c.bump(3)
    expect(c.table).to eq([0, 0, 0, 1])
    expect(klass.new.table).to eq([0, 0, 0, 0])
    expect { c.bump(4) }.to raise_error(/index 4 is outside/)
    expect { c.bump(-1) }.to raise_error(/index -1 is outside/)

    grid_class = F0721.contract('fixed-array-nested/Grid2x2.v2.runar.rb')
    grid = grid_class.new
    grid.set10(7)
    expect(grid.grid).to eq([[0, 0], [7, 0]])
    expect(grid_class.new.grid).to eq([[0, 0], [0, 0]])
  end
end
