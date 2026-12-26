# frozen_string_literal: true

require 'spec_helper'
require 'runar/analyzer'

# F-0417 (CL-BUG-103): collecting a path's opcodes recursed once per nested
# OP_IF, so a hostile script of a few tens of kilobytes overflowed the stack.
#
# Proves: OP_IF OP_ELSE nested 20000 deep is analyzed, and the two paths that
# differ in their first choice end at the right depths.
RSpec.describe 'F-0417 PathAnalyzer on deeply nested branches' do
  it 'does not overflow the stack' do
    n = 20_000
    r = Runar::Analyzer.analyze_script("#{'6367' * n}51#{'68' * n}")
    expect(r[:paths].length).to eq(256)
    # Path 0 takes every ELSE and reaches OP_1; path 1 takes the first THEN.
    expect(r[:paths][0][:stack_depth_at_end]).to eq(1)
    expect(r[:paths][1][:stack_depth_at_end]).to eq(0)
  end
end
