# frozen_string_literal: true

require 'spec_helper'
require 'runar/analyzer'

# F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
# executed, but the analyzers matched OP_IF/OP_ENDIF and looked for OP_CHECKSIG
# in it. A data byte 0x63 gave a false UNBALANCED_IF_ENDIF and lost every path;
# a data byte 0xac hid a missing signature check.
#
# Proves: control flow and signature opcodes after a top-level OP_RETURN do not
# count, the unreachable opcodes are still reported, and an OP_RETURN inside an
# OP_IF does not end the script.
RSpec.describe 'F-0481 bytes after a top-level OP_RETURN' do
  def codes(script)
    Runar::Analyzer.analyze_script(script)[:findings].map { |f| f[:code] }
  end

  %w[51ac6a63 6a68 6a67 51635168ac6a6363].each do |script|
    it "#{script} is balanced" do
      expect(codes(script)).not_to include('UNBALANCED_IF_ENDIF')
    end
  end

  it 'add no path and no signature check' do
    expect(Runar::Analyzer.analyze_script('516a635168')[:paths].length).to eq(1)
    expect(Runar::Analyzer.analyze_script('516aac')[:paths][0][:has_check_sig]).to be(false)
    expect(codes('516aac')).to include('NO_SIG_CHECK', 'UNREACHABLE_AFTER_RETURN')
  end

  it 'are read as code when the OP_RETURN is inside an OP_IF' do
    expect(codes('636a63')).to include('UNBALANCED_IF_ENDIF')
    expect(Runar::Analyzer.analyze_script('636a68ac')[:paths][0][:has_check_sig]).to be(true)
  end
end
