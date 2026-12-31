# frozen_string_literal: true

require 'spec_helper'
require 'open3'
require 'rbconfig'
require 'tmpdir'

# F-0261: local_signer.rb loaded any installed gem named "bsv-sdk" and gave it
# the private key. A gem of that name exists, by an author who is not
# connected to this project.
#
# What this proves: with a bsv-sdk.rb on the load path, LocalSigner does not
# load it, and gives the public key, address and signature it gives without it.
# What it does not prove: that the signature is accepted by a node (see
# spec/runar/sdk/bip143_interop_spec.rb for the byte comparison with the
# TypeScript SDK).
RSpec.describe 'F-0261 LocalSigner and an installed bsv-sdk gem' do
  lib = File.expand_path('../../lib', __dir__)
  script = <<~RUBY
    require 'runar/sdk'
    require 'runar/sdk/local_signer'
    signer = Runar::SDK::LocalSigner.new('11' * 32)
    tx = '0100000001' + 'aa' * 32 + '0000000000ffffffff01' + '50c3000000000000' + '19' \\
         '76a914' + 'bb' * 20 + '88ac' + '00000000'
    puts signer.get_public_key, signer.get_address, signer.sign(tx, 0, '76a914' + 'bb' * 20 + '88ac', 50_000)
  RUBY

  it 'does not load the gem, and signs with the bundled code' do
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, 'bsv-sdk.rb'), "raise 'bsv-sdk was loaded'\n")
      run = ->(*args) { Open3.capture3(RbConfig.ruby, '-I', lib, *args, '-e', script) }

      out, err, status = run.call('-I', dir)
      expect(err).not_to include('bsv-sdk was loaded')
      expect(status).to be_success, err
      # --disable-gems: no installed gem can be loaded.
      plain, plain_err, plain_status = run.call('--disable-gems')
      expect(plain_status).to be_success, plain_err
      expect(out).to eq(plain)
      expect(out.lines.length).to eq(3)
    end
  end
end
