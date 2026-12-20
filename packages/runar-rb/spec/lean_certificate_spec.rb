# frozen_string_literal: true

require 'json'
require 'runar/sdk'

RSpec.describe Runar::SDK::LeanCertificateVerifier do
  it 'matches all shared cross-SDK Lean certificate test vectors' do
    vec_path = File.expand_path('../../../conformance/lean-certificate-vectors.json', __dir__)
    data = JSON.parse(File.read(vec_path))
    expect(data['vectors']).not_to be_empty

    data['vectors'].each do |vec|
      art = Runar::SDK::RunarArtifact.from_hash(vec['artifact'])
      raw_opts = vec['options'] || {}
      res = described_class.verify_lean_certificate(
        art,
        require_script_sha256: raw_opts.key?('requireScriptSha256') ? raw_opts['requireScriptSha256'] : true,
        expected_fold: raw_opts['expectedFold'],
        require_direct: raw_opts.fetch('requireDirect', false)
      )
      expect(res.valid).to eq(vec['expectValid']), "#{vec['name']}: reasons=#{res.reasons}"
      expect(res.scope).to eq(vec['expectScope']) if vec['expectScope']
    end
  end

  it 'classifies deployed-exact and direct-stateful-prefix coverage levels' do
    sha = described_class.compute_artifact_script_sha256('51')
    cert = Runar::SDK::LeanCertificate.new(
      theorem: 'RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees',
      deployment: 'direct',
      fold: 'fold-off',
      compiler_axioms: 0,
      native_decide_in_tcb: false,
      script_sha256: sha
    )
    art = Runar::SDK::RunarArtifact.new(version: 'runar-v0.4.4', contract_name: 'AlwaysTrue', script: '51', lean_certificate: cert)
    dep = described_class.verify_deployed_locking_script(art, [], require_exact_locking_script: true)
    expect(dep.valid).to be(true)
    expect(dep.exact_locking_script_covered).to be(true)
    expect(dep.coverage_level).to eq('deployed-exact')

    st_sha = described_class.compute_artifact_script_sha256('517551')
    st_art = Runar::SDK::RunarArtifact.new(
      version: 'runar-v0.4.4',
      contract_name: 'StatefulCounter',
      script: '517551',
      abi: Runar::SDK::ABI.new(constructor: Runar::SDK::ABIConstructor.new(params: [Runar::SDK::ABIParam.new(name: 'count', type: 'bigint')])),
      state_fields: [Runar::SDK::StateField.new(name: 'count', type: 'bigint', index: 0)],
      lean_certificate: Runar::SDK::LeanCertificate.new(
        theorem: cert.theorem,
        deployment: 'direct',
        fold: 'fold-off',
        compiler_axioms: 0,
        native_decide_in_tcb: false,
        script_sha256: st_sha
      )
    )
    strict = described_class.verify_deployed_locking_script(st_art, [1], require_exact_locking_script: true)
    expect(strict.valid).to be(false)
    expect(strict.coverage_level).to eq('direct-stateful-prefix')

    allowed = described_class.verify_deployed_locking_script(
      st_art,
      [1],
      require_exact_locking_script: true,
      allow_stateful_op_return_suffix: true
    )
    expect(allowed.valid).to be(true)
    expect(allowed.coverage_level).to eq('direct-stateful-prefix')
  end
end
