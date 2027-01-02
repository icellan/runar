# frozen_string_literal: true

require 'json'
require 'open3'
require 'tmpdir'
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
      abi: Runar::SDK::ABI.new(constructor_params: [Runar::SDK::ABIParam.new(name: 'count', type: 'bigint')]),
      state_fields: [Runar::SDK::StateField.new(name: 'count', type: 'bigint', index: 0, ctor_param_index: 0)],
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

  it 'builds Lean --verify-deployed specs including FixedArray state derivation (Wave 89)' do
    tpl_hex = '00ab000400000000819c6951'
    art = Runar::SDK::RunarArtifact.new(
      version: 'runar-v0.4.4',
      contract_name: 'SampleGrid',
      script: tpl_hex,
      abi: Runar::SDK::ABI.new(constructor_params: [Runar::SDK::ABIParam.new(name: 'tag', type: 'ByteString')]),
      constructor_slots: [Runar::SDK::ConstructorSlot.new(param_index: 0, byte_offset: 0)],
      code_sep_index_slots: [Runar::SDK::CodeSepIndexSlot.new(byte_offset: 2, code_sep_index: 1)],
      code_part_len_slots: [Runar::SDK::CodePartLenSlot.new(byte_offset: 4)],
      state_fields: [
        Runar::SDK::StateField.new(
          name: 'grid',
          type: 'FixedArray<FixedArray<bigint, 2>, 2>',
          index: 1,
          initial_value: [[1, 2], [3, 4]],
          fixed_array: {
            element_type: 'FixedArray<bigint, 2>',
            length: 2,
            synthetic_names: %w[grid__0 grid__1 grid__2 grid__3]
          }
        )
      ]
    )
    contract = Runar::SDK::RunarContract.new(art, ['aabbcc'])
    spec = described_class.build_lean_deployed_verify_spec(contract, ['aabbcc'])
    expect(spec['templateHex']).to eq(tpl_hex)
    expect(spec['deployedHex']).to eq(contract.get_locking_script.downcase)
    expect(spec['encodedConstructorArgs']).to eq(['03aabbcc'])
    expect(spec['stateHex']).to eq('0100000000000000020000000000000003000000000000000400000000000000')
    expect(spec['stateFields'][0]['fixedArray']['syntheticNames']).to eq(%w[grid__0 grid__1 grid__2 grid__3])
    expect(spec['stateValues']['grid']).to eq([%w[1 2], %w[3 4]])

    # Wave 91: Live end-to-end check against Lean `runarVerify --verify-deployed` when RUNAR_VERIFY_BIN is set.
    verify_bin = ENV['RUNAR_VERIFY_BIN']
    if verify_bin && !verify_bin.empty?
      Dir.mktmpdir do |tmp|
        spec_path = File.join(tmp, 'sample-grid.json')
        File.write(spec_path, JSON.generate(spec))
        out, err, st = Open3.capture3(verify_bin, '--allow-assembly-only', '--json', '--verify-deployed', spec_path)
        expect(st.success?).to be(true), "#{out}\n#{err}"
        res = JSON.parse(out)
        expect(res['ok']).to be(true)
        expect(res['deployedByteMatch']).to be(true)
        expect(res['assemblyMatch']).to be(true)

        tampered = spec.merge('deployedHex' => "#{spec['deployedHex']}51")
        t_path = File.join(tmp, 'sample-grid-tampered.json')
        File.write(t_path, JSON.generate(tampered))
        _tout, _terr, tst = Open3.capture3(verify_bin, '--allow-assembly-only', '--json', '--verify-deployed', t_path)
        expect(tst.success?).to be(false)

        p2pkh_dir = File.expand_path('../../../conformance/tests/basic-p2pkh', __dir__)
        ir_path = File.join(p2pkh_dir, 'expected-ir.json')
        hex_path = File.join(p2pkh_dir, 'expected-script.hex')
        if File.exist?(ir_path) && File.exist?(hex_path)
          tpl = File.read(hex_path).strip
          pkh_arg = '11' * 20
          p_art = Runar::SDK::RunarArtifact.new(
            version: 'runar-v0.4.4',
            contract_name: 'P2PKH',
            script: tpl,
            abi: Runar::SDK::ABI.new(constructor_params: [Runar::SDK::ABIParam.new(name: 'pubKeyHash', type: 'Addr')]),
            constructor_slots: [Runar::SDK::ConstructorSlot.new(param_index: 0, byte_offset: 2)]
          )
          p_contract = Runar::SDK::RunarContract.new(p_art, [pkh_arg])
          p_spec = described_class.build_lean_deployed_verify_spec(p_contract, [pkh_arg])
          p_spec['ir'] = JSON.parse(File.read(ir_path))
          p_path = File.join(tmp, 'p2pkh.json')
          File.write(p_path, JSON.generate(p_spec))
          pout, perr, pst = Open3.capture3(verify_bin, '--json', '--verify-deployed', p_path)
          expect(pst.success?).to be(true), "#{pout}\n#{perr}"
          pres = JSON.parse(pout)
          expect(pres['ok']).to be(true)
          expect(pres['templateVerified']).to be(true)
          expect(pres['verificationScope']).to eq('bound-program-and-assembly')
          expect(pres['theorem']).to include('compileHexSafe_complete_cf_acceptAgreesClean')
        end
      end
    end
  end
end
