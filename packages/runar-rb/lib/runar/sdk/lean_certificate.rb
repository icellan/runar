# frozen_string_literal: true

require 'digest'

module Runar
  module SDK
    # Runtime guard for Lean 4 proof certificates (Wave 62 cross-SDK parity).
    module LeanCertificateVerifier
      VALID_DEPLOYMENTS = %w[direct canonical-ctor].freeze
      VALID_FOLDS       = %w[fold-off fold-on].freeze
      SHA256_HEX_RE     = /\A[0-9a-f]{64}\z/.freeze
      EVEN_HEX_RE       = /\A(?:[0-9a-fA-F]{2})*\z/.freeze

      VerificationResult = Struct.new(
        :valid,
        :reasons,
        :certificate,
        :computed_script_sha256,
        :scope,
        keyword_init: true
      )

      DeployedVerificationResult = Struct.new(
        :valid,
        :reasons,
        :certificate,
        :computed_script_sha256,
        :scope,
        :template_matched,
        :exact_locking_script_covered,
        :coverage_level,
        :final_locking_script,
        :final_locking_script_sha256,
        keyword_init: true
      )

      module_function

      def compute_artifact_script_sha256(script_hex)
        unless script_hex.is_a?(String) && EVEN_HEX_RE.match?(script_hex)
          raise ArgumentError, 'compute_artifact_script_sha256: artifact.script must be an even-length hex string'
        end

        Digest::SHA256.hexdigest([script_hex].pack('H*'))
      end

      def verify_lean_certificate(
        artifact,
        require_script_sha256: true,
        expected_fold: nil,
        expected_theorem_prefix: 'RunarVerification.',
        require_direct: false
      )
        cert = artifact&.lean_certificate
        if cert.nil?
          return VerificationResult.new(
            valid: false,
            reasons: ['artifact.leanCertificate is missing']
          )
        end

        reasons = []

        if !cert.theorem.is_a?(String) || cert.theorem.strip.empty?
          reasons << 'leanCertificate.theorem must be a non-empty string'
        elsif expected_theorem_prefix && !expected_theorem_prefix.empty? && !cert.theorem.start_with?(expected_theorem_prefix)
          reasons << "leanCertificate.theorem must start with \"#{expected_theorem_prefix}\", got \"#{cert.theorem}\""
        end

        if !cert.deployment.is_a?(String) || !VALID_DEPLOYMENTS.include?(cert.deployment)
          reasons << "leanCertificate.deployment must be \"direct\" or \"canonical-ctor\", got #{cert.deployment.inspect}"
        elsif require_direct && cert.deployment != 'direct'
          reasons << "leanCertificate.deployment must be \"direct\" when requireDirect=true, got \"#{cert.deployment}\""
        end

        if !cert.fold.is_a?(String) || !VALID_FOLDS.include?(cert.fold)
          reasons << "leanCertificate.fold must be \"fold-off\" or \"fold-on\", got #{cert.fold.inspect}"
        elsif expected_fold && !expected_fold.empty? && cert.fold != expected_fold
          reasons << "leanCertificate.fold expected \"#{expected_fold}\", got \"#{cert.fold}\""
        end

        unless cert.compiler_axioms.is_a?(Integer) && cert.compiler_axioms == 0
          reasons << "leanCertificate.compilerAxioms must be 0, got #{cert.compiler_axioms.inspect}"
        end

        unless cert.native_decide_in_tcb == false
          reasons << "leanCertificate.nativeDecideInTCB must be false, got #{cert.native_decide_in_tcb.inspect}"
        end

        computed_sha = nil
        if !artifact.script.is_a?(String) || !EVEN_HEX_RE.match?(artifact.script)
          reasons << 'artifact.script must be an even-length hex string'
        else
          computed_sha = compute_artifact_script_sha256(artifact.script)
        end

        if cert.script_sha256.nil?
          reasons << 'leanCertificate.scriptSha256 is required but missing' if require_script_sha256
        elsif !cert.script_sha256.is_a?(String) || !SHA256_HEX_RE.match?(cert.script_sha256)
          reasons << "leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got #{cert.script_sha256.inspect}"
        elsif computed_sha && cert.script_sha256 != computed_sha
          reasons << "leanCertificate.scriptSha256 mismatch: certificate has #{cert.script_sha256}, artifact.script hashes to #{computed_sha}"
        end

        VerificationResult.new(
          valid: reasons.empty?,
          reasons: reasons,
          certificate: cert,
          computed_script_sha256: computed_sha,
          scope: cert.deployment == 'direct' ? 'direct' : 'template'
        )
      end

      def classify_coverage_level(artifact, deployment, final_locking_script)
        return 'template' unless deployment == 'direct'

        certified_hex = artifact.script.downcase
        return 'deployed-exact' if final_locking_script == certified_hex

        if !artifact.state_fields.empty? && final_locking_script.start_with?("#{certified_hex}6a")
          return 'direct-stateful-prefix'
        end

        'direct-stateless'
      end

      def verify_contract_instance(
        contract,
        require_script_sha256: true,
        expected_fold: nil,
        expected_theorem_prefix: 'RunarVerification.',
        require_direct: false,
        require_exact_locking_script: false,
        allow_stateful_op_return_suffix: false
      )
        base = verify_lean_certificate(
          contract.artifact,
          require_script_sha256: require_script_sha256,
          expected_fold: expected_fold,
          expected_theorem_prefix: expected_theorem_prefix,
          require_direct: require_direct || require_exact_locking_script
        )
        reasons = base.reasons.dup
        final_hex = nil
        final_sha = nil
        exact_covered = false
        coverage_level = nil

        if base.valid && base.certificate
          final_hex = contract.get_locking_script.downcase
          final_sha = compute_artifact_script_sha256(final_hex)
          coverage_level = classify_coverage_level(contract.artifact, base.certificate.deployment, final_hex)
          exact_covered = coverage_level == 'deployed-exact'
          stateful_allowed = allow_stateful_op_return_suffix && coverage_level == 'direct-stateful-prefix'
          if require_exact_locking_script && !exact_covered && !stateful_allowed
            reasons << "deployed locking script SHA-256 (#{final_sha}, coverageLevel=#{coverage_level}) differs from certified template artifact.script SHA-256 (#{base.computed_script_sha256})"
          end
        end

        DeployedVerificationResult.new(
          valid: reasons.empty?,
          reasons: reasons,
          certificate: base.certificate,
          computed_script_sha256: base.computed_script_sha256,
          scope: base.scope,
          template_matched: base.valid,
          exact_locking_script_covered: exact_covered,
          coverage_level: coverage_level,
          final_locking_script: final_hex,
          final_locking_script_sha256: final_sha
        )
      end

      def verify_deployed_locking_script(artifact, constructor_args = [], **opts)
        base = verify_lean_certificate(
          artifact,
          require_script_sha256: opts.fetch(:require_script_sha256, true),
          expected_fold: opts[:expected_fold],
          expected_theorem_prefix: opts.fetch(:expected_theorem_prefix, 'RunarVerification.'),
          require_direct: opts.fetch(:require_direct, false) || opts.fetch(:require_exact_locking_script, false)
        )
        unless base.valid && base.certificate
          return DeployedVerificationResult.new(
            valid: false,
            reasons: base.reasons,
            certificate: base.certificate,
            computed_script_sha256: base.computed_script_sha256,
            scope: base.scope,
            template_matched: false,
            exact_locking_script_covered: false
          )
        end

        contract = RunarContract.new(artifact, constructor_args)
        verify_contract_instance(contract, **opts)
      end

      def assert_valid_lean_certificate!(artifact, **opts)
        res = verify_lean_certificate(artifact, **opts)
        raise ArgumentError, "Invalid Lean 4 certificate: #{res.reasons.join('; ')}" unless res.valid && res.certificate

        res.certificate
      end
    end
  end
end
