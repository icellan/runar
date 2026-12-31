# frozen_string_literal: true

# Type checking pass for the Runar compiler.
#
# Verifies type consistency of a validated Runar AST.
# Direct port of compilers/python/runar_compiler/frontend/typecheck.py.

require_relative "ast_nodes"
require_relative "diagnostic"
require_relative "continuation_rules"
require_relative "locktime_domain"

module RunarCompiler
  module Frontend
    # Output of the type checking pass.
    class TypeCheckResult
      attr_reader :contract, :errors

      def initialize(contract: nil, errors: [])
        @contract = contract
        @errors = errors
      end

      # Return formatted error messages as plain strings.
      def error_strings
        @errors.map(&:format_message)
      end
    end

    # Signature of a function: parameter types and return type.
    FuncSig = Struct.new(:params, :return_type, keyword_init: true)

    # Names that are legal without being a local, a builtin or a property: the
    # `SigHash` namespace object and the three secp256k1 constants from
    # runar-lang. Every frontend hands them to the typechecker as bare
    # identifiers. They used to be carried by the "<unknown>" fall-through;
    # once that fall-through raises they have to be listed, exactly as the TS
    # reference tier lists them in KNOWN_GLOBALS.
    KNOWN_GLOBALS = {
      "SigHash" => "<namespace>",
      "EC_P"    => "bigint",
      "EC_N"    => "bigint",
      "EC_G"    => "Point",
    }.freeze

    # N-459: emitted by anf_lower itself; never callable from source.
    COMPILER_INTERNAL_BUILTINS = %w[computeStateOutput].freeze

    # All built-in Runar function signatures.
    BUILTIN_FUNCTIONS = {
      "sha256"            => FuncSig.new(params: ["ByteString"], return_type: "Sha256"),
      "ripemd160"         => FuncSig.new(params: ["ByteString"], return_type: "Ripemd160"),
      "hash160"           => FuncSig.new(params: ["ByteString"], return_type: "Ripemd160"),
      "hash256"           => FuncSig.new(params: ["ByteString"], return_type: "Sha256"),
      "checkSig"          => FuncSig.new(params: ["Sig", "PubKey"], return_type: "boolean"),
      "checkMultiSig"     => FuncSig.new(params: ["Sig[]", "PubKey[]"], return_type: "boolean"),
      "assert"            => FuncSig.new(params: ["boolean"], return_type: "void"),
      "len"               => FuncSig.new(params: ["ByteString"], return_type: "bigint"),
      "cat"               => FuncSig.new(params: ["ByteString", "ByteString"], return_type: "ByteString"),
      "substr"            => FuncSig.new(params: ["ByteString", "bigint", "bigint"], return_type: "ByteString"),
      "num2bin"           => FuncSig.new(params: ["bigint", "bigint"], return_type: "ByteString"),
      "bin2num"           => FuncSig.new(params: ["ByteString"], return_type: "bigint"),
      "checkPreimage"     => FuncSig.new(params: ["SigHashPreimage"], return_type: "boolean"),
      "verifyRabinSig"    => FuncSig.new(params: ["ByteString", "RabinSig", "ByteString", "RabinPubKey"], return_type: "boolean"),
      "verifyWOTS"        => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifyWOTSPlus"    => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifySLHDSA_SHA2_128s" => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifySLHDSA_SHA2_128f" => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifySLHDSA_SHA2_192s" => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifySLHDSA_SHA2_192f" => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifySLHDSA_SHA2_256s" => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "verifySLHDSA_SHA2_256f" => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "ecAdd"              => FuncSig.new(params: ["Point", "Point"], return_type: "Point"),
      "ecMul"              => FuncSig.new(params: ["Point", "bigint"], return_type: "Point"),
      "ecMulGen"           => FuncSig.new(params: ["bigint"], return_type: "Point"),
      "ecNegate"           => FuncSig.new(params: ["Point"], return_type: "Point"),
      "ecOnCurve"          => FuncSig.new(params: ["Point"], return_type: "boolean"),
      "ecModReduce"        => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "ecEncodeCompressed" => FuncSig.new(params: ["Point"], return_type: "ByteString"),
      "ecMakePoint"        => FuncSig.new(params: ["bigint", "bigint"], return_type: "Point"),
      "ecPointX"           => FuncSig.new(params: ["Point"], return_type: "bigint"),
      "ecPointY"           => FuncSig.new(params: ["Point"], return_type: "bigint"),
      # P-256 (secp256r1 / NIST P-256)
      "p256Add"              => FuncSig.new(params: ["P256Point", "P256Point"], return_type: "P256Point"),
      "p256Mul"              => FuncSig.new(params: ["P256Point", "bigint"], return_type: "P256Point"),
      "p256MulGen"           => FuncSig.new(params: ["bigint"], return_type: "P256Point"),
      "p256Negate"           => FuncSig.new(params: ["P256Point"], return_type: "P256Point"),
      "p256OnCurve"          => FuncSig.new(params: ["P256Point"], return_type: "boolean"),
      "p256EncodeCompressed" => FuncSig.new(params: ["P256Point"], return_type: "ByteString"),
      "verifyECDSA_P256"     => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      # P-384 (secp384r1 / NIST P-384)
      "p384Add"              => FuncSig.new(params: ["P384Point", "P384Point"], return_type: "P384Point"),
      "p384Mul"              => FuncSig.new(params: ["P384Point", "bigint"], return_type: "P384Point"),
      "p384MulGen"           => FuncSig.new(params: ["bigint"], return_type: "P384Point"),
      "p384Negate"           => FuncSig.new(params: ["P384Point"], return_type: "P384Point"),
      "p384OnCurve"          => FuncSig.new(params: ["P384Point"], return_type: "boolean"),
      "p384EncodeCompressed" => FuncSig.new(params: ["P384Point"], return_type: "ByteString"),
      "verifyECDSA_P384"     => FuncSig.new(params: ["ByteString", "ByteString", "ByteString"], return_type: "boolean"),
      "sha256Compress"     => FuncSig.new(params: ["ByteString", "ByteString"], return_type: "ByteString"),
      "sha256Finalize"     => FuncSig.new(params: ["ByteString", "ByteString", "bigint"], return_type: "ByteString"),
      "bbFieldAdd"         => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "bbFieldSub"         => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "bbFieldMul"         => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "bbFieldInv"         => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      "bbExt4Mul0"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Mul1"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Mul2"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Mul3"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Inv0"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Inv1"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Inv2"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "bbExt4Inv3"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      # KoalaBear field arithmetic (p = 2130706433)
      "kbFieldAdd"         => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "kbFieldSub"         => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "kbFieldMul"         => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "kbFieldInv"         => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      # KoalaBear quartic extension field (W = 3)
      "kbExt4Mul0"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Mul1"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Mul2"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Mul3"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Inv0"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Inv1"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Inv2"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      "kbExt4Inv3"         => FuncSig.new(params: ["bigint", "bigint", "bigint", "bigint"], return_type: "bigint"),
      # BN254 field arithmetic
      "bn254FieldAdd"      => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "bn254FieldSub"      => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "bn254FieldMul"      => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "bn254FieldInv"      => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      "bn254FieldNeg"      => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      # BN254 G1 curve operations
      "bn254G1Add"         => FuncSig.new(params: ["Point", "Point"], return_type: "Point"),
      "bn254G1ScalarMul"   => FuncSig.new(params: ["Point", "bigint"], return_type: "Point"),
      "bn254G1Negate"      => FuncSig.new(params: ["Point"], return_type: "Point"),
      "bn254G1OnCurve"     => FuncSig.new(params: ["Point"], return_type: "boolean"),
      "merkleRootSha256"   => FuncSig.new(params: ["ByteString", "ByteString", "bigint", "bigint"], return_type: "ByteString"),
      "merkleRootHash256"  => FuncSig.new(params: ["ByteString", "ByteString", "bigint", "bigint"], return_type: "ByteString"),
      "blake3Compress"     => FuncSig.new(params: ["ByteString", "ByteString"], return_type: "ByteString"),
      "blake3Hash"         => FuncSig.new(params: ["ByteString"], return_type: "ByteString"),
      "abs"                => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      "min"                => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "max"                => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "within"             => FuncSig.new(params: ["bigint", "bigint", "bigint"], return_type: "boolean"),
      "safediv"            => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "safemod"            => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "clamp"              => FuncSig.new(params: ["bigint", "bigint", "bigint"], return_type: "bigint"),
      "sign"               => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      "pow"                => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "mulDiv"             => FuncSig.new(params: ["bigint", "bigint", "bigint"], return_type: "bigint"),
      "percentOf"          => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "sqrt"               => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      "gcd"                => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "divmod"             => FuncSig.new(params: ["bigint", "bigint"], return_type: "bigint"),
      "log2"               => FuncSig.new(params: ["bigint"], return_type: "bigint"),
      "bool"               => FuncSig.new(params: ["bigint"], return_type: "boolean"),
      "reverseBytes"       => FuncSig.new(params: ["ByteString"], return_type: "ByteString"),
      "left"               => FuncSig.new(params: ["ByteString", "bigint"], return_type: "ByteString"),
      "right"              => FuncSig.new(params: ["ByteString", "bigint"], return_type: "ByteString"),
      "split"              => FuncSig.new(params: ["ByteString", "bigint"], return_type: "ByteString"),
      "int2str"            => FuncSig.new(params: ["bigint", "bigint"], return_type: "ByteString"),
      "toByteString"       => FuncSig.new(params: ["ByteString"], return_type: "ByteString"),
      "exit"               => FuncSig.new(params: ["boolean"], return_type: "void"),
      "pack"               => FuncSig.new(params: ["bigint"], return_type: "ByteString"),
      "unpack"             => FuncSig.new(params: ["ByteString"], return_type: "bigint"),
      "extractVersion"        => FuncSig.new(params: ["SigHashPreimage"], return_type: "bigint"),
      "extractHashPrevouts"   => FuncSig.new(params: ["SigHashPreimage"], return_type: "Sha256"),
      "extractHashSequence"   => FuncSig.new(params: ["SigHashPreimage"], return_type: "Sha256"),
      "extractOutpoint"       => FuncSig.new(params: ["SigHashPreimage"], return_type: "ByteString"),
      "extractInputIndex"     => FuncSig.new(params: ["SigHashPreimage"], return_type: "bigint"),
      "extractScriptCode"     => FuncSig.new(params: ["SigHashPreimage"], return_type: "ByteString"),
      "extractAmount"         => FuncSig.new(params: ["SigHashPreimage"], return_type: "bigint"),
      "extractSequence"       => FuncSig.new(params: ["SigHashPreimage"], return_type: "bigint"),
      "extractOutputHash"     => FuncSig.new(params: ["SigHashPreimage"], return_type: "Sha256"),
      "extractOutputs"        => FuncSig.new(params: ["SigHashPreimage"], return_type: "Sha256"),
      "extractLocktime"       => FuncSig.new(params: ["SigHashPreimage"], return_type: "bigint"),
      "extractSigHashType"    => FuncSig.new(params: ["SigHashPreimage"], return_type: "bigint"),
      "buildChangeOutput"     => FuncSig.new(params: ["ByteString", "bigint"], return_type: "ByteString"),
      # R-165: three arguments, not two. The ANF lowerer has always emitted
      # `computeStateOutput(preimage, stateScript, newAmount)` -- see
      # anf_lower's single-output continuation, and every tier's stack lowering
      # reads args[0..2]. Only this tier declares the builtin at all, and its
      # entry was one argument short; the IR-path arity check added with R-165
      # is what surfaced it, by refusing the compiler's OWN round-tripped IR.
      "computeStateOutput"    => FuncSig.new(params: ["ByteString", "ByteString", "bigint"], return_type: "ByteString"),
      # Intent sub-covenant intrinsics (BSVM Phase 13). Witness-bridge wrappers
      # that compile down to standard primitives + auto-injected method params.
      # See docs/cross-covenant-pattern.md.
      #
      # First arg of extractPrevOutputScript / requireOutputP2PKH MUST be an
      # integer literal -- enforced as a special case in check_call_args.
      "extractPrevOutputScript" => FuncSig.new(params: ["bigint", "ByteString"], return_type: "ByteString"),
      "requireOutputP2PKH"      => FuncSig.new(params: ["bigint", "ByteString", "bigint"], return_type: "void"),
      "currentBlockHeight"      => FuncSig.new(params: [], return_type: "bigint"),
      # F-024 (R14): read-only view of the auto-injected +_newAmount+ -- the
      # satoshis of the default single-output state continuation.
      "continuationAmount"      => FuncSig.new(params: [], return_type: "bigint"),
    }.freeze

    # N-321: cap on a typecheck message; mirrored in every tier.
    MAX_DIAGNOSTIC_CHARS = 1024

    # F-024 (R14): the one diagnostic every tier emits for a write to continuationAmount().
    CONTINUATION_AMOUNT_READ_ONLY = "continuationAmount() is read-only and cannot be assigned"

    # F-0034: the one diagnostic every tier emits for a write to a non-lvalue.
    INVALID_ASSIGNMENT_TARGET =
      "Invalid assignment target: only a local variable, a parameter, a contract property " \
      "or an element of a FixedArray property can be assigned."

    # -------------------------------------------------------------------
    # Subtyping
    # -------------------------------------------------------------------

    BYTESTRING_SUBTYPES = %w[
      ByteString PubKey Sig Sha256 Ripemd160 Addr SigHashPreimage Point P256Point P384Point
    ].to_set.freeze

    BIGINT_SUBTYPES = %w[
      bigint RabinSig RabinPubKey
    ].to_set.freeze

    # Return true if a value of type +actual+ may be used where +expected+ is
    # required. The port of +isSubtype+ in
    # +packages/runar-compiler/src/passes/03-typecheck.ts+; it must stay
    # clause-for-clause identical to it.
    #
    # N-104: this tier used to carry only the +subtype -> base+ direction of
    # each family, so assignment inside a family worked one way and not the
    # other -- `const b: ByteString = pkh` compiled and `const h: Sha256 = pkh`
    # did not, while the reference tier accepted both. Measured as a full
    # bidirectional matrix over every ordered pair of family members in all
    # seven tiers, 85 of 196 cells disagreed. The asymmetry was already known
    # to be wrong at the callsites that tripped over it -- this file used to
    # carry a private +output_state_value_matches?+ that re-added the missing
    # clauses just for +addOutput+'s state values, and four tiers had
    # independently grown the same patch. The general predicate carries them
    # now, and the patches are gone.
    #
    # Cross-family moves (a ByteString into a bigint slot or the reverse) are
    # still refused, in every tier; that is what conformance/negatives
    # N02/N16/N17/N19/N21 pin.
    def self.subtype?(actual, expected)
      return true if actual == expected

      # <inferred> and <unknown> are compatible with anything
      return true if actual == "<inferred>" || actual == "<unknown>"
      return true if expected == "<inferred>" || expected == "<unknown>"

      # ByteString subtypes. BIDIRECTIONAL, and both-in-family -- an Addr value
      # satisfies a Ripemd160 slot and vice versa.
      return true if expected == "ByteString" && BYTESTRING_SUBTYPES.include?(actual)
      return true if actual == "ByteString" && BYTESTRING_SUBTYPES.include?(expected)
      return true if BYTESTRING_SUBTYPES.include?(actual) && BYTESTRING_SUBTYPES.include?(expected)

      # bigint subtypes -- same shape.
      return true if expected == "bigint" && BIGINT_SUBTYPES.include?(actual)
      return true if actual == "bigint" && BIGINT_SUBTYPES.include?(expected)
      return true if BIGINT_SUBTYPES.include?(actual) && BIGINT_SUBTYPES.include?(expected)

      if expected.end_with?("[]") && actual.end_with?("[]")
        return subtype?(actual[0..-3], expected[0..-3])
      end

      false
    end

    # Return true if +t+ belongs to the bigint type family.
    def self.bigint_family?(type_name)
      BIGINT_SUBTYPES.include?(type_name)
    end

    # Return true if +t+ belongs to the ByteString type family.
    def self.byte_family?(type_name)
      BYTESTRING_SUBTYPES.include?(type_name)
    end

    # Binary operators whose lowering depends on the operand family (D12 FE-F1).
    TYPED_BINARY_OPS = %w[+ === !== & | ^].freeze

    # D12 FE-F1: the lowering family of a resolved type: "bytes", "numeric"
    # (a script number), or nil.
    def self.operand_family(type_name)
      return "bytes" if BYTESTRING_SUBTYPES.include?(type_name)
      return "numeric" if BIGINT_SUBTYPES.include?(type_name) || type_name == "boolean"

      nil
    end

    # D12 FE-F1: the one wording every tier emits.
    def self.unresolved_operand_types_message(op, left, right)
      "Cannot resolve the operand types of '#{op}' (got '#{left}' and '#{right}'): " \
        "it must be known whether the operands are byte strings or numbers"
    end

    # D12 FE-F4: the one wording every tier emits.
    # D12 FE-F4: the one wording every tier emits (types in first-seen order).
    def self.incompatible_return_types_message(method, types)
      "Method '#{method}' returns values of incompatible types (#{types.map { |t| "'#{t}'" }.join(', ')}); " \
        "declare its return type"
    end

    # N-511: the one wording every tier emits.
    def self.missing_return_message(method, declared)
      "Method '#{method}' declares return type '#{declared}' but does not return a value on every path"
    end

    # N-511: the one wording every tier emits for a helper with no declared type.
    def self.undeclared_missing_return_message(method)
      "Method '#{method}' returns a value on some paths but not on every path"
    end

    # F-0040: the one wording every tier emits.
    def self.non_tail_return_message(method)
      "Method '#{method}': this `return` is not the last statement executed on its path. " \
        "R\u00fanar has no early exit, so the statements after it would still run and a " \
        "later `return` would replace its value. A `return` may only end the method, " \
        "end an arm of a trailing if/else, or end the then-arm of a guard " \
        "`if (c) { ... return x; }` with no else that is itself in such a position. " \
        "It may not appear in a loop body. Restructure the helper as an if/else."
    end

    # F-0040: every `return` in +stmts+ that is not the last statement executed
    # on its path.
    #
    # The ANF lowerer gives a helper the value of its LAST lowered binding. It
    # rewrites exactly one early-exit shape: an `if` with no else whose then-arm
    # ends in a `return`, followed by more statements (the rest becomes the
    # else-arm). Any other `return` that is not last on its path is not an exit:
    # the statements after it still run and a later `return` replaces its value,
    # so a guard helper with `return false` nested two ifs deep and a trailing
    # `return true` compiled to always-true.
    #
    # This walk mirrors the lowerer's statement loop and reports every `return`
    # the rewrite does not cover. It lives beside N-511 (not in the validator)
    # so that it is reported together with the other per-method type errors.
    def self.non_tail_returns(stmts)
      stmts ||= []
      found = []
      stmts.each_with_index do |st, i|
        last = i == stmts.length - 1
        # The one early-exit shape the lowerer rewrites: the rest of the list
        # becomes the else-arm, so both are in tail position.
        if st.is_a?(IfStmt) && (st.else_.nil? || st.else_.empty?) && !last && ends_with_return?(st.then)
          found.concat(non_tail_returns(st.then))
          found.concat(non_tail_returns(stmts[(i + 1)..]))
          return found
        end
        if !last
          found.concat(all_returns([st]))
        elsif st.is_a?(IfStmt)
          found.concat(non_tail_returns(st.then))
          found.concat(non_tail_returns(st.else_))
        elsif st.is_a?(ForStmt)
          found.concat(all_returns(st.body))
        end
      end
      found
    end

    # F-0040: every `return` in +stmts+, at any nesting depth.
    def self.all_returns(stmts)
      (stmts || []).flat_map do |st|
        case st
        when ReturnStmt then [st]
        when IfStmt then all_returns(st.then) + all_returns(st.else_)
        when ForStmt then all_returns(st.body)
        else []
        end
      end
    end

    # F-0040: the lowerer's _branch_ends_with_return: the list ends in a
    # `return`, or in an if/else whose arms both do.
    def self.ends_with_return?(stmts)
      last = (stmts || []).last
      return true if last.is_a?(ReturnStmt)
      if last.is_a?(IfStmt) && !last.else_.nil? && !last.else_.empty?
        return ends_with_return?(last.then) && ends_with_return?(last.else_)
      end
      false
    end

    # N-511: whether a statement list returns a value on every path. A list
    # returns when one of its statements does; `return <value>` returns; an
    # `if` returns only when it has an else and both arms return; a loop or an
    # expression statement never counts. (Surfaces whose trailing expression
    # is the value, .runar.rs / .runar.move / .runar.rb, turn it into a return
    # in the parser.)
    def self.returns_on_every_path?(stmts)
      stmts.any? do |st|
        case st
        when ReturnStmt then !st.value.nil?
        when IfStmt
          !st.else_.nil? && !st.else_.empty? &&
            returns_on_every_path?(st.then || []) && returns_on_every_path?(st.else_)
        else false
        end
      end
    end

    # N-511: whether a value-less `return` appears anywhere in the list.
    def self.bare_return?(stmts)
      (stmts || []).any? do |st|
        case st
        when ReturnStmt then st.value.nil?
        when IfStmt then bare_return?(st.then) || bare_return?(st.else_)
        when ForStmt then bare_return?(st.body)
        else false
        end
      end
    end

    def self.declared_return_mismatch_message(method, actual, declared)
      "Method '#{method}' returns '#{actual}', which is not assignable to its declared return type '#{declared}'"
    end

    # Type-check a Runar AST. Returns the same AST plus any errors.
    #
    # @param contract [ContractNode]
    # @return [TypeCheckResult]
    def self.type_check(contract)
      checker = TypeChecker.new(contract)

      checker.check_property_initializers
      checker.check_constructor
      contract.methods.each { |method| checker.check_method(method) }
      checker.errors.concat(check_preimage_checked_on_every_path(contract))
      checker.errors.concat(check_extractors_read_checked_preimages(contract))

      TypeCheckResult.new(contract: contract, errors: checker.errors)
    end

    # -------------------------------------------------------------------
    # GK-GAP-010: a public method's SigHashPreimage parameter must reach
    # checkPreimage on every path
    # -------------------------------------------------------------------

    def self.preimage_not_checked_message(method, param)
      "public method '#{method}' must assert checkPreimage(#{param}) on every path"
    end

    # spec/type-system.md 4.2: a SigHashPreimage parameter of a public method
    # is checked exactly once. The affine checker refuses a second
    # consumption; this refuses none. A must-analysis: a parameter is checked
    # by a statement list when checkPreimage(p) is the asserted condition of
    # assert(...) (the whole condition or any conjunct of its top-level &&
    # chain) with p the parameter or a local alias of it, or when it is passed
    # to a private method that checks that parameter on every path, at a point
    # every execution reaches (R2-GK010-ASSERT: a discarded, bound, negated,
    # ||-ed, compared or ternary-wrapped call, or one used as an if / ternary
    # condition or returned from a helper, checks nothing). An if checks it only if
    # both arms do (a missing else checks nothing), a ternary only if both arms
    # do; the right operand of && / || and a for-loop body check nothing. A
    # return ends its path: a private method checks a parameter only if every
    # return (and the fall-through end) is reached after the check, and an arm
    # that returns drops out of the join after its if. A name assigned
    # anywhere in the method body never stands for a parameter.
    def self.check_preimage_checked_on_every_path(contract)
      preimage = ->(t) { t.is_a?(PrimitiveType) && t.name == "SigHashPreimage" }
      privates = {}
      contract.methods.each { |m| privates[m.name] = m unless m.visibility == "public" }
      memo = {}
      walk = nil
      walk_method = nil
      expr_must = nil

      reassigned = Set.new
      collect_reassigned = nil
      collect_reassigned = lambda do |stmts|
        (stmts || []).each_with_object(Set.new) do |st, out|
          case st
          when AssignmentStmt then out << st.target.name if st.target.is_a?(Identifier)
          when IfStmt then out.merge(collect_reassigned.call(st.then)).merge(collect_reassigned.call(st.else_))
          when ForStmt then out.merge(collect_reassigned.call(st.body))
          end
        end
      end
      resolve = ->(e, aliases) { e.is_a?(Identifier) && !reassigned.include?(e.name) ? aliases[e.name] : nil }
      private_target = lambda do |callee|
        case callee
        when PropertyAccessExpr, MemberExpr then privates[callee.property]
        when Identifier then privates[callee.name]
        end
      end
      must_params = lambda do |m, stack|
        return memo[m.name] if memo.key?(m.name)
        return Set.new if stack.include?(m.name)

        aliases = {}
        (m.params || []).each { |p| aliases[p.name] = p.name if preimage.call(p.type) }
        outer = reassigned
        reassigned = collect_reassigned.call(m.body)
        done = walk_method.call(m.body, aliases.dup, stack | [m.name])
        reassigned = outer
        result = Set.new
        (m.params || []).each_with_index do |p, i|
          result << i if aliases.key?(p.name) && done.include?(p.name)
        end
        memo[m.name] = result
      end
      # The operands of a top-level && chain (e itself if it is not one).
      conjuncts = lambda do |e|
        e.is_a?(BinaryExpr) && e.op == "&&" ? conjuncts.call(e.left) + conjuncts.call(e.right) : [e]
      end
      # The parameters an asserted condition checks: each conjunct of its
      # top-level && chain that is a direct checkPreimage(p) call.
      asserted_must = lambda do |cond, aliases|
        out = Set.new
        conjuncts.call(cond).each do |c|
          next unless c.is_a?(CallExpr) && c.callee.is_a?(Identifier) && c.callee.name == "checkPreimage"
          next if (c.args || []).empty?

          origin = resolve.call(c.args[0], aliases)
          out << origin unless origin.nil?
        end
        out
      end
      expr_must = lambda do |e, aliases, stack|
        case e
        when CallExpr
          out = Set.new
          (e.args || []).each { |a| out |= expr_must.call(a, aliases, stack) }
          out |= expr_must.call(e.callee.object, aliases, stack) if e.callee.is_a?(MemberExpr)
          # R2-GK010-ASSERT: the call alone checks nothing; only an asserted
          # conjunct does (the assert branch below).
          return out if e.callee.is_a?(Identifier) && e.callee.name == "checkPreimage"
          if e.callee.is_a?(Identifier) && e.callee.name == "assert"
            out |= asserted_must.call(e.args[0], aliases) unless (e.args || []).empty?
            return out
          end
          target = private_target.call(e.callee)
          unless target.nil?
            must_params.call(target, stack).each do |i|
              next unless i < (e.args || []).length

              origin = resolve.call(e.args[i], aliases)
              out << origin unless origin.nil?
            end
          end
          out
        when MethodCallExpr
          out = expr_must.call(e.object, aliases, stack)
          (e.args || []).each { |a| out |= expr_must.call(a, aliases, stack) }
          out
        when BinaryExpr
          if %w[&& ||].include?(e.op)
            expr_must.call(e.left, aliases, stack)
          else
            expr_must.call(e.left, aliases, stack) | expr_must.call(e.right, aliases, stack)
          end
        when TernaryExpr
          expr_must.call(e.condition, aliases, stack) |
            (expr_must.call(e.consequent, aliases, stack) & expr_must.call(e.alternate, aliases, stack))
        when UnaryExpr then expr_must.call(e.operand, aliases, stack)
        when IndexAccessExpr then expr_must.call(e.object, aliases, stack) | expr_must.call(e.index, aliases, stack)
        when MemberExpr then expr_must.call(e.object, aliases, stack)
        when ArrayLiteralExpr
          (e.elements || []).reduce(Set.new) { |acc, el| acc | expr_must.call(el, aliases, stack) }
        else Set.new
        end
      end
      # Intersects the checked sets of every return and of the fall-through end
      # of a method body.
      walk_method = lambda do |body, aliases, stack|
        exits = []
        fall = walk.call(body, Set.new, aliases, stack, exits)
        exits << fall unless fall.nil?
        exits.reduce { |acc, e| acc & e } || Set.new
      end
      # The parameters checked at the end of stmts, or nil when every path
      # through stmts returns first. Each return records its own checked set
      # in exits.
      walk = lambda do |stmts, done_in, aliases, stack, exits|
        done = done_in.dup
        (stmts || []).each do |st|
          case st
          when VariableDeclStmt
            done |= expr_must.call(st.init, aliases, stack)
            origin = st.init.nil? ? nil : resolve.call(st.init, aliases)
            if origin.nil?
              aliases.delete(st.name)
            else
              aliases[st.name] = origin
            end
          when AssignmentStmt then done |= expr_must.call(st.value, aliases, stack)
          when ExpressionStmt then done |= expr_must.call(st.expr, aliases, stack)
          when ReturnStmt
            exits << (done | expr_must.call(st.value, aliases, stack))
            return nil
          when AssertStmt
            done |= expr_must.call(st.condition, aliases, stack) | asserted_must.call(st.condition, aliases)
          when IfStmt
            done |= expr_must.call(st.condition, aliases, stack)
            then_done = walk.call(st.then, done, aliases.dup, stack, exits)
            else_done = walk.call(st.else_, done, aliases.dup, stack, exits)
            return nil if then_done.nil? && else_done.nil?

            done = if then_done.nil? then else_done
                   elsif else_done.nil? then then_done
                   else then_done & else_done
                   end
          when ForStmt
            # The body checks nothing for the code after the loop, but a
            # return inside it still ends a path.
            walk.call(st.body, done, aliases.dup, stack, exits)
          end
        end
        done
      end

      errors = []
      contract.methods.each do |m|
        next unless m.visibility == "public"

        tracked = (m.params || []).select { |p| preimage.call(p.type) }.map(&:name)
        next if tracked.empty?

        reassigned = collect_reassigned.call(m.body)
        done = walk_method.call(m.body, tracked.to_h { |n| [n, n] }, [m.name])
        tracked.each do |name|
          next if done.include?(name)

          errors << Diagnostic.new(message: preimage_not_checked_message(m.name, name),
                                   severity: Severity::ERROR, loc: m.source_location)
        end
      end
      errors
    end

    # -------------------------------------------------------------------
    # D14: a preimage extractor reads only a CHECKED preimage
    # -------------------------------------------------------------------

    # The builtins that read a field out of a sighash preimage (argument 1).
    PREIMAGE_EXTRACTORS = %w[
      extractVersion extractHashPrevouts extractHashSequence extractOutpoint
      extractInputIndex extractScriptCode extractAmount extractSequence
      extractOutputHash extractOutputs extractLocktime extractSigHashType
    ].to_set.freeze

    # The diagnostic every tier shares; fn is the extractor or private method.
    def self.unchecked_preimage_arg_message(fn)
      "#{fn}() needs a checked SigHashPreimage: its argument must be a SigHashPreimage parameter " \
        "(one a public method must assert with checkPreimage()) or the implicit txPreimage of a " \
        "StatefulSmartContract; any other value is not bound to the spending transaction, so every " \
        "field an extractor reads from it is unverified"
    end

    # D14 (spec/type-system.md 4.3): a provenance rule on top of GK-GAP-010
    # (the subtype rules let any ByteString stand where a SigHashPreimage is
    # expected, so typing the extractor's parameter proves nothing). Inside a
    # method a "checked preimage" is a SigHashPreimage parameter of that
    # method (a public method's is asserted on every path by
    # check_preimage_checked_on_every_path; a private method's is covered by
    # the call-site rule), a local declared from one (GK-010's alias rule),
    # or, in a StatefulSmartContract, the implicit txPreimage (this.txPreimage
    # / ctx.txPreimage). A name assigned anywhere in the method never counts,
    # and nothing in a constructor does. Every extractor's argument, and every
    # argument passed to a private method's SigHashPreimage parameter, must be
    # a checked preimage.
    def self.check_extractors_read_checked_preimages(contract)
      preimage = ->(t) { t.is_a?(PrimitiveType) && t.name == "SigHashPreimage" }
      privates = {}
      contract.methods.each { |m| privates[m.name] = m unless m.visibility == "public" }
      implicit = contract.parent_class == "StatefulSmartContract" &&
                 (contract.properties || []).none? { |p| p.name == "txPreimage" }
      collect_reassigned = nil
      collect_reassigned = lambda do |stmts|
        (stmts || []).each_with_object(Set.new) do |st, out|
          case st
          when AssignmentStmt then out << st.target.name if st.target.is_a?(Identifier)
          when IfStmt then out.merge(collect_reassigned.call(st.then)).merge(collect_reassigned.call(st.else_))
          when ForStmt then out.merge(collect_reassigned.call(st.body))
          end
        end
      end
      errors = []

      contract.methods.each do |m|
        reassigned = collect_reassigned.call(m.body)
        ctx_params = (m.params || []).select { |p| p.type.is_a?(CustomType) && p.type.name == "StatefulContext" }
                                     .map(&:name).to_set
        # The implicit preimage only where no parameter of this method takes
        # its name (reserved-name rules refuse one; never rely on that alone).
        implicit_here = implicit && (m.params || []).none? { |p| p.name == "txPreimage" }
        checked_p = lambda do |e, checked|
          case e
          when Identifier then checked.include?(e.name) && !reassigned.include?(e.name)
          when PropertyAccessExpr then implicit_here && e.property == "txPreimage"
          when MemberExpr
            implicit_here && e.property == "txPreimage" && e.object.is_a?(Identifier) && ctx_params.include?(e.object.name)
          else false
          end
        end
        report = lambda do |fn|
          errors << Diagnostic.new(message: unchecked_preimage_arg_message(fn),
                                   severity: Severity::ERROR, loc: m.source_location)
        end
        check_private_call = lambda do |target, args, checked|
          bad = (target.params || []).each_with_index.any? do |p, i|
            preimage.call(p.type) && (i >= args.length || !checked_p.call(args[i], checked))
          end
          report.call(target.name) if bad
        end
        visit_expr = nil
        visit_expr = lambda do |e, checked|
          case e
          when CallExpr
            args = e.args || []
            if e.callee.is_a?(Identifier) && PREIMAGE_EXTRACTORS.include?(e.callee.name)
              report.call(e.callee.name) if args.empty? || !checked_p.call(args[0], checked)
            else
              target = case e.callee
                       when PropertyAccessExpr, MemberExpr then privates[e.callee.property]
                       when Identifier then privates[e.callee.name]
                       end
              check_private_call.call(target, args, checked) unless target.nil?
            end
            visit_expr.call(e.callee, checked)
            args.each { |a| visit_expr.call(a, checked) }
          when MethodCallExpr
            args = e.args || []
            target = privates[e.method]
            check_private_call.call(target, args, checked) unless target.nil?
            visit_expr.call(e.object, checked)
            args.each { |a| visit_expr.call(a, checked) }
          when BinaryExpr
            visit_expr.call(e.left, checked)
            visit_expr.call(e.right, checked)
          when UnaryExpr, IncrementExpr, DecrementExpr then visit_expr.call(e.operand, checked)
          when TernaryExpr
            visit_expr.call(e.condition, checked)
            visit_expr.call(e.consequent, checked)
            visit_expr.call(e.alternate, checked)
          when MemberExpr then visit_expr.call(e.object, checked)
          when IndexAccessExpr
            visit_expr.call(e.object, checked)
            visit_expr.call(e.index, checked)
          when ArrayLiteralExpr then (e.elements || []).each { |el| visit_expr.call(el, checked) }
          end
        end
        visit_stmts = nil
        visit_stmts = lambda do |stmts, checked_in|
          checked = checked_in.dup
          (stmts || []).each do |st|
            case st
            when VariableDeclStmt
              visit_expr.call(st.init, checked)
              if !st.init.nil? && checked_p.call(st.init, checked) && !reassigned.include?(st.name)
                checked << st.name
              else
                checked.delete(st.name)
              end
            when AssignmentStmt
              visit_expr.call(st.target, checked)
              visit_expr.call(st.value, checked)
            when ExpressionStmt then visit_expr.call(st.expr, checked)
            when ReturnStmt then visit_expr.call(st.value, checked)
            when AssertStmt then visit_expr.call(st.condition, checked)
            when IfStmt
              visit_expr.call(st.condition, checked)
              visit_stmts.call(st.then, checked)
              visit_stmts.call(st.else_, checked)
            when ForStmt
              loop_set = checked.dup
              unless st.init.nil?
                visit_expr.call(st.init.init, loop_set)
                loop_set.delete(st.init.name)
              end
              visit_expr.call(st.condition, loop_set)
              visit_stmts.call([st.update], loop_set) unless st.update.nil?
              visit_stmts.call(st.body, loop_set)
            end
          end
        end
        visit_stmts.call(m.body, (m.params || []).select { |p| preimage.call(p.type) }.map(&:name).to_set)
      end
      errors
    end

    # -------------------------------------------------------------------
    # Type environment
    # -------------------------------------------------------------------

    # @api private
    # A pass types the locals assigned so far, so only a copy that comes before
    # the assignment costs another. The cap keeps checking linear in source size.
    MAX_TYPING_PASSES = 16

    class TypeEnv
      # +learned+ maps the ordinal of an empty-array declaration to the type a
      # later assignment gave it.
      def initialize(learned = {})
        @scopes = [{}]
        # Per scope: the empty-array declarations, by ordinal in the body.
        @ordinals = [{}]
        @next_ordinal = 0
        @learned = learned
      end

      # A declaration with no annotation. An empty array takes the type an
      # earlier pass saw assigned to it. Every declaration takes an ordinal, so
      # that what one initializer types as does not renumber the others.
      def declare(name, init_type)
        ordinal = @next_ordinal
        @next_ordinal += 1
        return define(name, init_type) if init_type != "<unknown>[]"

        define(name, @learned.fetch(ordinal, init_type))
        @ordinals.last[name] = ordinal
      end

      def push_scope
        @scopes.push({})
        @ordinals.push({})
      end

      def pop_scope
        return if @scopes.empty?

        @scopes.pop
        @ordinals.pop
      end

      def define(name, type_name)
        @scopes.last[name] = type_name
        @ordinals.last.delete(name)
      end

      # @return [Array(String, Boolean)] the type and whether it was found
      def lookup(name)
        @scopes.reverse_each do |scope|
          return [scope[name], true] if scope.key?(name)
        end
        ["", false]
      end

      # Retype +name+ in the scope that binds it.
      def update(name, type_name)
        i = scope_index_of(name)
        return if i.negative?

        @scopes[i][name] = type_name
        @learned[@ordinals[i][name]] = type_name if @ordinals[i].key?(name)
      end

      # Index of the innermost scope binding +name+, or -1 if none does.
      def scope_index_of(name)
        (@scopes.length - 1).downto(0) do |i|
          return i if @scopes[i].key?(name)
        end
        -1
      end

      # Index the next +push_scope+ will occupy.
      def depth
        @scopes.length
      end
    end

    # F-110: whether a for-statement may execute its body two or more times.
    # Mirrors the trip count the ANF lowerer unrolls; a shape it cannot resolve
    # is refused elsewhere and is treated as repeating here.
    # @api private
    def self.loop_may_run_twice?(stmt)
      literal = lambda do |e|
        if e.is_a?(BigIntLiteral)
          e.value
        elsif e.is_a?(UnaryExpr) && e.op == "-"
          inner = literal.call(e.operand)
          inner.nil? ? nil : -inner
        end
      end
      start = stmt.init.is_a?(VariableDeclStmt) ? literal.call(stmt.init.init) : nil
      cond = stmt.condition
      return true if start.nil? || !cond.is_a?(BinaryExpr)
      bound = literal.call(cond.right)
      return true if bound.nil?
      count =
        case cond.op
        when "<" then bound - start
        when "<=" then bound - start + 1
        when ">" then start - bound
        when ">=" then start - bound + 1
        else return true
        end
      count >= 2
    end

    # -------------------------------------------------------------------
    # Affine types
    # -------------------------------------------------------------------

    AFFINE_TYPES = %w[Sig SigHashPreimage].to_set.freeze

    CONSUMING_FUNCTIONS = {
      "checkSig"      => [0],
      "checkMultiSig" => [0],
      "checkPreimage" => [0],
    }.freeze

    # -------------------------------------------------------------------
    # Type checker
    # -------------------------------------------------------------------

    # @api private
    class TypeChecker
      attr_reader :errors

      def initialize(contract)
        @contract = contract
        @errors = []
        @prop_types = {}
        @method_sigs = {}
        @consumed_values = {}
        @affine_aliases = {}
        # F-110: for every enclosing loop that may run two or more times, the
        # env scope index its init/body bindings live at (innermost last). A
        # bounded loop is unrolled `count` times, so consuming an affine value
        # bound below the innermost index happens once per iteration.
        @repeating_loop_scopes = []
        @current_method_loc = nil
        @current_stmt_loc = nil
        # N-109: for every contract method, the indices of the parameters it
        # consumes (directly or through further helper calls). Private helpers
        # are inlined, so a call consumes the arguments at those positions.
        # N-288: each entry is [indices, props]; props are the "prop:<name>"
        # origins the method consumes, which a call consumes in the caller.
        # Computed lazily by TypeChecker.consumed_param_summary.
        @consumed_params = nil

        contract.properties.each do |prop|
          @prop_types[prop.name] = type_node_to_string(prop.type)
        end

        # For StatefulSmartContract, add the implicit txPreimage property
        if contract.parent_class == "StatefulSmartContract"
          @prop_types["txPreimage"] = "SigHashPreimage"
        end

        # D12 FE-F4: inferred return types of undeclared private methods,
        # shared with every scratch checker spawned for this contract.
        @inferred_returns = {}
        # Types of the +return+ values seen while checking (FE-F4 inference).
        @return_type_sink = nil
        # The method being checked (its declared return type is enforced).
        @current_method = nil

        contract.methods.each do |method|
          params = method.params.map { |p| type_node_to_string(p.type) }
          @method_sigs[method.name] =
            if method.visibility == "public"
              FuncSig.new(params: params, return_type: "void")
            else
              # D12 FE-F4: resolved on first use (the declared type, else
              # inferred from the body with the full environment), so a helper
              # defined after its caller is still typed.
              LazyMethodSig.new(self, method, params)
            end
        end
      end

      attr_writer :inferred_returns, :return_type_sink, :consumed_params
      attr_reader :return_type_sink

      # D12 FE-F4: what a call of private method +method+ evaluates to.
      #
      # A declared return type is authoritative (+check_statement+ enforces it
      # on every +return+). Without one (.runar.rb has no syntax for it; other
      # surfaces may omit it) the body is type-checked by a scratch checker with
      # the real parameter environment and the types of its +return+ values are
      # unified. Values that do not unify, and a helper reached again while its
      # own type is being inferred, are "<unknown>": every operator whose
      # lowering depends on the type then refuses to compile instead of
      # guessing. Mirrors +methodReturnType+ in 03-typecheck.ts.
      def method_return_type(method)
        return type_node_to_string(method.return_type) unless method.return_type.nil?

        known = @inferred_returns[method.name]
        return known unless known.nil?

        @inferred_returns[method.name] = "<unknown>" # recursion guard; the validator refuses recursion
        scratch = TypeChecker.new(@contract)
        scratch.inferred_returns = @inferred_returns
        # D12 FE-F4: an inference scratch checker's diagnostics are discarded, so it does no affine-consumption bookkeeping (an empty summary): computing the consumption summary from inside an inference would read the in-progress recursion guard of the helper being inferred and memoize '<unknown>' for its callers.
        scratch.consumed_params = {}
        scratch.return_type_sink = []
        scratch.check_method(method)
        inferred = TypeChecker.unify_return_types(scratch.return_type_sink)
        @inferred_returns[method.name] = inferred
        inferred
      end

      # A private method's signature whose return type is resolved lazily by
      # +TypeChecker#method_return_type+ (D12 FE-F4). Duck-types FuncSig.
      class LazyMethodSig
        attr_reader :params

        def initialize(checker, method, params)
          @checker = checker
          @method = method
          @params = params
        end

        def return_type
          @checker.method_return_type(@method)
        end
      end

      # N-234: a scalar property initializer whose literal type does not
      # match the declared property type compiled without complaint on
      # every tier (`readonly x: bigint = toByteString('ab')` emitted a
      # locking script that pushes a byte string where the contract's own
      # arithmetic expects a script NUMBER). The validator only checks that
      # an initializer IS a literal of one of the three families, never
      # that it is a literal OF THE DECLARED TYPE. FixedArray properties
      # are skipped here: their element-type check already lives in
      # expand_fixed_arrays.rb (N-133), which runs on the expanded array
      # elements, not the whole-array initializer this pass sees. Mirrors
      # the TS reference's method of the same name in 03-typecheck.ts.
      def check_property_initializers
        @contract.properties.each do |prop|
          next if prop.initializer.nil?
          next if prop.type.is_a?(FixedArrayType)

          init_type = TypeChecker.infer_expr_type_static(prop.initializer)
          next if init_type == "<unknown>"

          declared_type = type_node_to_string(prop.type)
          next if Frontend.subtype?(init_type, declared_type)

          @current_method_loc = prop.source_location
          add_error("type '#{init_type}' is not assignable to type '#{declared_type}'")
        end
      end

      def check_constructor
        ctor = @contract.constructor
        env = TypeEnv.new

        # Set current method location for diagnostics
        @current_method_loc = ctor.source_location

        # Reset affine tracking
        @consumed_values = {}
        @affine_aliases = {}

        ctor.params.each do |param|
          env.define(param.name, type_node_to_string(param.type))
        end
        @contract.properties.each do |prop|
          env.define(prop.name, type_node_to_string(prop.type))
        end

        @current_method = nil
        check_statements(ctor.body, env)
      end

      def check_method(method)
        # Lazy: anf_lower.rb requires this file, so a top-level require would be
        # circular. Needed for the F-075 transitive effect predicates below.
        require_relative "anf_lower"
        @current_method = method

        # Set current method location for diagnostics
        @current_method_loc = method.source_location

        # `let p = []` takes its element type from a later assignment. A use may
        # come before that assignment in the text and after it at run time (a loop),
        # so the body is checked again with the types the pass learned, until it
        # learns none. Loops are not re-checked on their own: that is exponential
        # in their nesting depth.
        learned = {}
        error_count = @errors.length
        sink_count = @return_type_sink&.length || 0
        (1..).each do |typing_pass|
          known = learned.length
          env = TypeEnv.new(learned)

          # Reset affine tracking
          @consumed_values = {}
          @affine_aliases = {}

          method.params.each do |param|
            env.define(param.name, type_node_to_string(param.type))
          end

          @current_return_types = []
          check_statements(method.body, env)
          break if learned.length == known

          if typing_pass == MAX_TYPING_PASSES
            @errors << Diagnostic.new(message: "Method '#{method.name}': too many empty arrays are copied before they are assigned; assign each before it is copied",
                                      severity: Severity::ERROR, loc: method.source_location)
            break
          end

          @errors.slice!(error_count..)
          @return_type_sink&.slice!(sink_count..)
        end

        # D12 FE-F4: an undeclared private return type is inferred by unifying
        # the returned values. Values that do not unify used to be typed by the
        # FIRST return; now the call would be "<unknown>", which assert / if
        # still accept. Refuse it here.
        if method.visibility == "private" && method.return_type.nil?
          seen = @current_return_types
          if !seen.empty? && !seen.include?("<unknown>") && TypeChecker.unify_return_types(seen) == "<unknown>"
            @errors << Diagnostic.new(message: Frontend.incompatible_return_types_message(method.name, seen.uniq),
                                      severity: Severity::ERROR, loc: method.source_location)
          end
        end

        # N-511: a private method that declares a non-void return type, or that
        # declares none but returns a non-void value on some path, must return
        # a value on every path (rule: Frontend.returns_on_every_path?).
        if method.visibility == "private"
          missing = Frontend.bare_return?(method.body) || !Frontend.returns_on_every_path?(method.body)
          if !method.return_type.nil?
            declared = type_node_to_string(method.return_type)
            if declared != "void" && missing
              @errors << Diagnostic.new(message: Frontend.missing_return_message(method.name, declared),
                                        severity: Severity::ERROR, loc: method.source_location)
            end
          elsif missing && @current_return_types.any? { |t| t != "void" }
            @errors << Diagnostic.new(message: Frontend.undeclared_missing_return_message(method.name),
                                      severity: Severity::ERROR, loc: method.source_location)
          end
        end

        # F-0040: in a private method, a `return` must be in tail position.
        if method.visibility == "private"
          Frontend.non_tail_returns(method.body).each do |ret|
            @errors << Diagnostic.new(message: Frontend.non_tail_return_message(method.name),
                                      severity: Severity::ERROR, loc: ret.source_location)
          end
        end

        # Crit-3 -- reject mixing requireOutputP2PKH with addDataOutput in the
        # same method body. The intrinsic's compile-time output-offset
        # computation assumes a fixed 34-byte stride per output, which is
        # silently wrong when an OP_RETURN output (variable length) precedes
        # the indexed P2PKH output. v1 forbids the mix; v2 may relax with a
        # variable-stride decoder.
        #
        # F-075: all three guards here read the method's effects through
        # anf_lower's transitive continuation predicates, which follow the
        # private-helper call graph -- the same analysis ANF lowering injects
        # the continuation from, and ANF lowering inlines private helpers. A
        # body-local walk let a developer disable every guard by moving the
        # triggering call into a helper.
        frontend = RunarCompiler::Frontend
        has_require_p2pkh = frontend.send(:_method_calls_require_output_p2pkh, method, @contract, false)
        has_add_data_output = frontend.send(:_method_has_add_data_output, method, @contract)
        if has_require_p2pkh && has_add_data_output
          add_error(
            "method '#{method.name}' mixes requireOutputP2PKH() with addDataOutput() -- " \
            "v1 of the intrinsic assumes a fixed 34-byte output stride and " \
            "variable-length OP_RETURN outputs break the offset computation; " \
            "split the addDataOutput call into a separate method"
          )
        end

        # Reject requireOutputP2PKH(0) in a method whose implicit single-output
        # state continuation ALSO claims output 0. A StatefulSmartContract
        # method that mutates state but uses no this.addOutput()/addRawOutput()
        # re-creates the contract's own (large codePart) script at output 0;
        # requiring output 0 to also be a 34-byte P2PKH is impossible
        # (codePart >= 253 bytes forces a 3-byte CompactSize length prefix,
        # never the P2PKH template's 0x19), so the contract is PERMANENTLY
        # unspendable. The terminal case (no state mutation -> no continuation)
        # stays valid.
        #
        # R-300: "addOutput/addRawOutput layouts are left to the developer" used
        # to finish that sentence, and it was wrong -- no layout the developer
        # can pick makes the offsets work. this.addOutput(...) writes the
        # continuation (codePart plus serialised state, hundreds of bytes) at
        # output 0, so outputIndex*34 lands INSIDE that script for every index.
        # addRawOutput's length is a runtime value, so the stride cannot be
        # proven there either. See
        # conformance/negatives/N34-p2pkh-index-with-state-output.runar.ts.
        # Mirrors the TS reference guard in 03-typecheck.ts.
        if @contract.parent_class == "StatefulSmartContract"
          has_state_output = frontend.send(:_method_has_add_output, method, @contract)
          if has_require_p2pkh && has_state_output
            add_error(
              "method '#{method.name}' mixes requireOutputP2PKH() with " \
              "this.addOutput()/addRawOutput() -- the intrinsic reads output i at byte " \
              "offset i*34, which is only correct when every earlier output is exactly " \
              "34 bytes, and a state-continuation output never is (codePart plus " \
              "serialised state). The assertion would read bytes from the middle of the " \
              "contract's own locking script, so the contract would be permanently " \
              "unspendable. Assert the payment from a separate method that emits no " \
              "output of its own"
            )
          end
          if frontend.send(:_method_calls_require_output_p2pkh, method, @contract, true) &&
             ContinuationRules.mutates_state?(method, @contract) &&
             !has_state_output
            add_error(
              "method '#{method.name}' calls requireOutputP2PKH(0, ...) but also mutates state " \
              "without this.addOutput()/addRawOutput() -- the auto-injected single-output state " \
              "continuation already claims output 0 (the contract's codePart), so output 0 cannot " \
              "simultaneously be the required 34-byte P2PKH. This contract would be permanently " \
              "unspendable. Assert the bond on a non-continuation output index, or make the method " \
              "terminal (no state mutation)"
            )
          end

          # D18: in a method that declares its own outputs, a path that writes
          # state and reaches no addOutput drops its write (see continuation_rules.rb).
          continuation = method.visibility == "public" ? ContinuationRules.continuation_verdict(method, @contract) : nil
          add_error(ContinuationRules.dropped_continuation_message(method.name)) if continuation == :dropped
          # D27: a write after a path's last addOutput is dead on chain (see
          # continuation_rules.rb).
          add_error(ContinuationRules.dead_state_write_message(method.name)) if continuation == :dead_write
          # F-0163: an output that names no input (see continuation_rules.rb).
          add_error(ContinuationRules.unbound_output_message(method.name)) if continuation == :unbound_output
        end

        # D26: a lower-bound locktime gate needs an asserted domain pin on its
        # path (locktime_domain.rb), in stateless and stateful contracts alike.
        # Beside D18 / D27, so the contract's other typecheck errors (D14's
        # unchecked-preimage extractor among them) are still reported with it.
        if method.visibility == "public" && LocktimeDomain.contract_reads_locktime?(@contract) &&
           LocktimeDomain.unpinned_gate?(@contract, method)
          add_error(LocktimeDomain.locktime_domain_message(method.name))
        end
        # A bare super(...) is the base-constructor call in every lowerer, so a
        # method of that name never ran and its assert was dropped. Refused here,
        # not in the validator, so that D26 above is still reported with it.
        if method.name == "super"
          add_error(
            "a method cannot be named 'super': a bare super(...) call means the base constructor and would never run " \
            "the method, so the checks in it would be dropped. Rename the method"
          )
        end
        # currentBlockHeight() pins itself below 500000000, so a timestamp-
        # domain lower bound on it can never pass (locktime_domain.rb).
        if LocktimeDomain.compares_current_block_height_to_timestamp?(method)
          add_error(LocktimeDomain.current_block_height_timestamp_message(method.name))
        end
      end

      # -------------------------------------------------------------------
      # Private method return type inference (class-level)
      # -------------------------------------------------------------------

      # D12 FE-F4: unify the types of a private method's +return+ values
      # (inferred with the full environment). No value-returning +return+ =
      # void; values in one family unify to that family; anything else is
      # "<unknown>" -- never a best-effort pick, because every typed operator
      # refuses "<unknown>".
      def self.unify_return_types(return_types)
        return "void" if return_types.empty?

        first = return_types[0]
        return first if return_types.all? { |t| t == first }
        return "bigint" if return_types.all? { |t| BIGINT_SUBTYPES.include?(t) }
        return "ByteString" if return_types.all? { |t| BYTESTRING_SUBTYPES.include?(t) }

        "<unknown>"
      end

      def self.infer_expr_type_static(expr)
        return "<unknown>" if expr.nil?

        case expr
        when BigIntLiteral
          "bigint"
        when BoolLiteral
          "boolean"
        when ByteStringLiteral
          "ByteString"
        when Identifier
          return "boolean" if expr.name == "true" || expr.name == "false"
          "<unknown>"
        when BinaryExpr
          if %w[+ - * / % & | ^ << >>].include?(expr.op)
            "bigint"
          else
            # Comparison, equality, logical operators -> boolean
            "boolean"
          end
        when UnaryExpr
          expr.op == "!" ? "boolean" : "bigint"
        when CallExpr
          if expr.callee.is_a?(Identifier)
            # Expression-form asm<T>({...}) statically yields type T.
            if expr.callee.name == "asm" && !expr.asm_return_type.nil?
              return expr.asm_return_type
            end
            sig = BUILTIN_FUNCTIONS[expr.callee.name]
            return sig.return_type unless sig.nil?
          end
          if expr.callee.is_a?(PropertyAccessExpr)
            sig = BUILTIN_FUNCTIONS[expr.callee.property]
            return sig.return_type unless sig.nil?
          end
          "<unknown>"
        when TernaryExpr
          cons_type = infer_expr_type_static(expr.consequent)
          return cons_type if cons_type != "<unknown>"
          infer_expr_type_static(expr.alternate)
        when IncrementExpr, DecrementExpr
          "bigint"
        when ArrayLiteralExpr
          "<unknown>[]"
        else
          "<unknown>"
        end
      end

      private

      # The three output intrinsics, which share one argument contract.
      OUTPUT_INTRINSIC_NAMES = %w[addOutput addRawOutput addDataOutput].freeze

      # Type-check the arguments of the three output intrinsics --
      # `this.addOutput` / `this.addRawOutput` / `this.addDataOutput` -- and
      # return their result type.
      #
      # N-098: the first argument is the output's SATOSHI AMOUNT, and this tier
      # used to accept any type there. That is not a missing lint.
      # `lower_add_output` prepends the operand as `OP_8 OP_NUM2BIN`, so a
      # ByteString in that slot is reinterpreted as a script number with no
      # conversion and becomes the amount the covenant commits to:
      # `blob: ByteString` and `blob: bigint` compiled to the SAME script, byte
      # for byte. On the real @bsv/sdk Spend engine with `blob = 0x2a` only a
      # 42-satoshi continuation validates, and blobs wider than 8 bytes abort at
      # OP_NUM2BIN, making the UTXO unspendable.
      #
      # N-105: the SECOND argument of addRawOutput / addDataOutput is the
      # created output's LOCKING SCRIPT, and this tier used to accept any type
      # there too. `lower_add_raw_output` takes OP_SIZE of the operand,
      # varint-prefixes it and concatenates it after the amount -- no conversion
      # -- so `n: bigint` and `n: ByteString` compiled to the SAME script, byte
      # for byte. A script number on the stack is its minimal little-endian
      # encoding, so the covenant commits to an output whose locking script IS
      # those bytes. Executed on the real @bsv/sdk Spend engine against the
      # exact opcode window this tier emits: n=0 gives an EMPTY locking script,
      # n=81 gives OP_1 and n=118 gives OP_DUP -- all three anyone-can-spend --
      # while n=1000 gives 0xe8 0x03, an invalid opcode, and the output is
      # unspendable.
      #
      # N-105 (2/2): the remaining three checks TS performs and this tier did
      # not -- the StatefulSmartContract gate, the arity of all three
      # intrinsics, and the types of addOutput's state values. Each had an
      # executed consequence: `addOutput(1000n)` dropped the state value from
      # the continuation entirely, a surplus value was appended to a state
      # serialization the next spend deserializes by fixed offsets, a ByteString
      # state value was serialized where an 8-byte LE number belongs, and
      # addRawOutput in a stateless SmartContract emitted a "continuation" for a
      # contract with no state.
      #
      # Ported from the TypeScript reference, wording included.
      #
      # `<unknown>` is escaped exactly as TS escapes it -- a private helper's
      # declared return type is discarded at parse time in every tier, so
      # `this.sats()` infers as `<unknown>` and must keep compiling.
      def check_output_intrinsic_args(name, args, env)
        # N-105: all three intrinsics build an OUTPUT, and an output only exists
        # in a stateful contract. TS refuses the call outright and checks
        # nothing else, so the early return is part of the ported behaviour.
        if @contract.nil? || @contract.parent_class != "StatefulSmartContract"
          add_error("#{name}() is only available in StatefulSmartContract")
          return "void"
        end

        return check_add_output_args(args, env) if name == "addOutput"

        # addRawOutput / addDataOutput -- (satoshis, scriptBytes).
        if args.length != 2
          add_error("#{name}() expects 2 arguments (satoshis, scriptBytes), got #{args.length}")
        end
        if args.length >= 1
          sat_type = infer_expr_type(args[0], env)
          unless Frontend.bigint_family?(sat_type) || sat_type == "<unknown>"
            add_error("#{name}() first argument (satoshis) must be bigint, got '#{sat_type}'", args[0])
          end
        end
        if args.length >= 2
          # TS uses subtype? against ByteString, not equality, so every
          # ByteString subtype (PubKey, Ripemd160, Sig, ...) stays accepted.
          script_type = infer_expr_type(args[1], env)
          unless Frontend.subtype?(script_type, "ByteString") || script_type == "<unknown>"
            add_error(
              "#{name}() second argument (scriptBytes) must be ByteString, got '#{script_type}'",
              args[1]
            )
          end
        end
        "void"
      end

      # addOutput(satoshis, ...state values) -- arity against the contract's
      # mutable properties, and one type check per state value.
      def check_add_output_args(args, env)
        # The surface form `this.addOutput(satoshis, .{ v1, v2, ... })` that Zig
        # and Move tuple syntax produce carries the state values in a trailing
        # array literal. anf_lower unwraps it the same way, so the arity checked
        # here is the arity codegen will see.
        normalized =
          if args.length == 2 && args[1].is_a?(ArrayLiteralExpr)
            [args[0], *args[1].elements]
          else
            args
          end
        # N-107: count the state slots the continuation will actually carry,
        # not the DECLARED mutable properties. expand_fixed_arrays runs right
        # after this pass and splits `board: FixedArray<bigint, 3>` into
        # `board__0 .. board__2`, so a contract declaring `board` and `n` emits
        # FOUR state values. addOutput is positional against the emitted values,
        # which is why the declared count answers the wrong question.
        #
        # This used to be a `shape_checkable` flag that scoped the rule OUT of
        # every contract with FixedArray state, because porting it verbatim
        # would have rejected Boardy (in
        # compilers/python/tests/test_r025_expand_fixed_arrays_field_preservation.py)
        # the way the reference tier did. The cost of that opt-out was silent: a
        # wrong-arity addOutput on a FixedArray contract was ACCEPTED here and
        # emitted a state continuation that disagreed with the contract's own
        # state. Gate: conformance/negatives/N26-addoutput-arity-fixedarray.
        mutable_props = expanded_state_slots(@contract.properties)
        expected = 1 + mutable_props.length
        if normalized.length != expected
          add_error(
            "addOutput() expects #{expected} argument(s): satoshis + " \
            "#{mutable_props.length} state value(s), got #{normalized.length}"
          )
        end
        if normalized.length >= 1
          sat_type = infer_expr_type(normalized[0], env)
          unless Frontend.bigint_family?(sat_type) || sat_type == "<unknown>"
            add_error("addOutput() first argument (satoshis) must be bigint, got '#{sat_type}'", args[0])
          end
        end
        # Every state value is inferred, surplus ones included, so a type error
        # inside one is not swallowed by the arity diagnostic.
        normalized[1..].to_a.each_with_index do |arg, i|
          arg_type = infer_expr_type(arg, env)
          slot = mutable_props[i]
          next if slot.nil? || arg_type == "<unknown>"

          prop_type = type_node_to_string(slot[1])
          next if Frontend.subtype?(arg_type, prop_type)

          add_error(
            "addOutput() argument #{i + 2} (#{slot[0]}) must be '#{prop_type}', got '#{arg_type}'",
            arg
          )
        end
        "void"
      end

      # The mutable state as +addOutput+ sees it: one [name, type] pair per
      # value the state continuation carries.
      #
      # N-107: +expand_fixed_arrays+ (pass 3b) runs after the typechecker and
      # splits a FixedArray property into one scalar sibling per element, so the
      # DECLARED property list is not the emitted state. The flattening mirrors
      # that pass's own naming (+<root>__<i>+, recursing through nested arrays)
      # so a diagnostic names the synthetic property the next pass will create.
      #
      # A non-positive length is already a parse/validate error; the property is
      # kept whole in that case so this rule never fires on a contract that is
      # going to be rejected for a better reason.
      def expanded_state_slots(properties)
        slots = []
        push = lambda do |name, type|
          if type.is_a?(FixedArrayType) && type.length.to_i.positive?
            type.length.times { |i| push.call("#{name}__#{i}", type.element) }
            next
          end
          slots << [name, type]
        end
        properties.reject(&:readonly).each { |p| push.call(p.name, p.type) }
        slots
      end

      # F-0030: a write whose target is a bare identifier that names no local
      # and no parameter but does name a contract property (+count =
      # this.count + 1n+, a forgotten +this.+). Reading such a name resolves to
      # the property, so the statement used to type as a property write, while
      # ANF lowering bound a fresh local and emitted no update_prop: the write
      # and, when it was the method's only one, the whole state continuation
      # were dropped. A name that is not a property either is refused by the
      # identifier arm ("Undefined variable"). +_+ is the discard target.
      def refuse_bare_property_write(target, env)
        return unless target.is_a?(Identifier) && target.name != "_"

        _, declared = env.lookup(target.name)
        return if declared || !@prop_types.key?(target.name)

        add_error(
          "Assignment to undeclared variable '#{target.name}': it is a contract property, " \
          "not a local variable or parameter. Write the property with its qualified name " \
          "(this.#{target.name})."
        )
      end

      # F-0034: a write (+=+, +op=+, +++, +--+) whose target is not something
      # that can be written. ANF lowering writes exactly three target kinds: a
      # local or parameter (Identifier), a contract property
      # (PropertyAccessExpr) and a FixedArray property element
      # (IndexAccessExpr, whose root the validator checks). Every other target
      # -- a ternary, an array pattern, a call, an arithmetic expression, a
      # literal, a member chain -- was lowered as a READ of the target, so the
      # write and, when it was the method's only one, the whole state
      # continuation were dropped. A write to continuationAmount() keeps its
      # own F-024 diagnostic.
      #
      # An index chain is an element only while it stays inside the root
      # property's declared FixedArray nesting: +this.arr[i][0n] = v+ on a 1-D
      # +arr+ indexes a bigint, which is not an lvalue, and was lowered as a
      # read the same way. A byte +b[i]+ of a ByteString is not an lvalue
      # either (F-1420). For +=+ and +op=+ the validator refuses every root
      # that is not a FixedArray property first (N-002); an increment or a
      # decrement is refused here.
      def refuse_non_lvalue_write(target)
        if target.is_a?(IndexAccessExpr)
          depth = 0
          root = target
          while root.is_a?(IndexAccessExpr)
            depth += 1
            root = root.object
          end
          type = root.is_a?(PropertyAccessExpr) ? @prop_types[root.property].to_s : ""
          nesting = 0
          while type.end_with?("[]")
            nesting += 1
            type = type[0..-3]
          end
          add_error(INVALID_ASSIGNMENT_TARGET) if nesting.zero? || depth > nesting
          return
        end
        return if target.is_a?(Identifier) || target.is_a?(PropertyAccessExpr)
        return if target.is_a?(CallExpr) && target.callee.is_a?(Identifier) &&
                  target.callee.name == "continuationAmount"

        add_error(INVALID_ASSIGNMENT_TARGET)
      end

      # F-024 (R14): +continuationAmount()+ is a read-only view of the
      # auto-injected +_newAmount+. Without this check an assignment to it
      # would lower as a plain read and silently drop the write.
      def refuse_continuation_amount_write(target)
        return unless target.is_a?(CallExpr) && target.callee.is_a?(Identifier) &&
                      target.callee.name == "continuationAmount"

        add_error(CONTINUATION_AMOUNT_READ_ONLY)
      end

      def add_error(msg, at = nil)
        # N-321: a message may echo user-written type text of any length; cap it.
        if msg.length > MAX_DIAGNOSTIC_CHARS
          msg = "#{msg[0, MAX_DIAGNOSTIC_CHARS]}...(#{msg.length - MAX_DIAGNOSTIC_CHARS} more bytes elided)"
        end
        # N-463: an error about an expression is anchored at that expression,
        # as in TS, when its position is known (every surface parser records
        # it); otherwise at the statement, then the method, as before.
        loc = (at && expr_loc(at)) || @current_stmt_loc || @current_method_loc
        @errors << Diagnostic.new(message: msg, severity: Severity::ERROR, loc: loc)
      end

      # N-472: an operand type error is anchored at the operand with no
      # fallback, as TS does with `operand.sourceLocation`. A bigint or boolean
      # literal carries no location in any TS parser, so the diagnostic prints
      # none rather than the statement. Any other operand without a recorded
      # position (a surface that does not record it) keeps add_error's
      # statement anchor.
      def add_operand_error(msg, operand)
        if expr_loc(operand).nil? && (operand.is_a?(BigIntLiteral) || operand.is_a?(BoolLiteral))
          if msg.length > MAX_DIAGNOSTIC_CHARS
            msg = "#{msg[0, MAX_DIAGNOSTIC_CHARS]}...(#{msg.length - MAX_DIAGNOSTIC_CHARS} more bytes elided)"
          end
          @errors << Diagnostic.new(message: msg, severity: Severity::ERROR, loc: nil)
          return
        end
        add_error(msg, operand)
      end

      # N-463: the position of +expr+'s first token, or nil when unknown.
      # Only identifiers (`this` included), `this.x` and ByteString literals
      # record a position, and only on .runar.ts. A composite expression
      # starts where its leftmost child starts, which is the position TS
      # reports for it (a parenthesised leftmost child is the exception: TS
      # points at the `(`). A class method too, so the validator's N-464
      # anchor uses the same rule.
      def expr_loc(expr)
        self.class.expr_loc(expr)
      end

      def self.expr_loc(expr)
        loop do
          case expr
          when Identifier, PropertyAccessExpr, ByteStringLiteral then return expr.source_location
          when BinaryExpr
            # N-472: the parser records where the whole expression
            # starts, which a leading `(` moves left of the leftmost leaf.
            return expr.source_location if expr.source_location

            expr = expr.left
          when UnaryExpr then return expr.source_location # N-472: the operator token
          when CallExpr then expr = expr.callee
          when MemberExpr, IndexAccessExpr then expr = expr.object
          when TernaryExpr then expr = expr.condition
          else return nil
          end
        end
      end

      def type_node_to_string(node)
        return "<unknown>" if node.nil?

        case node
        when PrimitiveType
          node.name
        when FixedArrayType
          "#{type_node_to_string(node.element)}[]"
        when CustomType
          node.name
        else
          "<unknown>"
        end
      end

      # -------------------------------------------------------------------
      # Statement checking
      # -------------------------------------------------------------------

      def check_statements(stmts, env)
        stmts.each { |stmt| check_statement(stmt, env) }
      end

      def check_statement(stmt, env)
        # Set statement-level source location for diagnostics
        prev_stmt_loc = @current_stmt_loc
        stmt_loc = stmt_source_location(stmt)
        @current_stmt_loc = stmt_loc unless stmt_loc.nil?

        case stmt
        when VariableDeclStmt
          init_type = infer_expr_type(stmt.init, env)
          if !stmt.type.nil?
            declared_type = type_node_to_string(stmt.type)
            unless Frontend.subtype?(init_type, declared_type)
              add_error("type '#{init_type}' is not assignable to type '#{declared_type}'")
            end
            env.define(stmt.name, declared_type)
            decl_type = declared_type
          else
            env.declare(stmt.name, init_type)
            decl_type = init_type
          end
          # Affine alias tracking — 2026-04-30 audit finding F6.
          # F-0129: also when the local is NOT affine-typed but its
          # initializer carries affine origins (an upcast to ByteString, a
          # ternary, an array literal), so the lineage survives the binding.
          # The alias holds a list of origin keys; a key may repeat (an
          # array literal naming one Sig twice).
          origins = affine_origins_of_expr(stmt.init, env)
          if origins.empty? && AFFINE_TYPES.include?(decl_type)
            origin = affine_origin_of_expr(stmt.init)
            origins = [origin] unless origin.nil?
          end
          # A local with no origins shadows any alias of the same name for
          # the rest of its scope; the enclosing scope's alias comes back when
          # the scope ends (aliases are saved and restored per block).
          if origins.empty?
            @affine_aliases.delete(stmt.name)
          else
            @affine_aliases[stmt.name] = origins
          end

        when AssignmentStmt
          refuse_continuation_amount_write(stmt.target)
          refuse_bare_property_write(stmt.target, env)
          refuse_non_lvalue_write(stmt.target)
          target_type = infer_expr_type(stmt.target, env)
          value_type = infer_expr_type(stmt.value, env)
          unless Frontend.subtype?(value_type, target_type)
            add_error("type '#{value_type}' is not assignable to type '#{target_type}'")
          end
          # `let p = []` has no element type until an array is assigned to it.
          if stmt.target.is_a?(Identifier) && target_type == "<unknown>[]" && value_type != "<unknown>[]" && value_type.end_with?("[]")
            env.update(stmt.target.name, value_type)
          end

        when IfStmt
          cond_type = infer_expr_type(stmt.condition, env)
          if cond_type != "boolean"
            add_error("if condition must be boolean, got '#{cond_type}'")
          end
          # F-222: the arms are mutually exclusive, so each is checked against
          # the consumed set as it stood before the if; afterwards a value
          # consumed in either arm counts as consumed.
          consumed_before = @consumed_values.dup
          # F-0129: aliases follow lexical scope; each arm's declarations are
          # dropped when the arm ends.
          aliases_before = @affine_aliases.dup
          env.push_scope
          check_statements(stmt.then, env)
          env.pop_scope
          @affine_aliases = aliases_before
          consumed_after_then = @consumed_values
          @consumed_values = consumed_before
          unless stmt.else_.empty?
            aliases_before_else = @affine_aliases.dup
            env.push_scope
            check_statements(stmt.else_, env)
            env.pop_scope
            @affine_aliases = aliases_before_else
          end
          @consumed_values.merge!(consumed_after_then)

        when ForStmt
          loop_scope = env.depth
          repeats = Frontend.loop_may_run_twice?(stmt)
          aliases_before_loop = @affine_aliases.dup
          env.push_scope
          check_statement(stmt.init, env)
          cond_type = infer_expr_type(stmt.condition, env)
          if cond_type != "boolean"
            add_error("for loop condition must be boolean, got '#{cond_type}'")
          end
          # R-065: the update clause used to be skipped entirely, so
          # `for (let i = 0n; i < 3n; undefinedFn())` compiled clean -- a hole
          # in the rule that only Runar builtins and contract methods are
          # callable (CLAUDE.md names `console.log` explicitly). validator.rb
          # separately restricts the clause to a unit-step advance; this is the
          # type-level half of the same guard.
          check_statement(stmt.update, env) unless stmt.update.nil?
          # F-110: the body runs once per iteration; see @repeating_loop_scopes.
          @repeating_loop_scopes.push(loop_scope) if repeats
          check_statements(stmt.body, env)
          @repeating_loop_scopes.pop if repeats
          env.pop_scope
          @affine_aliases = aliases_before_loop

        when ExpressionStmt
          infer_expr_type(stmt.expr, env)

        when ReturnStmt
          unless stmt.value.nil?
            value_type = infer_expr_type(stmt.value, env)
            @return_type_sink << value_type unless @return_type_sink.nil?
            (@current_return_types ||= []) << value_type
            # D12 FE-F4: the declared return type is enforced, strictly -- an
            # unresolved value is not assignable to anything here.
            if @current_method && @current_method.return_type
              declared_type = type_node_to_string(@current_method.return_type)
              if value_type == "<unknown>" || !Frontend.subtype?(value_type, declared_type)
                add_error(Frontend.declared_return_mismatch_message(@current_method.name, value_type, declared_type))
              end
            end
          end
        end

        # Restore previous statement location
        @current_stmt_loc = prev_stmt_loc
      end

      def stmt_source_location(stmt)
        loc = stmt.respond_to?(:source_location) ? stmt.source_location : nil
        return nil if loc.nil?
        return loc if loc.file && !loc.file.empty?
        return loc if loc.line > 0

        nil
      end

      # -------------------------------------------------------------------
      # Type inference
      # -------------------------------------------------------------------

      def infer_expr_type(expr, env)
        return "<unknown>" if expr.nil?

        case expr
        when BigIntLiteral
          "bigint"
        when BoolLiteral
          "boolean"
        when ByteStringLiteral
          "ByteString"

        when Identifier
          return "<this>" if expr.name == "this"
          return "<super>" if expr.name == "super"
          return "boolean" if expr.name == "true" || expr.name == "false"
          # The blank identifier. `_ = x` is the Go / Rust / Zig discard idiom and
          # the Go DSL frontend emits it as an assignment TARGET, so it reaches the
          # identifier arm as a name to be typed. It is a discard, not a reference:
          # nothing is being looked up, so `undefined` is the wrong word for it.
          # Measured at the parent commit, go/rust/python/zig/ruby/java all compiled
          # `_ = doubled` to the same 7652957c009c77 while TS alone refused it with
          # "Undefined variable '_'" — invariant 1 (all seven parse all nine
          # surfaces) already broken for this shape. Listing it here rather than
          # letting the new fall-through reject it keeps the six tiers' bytes and
          # brings the seventh into line.
          return "<unknown>" if expr.name == "_"

          type_name, found = env.lookup(expr.name)
          return type_name if found
          return "<builtin>" if BUILTIN_FUNCTIONS.key?(expr.name)

          # A contract property named without a receiver. Java lets a method say
          # `strikePrice` for `this.strikePrice`, and the Solidity frontend emits the
          # same shape; the TS reference tier has resolved it here since that frontend
          # landed. Without this the identifier types as `<unknown>` and any operator
          # that demands a type rejects valid source — a frontend parity break the
          # `--parse-only` matrix cannot see, because the identifier PARSES fine and
          # only fails to RESOLVE.
          return @prop_types[expr.name] if @prop_types.key?(expr.name)
          return KNOWN_GLOBALS[expr.name] if KNOWN_GLOBALS.key?(expr.name)

          # GK-BUG-009 — a name that resolves to nothing is an error HERE, at
          # the only pass that can see the binding environment. It used to
          # return "<unknown>" silently, and "<unknown>" is compatible with
          # everything under subtype? by design (R-092), so `notAThing === 1n`
          # raised nothing. `notAThing > 1n` did raise — the bigint-family check
          # does not admit "<unknown>" — which is why R-085's `>` pin read as
          # closed while the `===` path was wide open. Where the reference is
          # reachable from codegen, stack lowering later refuses to emit an OP_0
          # placeholder and the compile still fails, but for the wrong reason;
          # where it is NOT reachable (an uncalled private helper, a
          # zero-iteration loop) nothing fired at all and the contract compiled
          # to a locking script.
          add_error("Undefined variable '#{expr.name}'")
          "<unknown>"

        when PropertyAccessExpr
          return @prop_types[expr.property] if @prop_types.key?(expr.property)
          return "<method>" if @method_sigs.key?(expr.property) || expr.property == "getStateScript"
          # D12 FE-F2: an undeclared property (a typo such as this.cnt for
          # this.count) must be an error here, or a write to it reaches no
          # state field and the method silently loses its continuation.
          add_error("Property '#{expr.property}' does not exist on the contract")
          "<unknown>"

        when MemberExpr
          obj_type = infer_expr_type(expr.object, env)
          if obj_type == "<this>"
            return @prop_types[expr.property] if @prop_types.key?(expr.property)
            return "<method>" if @method_sigs.key?(expr.property)
            return "<method>" if expr.property == "getStateScript"
            return "<unknown>"
          end
          if expr.object.is_a?(Identifier) && expr.object.name == "SigHash"
            # F-0530: only the members ANF lowering knows. Any other name used
            # to type as bigint and was refused only later, by IR validation,
            # with a message about a method_call the author never wrote.
            unless %w[ALL NONE SINGLE FORKID ANYONECANPAY].include?(expr.property)
              add_error(
                "SigHash has no member '#{expr.property}'. The sighash flags are ALL, NONE, " \
                "SINGLE, FORKID and ANYONECANPAY \u2014 all upper case."
              )
            end
            return "bigint"
          end
          "<unknown>"

        when BinaryExpr
          check_binary_expr(expr, env)

        when UnaryExpr
          check_unary_expr(expr, env)

        when CallExpr
          check_call_expr(expr, env)

        when TernaryExpr
          cond_type = infer_expr_type(expr.condition, env)
          if cond_type != "boolean"
            add_error("ternary condition must be boolean, got '#{cond_type}'")
          end
          cons_type = infer_expr_type(expr.consequent, env)
          alt_type = infer_expr_type(expr.alternate, env)
          if cons_type != alt_type
            return cons_type if Frontend.subtype?(alt_type, cons_type)
            return alt_type if Frontend.subtype?(cons_type, alt_type)

            # N-099: arms related in NEITHER direction used to fall through to
            # `cons_type`, silently retyping the alternate. A ByteString and a
            # bigint do not share a stack representation -- one is a byte string,
            # the other a script number -- so the retyped arm leaves the wrong
            # kind of value on the stack and everything downstream reads a type
            # the author never wrote. ts / rust / java already refused this;
            # go / python / zig / ruby accepted it.
            #
            # Ported from the TypeScript reference (Rust carries it verbatim),
            # wording included -- hence the capital T, which differs from the
            # lowercase house style of the condition message above. That casing
            # divergence is pre-existing and left alone; the new message matches
            # TS so the seven tiers agree on it.
            #
            # `<unknown>` never reaches here: subtype? treats it as top of the
            # lattice, so a private helper's return type is related to
            # everything, exactly as in TS.
            add_error(
              "Ternary branches have incompatible types: " \
              "'#{cons_type}' and '#{alt_type}'",
              expr
            )
          end
          cons_type

        when IndexAccessExpr
          obj_type = infer_expr_type(expr.object, env)
          index_type = infer_expr_type(expr.index, env)
          unless Frontend.bigint_family?(index_type)
            add_error("array index must be bigint, got '#{index_type}'")
          end
          return obj_type[0..-3] if obj_type.end_with?("[]")
          # F-1420: `b[i]` is the unsigned value of the byte at `i`.
          return "bigint" if Frontend.byte_family?(obj_type)

          # Only a ByteString and a FixedArray have elements: `n[0n]` split the
          # bytes of a number, and `this[0]` those of an empty placeholder.
          add_error("Cannot index a value of type '#{obj_type}'") unless obj_type == "<unknown>"
          "<unknown>"

        when IncrementExpr
          refuse_continuation_amount_write(expr.operand)
          refuse_bare_property_write(expr.operand, env)
          refuse_non_lvalue_write(expr.operand)
          operand_type = infer_expr_type(expr.operand, env)
          unless Frontend.bigint_family?(operand_type)
            add_error("++ operator requires bigint, got '#{operand_type}'", expr)
          end
          "bigint"

        when DecrementExpr
          refuse_continuation_amount_write(expr.operand)
          refuse_bare_property_write(expr.operand, env)
          refuse_non_lvalue_write(expr.operand)
          operand_type = infer_expr_type(expr.operand, env)
          unless Frontend.bigint_family?(operand_type)
            add_error("-- operator requires bigint, got '#{operand_type}'", expr)
          end
          "bigint"

        when ArrayLiteralExpr
          # F-063: without this arm every array literal typed as "<unknown>" --
          # which subtype? accepts against anything, making checkMultiSig's
          # argument check vacuous -- and its elements were never visited, so a
          # call nested in one never reached the unknown-function rule. Ported
          # from the TS reference, wording included.
          return "<unknown>[]" if expr.elements.empty?

          elem_type = infer_expr_type(expr.elements[0], env)
          expr.elements[1..].each do |el|
            et = infer_expr_type(el, env)
            if !Frontend.subtype?(et, elem_type) && et != "<unknown>"
              add_error("Array element type mismatch: expected '#{elem_type}', got '#{et}'")
            end
          end
          "#{elem_type}[]"

        else
          "<unknown>"
        end
      end

      # -------------------------------------------------------------------
      # Binary expression type checking
      # -------------------------------------------------------------------

      def check_binary_expr(expr, env)
        left_type = infer_expr_type(expr.left, env)
        right_type = infer_expr_type(expr.right, env)

        # D12 FE-F1: the operators whose opcode depends on the operand family
        # record the family the TYPE CHECKER resolved; ANF lowering reads it
        # and nothing else. `+` and `& | ^` already refuse an operand that is
        # neither a byte string nor a number (below); equality accepted
        # "<unknown>", so it is refused here rather than lowered as a guess.
        if TYPED_BINARY_OPS.include?(expr.op)
          lf = Frontend.operand_family(left_type)
          rf = Frontend.operand_family(right_type)
          if !lf.nil? && lf == rf
            expr.operand_type = lf
          elsif (lf.nil? || rf.nil?) && (expr.op == "===" || expr.op == "!==")
            add_error(Frontend.unresolved_operand_types_message(expr.op, left_type, right_type), expr)
          end
        end

        # ByteString concatenation: ByteString + ByteString -> ByteString (via OP_CAT)
        if expr.op == "+" && Frontend.byte_family?(left_type) && Frontend.byte_family?(right_type)
          return "ByteString"
        end

        # Arithmetic: bigint x bigint -> bigint
        if %w[+ - * / %].include?(expr.op)
          unless Frontend.bigint_family?(left_type)
            add_operand_error("left operand of '#{expr.op}' must be bigint, got '#{left_type}'", expr.left)
          end
          unless Frontend.bigint_family?(right_type)
            add_operand_error("right operand of '#{expr.op}' must be bigint, got '#{right_type}'", expr.right)
          end
          return "bigint"
        end

        if %w[< <= > >=].include?(expr.op)
          unless Frontend.bigint_family?(left_type)
            add_operand_error("left operand of '#{expr.op}' must be bigint, got '#{left_type}'", expr.left)
          end
          unless Frontend.bigint_family?(right_type)
            add_operand_error("right operand of '#{expr.op}' must be bigint, got '#{right_type}'", expr.right)
          end
          return "boolean"
        end

        if expr.op == "===" || expr.op == "!=="
          # Exactly the reference tier's rule: each side is tried as a subtype
          # of the other, and nothing else. The both-in-family clauses that
          # used to sit here were this tier's local patch for a `subtype?` that
          # lacked them (N-104); `subtype?` carries them now, so repeating them
          # here would be a second copy of the lattice to drift out of sync.
          compatible =
            Frontend.subtype?(left_type, right_type) ||
            Frontend.subtype?(right_type, left_type)
          unless compatible
            if left_type != "<unknown>" && right_type != "<unknown>"
              add_error("cannot compare '#{left_type}' and '#{right_type}' with '#{expr.op}'", expr)
            end
          end
          return "boolean"
        end

        if expr.op == "&&" || expr.op == "||"
          if left_type != "boolean" && left_type != "<unknown>"
            add_operand_error("left operand of '#{expr.op}' must be boolean, got '#{left_type}'", expr.left)
          end
          if right_type != "boolean" && right_type != "<unknown>"
            add_operand_error("right operand of '#{expr.op}' must be boolean, got '#{right_type}'", expr.right)
          end
          return "boolean"
        end

        if expr.op == "<<" || expr.op == ">>"
          unless Frontend.bigint_family?(left_type)
            add_operand_error("left operand of '#{expr.op}' must be bigint, got '#{left_type}'", expr.left)
          end
          unless Frontend.bigint_family?(right_type)
            add_operand_error("right operand of '#{expr.op}' must be bigint, got '#{right_type}'", expr.right)
          end
          return "bigint"
        end

        # Bitwise operators: bigint x bigint -> bigint, or ByteString x ByteString -> ByteString
        if %w[& | ^].include?(expr.op)
          if Frontend.byte_family?(left_type) && Frontend.byte_family?(right_type)
            return "ByteString"
          end
          unless Frontend.bigint_family?(left_type)
            add_operand_error("left operand of '#{expr.op}' must be bigint or ByteString, got '#{left_type}'", expr.left)
          end
          unless Frontend.bigint_family?(right_type)
            add_operand_error("right operand of '#{expr.op}' must be bigint or ByteString, got '#{right_type}'", expr.right)
          end
          return "bigint"
        end

        "<unknown>"
      end

      # -------------------------------------------------------------------
      # Unary expression type checking
      # -------------------------------------------------------------------

      def check_unary_expr(expr, env)
        operand_type = infer_expr_type(expr.operand, env)

        case expr.op
        when "!"
          if operand_type != "boolean" && operand_type != "<unknown>"
            add_error("operand of '!' must be boolean, got '#{operand_type}'", expr)
          end
          "boolean"

        when "-"
          unless Frontend.bigint_family?(operand_type)
            add_error("operand of unary '-' must be bigint, got '#{operand_type}'", expr)
          end
          "bigint"

        when "~"
          # D12 FE-F1: see check_binary_expr.
          if Frontend.byte_family?(operand_type)
            expr.operand_type = "bytes"
            return "ByteString"
          end
          expr.operand_type = "numeric" if Frontend.bigint_family?(operand_type)
          unless Frontend.bigint_family?(operand_type)
            add_error("operand of '~' must be bigint or ByteString, got '#{operand_type}'", expr)
          end
          "bigint"

        else
          "<unknown>"
        end
      end

      # -------------------------------------------------------------------
      # Call expression type checking
      # -------------------------------------------------------------------

      def check_call_expr(expr, env)
        # super() call
        if expr.callee.is_a?(Identifier) && expr.callee.name == "super"
          if @current_method
            add_error(
              "super() is only valid in a constructor; method '#{@current_method.name}' calls it. In a method its " \
              "arguments would be evaluated and dropped. Remove the call"
            )
          end
          expr.args.each { |arg| infer_expr_type(arg, env) }
          return "void"
        end

        # asm is a compile-time intrinsic -- the parser has already rewritten
        # the { body, in_arity?, out_arity? } object-literal argument into
        # three positional args (body, in_arity, out_arity). The statement
        # form returns void; the expression form asm<T>({...}) carries the
        # captured return type on asm_return_type and produces a value of
        # that type.
        if expr.callee.is_a?(Identifier) && expr.callee.name == "asm"
          expr.args.each { |arg| infer_expr_type(arg, env) }
          return expr.asm_return_type unless expr.asm_return_type.nil?

          return "void"
        end

        # Direct builtin call
        if expr.callee.is_a?(Identifier)
          name = expr.callee.name
          # F-0029: a bare call that lowering would hand to a private method named
          # exactly like a built-in (same argument count, not an intrinsic
          # lowering takes first) would replace the built-in, so refuse it. A count
          # mismatch is refused below or by R-189 in lowering; `this.f(...)` names the
          # own method and stays legal.
          if (@contract.methods || []).any? { |m| m.visibility == "private" && m.name == name && (m.params || []).length == expr.args.length } &&
             !LocktimeDomain.lowers_as_intrinsic?(name, expr.args)
            # Lazy: validator.rb requires this file.
            require_relative "validator"
            if (BUILTIN_FUNCTIONS.key?(name) && !COMPILER_INTERNAL_BUILTINS.include?(name)) ||
               ValidationContext::GO_ONLY_BUILTIN_NAMES.include?(name)
              add_error("Private method '#{name}' is named like a built-in " \
                        "function, so the call to '#{name}' " \
                        "is ambiguous; rename the method.")
            end
          end
          # N-459: compiler-internal builtins sit in BUILTIN_FUNCTIONS for the IR
          # loader and anf_lower, but a source call to one is not part of the
          # language; refuse it here like the other six tiers.
          if BUILTIN_FUNCTIONS.key?(name) && !COMPILER_INTERNAL_BUILTINS.include?(name)
            return check_call_args(name, BUILTIN_FUNCTIONS[name], expr.args, env)
          end
          # Check if it's a known contract method
          if @method_sigs.key?(name)
            return check_call_args(name, @method_sigs[name], expr.args, env)
          end
          # Check if it's a local variable -- F-208: Rúnar has no
          # first-class functions, so a bound local can never be called.
          # This used to return "<unknown>" with no diagnostic, silently
          # accepting `const f: bigint = a; const r = f(a, a, a);`.
          _, found = env.lookup(name)
          if found
            add_error(
              "local variable '#{name}' is not callable -- Runar has no " \
              "first-class functions; only built-in functions and contract " \
              "methods can be called"
            )
            expr.args.each { |arg| infer_expr_type(arg, env) }
            return "<unknown>"
          end
          add_error(
            "unknown function '#{name}' -- only Runar built-in functions " \
            "and contract methods are allowed"
          )
          expr.args.each { |arg| infer_expr_type(arg, env) }
          return "<unknown>"
        end

        # this.method() via PropertyAccessExpr
        if expr.callee.is_a?(PropertyAccessExpr)
          prop = expr.callee.property
          if prop == "getStateScript"
            # R-173: the builtin takes none -- it returns the contract's own
            # state script, a property of the contract rather than of anything a
            # caller could pass. Five tiers used to accept arguments and DISCARD
            # them, emitting hex byte-identical to the zero-argument spelling.
            # Message is the reference tier's.
            add_error("getStateScript() takes no arguments") unless expr.args.nil? || expr.args.empty?
            return "ByteString"
          end
          if OUTPUT_INTRINSIC_NAMES.include?(prop)
            return check_output_intrinsic_args(prop, expr.args, env)
          end
          if @method_sigs.key?(prop)
            return check_call_args(prop, @method_sigs[prop], expr.args, env)
          end
          add_error(
            "unknown method 'this.#{prop}' -- only Runar built-in methods " \
            "and contract methods are allowed"
          )
          expr.args.each { |arg| infer_expr_type(arg, env) }
          return "<unknown>"
        end

        # this.method() via MemberExpr
        if expr.callee.is_a?(MemberExpr)
          obj_type = infer_expr_type(expr.callee.object, env)
          is_this = obj_type == "<this>" ||
            (expr.callee.object.is_a?(Identifier) && expr.callee.object.name == "this")
          if is_this
            if expr.callee.property == "getStateScript"
              # R-173: see the property_access branch above.
              add_error("getStateScript() takes no arguments") unless expr.args.nil? || expr.args.empty?
              return "ByteString"
            end
            if OUTPUT_INTRINSIC_NAMES.include?(expr.callee.property)
              return check_output_intrinsic_args(expr.callee.property, expr.args, env)
            end
            if @method_sigs.key?(expr.callee.property)
              return check_call_args(
                expr.callee.property,
                @method_sigs[expr.callee.property],
                expr.args,
                env
              )
            end
          end
          # Not this.method -- reject (e.g. Math.floor)
          obj_name = "<expr>"
          if expr.callee.object.is_a?(Identifier)
            obj_name = expr.callee.object.name
          end
          add_error(
            "unknown function '#{obj_name}.#{expr.callee.property}' -- only Runar " \
            "built-in functions and contract methods are allowed"
          )
          expr.args.each { |arg| infer_expr_type(arg, env) }
          return "<unknown>"
        end

        # Fallback -- unknown callee shape
        add_error(
          "unsupported function call expression -- only Runar built-in " \
          "functions and contract methods are allowed"
        )
        infer_expr_type(expr.callee, env)
        expr.args.each { |arg| infer_expr_type(arg, env) }
        "<unknown>"
      end

      # -------------------------------------------------------------------
      # Argument checking
      # -------------------------------------------------------------------

      def check_call_args(func_name, sig, args, env)
        # extractPrevOutputScript / requireOutputP2PKH -- the index arg MUST
        # be a compile-time integer literal so the ANF lowering can derive a
        # stable auto-injected witness-param name (extractPrevOutputScript) or
        # a constant byte offset (requireOutputP2PKH).
        if func_name == "extractPrevOutputScript" || func_name == "requireOutputP2PKH"
          if !args.empty?
            idx_lit = nil
            if args[0].is_a?(BigIntLiteral)
              idx_lit = args[0]
            # Accept `-N` (UnaryExpr "-" over BigIntLiteral) so the bounds
            # check below produces a clear "must be >= 0" rather than the
            # misleading "must be an integer literal" message.
            elsif args[0].is_a?(UnaryExpr) && args[0].op == "-" &&
                  args[0].operand.is_a?(BigIntLiteral) &&
                  !args[0].operand.value.nil? &&
                  # N-060: this arm exists ONLY to reach the "must be >= 0"
                  # message below, so it must surrender anything that is not
                  # actually negative. `-0` negates to 0 and would sail past
                  # that bound check, but ANF lowering matches on a bare
                  # BigIntLiteral: on a UnaryExpr it falls through to
                  # `load_const ""` and the covenant the intrinsic was supposed
                  # to install is silently absent. Let it fall to the
                  # non-literal-index diagnostic instead.
                  -args[0].operand.value < 0
              idx_lit = BigIntLiteral.new(value: -args[0].operand.value)
            end
            if idx_lit.nil?
              add_error("#{func_name}() argument 1 (index) must be an integer literal")
            elsif !idx_lit.value.nil?
              # R-2: bound the index literal. For requireOutputP2PKH, the
              # emitted Stack-IR computes byte-offset = idx * 34; require
              # 0 <= idx <= 1000 to keep the offset well under script-int
              # max and to reject obvious nonsense (e.g. negative or
              # astronomically large).
              idx = idx_lit.value
              # F-0533: the same int64 bound TS / Go / Java apply.
              if idx < -(1 << 63) || idx >= (1 << 63)
                add_error("#{func_name}() argument 1 (index) must fit in int64; got #{idx}")
              elsif idx < 0
                add_error("#{func_name}() argument 1 (index) must be >= 0; got #{idx}")
              elsif func_name == "requireOutputP2PKH" && idx > 0
                add_error(
                  "requireOutputP2PKH() argument 1 (outputIndex) must be 0 in v1; got #{idx}. The emitted Stack-IR reads output i at byte offset i*34, but Bitcoin outputs are variable length, so for i > 0 that offset is not an output boundary: an attacker sizes output 0 freely and places the expected 34 P2PKH bytes inside its OP_RETURN payload, leaving the transaction's real output i to pay whoever they like. Offset 0 IS a boundary, so index 0 is sound; other indexes need a CompactSize walk the v1 codegen does not emit"
                )
              end
            end
          end
        end

        # extractPrevOutputScript variable-arity special case (2-arg full-hash
        # or 3-arg prefix-hash form, BSVM Crit-2). Validates types + literal-only
        # on the optional prefixLen, then returns the signature's return type to
        # bypass the standard arg-count check below (which would reject the
        # 3-arg form against the 2-arg sig table entry).
        if func_name == "extractPrevOutputScript"
          if args.length != 2 && args.length != 3
            add_error("extractPrevOutputScript() expects 2 or 3 arguments, got #{args.length}")
          end
          if args.length >= 1
            infer_expr_type(args[0], env) # already validated as literal above
          end
          if args.length >= 2
            arg_type = infer_expr_type(args[1], env)
            if !Frontend.subtype?(arg_type, "ByteString") && arg_type != "<unknown>"
              add_error("argument 2 of extractPrevOutputScript(): expected 'ByteString', got '#{arg_type}'")
            end
          end
          if args.length == 3
            if !args[2].is_a?(BigIntLiteral)
              add_error("extractPrevOutputScript() argument 3 (prefixLen) must be an integer literal when supplied")
            elsif !args[2].value.nil?
              # R-4: bound the prefixLen literal. The intrinsic hashes
              # substr(witness, 0, prefixLen) and compares against a
              # 32-byte SHA-256 hash. prefixLen < 32 is suspicious (the
              # prefix bytes don't even cover a hash-sized chunk).
              # prefixLen > 4 MiB exceeds MAX_SCRIPT_BYTES -- wouldn't
              # fit in a legal Bitcoin Script anyway.
              n = args[2].value
              if n < 32
                add_error(
                  "extractPrevOutputScript() argument 3 (prefixLen) must be >= 32 " \
                  "(the hash assertion compares a 32-byte SHA-256); got #{n}"
                )
              end
              if n > 4 * 1024 * 1024
                add_error(
                  "extractPrevOutputScript() argument 3 (prefixLen) must be <= " \
                  "MAX_SCRIPT_BYTES (4 MiB); got #{n}"
                )
              end
            end
            infer_expr_type(args[2], env)
          end
          return sig.return_type
        end

        # requireOutputP2PKH, currentBlockHeight and continuationAmount need
        # the auto-injected txPreimage / _newAmount -- only available in
        # StatefulSmartContract methods.
        if func_name == "requireOutputP2PKH" || func_name == "currentBlockHeight" || func_name == "continuationAmount"
          if !@contract.nil? && @contract.parent_class != "StatefulSmartContract"
            add_error("#{func_name}() is only available in StatefulSmartContract methods")
          end
        end

        # assert special case
        if func_name == "assert"
          if args.length < 1 || args.length > 2
            add_error("assert() expects 1 or 2 arguments, got #{args.length}")
          end
          if args.length >= 1
            cond_type = infer_expr_type(args[0], env)
            if cond_type != "boolean" && cond_type != "<unknown>"
              add_error("assert() condition must be boolean, got '#{cond_type}'")
            end
          end
          if args.length >= 2
            infer_expr_type(args[1], env)
            # F-0484: the message is not compiled, so a check written here would be lost.
            add_error("assert() message must be a string literal") unless args[1].is_a?(ByteStringLiteral)
          end
          return sig.return_type
        end

        # checkMultiSig special case (Sig[] / PubKey[] arrays). Only
        # arity is special; arg-type validation falls through to the
        # standard subtype loop below so callers cannot pass
        # bigint[] or other element types. 2026-04-30 audit finding
        # F5.
        if func_name == "checkMultiSig"
          if args.length != 2
            add_error("checkMultiSig() expects 2 arguments, got #{args.length}")
            args.each { |arg| infer_expr_type(arg, env) }
            check_affine_consumption(func_name, args, env)
            return sig.return_type
          end
          # Fall through to the standard subtype check below.
        end

        # F-265: substr(witness, start, len) lowers to a raw OP_SPLIT
        # argument. A literal negative start used to type-check as plain
        # 'bigint' (the standard subtype loop below never inspects a
        # literal's VALUE) and compile to a script that aborts at runtime
        # -- `-5n` minimal-encodes to `<85>`, which OP_SPLIT rejects. Catch
        # the literal case (bare or unary-negated BigIntLiteral) at compile
        # time, mirroring the extractPrevOutputScript/requireOutputP2PKH
        # "must be >= 0" pattern above. A non-literal start (a variable or
        # computed expression) has no static value to check and is
        # unaffected.
        if func_name == "substr" && args.length >= 2
          start_lit = nil
          if args[1].is_a?(BigIntLiteral)
            start_lit = args[1]
          elsif args[1].is_a?(UnaryExpr) && args[1].op == "-" &&
                args[1].operand.is_a?(BigIntLiteral) && !args[1].operand.value.nil?
            start_lit = BigIntLiteral.new(value: -args[1].operand.value)
          end
          if !start_lit.nil? && !start_lit.value.nil? && start_lit.value < 0
            add_error("substr() argument 2 (start) must be >= 0; got #{start_lit.value}")
          end
        end

        # Standard arg count check
        if args.length != sig.params.length
          add_error("#{func_name}() expects #{sig.params.length} argument(s), got #{args.length}")
        end

        count = [args.length, sig.params.length].min

        count.times do |i|
          arg_type = infer_expr_type(args[i], env)
          expected_type = sig.params[i]
          if !Frontend.subtype?(arg_type, expected_type) && arg_type != "<unknown>"
            add_error(
              "argument #{i + 1} of #{func_name}(): expected '#{expected_type}', " \
              "got '#{arg_type}'"
            )
          end
        end

        (count...args.length).each do |i|
          infer_expr_type(args[i], env)
        end

        # Affine type enforcement
        check_affine_consumption(func_name, args, env)

        sig.return_type
      end

      # -------------------------------------------------------------------
      # Affine consumption
      # -------------------------------------------------------------------

      # Track consumption by *origin*, not variable name, so aliases
      # (`const again = sig`) and property accesses (`this.sig`)
      # cannot launder a double-consumption past the affine check.
      # 2026-04-30 audit finding F6.
      def check_affine_consumption(func_name, args, env)
        consumed_indices = CONSUMING_FUNCTIONS[func_name]
        consumed_props = []
        if consumed_indices.nil?
          # N-109: a call to a contract method consumes the arguments at the
          # parameter positions that method consumes.
          return if BUILTIN_FUNCTIONS.key?(func_name) || !@method_sigs.key?(func_name)

          @consumed_params ||= TypeChecker.consumed_param_summary(@contract, @inferred_returns)
          consumed_indices, consumed_props = @consumed_params[func_name] || [[], []]
        end

        consumed_indices.each do |param_index|
          next if param_index >= args.length

          arg = args[param_index]
          # F-0129: every affine origin the argument carries is consumed --
          # each element of an array literal (`checkMultiSig([sig, sig], ..)`),
          # an upcast alias, `toByteString(sig)`, either arm of a ternary.
          affine_origins_of_expr(arg, env).each do |origin|
            label =
              if arg.is_a?(Identifier)
                arg.name
              elsif arg.is_a?(PropertyAccessExpr)
                "this.#{arg.property}"
              elsif origin.start_with?("prop:")
                "this.#{origin.delete_prefix('prop:')}"
              else
                origin
              end

            if @consumed_values[origin] || consumed_per_loop_iteration?(origin, env)
              add_error("affine value '#{label}' has already been consumed", arg)
            else
              @consumed_values[origin] = true
            end
          end
        end

        # N-288: the call also consumes every property the method consumes.
        consumed_props.each do |origin|
          if @consumed_values[origin] || consumed_per_loop_iteration?(origin, env)
            add_error("affine value 'this.#{origin.delete_prefix('prop:')}' has already been consumed", args[0])
          else
            @consumed_values[origin] = true
          end
        end
      end

      # N-109: run the affine checker over each method body with throwaway
      # diagnostics and record which parameters (and, N-288, which
      # "prop:<name>" property origins) end up consumed. Reusing the
      # checker inherits alias, if-arm and loop handling. Consumption only grows
      # as summaries grow, so iterating until no entry changes terminates, also
      # for recursive call graphs (refused separately by the validator).
      # Mirrors consumedParamSummary in the TS reference 03-typecheck.ts.
      # +inferred_returns+ (D12 FE-F4) is the caller's return-type memo, shared
      # so the scratch checkers do not re-infer every helper chain.
      def self.consumed_param_summary(contract, inferred_returns = nil)
        summary = {}
        contract.methods.each { |m| summary[m.name] = [[], []] }
        changed = true
        while changed
          changed = false
          contract.methods.each do |method|
            scratch = TypeChecker.new(contract)
            scratch.inferred_returns = inferred_returns if inferred_returns
            consumed = scratch.send(:consumed_param_indices, method, summary)
            prev = summary[method.name]
            next if consumed[0].length == prev[0].length && consumed[1].length == prev[1].length

            summary[method.name] = consumed
            changed = true
          end
        end
        summary
      end

      # N-109: the indices of +method+'s parameters its body consumes, and
      # (N-288) the "prop:<name>" property origins it consumes, as
      # [indices, props], with helper calls resolved through +summary+.
      def consumed_param_indices(method, summary)
        @consumed_params = summary
        env = TypeEnv.new
        @current_method_loc = method.source_location
        @consumed_values = {}
        @affine_aliases = {}
        method.params.each do |param|
          env.define(param.name, type_node_to_string(param.type))
        end
        check_statements(method.body, env)
        indices = method.params.each_index.select { |i| @consumed_values[method.params[i].name] }
        props = @consumed_values.select { |origin, used| used && origin.start_with?("prop:") }.keys.sort
        [indices, props]
      end

      # F-110: true when +origin+ is bound outside the innermost enclosing loop
      # that may run two or more times, so this one syntactic consumption is
      # executed once per iteration -- a double use. A property, or a name the
      # env does not bind (a bare-identifier property), is always outside.
      def consumed_per_loop_iteration?(origin, env)
        return false if @repeating_loop_scopes.empty?
        return true if origin.start_with?("prop:")

        env.scope_index_of(origin) < @repeating_loop_scopes.last
      end

      # Resolve the canonical affine origin for an expression.
      def affine_origin_of_expr(expr)
        return nil if expr.nil?

        expr = bare_this_as_property(expr)
        if expr.is_a?(Identifier)
          # Reached only for an identifier with no recorded alias (F-0129:
          # aliased identifiers resolve through affine_origins_of_expr).
          @affine_aliases.key?(expr.name) ? nil : expr.name
        elsif expr.is_a?(PropertyAccessExpr)
          "prop:#{expr.property}"
        end
      end

      # F-0254: a member read of the name `this` as the property access it
      # denotes. On surfaces whose receiver is spelled differently, a scalar
      # `this.x` is a MemberExpr, yet lowering reads the same property, so the
      # affine rule must see one origin for both spellings.
      def bare_this_as_property(expr)
        return expr unless expr.is_a?(MemberExpr) && expr.object.is_a?(Identifier) && expr.object.name == "this"

        PropertyAccessExpr.new(property: expr.property)
      end

      # F-0129: the affine origin keys an expression carries, one entry per
      # affine value it can evaluate to (so a key may repeat):
      #   - an aliased local: its recorded origins;
      #   - an affine-typed identifier or property: its own origin;
      #   - an array literal: its elements' origins, concatenated;
      #   - a ternary: each origin at the larger of its counts in the two
      #     arms (one arm runs, so `c ? sig : sig` carries `sig` once);
      #   - `toByteString(x)`, an identity cast: x's origins.
      # Anything else carries none. Mirrors affineOriginsOfExpr in the TS
      # reference 03-typecheck.ts.
      def affine_origins_of_expr(expr, env)
        expr = bare_this_as_property(expr)
        case expr
        when Identifier
          return @affine_aliases[expr.name].dup if @affine_aliases.key?(expr.name)

          t, found = env.lookup(expr.name)
          found && AFFINE_TYPES.include?(t) ? [expr.name] : []
        when PropertyAccessExpr
          AFFINE_TYPES.include?(@prop_types[expr.property]) ? ["prop:#{expr.property}"] : []
        when ArrayLiteralExpr
          (expr.elements || []).flat_map { |e| affine_origins_of_expr(e, env) }
        when TernaryExpr
          result = affine_origins_of_expr(expr.consequent, env)
          alternate = affine_origins_of_expr(expr.alternate, env)
          alternate.uniq.each do |origin|
            extra = alternate.count(origin) - result.count(origin)
            extra.times { result << origin } if extra > 0
          end
          result
        when CallExpr
          callee = expr.callee
          if callee.is_a?(Identifier) && callee.name == "toByteString" && (expr.args || []).length == 1
            affine_origins_of_expr(expr.args[0], env)
          else
            []
          end
        else
          []
        end
      end
    end
  end
end
