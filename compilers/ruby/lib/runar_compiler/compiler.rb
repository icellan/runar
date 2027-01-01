# frozen_string_literal: true

# Main compiler pipeline orchestrator.
#
# Reads source files or ANF IR JSON, runs the compilation pipeline, and produces
# a Runar artifact. Direct port of compilers/python/runar_compiler/compiler.py.

require "json"
require "time"
require "set"

require_relative "ir/types"
require_relative "ir/method_call_targets"
require_relative "frontend/sighash_directive"
require_relative "frontend/binding_variant_directive"
require_relative "frontend/embed_always_dce"
require_relative "script_code_params"

module RunarCompiler
  # -------------------------------------------------------------------------
  # Artifact types -- mirrors the TypeScript RunarArtifact schema
  # -------------------------------------------------------------------------

  # An ABI parameter.  +fixed_array+, when non-nil, carries the metadata for a
  # parameter that was re-grouped from expanded FixedArray siblings: element
  # type string, length, and the flat list of synthetic scalar names the SDK
  # uses to flatten/unflatten values across the underlying scalar slots.
  ABIParam = Struct.new(:name, :type, :fixed_array, keyword_init: true) do
    def initialize(name: "", type: "", fixed_array: nil)
      super
    end
  end

  ABIConstructor = Struct.new(:params, keyword_init: true) do
    def initialize(params: [])
      super
    end
  end

  ABIMethod = Struct.new(:name, :params, :is_public, :is_terminal, :uses_code_part, :sig_hash_type, :binding_variant,
                         keyword_init: true) do
    def initialize(name: "", params: [], is_public: false, is_terminal: nil, uses_code_part: nil, sig_hash_type: nil,
                   binding_variant: nil)
      super
    end
  end

  ABI = Struct.new(:constructor, :methods, keyword_init: true) do
    def initialize(constructor: ABIConstructor.new, methods: [])
      super
    end
  end

  # A stateful contract state field.  +fixed_array+, when non-nil, carries
  # metadata produced by the iterative re-grouper for a state field whose
  # underlying scalars were created by the FixedArray expansion pass.
  #   fixed_array[:element_type]     — element type string (may itself be "FixedArray<...>")
  #   fixed_array[:length]           — N (outer dimension)
  #   fixed_array[:synthetic_names]  — flat leaf names in declaration order
  #
  # +index+ is the declaration position among ALL (expanded) properties,
  # initialized ones included: ordering only, not a constructor-argument
  # position. +ctor_param_index+ (F-0182) is the position in
  # abi.constructor.params of the argument that seeds the field at deploy (its
  # position among the deploy-time properties, those with no initial value);
  # set exactly when +initial_value+ is nil.
  StateField = Struct.new(:name, :type, :index, :initial_value, :fixed_array, :ctor_param_index, keyword_init: true) do
    def initialize(name: "", type: "", index: 0, initial_value: nil, fixed_array: nil, ctor_param_index: nil)
      super
    end
  end

  ConstructorSlot = Struct.new(:param_index, :byte_offset, keyword_init: true) do
    def initialize(param_index: 0, byte_offset: 0)
      super
    end
  end

  Artifact = Struct.new(
    :version,
    :compiler_version,
    :contract_name,
    :parent_class,
    :abi,
    :script,
    :asm,
    :source_map,
    :ir,
    :state_fields,
    :constructor_slots,
    :code_sep_index_slots,
    :code_part_len_slots,
    :code_separator_index,
    :code_separator_indices,
    :raw_script_spans,
    :pq_pub_key_params,
    :script_code_params,
    :script_code_paths,
    :build_timestamp,
    :anf,
    :lean_certificate,
    keyword_init: true
  ) do
    def initialize(
      version: "",
      compiler_version: "",
      contract_name: "",
      parent_class: "",
      abi: ABI.new,
      script: "",
      asm: "",
      source_map: nil,
      ir: nil,
      state_fields: [],
      constructor_slots: [],
      code_sep_index_slots: [],
      code_part_len_slots: [],
      code_separator_index: nil,
      code_separator_indices: nil,
      raw_script_spans: nil,
      pq_pub_key_params: nil,
      script_code_params: nil,
      script_code_paths: nil,
      build_timestamp: "",
      anf: nil,
      lean_certificate: nil
    )
      super
    end
  end

  # The artifact build time, as an ISO-8601 second-resolution UTC string.
  #
  # Honours SOURCE_DATE_EPOCH (https://reproducible-builds.org/specs/source-date-epoch/):
  # when it holds a Unix seconds value that instant is stamped instead of the
  # clock, so two builds of the same source produce byte-identical artifacts.
  # Without it, the wall clock, exactly as before.
  #
  # R-212: the Go tier honoured this and the other six did not, so six of seven
  # artifacts could not be reproduced -- and reproducing the artifact is how
  # someone other than the author checks that a published locking script is what
  # the published source compiles to. A malformed value is ignored rather than
  # failing the build: the variable is an environment convention, not input.
  def self.build_timestamp
    raw = ENV.fetch("SOURCE_DATE_EPOCH", "").strip
    return Time.at(raw.to_i).utc.strftime("%Y-%m-%dT%H:%M:%SZ") if raw.match?(/\A\d+\z/)

    Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ")
  end

  SCHEMA_VERSION = "runar-v1.0.0-rc.1"
  COMPILER_VERSION = "1.0.0-rc.1-ruby"

  # -------------------------------------------------------------------------
  # CompilationError
  # -------------------------------------------------------------------------

  class CompilationError < StandardError; end

  # -------------------------------------------------------------------------
  # Frontend stub imports (filled in as parsers are ported)
  # -------------------------------------------------------------------------

  # Dispatch to the correct parser based on file extension.
  #
  # Returns a ParseResult-like object (from the frontend package).
  # GK-GAP-005: the nine .runar.* suffixes match ignoring ASCII case, any
  # other suffix is refused with the shared unsupported-extension diagnostic,
  # and no file name (nil or "") means the TypeScript surface.
  def self._parse_source(source, file_name)
    file_name = "contract.runar.ts" if file_name.nil? || file_name.empty?
    result = _parse_source_dispatch(source, file_name)
    # N-115: `10 > i` is `i < 10`; every later pass sees the canonical form.
    unless result.contract.nil?
      require_relative "frontend/loop_condition"
      Frontend::LoopCondition.normalize_contract(result.contract)
      # F-0284: later passes drop a method named +constructor+ by name.
      if result.errors.empty?
        result.contract.methods.each do |m|
          next unless m.name == "constructor"

          result.errors << Frontend::Diagnostic.new(message: Frontend::METHOD_NAMED_CONSTRUCTOR,
                                                    severity: Frontend::Severity::ERROR, loc: m.source_location)
        end
      end
    end
    result
  end
  private_class_method :_parse_source

  def self._parse_source_dispatch(source, file_name)
    # DoS-bound size guard. Reject oversized source BEFORE any
    # format-specific parser touches the input. Raises
    # InputLimits::SourceSizeExceededError on rejection. BUG-008 follow-up.
    require_relative "frontend/input_limits"
    Frontend::InputLimits.assert_source_bytes_under_limit(source)

    # X-0007: a lone CR is refused before any tokenizer sees it (see
    # InputLimits.lone_carriage_return_message). Not on .runar.py (X-0006
    # reads it as a line break).
    # X-0008: the separators VT, FF, NEL, U+2028 and U+2029 are refused on
    # every surface, .runar.py included (same scan, same position rule; the
    # lone-CR part stays off there).
    lone_cr_allowed = file_name.downcase.end_with?(*LONE_CR_EXEMPT_SURFACES)
    if lone_cr_allowed || file_name.downcase.end_with?(*LONE_CR_SURFACES)
      lone = Frontend::InputLimits.lone_cr_guard_result(source, lone_cr_allowed)
      return lone unless lone.nil?
    end

    # Fail-closed guard for the author-facing comment directives +@sighash+
    # (#123, per-method sighash type) and +@embedAlways+ (#109, readonly-field
    # DCE opt-out). Both are honored ONLY on the +.runar.ts+ surface (matching
    # the TypeScript reference); on the other 8 formats Ruby's parsers ignore
    # comments and would silently drop the directive, changing signing / DCE
    # semantics, so the guard fails closed there.
    directive_error = _unsupported_directive_error(source, file_name)
    unless directive_error.nil?
      require_relative "frontend/parse_result"
      require_relative "frontend/diagnostic"
      return Frontend::ParseResult.new(errors: [
        Frontend::Diagnostic.new(message: directive_error, severity: Frontend::Severity::ERROR),
      ])
    end

    lower = file_name.downcase
    if lower.end_with?(".runar.py")
      require_relative "frontend/parser_python"
      Frontend.parse_python(source, file_name)
    elsif lower.end_with?(".runar.ts")
      require_relative "frontend/parser_ts"
      require_relative "frontend/const_reassign"
      result = Frontend.parse_ts(source, file_name)
      # N-342: +const+ locals cannot be reassigned (+.runar.ts+ only).
      result.errors.concat(Frontend::ConstReassign.check(result.contract)) unless result.contract.nil?
      result
    elsif lower.end_with?(".runar.sol")
      require_relative "frontend/parser_sol"
      Frontend.parse_sol(source, file_name)
    elsif lower.end_with?(".runar.move")
      require_relative "frontend/parser_move"
      Frontend.parse_move(source, file_name)
    elsif lower.end_with?(".runar.go")
      require_relative "frontend/parser_go"
      Frontend.parse_go(source, file_name)
    elsif lower.end_with?(".runar.rs")
      require_relative "frontend/parser_rust"
      require_relative "frontend/const_reassign"
      result = Frontend.parse_rust(source, file_name)
      # N-344: an immutable +let+ (no +mut+) cannot be reassigned.
      result.errors.concat(Frontend::ConstReassign.check(result.contract)) unless result.contract.nil?
      result
    elsif lower.end_with?(".runar.rb")
      require_relative "frontend/parser_ruby"
      Frontend.parse_ruby(source, file_name)
    elsif lower.end_with?(".runar.zig")
      require_relative "frontend/parser_zig"
      require_relative "frontend/const_reassign"
      result = Frontend.parse_zig(source, file_name)
      # N-344: a +const+ local cannot be reassigned.
      result.errors.concat(Frontend::ConstReassign.check(result.contract)) unless result.contract.nil?
      result
    elsif lower.end_with?(".runar.java")
      require_relative "frontend/parser_java"
      Frontend.parse_java(source, file_name)
    else
      raise ArgumentError,
            "unsupported file extension: #{file_name} (expected .runar.ts, .runar.sol, .runar.move, " \
            ".runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)"
    end
  end
  private_class_method :_parse_source_dispatch

  # X-0007: the surfaces on which a lone carriage return (\r not followed by
  # \n) is refused. Most of their tokenizers ended a +//+ / +#+ comment at \n
  # only, so a lone CR after a comment hid the next statement (a checkSig
  # assert vanished from the script) while an editor showed it on its own
  # line; the seven tiers disagreed per format. On +.runar.go+ three tiers
  # compiled the text behind the comment, a public method included; a lone CR
  # inside a backtick raw literal, which Go discards, is refused there too
  # (F-0263, user decision). +.runar.py+ is absent (X-0006: a line break there).
  # Same list and message in all seven tiers (TS reference: 01-parse.ts
  # LONE_CR_SURFACES).
  LONE_CR_SURFACES = %w[.runar.ts .runar.sol .runar.move .runar.rs .runar.zig .runar.rb .runar.java .runar.go].freeze
  private_constant :LONE_CR_SURFACES
  # X-0008: a lone CR is allowed on this surface, the separators are not.
  LONE_CR_EXEMPT_SURFACES = %w[.runar.py].freeze
  private_constant :LONE_CR_EXEMPT_SURFACES

  # Non-TS extension -> [human-readable surface name, format doc, native
  # @sighash spelling, native @embedAlways spelling] for the shared guard
  # diagnostic (N-244, N-093). Same table as every other tier's guard.
  NON_TS_SURFACES = {
    ".runar.sol" => ["Solidity", "solidity", "the function modifier sighash(<FLAGS>)", "the property modifier embedAlways"],
    ".runar.move" => ["Move", "move", "the attribute #[sighash(<FLAGS>)]", "the attribute #[embed_always]"],
    ".runar.py" => ["Python", "python", '@public(sighash="<FLAGS>")', "the wrapper type EmbedAlways[T]"],
    ".runar.go" => ["Go DSL", "go", "the directive //runar:sighash <FLAGS>", 'the struct tag option runar:"readonly,embedAlways"'],
    ".runar.rs" => ["Rust", "rust", "the attribute #[sighash(<FLAGS>)]", "the attribute #[embed_always]"],
    ".runar.rb" => ["Ruby", "ruby", "runar_sighash '<FLAGS>'", "the prop option embed_always: true"],
    ".runar.zig" => ["Zig", "zig", 'the return type runar.Sighash("<FLAGS>")', "the type function runar.EmbedAlways(T)"],
    ".runar.java" => ["Java", "java", 'the annotation @Sighash("<FLAGS>")', "the annotation @EmbedAlways"],
  }.freeze
  private_constant :NON_TS_SURFACES

  # Detect the first unsupported author-facing COMMENT directive in +source+,
  # or nil when the source is clean. +@embedAlways+ is word-boundary matched
  # (\b) so an identifier like +sighashType+ does not trip the guard;
  # +@sighash+ is a plain substring match (N-244): N-039 made every occurrence
  # of the marker a directive, so a glued +@sighashSINGLE|FORKID+ is refused
  # too, with the message every tier shares.
  #
  # The comment directives are read ONLY on the +.runar.ts+ surface (matching
  # the TypeScript reference). The other 8 surfaces spell both directives
  # natively (N-093, user decision R38) and their parsers drop comments, so a
  # COMMENT directive there would be silently ignored: fail closed and name
  # the native spelling. None of the native spellings contains either marker.
  def self._unsupported_directive_error(source, file_name)
    lower = file_name.downcase
    # An unrecognised extension has no surface entry and is refused by the
    # dispatcher's unsupported-format error instead; .runar.ts is absent.
    entry = NON_TS_SURFACES.find { |ext, _| lower.end_with?(ext) }&.last
    return nil if entry.nil?

    surface, doc, sighash_spelling, embed_spelling = entry
    if source.include?("@sighash")
      return "@sighash directive (issue #123) is not supported as a comment by the #{surface} " \
             "surface parser; write it as #{sighash_spelling} (see docs/formats/#{doc}.md)"
    end

    if source =~ /@embedAlways\b/
      return "@embedAlways directive (issue #109) is not supported as a comment by the #{surface} " \
             "surface parser; write it as #{embed_spelling} (see docs/formats/#{doc}.md)"
    end

    # `@bindingVariant` (ports #170) has no native spelling on any non-TS
    # surface: every occurrence of the marker is refused.
    if source.include?(Frontend::BindingVariantDirective::MARKER)
      return Frontend::BindingVariantDirective.unsupported_message(surface)
    end

    nil
  end
  private_class_method :_unsupported_directive_error

  # Run validation on a parsed ContractNode.
  def self._validate(contract)
    require_relative "frontend/validator"
    Frontend.validate(contract)
  end
  private_class_method :_validate

  # Public parse-only entry point used by the conformance runner's
  # +--parser-only+ universal-frontend coverage check. Reads the source
  # file, dispatches to the format parser, and runs +Validate+. Raises
  # +CompilationError+ on parse / validate failures; on success returns the
  # validator's warning strings (CL-BUG-104 -- the CLI had no way to reach
  # them, so +--parse-only+ ran the validator and discarded everything it had
  # to say). An empty array means "parser ok, nothing to report".
  def self.parse_and_validate_only(source_path)
    # F-0810: the shared reader, so a failed read is the same
    # CompilationError ("reading source file: ...") as on every other entry.
    source = _read_file(source_path)
    parse_result = _parse_source(source, source_path)
    if parse_result.errors && !parse_result.errors.empty?
      raise CompilationError, "parse errors:\n  " + parse_result.error_strings.join("\n  ")
    end
    if parse_result.contract.nil?
      raise CompilationError, "no contract found in #{source_path}"
    end
    valid = _validate(parse_result.contract)
    if valid.errors && !valid.errors.empty?
      raise CompilationError, "validation errors:\n  " + valid.error_strings.join("\n  ")
    end
    valid.warning_strings
  end

  # Run type checking on a parsed ContractNode.
  def self._type_check(contract)
    require_relative "frontend/typecheck"
    Frontend.type_check(contract)
  end
  private_class_method :_type_check

  # Pass 3b: Expand FixedArray properties into scalar siblings before ANF
  # lowering.  Runs between typecheck and ANF-lower; see
  # +expand_fixed_arrays.rb+ for semantics.
  def self._expand_fixed_arrays(contract)
    require_relative "frontend/expand_fixed_arrays"
    require_relative "frontend/continuation_binding"
    # D25: a bound contract gains its hidden spent-outpoint state field here
    # (after typecheck, so user-facing arity rules never see it).
    Frontend.expand_fixed_arrays(Frontend::ContinuationBinding.inject(contract))
  end
  private_class_method :_expand_fixed_arrays

  # Lower a ContractNode to ANF IR.
  def self._lower_to_anf(contract)
    require_relative "frontend/anf_lower"
    require_relative "ir/loader"
    program = Frontend.lower_to_anf(contract)
    # N-071 on the source path too (Go's F-004): a terminal stateful method
    # gets no injected continuation assert, so nothing else enforces it.
    terminal_err = IR.terminal_assert_error(program)
    raise CompilationError, "IR validation: #{terminal_err}" if terminal_err

    program
  end
  private_class_method :_lower_to_anf

  # -------------------------------------------------------------------------
  # Backend stub imports
  # -------------------------------------------------------------------------

  # Constant folding: evaluate compile-time-known expressions (Pass 4.25).
  def self._fold_constants(program)
    require_relative "frontend/constant_fold"
    Frontend::ConstantFold.fold_constants_and_prune(program)
  end
  private_class_method :_fold_constants

  # Optimize EC operations in ANF IR (Pass 4.5).
  def self._optimize_ec(program)
    require_relative "frontend/anf_optimize"
    Frontend::ANFOptimize.optimize_ec(program)
  end
  private_class_method :_optimize_ec

  # F-326 (CX-GAP-020): a `_eliminate_dead_code` wrapper used to sit here,
  # documented as "Dead Code Elimination -- discrete named pass (Pass 4.75)"
  # that "runs as a safety net for any post-EC residual dead bindings". It
  # was called by neither pipeline entry point below, so it ran never and
  # guarded nothing.
  #
  # Where dead-binding elimination actually happens: frontend/anf_optimize.rb's
  # optimize_ec calls Frontend::DCE.eliminate_dead_bindings per method, but
  # only when the program contains EC calls -- see the
  # `return program unless any_changed` gate. A program with no EC calls is
  # not swept by this path at all.
  #
  # That gate mirrors the same early-exit DCE already has in the Python
  # (R-240) and TypeScript (R-194) tiers. Measured here too: forcing the
  # sweep to run unconditionally diverges this tier's golden/cross-tier
  # output for `all-readonly-cleanstack` (1 of 87 conformance fixtures --
  # see frontend/dce.rb for detail). A shared defect in DCE's
  # binding-removal rules (N-140), not a wiring gap to close here.
  #
  # `Frontend::DCE.eliminate_dead_code` (the whole-program entry) is still
  # used directly, on deep-copied probes, by `_collect_referenced_props`
  # below and by `Frontend::EmbedAlwaysDCE.collect_warnings`, to compute the
  # @embedAlways warning.

  # Stack lowering: ANF -> Stack IR.
  def self._lower_to_stack(program)
    require_relative "codegen/stack"
    Codegen.lower_to_stack(program)
  end
  private_class_method :_lower_to_stack

  # Peephole optimize a list of StackOps.
  def self._optimize_stack_ops(ops)
    require_relative "codegen/optimizer"
    Codegen.optimize_stack_ops(ops)
  end
  private_class_method :_optimize_stack_ops

  # Emit Bitcoin Script from Stack IR.
  def self._emit(stack_methods)
    require_relative "codegen/emit"
    Codegen.emit(stack_methods)
  end
  private_class_method :_emit

  # Load ANF IR from a JSON file.
  def self._load_ir(path)
    IR.load_ir_from_file(path)
  end
  private_class_method :_load_ir

  # Load ANF IR from raw JSON string/bytes.
  def self._load_ir_from_bytes(data)
    str = data.is_a?(String) ? data : data.encode("utf-8")
    IR.load_ir(str)
  end
  private_class_method :_load_ir_from_bytes

  # -------------------------------------------------------------------------
  # Compilation pipeline
  # -------------------------------------------------------------------------

  # Bake constructor arg values into ANF property initial_values.
  #
  # When args are provided they are validated before AND after baking so a
  # mistyped or mis-shaped +args+ fails loudly instead of silently baking
  # nothing and emitting OP_0 placeholder scripts that fail opaquely at
  # runtime. Rejects:
  #  (a) a positional array instead of a name-keyed record (Ruby is
  #      dynamically typed, so the natural `[value]` guess must be caught),
  #  (b) keys that match no contract property (typos),
  #  (c) a readonly property referenced by a method body left unbaked after
  #      applying the args (checked on a DCE'd probe so unreferenced
  #      readonlys stay allowed; the constructor's super() call is excluded).
  # The no-args placeholder path (nil / empty record) stays unchecked and
  # byte-identical.
  def self._apply_constructor_args(program, args)
    return if args.nil?

    # (a) Shape: must be a Hash. Checked BEFORE any `empty?` / `each_key` call,
    # so a non-record can neither take the placeholder path below nor raise
    # NoMethodError (F-0754).
    _assert_constructor_args_record!(program, args)

    # An empty *record* is the unchecked no-op placeholder path.
    return if args.empty?

    # (b) Unknown-key reject.
    prop_names_list = program.properties.map(&:name)
    args.each_key do |key|
      next if prop_names_list.include?(key)

      raise CompilationError,
            "constructorArgs key '#{key}' does not match any property of contract " \
            "'#{program.contract_name}' (properties: [#{prop_names_list.join(', ')}]). " \
            "Nothing would be baked for this key."
    end

    # (d) Value kind / width check (F-101), in property declaration order.
    type_errors = program.properties.filter_map do |prop|
      _constructor_arg_type_error(prop.name, prop.type, args[prop.name]) if args.key?(prop.name)
    end
    raise CompilationError, type_errors.join("; ") unless type_errors.empty?

    # (e) A FixedArray is baked whole or not at all (F-0755).
    partial = _find_partially_baked_fixed_arrays(program, args)
    raise CompilationError, partial.join("; ") unless partial.empty?

    # Bake values into ANF property initial_values.
    program.properties.each do |prop|
      prop.initial_value = args[prop.name] if args.key?(prop.name)
    end

    # (c) Unbaked-referenced-readonly reject.
    unbaked = _find_unbaked_referenced_readonly(program)
    raise CompilationError, unbaked.join("; ") unless unbaked.empty?
  end
  private_class_method :_apply_constructor_args

  # F-0754: constructor_args is a name-keyed record (a Hash) or nil. Shared by
  # _apply_constructor_args and compile_from_program so neither inspects
  # emptiness of a value that is not a record. A positional array keeps its own
  # diagnostic (the natural `[value]` guess).
  def self._assert_constructor_args_record!(program, args)
    return if args.nil? || args.is_a?(Hash)

    if args.is_a?(Array)
      prop_names = program.properties.map(&:name).join(", ")
      example = program.properties.empty? ? "propName" : program.properties.first.name
      raise CompilationError,
            "constructorArgs must be a record keyed by property name, not a positional array. " \
            "Contract '#{program.contract_name}' properties: [#{prop_names}]. " \
            "Example: { #{example}: <value> }"
    end

    raise CompilationError,
          "constructorArgs must be a record keyed by property name (a Hash), got #{args.class}. " \
          "Contract '#{program.contract_name}' properties: [#{program.properties.map(&:name).join(', ')}]."
  end
  private_class_method :_assert_constructor_args_record!

  # F-0755: pass 3b expands a FixedArray property into scalar leaves (board__0,
  # board__1, ...), and constructorArgs is keyed by those leaf names. Supplying
  # only some leaves of one array passed every other bake check, then artifact
  # assembly dropped the initialised leaves from the constructor ABI and the
  # regrouper blamed the IR ("malformed synthetic-array chain"). Refuse it here,
  # before anything is baked, naming the logical array and the missing leaves.
  # A leaf already initialised (a source initializer) counts as supplied, so an
  # array whose other leaves already carry values may be overridden leaf by leaf.
  #
  # @return [Array<String>] error messages (empty when valid)
  def self._find_partially_baked_fixed_arrays(program, args)
    groups = {}
    program.properties.each do |prop|
      chain = _normalise_chain(prop.synthetic_array_chain)
      next if chain.empty?

      (groups[chain.first[:base]] ||= []) << prop
    end
    groups.filter_map do |root, leaves|
      next unless leaves.any? { |l| args.key?(l.name) }

      missing = leaves.reject { |l| args.key?(l.name) || !l.initial_value.nil? }
      next if missing.empty?

      supplied = leaves.select { |l| args.key?(l.name) }.map(&:name)
      "constructorArgs bakes only part of FixedArray '#{root}' (supplied: #{supplied.join(', ')}; " \
        "missing: #{missing.map(&:name).join(', ')}). A FixedArray is baked whole or not at all: " \
        "provide a value for every leaf (#{leaves.map(&:name).join(', ')}) or for none."
    end
  end
  private_class_method :_find_partially_baked_fixed_arrays

  # F-101: the diagnostic for a constructorArgs value that does not match its
  # property's declared type, or nil when it matches. Stack lowering pushes
  # whatever it is handed -- `true` as OP_1, `42` as a 1-byte number, a 6-byte
  # hex string as a 6-byte push -- so without this a wrong-typed value where a
  # 20-byte hash belongs compiles cleanly into an unspendable script. Message
  # text is shared verbatim with the TypeScript reference
  # (`constructorArgTypeError` in packages/runar-compiler/src/index.ts).
  def self._constructor_arg_type_error(name, type, value)
    require_relative "frontend/typecheck"
    require_relative "codegen/stack"

    is_bool = value == true || value == false
    is_int = value.is_a?(Integer)
    hex_len = value.length / 2 if value.is_a?(String) && value.length.even? && value.match?(/\A[0-9a-fA-F]*\z/)

    if Frontend.bigint_family?(type)
      expected = "an integer"
      ok = is_int
    elsif type == "boolean"
      expected = "a boolean"
      ok = is_bool
    elsif Frontend.byte_family?(type)
      width = Codegen.fixed_width_state_bytes(type)
      if width.positive?
        expected = "exactly #{width} bytes of hex"
        ok = hex_len == width
      else
        expected = "a hex string"
        ok = !hex_len.nil?
      end
    else
      return "constructorArgs value for property '#{name}' (#{type}) cannot be baked: " \
             "unsupported property type."
    end
    return nil if ok

    got = if is_bool then "a boolean"
          elsif is_int then "an integer"
          elsif hex_len then "#{hex_len} bytes of hex"
          elsif value.is_a?(String) then "a non-hex string"
          else "an unsupported value"
          end
    "constructorArgs value for property '#{name}' (#{type}) must be #{expected}, " \
      "got #{got}. Baking it would silently put the wrong value in the locking script."
  end
  private_class_method :_constructor_arg_type_error

  # After baking constructor args, find readonly properties that are
  # REFERENCED by at least one method body but still have no baked
  # initial_value. Such properties would be emitted as OP_0 placeholders,
  # making the compiled script fail opaquely at runtime.
  #
  # @return [Array<String>] error messages (empty when valid)
  def self._find_unbaked_referenced_readonly(program)
    referenced = _collect_referenced_props(program)
    errors = []
    program.properties.each do |prop|
      next unless prop.readonly && prop.initial_value.nil? && referenced.include?(prop.name)

      errors << "readonly property '#{prop.name}' is referenced by a method but has no value " \
                "after baking constructorArgs -- the emitted script would carry an OP_0 " \
                "placeholder that fails at runtime. Provide '#{prop.name}' in constructorArgs " \
                "(or give the property an initializer)."
    end
    errors
  end
  private_class_method :_find_unbaked_referenced_readonly

  # Collect the property names actually referenced by method bodies.
  #
  # The raw ANF may load properties that later prove dead; only after
  # dead-binding elimination do the surviving +load_prop+ nodes reflect real
  # references. DCE mutates +method.body+ in place, so it runs on a throwaway
  # probe whose methods carry duplicated body arrays (the binding objects are
  # only read by DCE, never mutated), leaving the main pipeline untouched.
  #
  # @return [Set<String>]
  def self._collect_referenced_props(program)
    require_relative "frontend/dce"
    probe = IR::ANFProgram.new(
      contract_name: program.contract_name,
      properties: program.properties,
      methods: program.methods.map do |m|
        IR::ANFMethod.new(name: m.name, params: m.params, body: m.body.dup, is_public: m.is_public)
      end,
      parent_class: program.parent_class
    )
    Frontend::DCE.eliminate_dead_code(probe)

    referenced = Set.new
    probe.methods.each do |method|
      # The constructor's super(...) call references every property but is
      # never emitted as script code -- only real method bodies count.
      next if method.name == "constructor"

      _collect_load_prop_refs(method.body, referenced)
    end
    referenced
  end
  private_class_method :_collect_referenced_props

  # Recursively collect +load_prop+ property names from ANF bindings,
  # recursing only through if(then/else) + loop(body).
  def self._collect_load_prop_refs(bindings, out)
    bindings.each do |binding|
      v = binding.value
      case v.kind
      when "load_prop"
        out.add(v.name)
      when "if"
        _collect_load_prop_refs(v.then || [], out)
        _collect_load_prop_refs(v.else_ || [], out)
      when "loop"
        _collect_load_prop_refs(v.body || [], out)
      end
    end
  end
  private_class_method :_collect_load_prop_refs

  # Read an ANF IR JSON file and compile it to a Runar artifact.
  #
  # @param ir_path [String] path to ANF IR JSON file
  # @param disable_constant_folding [Boolean] skip constant folding pass
  # @return [Artifact]
  # Constant folding is a source-pipeline optimization; never re-run it on
  # already-lowered ANF IR. Re-folding pre-lowered IR rewrites bin_ops to
  # constants but leaves the now-dead operand bindings (the fold does no
  # dead-binding elimination), which stack-lowering emits as wasteful push+drop
  # sequences — diverging from the fold-OFF goldens and from the Zig tier, whose
  # compileFromIR never folds IR input. Force folding off here; peephole still folds.
  def self.compile_from_ir(ir_path, disable_constant_folding: false, constructor_args: nil)
    program = _load_ir(ir_path)
    _compile_from_program(program, disable_constant_folding: true, constructor_args: constructor_args, ir_input: true)
  end

  # Compile from raw ANF IR JSON bytes.
  #
  # @param data [String] raw ANF IR JSON
  # @param disable_constant_folding [Boolean] skip constant folding pass
  # @return [Artifact]
  def self.compile_from_ir_bytes(data, disable_constant_folding: false, constructor_args: nil)
    program = _load_ir_from_bytes(data)
    _compile_from_program(program, disable_constant_folding: true, constructor_args: constructor_args, ir_input: true)
  end

  # Compile a parsed ANF program to a Runar artifact.
  #
  # @param program [IR::ANFProgram] the ANF program
  # @param disable_constant_folding [Boolean] skip constant folding pass
  # @param constructor_args [Hash, nil] property values to bake. N-095: validated
  #   and baked as the source pipeline does (and TS compileFromANF / Rust F-103),
  #   before folding and the EC optimizer. The caller's program is not mutated.
  #
  # F-0251: the program is first held to the IR loader's rules
  # (IR.checked_program), so a caller-built program is refused as the same
  # program read from an IR file is, and the program those rules were run on is
  # the one compiled. The IR and source entry points call
  # _compile_from_program: the loader has run these rules already, and the
  # source path's ANF comes from this tier's own frontend.
  # @return [Artifact]
  def self.compile_from_program(program, disable_constant_folding: false, constructor_args: nil)
    require_relative "ir/loader"
    _compile_from_program(IR.checked_program(program), disable_constant_folding: disable_constant_folding,
                                   constructor_args: constructor_args, ir_input: true)
  end

  # @param ir_input [Boolean] true for a program that did not come from this
  #   tier's frontend: runs F-0164 S1 (unique property names) after stack
  #   lowering.
  # @return [Artifact]
  def self._compile_from_program(program, disable_constant_folding: false, constructor_args: nil, ir_input: false)
    # F-0173: a method_call must name a private method (or getStateScript).
    # Run on the source path too (see ir/method_call_targets.rb).
    IR::MethodCallTargets.assert!(program)

    _assert_constructor_args_record!(program, constructor_args)
    unless constructor_args.nil? || constructor_args.empty?
      program = program.dup
      program.properties = program.properties.map(&:dup)
      _apply_constructor_args(program, constructor_args)
    end

    # Pass 4.25: Constant folding (on by default)
    program = _fold_constants(program) unless disable_constant_folding

    # Pass 4.5: EC optimization (delegates internally to frontend/dce.rb
    # for dead-binding cleanup — see Frontend::ANFOptimize.eliminate_dead_bindings).
    program = _optimize_ec(program)

    # Pass 5: Stack lowering
    stack_methods = _lower_to_stack(program)

    # F-0164 S1 (IR input only): unique property names, after lowering so a
    # refusal lowering raises (an unknown builtin such as bn254MultiPairing3)
    # keeps its own message. S2 runs in the IR loader.
    IR::RefScope.assert_unique_property_names!(program) if ir_input
    # F-0408: no PubKey parameter is copied while its width gate is left out.
    Codegen.assert_ir_pubkey_width_gates!(program) if ir_input
    # F-0987: no local stands in for a property.
    IR::RefScope.assert_local_names!(program) if ir_input
    IR::RefScope.assert_method_call_objects!(program) if ir_input
    # S5: no property write is missing from its if's results.
    IR::RefScope.assert_if_results!(program) if ir_input

    # Peephole optimization -- runs on Stack IR before emission.
    stack_methods.each do |sm|
      sm[:ops] = _optimize_stack_ops(sm[:ops])
    end

    # Pass 6: Emit
    emit_result = _emit(stack_methods)

    _assemble_artifact(
      program,
      emit_result.script_hex,
      emit_result.script_asm,
      emit_result.constructor_slots,
      emit_result.code_separator_index,
      emit_result.code_separator_indices,
      code_sep_index_slots: emit_result.code_sep_index_slots,
      code_part_len_slots: emit_result.code_part_len_slots,
      source_map: emit_result.source_map,
      raw_script_spans: emit_result.raw_script_spans,
      stack_methods: stack_methods
    )
  end
  private_class_method :_compile_from_program

  # Compile a source file through all passes to a Runar artifact.
  #
  # Supports .runar.ts, .runar.sol, .runar.move, .runar.go, .runar.rs,
  # .runar.py, .runar.rb, and .runar.zig extensions (dispatched by file extension).
  #
  # @param source_path [String] path to the source file
  # @param disable_constant_folding [Boolean] skip constant folding pass
  # @param constructor_args [Hash, nil] constructor argument overrides
  # @return [Artifact]
  #
  # Warning-severity validator diagnostics are discarded: a single return
  # value has nowhere to put them. A caller that wants to surface them --
  # the CLI does -- must use .compile_from_source_collecting_warnings.
  def self.compile_from_source(source_path, disable_constant_folding: false, constructor_args: nil)
    artifact, = compile_from_source_collecting_warnings(
      source_path,
      disable_constant_folding: disable_constant_folding,
      constructor_args: constructor_args
    )
    artifact
  end

  # .compile_from_source plus the validator warnings it would discard.
  #
  # CL-BUG-104: cli.rb called .compile_from_source, so every warning the
  # validator produced died inside the compile call and the contract author
  # got silence. Error handling is unchanged -- same CompilationError
  # messages, same stop-at-first-failure ordering.
  #
  # @return [Array(Artifact, Array<String>)]
  def self.compile_from_source_collecting_warnings(source_path, disable_constant_folding: false,
                                                   constructor_args: nil)
    source = _read_file(source_path)

    # Pass 1: Parse
    parse_result = _parse_source(source, source_path)
    if parse_result.errors.any?
      raise CompilationError, "parse errors:\n  #{parse_result.error_strings.join("\n  ")}"
    end
    if parse_result.contract.nil?
      raise CompilationError, "no contract found in #{source_path}"
    end

    # Pass 2: Validate
    valid_result = _validate(parse_result.contract)
    if valid_result.errors.any?
      raise CompilationError, "validation errors:\n  #{valid_result.error_strings.join("\n  ")}"
    end
    warnings = valid_result.warning_strings

    # Pass 3: Type check
    tc_result = _type_check(parse_result.contract)
    if tc_result.errors.any?
      raise CompilationError, "type check errors:\n  #{tc_result.error_strings.join("\n  ")}"
    end

    # Pass 3b: Expand FixedArray properties into scalar siblings.
    expand_result = _expand_fixed_arrays(parse_result.contract)
    if expand_result.errors.any?
      raise CompilationError, "fixed-array expansion errors:\n  #{expand_result.error_strings.join("\n  ")}"
    end
    expanded_contract = expand_result.contract

    # Pass 4: ANF lowering
    program = _lower_to_anf(expanded_contract)

    # Bake constructor args into ANF properties.
    _apply_constructor_args(program, constructor_args)

    # R-237: the issue-#109 notice for a readonly field DCE drops. Four tiers
    # already emitted it and this one did not, so an author whose field
    # silently vanished from the locking script heard about it from ts, go,
    # zig and java and not from here.
    warnings += Frontend::EmbedAlwaysDCE.collect_warnings(expanded_contract, program)

    # Feed into existing compilation pipeline (passes 4.25-6)
    artifact = _compile_from_program(program, disable_constant_folding: disable_constant_folding)
    [artifact, warnings]
  end

  # Run passes 1-4 on a source file and return the ANF program.
  #
  # @param source_path [String] path to the source file
  # @param disable_constant_folding [Boolean] skip constant folding pass
  # @param constructor_args [Hash, nil] constructor argument overrides
  # @return [IR::ANFProgram]
  def self.compile_source_to_ir(source_path, disable_constant_folding: false, constructor_args: nil)
    program, = compile_source_to_ir_collecting_warnings(
      source_path,
      disable_constant_folding: disable_constant_folding,
      constructor_args: constructor_args
    )
    program
  end

  # .compile_source_to_ir plus the warnings it would discard: the same set
  # .compile_from_source_collecting_warnings reports (validator warnings and
  # the issue-#109 DCE notice, from the same expanded contract and lowered
  # program).
  #
  # F-220: cli.rb's --emit-ir used .compile_source_to_ir, so every warning
  # (the H2 locktime-bypass advisory among them) was dropped on that path.
  #
  # @return [Array(IR::ANFProgram, Array<String>)]
  def self.compile_source_to_ir_collecting_warnings(source_path, disable_constant_folding: false,
                                                    constructor_args: nil)
    source = _read_file(source_path)

    parse_result = _parse_source(source, source_path)
    if parse_result.errors.any?
      raise CompilationError, "parse errors:\n  #{parse_result.error_strings.join("\n  ")}"
    end
    if parse_result.contract.nil?
      raise CompilationError, "no contract found in #{source_path}"
    end

    valid_result = _validate(parse_result.contract)
    if valid_result.errors.any?
      raise CompilationError, "validation errors:\n  #{valid_result.error_strings.join("\n  ")}"
    end
    warnings = valid_result.warning_strings

    tc_result = _type_check(parse_result.contract)
    if tc_result.errors.any?
      raise CompilationError, "type check errors:\n  #{tc_result.error_strings.join("\n  ")}"
    end

    # Pass 3b: Expand FixedArray properties before ANF lowering.
    expand_result = _expand_fixed_arrays(parse_result.contract)
    if expand_result.errors.any?
      raise CompilationError, "fixed-array expansion errors:\n  #{expand_result.error_strings.join("\n  ")}"
    end
    expanded_contract = expand_result.contract

    program = _lower_to_anf(expanded_contract)

    # Bake constructor args into ANF properties.
    _apply_constructor_args(program, constructor_args)

    warnings += Frontend::EmbedAlwaysDCE.collect_warnings(expanded_contract, program)

    # Pass 4.25: Constant folding (on by default)
    program = _fold_constants(program) unless disable_constant_folding

    # Pass 4.5: EC optimization (delegates internally to frontend/dce.rb
    # for dead-binding cleanup).
    program = _optimize_ec(program)

    [program, warnings]
  end

  # -------------------------------------------------------------------------
  # FixedArray re-grouping
  # -------------------------------------------------------------------------
  #
  # Pass 3b (+expand_fixed_arrays+) expands a property like
  # +board: FixedArray<bigint, 9>+ into 9 scalar siblings +board__0..board__8+.
  # For nested arrays +grid: FixedArray<FixedArray<bigint, 2>, 2>+ it expands
  # into 4 scalar leaves +grid__0__0..grid__1__1+.  The downstream ANF, stack,
  # and emit passes operate purely on those scalars.
  #
  # For the user-facing ABI and state-field list we re-group those synthetic
  # siblings back into a single logical entry tagged +fixed_array+ so the SDK
  # can present the array-shaped API — including nested arrays, which it
  # exposes as nested arrays.
  #
  # Grouping is marker-driven, NOT pattern-driven: every participating entry
  # must carry a +synthetic_array_chain+ attached at expansion time.  A user
  # contract with hand-named +user__0+, +user__1+, +user__2+ properties of the
  # same type will NOT be re-grouped because the marker is missing.
  #
  # The regrouper runs iteratively: each pass collapses one level of the
  # innermost FixedArray (peeling one entry off the end of every chain) and
  # wraps the resulting group's type in one more +FixedArray<...,N>+ layer.
  # Repeat until no entry has any remaining chain.

  # Internal representation of a field going through the regrouping loop.
  # All hash values; no external visibility.
  #   :name           — current user-facing field name
  #   :type           — current type string (already FixedArray<...> once grouped)
  #   :chain          — remaining chain entries, outermost first, innermost at -1
  #   :initial_value  — optional current value (possibly nested array)
  #   :fixed_array    — current grouping metadata hash or nil
  #   :index          — source declaration index (state fields only)
  def self._regroup_one_pass(entries)
    out = []
    changed = false
    i = 0
    while i < entries.length
      entry = entries[i]
      chain = entry[:chain] || []
      if chain.empty?
        out << entry
        i += 1
        next
      end

      marker = chain[-1]
      if marker[:index] != 0
        # R-289: a sibling reaching the head of the loop has no run head before
        # it -- the head consumes its whole run and advances past it, so an
        # index != 0 here means the chain was not written by pass 3b. Emitting
        # it as a scalar publishes an ABI the SDK reads as N independent fields
        # instead of one array, with no diagnostic.
        raise ArgumentError,
              "malformed synthetic-array chain on #{entry[:name].inspect}: element " \
              "#{marker[:index]} of #{marker[:base].inspect} appears without the " \
              "element 0 that starts its run. Synthetic-array chains are written by " \
              "the expand-fixed-arrays pass; this IR did not come from it"
      end

      # Greedily extend the run: every follower must share innermost
      # {base, length}, carry the expected index = k, and match the current
      # type so runs of mixed-type children cannot spuriously collapse.
      run = [entry]
      k = 1
      j = i + 1
      while j < entries.length && k < marker[:length]
        nxt = entries[j]
        nchain = nxt[:chain] || []
        break if nchain.empty?

        m2 = nchain[-1]
        break unless m2[:base] == marker[:base] &&
                     m2[:length] == marker[:length] &&
                     m2[:index] == k &&
                     nxt[:type] == entry[:type]

        # F-0756: the grouped entry inherits the head's remaining (outer) chain,
        # so a follower whose outer markers differ would have its ancestry
        # dropped and be folded into the head's array. Pass 3b never writes
        # that; refuse it here rather than publish one field for two arrays.
        if nchain[0..-2] != chain[0..-2]
          raise ArgumentError,
                "malformed synthetic-array chain on #{nxt[:name].inspect}: element " \
                "#{m2[:index]} of #{marker[:base].inspect} has an outer marker that differs " \
                "from the one on #{entry[:name].inspect}, which starts the run. " \
                "Synthetic-array chains are written by the expand-fixed-arrays pass; " \
                "this IR did not come from it"
        end

        run << nxt
        k += 1
        j += 1
      end

      if run.length != marker[:length]
        # R-289: a well-formed expansion always emits all N siblings
        # contiguously, so a short run means the chain was not written by pass
        # 3b. Leaving them ungrouped published an ABI the SDK reads as N
        # independent fields instead of one array -- a wrong state layout from
        # an artifact the compiler called valid.
        raise ArgumentError,
              "malformed synthetic-array chain on #{entry[:name].inspect}: " \
              "#{marker[:base].inspect} declares #{marker[:length]} elements but the " \
              "contiguous run has #{run.length}. " \
              "Synthetic-array chains are written by the expand-fixed-arrays pass; " \
              "this IR did not come from it"
      end

      inner_type = entry[:type]
      grouped_type = "FixedArray<#{inner_type}, #{marker[:length]}>"

      # Flatten synthetic names so the grouped entry's list is the flat
      # leaf list (already-grouped children carry their own flat list).
      synthetic_names = []
      run.each do |e|
        if e[:fixed_array]
          synthetic_names.concat(e[:fixed_array][:synthetic_names])
        else
          synthetic_names << e[:name]
        end
      end

      collapsed_init = nil
      all_have_init = run.all? { |e| !e[:initial_value].nil? }
      collapsed_init = run.map { |e| e[:initial_value] } if all_have_init

      grouped = {
        name: marker[:base],
        type: grouped_type,
        chain: chain[0..-2],
        fixed_array: {
          element_type: inner_type,
          length: marker[:length],
          synthetic_names: synthetic_names
        },
        index: run[0][:index]
      }
      grouped[:initial_value] = collapsed_init unless collapsed_init.nil?

      out << grouped
      i = j
      changed = true
    end
    [out, changed]
  end
  private_class_method :_regroup_one_pass

  # Iteratively regroup synthetic FixedArray runs until no entry has any
  # remaining chain.  Returns the final entries array.
  def self._regroup_synthetic_runs(entries)
    current = entries
    1024.times do
      new_entries, changed = _regroup_one_pass(current)
      current = new_entries
      return current unless changed
    end
    raise "regroup_synthetic_runs: exceeded iteration cap (pathological chain nesting?)"
  end
  private_class_method :_regroup_synthetic_runs

  # Normalise a chain entry which may be keyed with symbols (when coming from
  # the Ruby AST/ANF) or strings (when coming from a JSON-loaded ANF IR).
  def self._normalise_chain(chain)
    return [] if chain.nil? || chain.empty?

    chain.map do |e|
      if e.is_a?(Hash)
        {
          base: e[:base] || e["base"],
          index: e[:index] || e["index"] || 0,
          length: e[:length] || e["length"]
        }
      else
        e
      end
    end
  end
  private_class_method :_normalise_chain

  # F-0182: the abi.constructor.params position of the argument that seeds
  # the property at +index+: the deploy-time properties (no initial value)
  # declared before it, counting the expanded leaves of one FixedArray
  # (consecutive properties whose outermost chain level names the same base)
  # as ONE grouped parameter. No source frontend makes a FixedArray
  # deploy-time, so the grouping only matters for a hand-built IR.
  def self._ctor_param_index_of(props, index)
    base = lambda do |j|
      first = _normalise_chain(props[j].synthetic_array_chain).first
      next nil if first.nil?

      first.is_a?(Hash) ? first[:base] : first.base
    end
    n = 0
    [index, props.length].min.times do |j|
      next unless props[j].initial_value.nil?

      b = base.call(j)
      next if !b.nil? && j.positive? && props[j - 1].initial_value.nil? && base.call(j - 1) == b

      n += 1
    end
    n
  end
  private_class_method :_ctor_param_index_of

  # -------------------------------------------------------------------------
  # Artifact assembly
  # -------------------------------------------------------------------------

  # PQ-F1: the public-key length each post-quantum verifier's compiled script
  # splits its pk operand into: WOTS+ pubSeed(32)||pkRoot(32), SLH-DSA
  # PK.seed(n)||PK.root(n) with n = 16 / 24 / 32.
  PQ_PUBKEY_BYTES = {
    "verifyWOTS" => 64,
    "verifyWOTSPlus" => 104,
    "verifySLHDSA_SHA2_128s" => 32,
    "verifySLHDSA_SHA2_128f" => 32,
    "verifySLHDSA_SHA2_192s" => 48,
    "verifySLHDSA_SHA2_192f" => 48,
    "verifySLHDSA_SHA2_256s" => 64,
    "verifySLHDSA_SHA2_256f" => 64,
  }.freeze

  # PQ-F1: `pqPubKeyParams` from the final ANF, exactly as the TS reference
  # (packages/runar-ir-schema/src/pq-pubkey.ts): every method, nested if /
  # loop bodies, `@ref:` aliases, pk = the verifier call's third arg; kept to
  # constructor params, deduplicated on (name, scheme), sorted by (index, scheme).
  def self._pq_pub_key_params(program, ctor_names)
    out = []
    seen = {}
    program.methods.each do |m|
      prop_of = {}
      walk = lambda do |bindings|
        (bindings || []).each do |b|
          v = b.value
          case v.kind
          when "load_prop"
            prop_of[b.name] = v.name unless v.name.nil?
          when "load_const"
            sv = v.const_string.nil? ? (v.raw_value.is_a?(String) ? v.raw_value : nil) : v.const_string
            if sv.is_a?(String) && sv.start_with?("@ref:")
              target = prop_of[sv.sub("@ref:", "")]
              prop_of[b.name] = target unless target.nil?
            end
          when "call"
            want = PQ_PUBKEY_BYTES[v.func]
            args = v.args || []
            prop = args.length > 2 ? prop_of[args[2]] : nil
            idx = prop.nil? ? nil : ctor_names.index(prop)
            if want && idx && !seen[[prop, v.func]]
              seen[[prop, v.func]] = true
              out << { "index" => idx, "name" => prop, "scheme" => v.func, "length" => want }
            end
          end
          walk.call(v.then)
          walk.call(v.else_)
          walk.call(v.body)
        end
      end
      walk.call(m.body)
    end
    out.sort_by { |e| [e["index"], e["scheme"]] }
  end
  private_class_method :_pq_pub_key_params

  # Build the final output artifact from the compilation products.
  def self._uses_all_variant?(program, body)
    seen = {}
    # N-264: nesting adds up across the helpers, so keep a work list instead of recursing.
    pending = [body]
    until pending.empty?
      (pending.pop || []).each do |b|
        v = b.value
        case v.kind
        when "check_preimage" then return true if v.binding_variant == "all"
        when "if" then pending.push(v.then, v.else_)
        when "loop" then pending.push(v.body)
        when "method_call"
          next if seen[v.method]

          seen[v.method] = true
          helper = program.methods.find { |m| m.name == v.method && !m.is_public }
          pending.push(helper.body) unless helper.nil?
        end
      end
    end
    false
  end

  def self._assemble_artifact(
    program,
    script_hex,
    script_asm,
    constructor_slots,
    code_separator_index = -1,
    code_separator_indices = nil,
    code_sep_index_slots: [],
    code_part_len_slots: [],
    source_map: nil,
    raw_script_spans: nil,
    stack_methods: nil,
    include_ir: false,
    include_source_map: true
  )
    # Build ABI
    # Initialized properties are excluded from constructor params -- they
    # get their values from the initializer, not from the caller.
    ctor_entries = []
    program.properties.each do |prop|
      next unless prop.initial_value.nil?

      ctor_entries << {
        name: prop.name,
        type: prop.type,
        chain: _normalise_chain(prop.synthetic_array_chain)
      }
    end
    regrouped_ctor = _regroup_synthetic_runs(ctor_entries)
    constructor_params = regrouped_ctor.map do |e|
      p = ABIParam.new(name: e[:name], type: e[:type])
      if e[:fixed_array]
        p.fixed_array = {
          element_type: e[:fixed_array][:element_type],
          length: e[:fixed_array][:length],
          synthetic_names: e[:fixed_array][:synthetic_names]
        }
      end
      p
    end

    # Build state fields for stateful contracts
    # index = declaration position among ALL (expanded) properties, initialized
    # ones included (ordering only); the constructor-argument position is
    # ctor_param_index (F-0182), set below.
    state_entries = []
    program.properties.each_with_index do |prop, i|
      next if prop.readonly

      entry = {
        name: prop.name,
        type: prop.type,
        chain: _normalise_chain(prop.synthetic_array_chain),
        index: i
      }
      entry[:initial_value] = prop.initial_value unless prop.initial_value.nil?
      state_entries << entry
    end
    regrouped_state = _regroup_synthetic_runs(state_entries)
    state_fields = regrouped_state.map do |e|
      sf = StateField.new(name: e[:name], type: e[:type], index: e[:index] || 0)
      if e[:initial_value].nil?
        sf.ctor_param_index = _ctor_param_index_of(program.properties, sf.index)
      else
        sf.initial_value = e[:initial_value]
      end
      if e[:fixed_array]
        sf.fixed_array = {
          element_type: e[:fixed_array][:element_type],
          length: e[:fixed_array][:length],
          synthetic_names: e[:fixed_array][:synthetic_names]
        }
      end
      sf
    end

    # N-139: statefulness follows parent_class (the TS reference rule for
    # isTerminal and anf), so a StatefulSmartContract with zero mutable fields
    # keeps both. An IR input without parentClass falls back to state_fields.
    is_stateful =
      if program.parent_class.nil? || program.parent_class.empty?
        !state_fields.empty?
      else
        program.parent_class == "StatefulSmartContract"
      end

    # Build method ABIs (exclude constructor -- it's in abi.constructor, not methods)
    methods = []
    program.methods.each do |method|
      next if method.name == "constructor"

      # N-360: a reassigned property-named public param is bound in the ANF
      # under its `<name>@local` slot; the ABI keeps the source name the
      # caller passes.
      params = method.params.map do |p|
        name = method.is_public && p.name.end_with?("@local") ? p.name.delete_suffix("@local") : p.name
        ABIParam.new(name: name, type: p.type)
      end

      # For stateful contracts, mark public methods without a continuation as
      # terminal. N-038: a SIGHASH_SINGLE method continues without _changePKH,
      # so its continuation is read off the IR (the --ir scaffolding shape).
      is_terminal = nil
      if is_stateful && method.is_public
        has_change = method.params.any? { |p| p.name == "_changePKH" }
        is_terminal = true unless has_change || IR::StatefulScaffold.shape(program, method)[0]
      end

      # Propagate the authoritative _codePart decision from stack-lowering into
      # the ABI so the SDK supplies _codePart for terminal var-length reads (#100).
      uses_code_part = nil
      sm_match = stack_methods&.find { |sm| sm[:name] == method.name }
      uses_code_part = true if sm_match && sm_match[:uses_code_part]

      # Issue #123: carry a non-default @sighash mode into the ABI so the SDK
      # builds the BIP-143 preimage under the same flags the covenant expects.
      # Omitted for the default (0x41) → existing artifacts are byte-identical.
      sig_hash_type = nil
      if method.is_public && method.respond_to?(:sighash_type) &&
         !method.sighash_type.nil? && method.sighash_type != Frontend::SighashDirective::SIGHASH_DEFAULT
        sig_hash_type = method.sighash_type
      end

      methods << ABIMethod.new(
        name: method.name,
        params: params,
        is_public: method.is_public,
        is_terminal: is_terminal,
        uses_code_part: uses_code_part,
        sig_hash_type: sig_hash_type,
        # F-0901: only a transaction with nVersion > 1 can satisfy the `all`
        # construction, so the SDK builds version 2 for this method.
        binding_variant: method.is_public && _uses_all_variant?(program, method.body) ? "all" : nil
      )
    end

    cs_index = code_separator_index >= 0 ? code_separator_index : nil
    cs_indices = code_separator_indices && !code_separator_indices.empty? ? code_separator_indices : nil

    # Source map (include if non-empty and requested)
    sm = nil
    sm = source_map if include_source_map && source_map && !source_map.empty?

    # IR snapshots (include only when explicitly requested)
    ir_snapshot = nil
    if include_ir && !stack_methods.nil?
      ir_snapshot = {
        "anf" => program,
        "stack" => stack_methods,
      }
    end

    art = Artifact.new(
      version: SCHEMA_VERSION,
      compiler_version: COMPILER_VERSION,
      contract_name: program.contract_name,
      # Base class the source contract extends. Authoritative stateful signal
      # for the issue-#42/#44 terminal sighash subscript trim (a
      # StatefulSmartContract with zero mutable fields still needs the trim).
      parent_class: program.parent_class,
      abi: ABI.new(
        constructor: ABIConstructor.new(params: constructor_params),
        methods: methods
      ),
      script: script_hex,
      asm: script_asm,
      source_map: sm,
      ir: ir_snapshot,
      state_fields: state_fields,
      constructor_slots: constructor_slots,
      code_sep_index_slots: code_sep_index_slots,
      code_part_len_slots: code_part_len_slots,
      code_separator_index: cs_index,
      code_separator_indices: cs_indices,
      raw_script_spans: (raw_script_spans && !raw_script_spans.empty? ? raw_script_spans : nil),
      build_timestamp: build_timestamp
    )
    pq = _pq_pub_key_params(program, constructor_params.map(&:name))
    art.pq_pub_key_params = pq unless pq.empty?
    code_parts, code_paths = ScriptCodeParams.compute(program, (cs_indices || []).length)
    art.script_code_params = code_parts unless code_parts.empty?
    art.script_code_paths = code_paths unless code_paths.empty?

    # Always include ANF IR for stateful contracts -- the SDK uses it
    # to auto-compute state transitions without requiring manual newState.
    art.anf = program if is_stateful

    art
  end
  private_class_method :_assemble_artifact

  # -------------------------------------------------------------------------
  # JSON serialization
  # -------------------------------------------------------------------------

  # Serialize an artifact to pretty-printed JSON.
  #
  # @param artifact [Artifact]
  # @return [String] JSON string with camelCase keys
  def self.artifact_to_json(artifact)
    abi_param_to_hash = lambda do |p|
      h = { "name" => p.name, "type" => p.type }
      if p.respond_to?(:fixed_array) && !p.fixed_array.nil?
        h["fixedArray"] = {
          "elementType" => p.fixed_array[:element_type],
          "length" => p.fixed_array[:length],
          "syntheticNames" => p.fixed_array[:synthetic_names],
        }
      end
      h
    end

    d = {
      "version" => artifact.version,
      "compilerVersion" => artifact.compiler_version,
      "contractName" => artifact.contract_name,
    }
    # parentClass (when present) sits right after contractName, matching the
    # other tiers' artifact field order. Omitted when empty (older fixtures).
    d["parentClass"] = artifact.parent_class if artifact.parent_class && !artifact.parent_class.empty?
    d.merge!({
      "abi" => {
        "constructor" => {
          "params" => artifact.abi.constructor.params.map(&abi_param_to_hash),
        },
        "methods" => artifact.abi.methods.map do |m|
          md = {
            "name" => m.name,
            "params" => m.params.map(&abi_param_to_hash),
            "isPublic" => m.is_public,
          }
          md["isTerminal"] = m.is_terminal unless m.is_terminal.nil?
          md["usesCodePart"] = m.uses_code_part unless m.uses_code_part.nil?
          # Issue #123: BIP-143 sighash type for a non-default @sighash mode.
          md["sigHashType"] = m.sig_hash_type if m.respond_to?(:sig_hash_type) && !m.sig_hash_type.nil?
          md["bindingVariant"] = m.binding_variant if m.binding_variant
          md
        end,
      },
      "script" => artifact.script,
      "asm" => artifact.asm,
    })

    if artifact.source_map && !artifact.source_map.empty?
      require_relative "codegen/emit"
      d["sourceMap"] = {
        "mappings" => artifact.source_map.map do |sm|
          if sm.is_a?(Codegen::SourceMapping)
            {
              "opcodeIndex" => sm.opcode_index,
              "sourceFile" => sm.source_file,
              "line" => sm.line,
              "column" => sm.column,
            }
          else
            sm
          end
        end,
      }
    end

    if !artifact.ir.nil?
      ir_dict = {}
      if artifact.ir.key?("anf") && !artifact.ir["anf"].nil?
        ir_dict["anf"] = _serialize_anf_program(artifact.ir["anf"])
      end
      if artifact.ir.key?("stack") && !artifact.ir["stack"].nil?
        ir_dict["stack"] = _serialize_stack_methods(artifact.ir["stack"])
      end
      d["ir"] = ir_dict unless ir_dict.empty?
    end

    if artifact.state_fields && !artifact.state_fields.empty?
      d["stateFields"] = artifact.state_fields.map do |sf|
        sfd = { "name" => sf.name, "type" => sf.type, "index" => sf.index }
        sfd["ctorParamIndex"] = sf.ctor_param_index unless sf.ctor_param_index.nil?
        sfd["initialValue"] = _initial_value_to_json(sf.initial_value) unless sf.initial_value.nil?
        if sf.respond_to?(:fixed_array) && !sf.fixed_array.nil?
          sfd["fixedArray"] = {
            "elementType" => sf.fixed_array[:element_type],
            "length" => sf.fixed_array[:length],
            "syntheticNames" => sf.fixed_array[:synthetic_names],
          }
        end
        sfd
      end
    end

    if artifact.constructor_slots && !artifact.constructor_slots.empty?
      d["constructorSlots"] = artifact.constructor_slots.map do |cs|
        { "paramIndex" => cs.param_index, "byteOffset" => cs.byte_offset }
      end
    end

    if artifact.code_sep_index_slots && !artifact.code_sep_index_slots.empty?
      d["codeSepIndexSlots"] = artifact.code_sep_index_slots.map do |slot|
        { "byteOffset" => slot.byte_offset, "codeSepIndex" => slot.code_sep_index }
      end
    end

    # N-051 -- deploy-time code-part length pins. Omitted when every pin is
    # exact at compile time.
    if artifact.code_part_len_slots && !artifact.code_part_len_slots.empty?
      d["codePartLenSlots"] = artifact.code_part_len_slots.map do |slot|
        { "byteOffset" => slot.byte_offset }
      end
    end

    d["codeSeparatorIndex"] = artifact.code_separator_index unless artifact.code_separator_index.nil?
    d["codeSeparatorIndices"] = artifact.code_separator_indices unless artifact.code_separator_indices.nil?

    if artifact.raw_script_spans && !artifact.raw_script_spans.empty?
      d["rawScriptSpans"] = artifact.raw_script_spans.map do |span|
        {
          "offset" => span.offset,
          "length" => span.length,
          "inArity" => span.in_arity,
          "outArity" => span.out_arity,
        }
      end
    end

    d["pqPubKeyParams"] = artifact.pq_pub_key_params.map(&:dup) if artifact.pq_pub_key_params && !artifact.pq_pub_key_params.empty?

    d["scriptCodeParams"] = artifact.script_code_params.map(&:dup) if artifact.script_code_params && !artifact.script_code_params.empty?
    d["scriptCodePaths"] = artifact.script_code_paths.map(&:dup) if artifact.script_code_paths && !artifact.script_code_paths.empty?

    d["buildTimestamp"] = artifact.build_timestamp

    d["anf"] = _serialize_anf_program(artifact.anf) unless artifact.anf.nil?
    d["leanCertificate"] = artifact.lean_certificate unless artifact.lean_certificate.nil?

    # F-0713: pretty_generate defaults to max_nesting = 100; the artifact's anf
    # nests three levels per else-if arm, so ~32 arms crashed here. The program
    # was bounded by the 512 IR cap (or by the source's own structure).
    JSON.pretty_generate(d, max_nesting: false)
  end

  # -------------------------------------------------------------------------
  # Helpers
  # -------------------------------------------------------------------------

  # The form of a property's initial value that goes into JSON: an integer as
  # Frontend._bigint_json_value encodes it, an array element by element,
  # anything else unchanged. F-0290: past 2^53 - 1 a bare number is rounded by a
  # reader that parses numbers as doubles, the TS SDK included.
  def self._initial_value_to_json(val)
    require_relative "frontend/anf_lower"

    case val
    when Array then val.map { |v| _initial_value_to_json(v) }
    when Integer then Frontend._bigint_json_value(val)
    else val
    end
  end

  # Serialize an ANFProgram to a JSON-compatible dict (camelCase keys).
  def self._serialize_anf_program(program)
    # Forward-declare ser_binding so ser_value can reference it for nested if/loop bodies
    ser_binding = nil

    ser_value = lambda do |v|
      d = { "kind" => v.kind }
      d["name"] = v.name unless v.name.nil?
      unless v.raw_value.nil?
        # raw_value holds JSON text on the source path (anf_lower.rb
        # JSON.generate) but the decoded JSON value on the IR path (the
        # loader) and from anf_optimize's make_const_hex / make_ref. A bare
        # string equals its decoded twin const_string; emit it as-is. F-0091:
        # re-parsing it turned the ByteString hex "3030" into the Integer
        # 3030 and "1e10" into a Float in the artifact's anf.
        d["value"] = if v.raw_value.is_a?(String) && v.raw_value == v.const_string
                       v.raw_value
                     elsif v.raw_value.is_a?(String)
                       begin
                         JSON.parse(v.raw_value)
                       rescue JSON::ParserError
                         v.raw_value
                       end
                     else
                       v.raw_value
                     end
      end
      d["op"] = v.op unless v.op.nil?
      d["left"] = v.left unless v.left.nil?
      d["right"] = v.right unless v.right.nil?
      d["result_type"] = v.result_type unless v.result_type.nil?
      d["operand"] = v.operand unless v.operand.nil?
      d["func"] = v.func unless v.func.nil?
      d["args"] = v.args unless v.args.nil?
      d["object"] = v.object unless v.object.nil?
      d["method"] = v.method unless v.method.nil?
      d["cond"] = v.cond unless v.cond.nil?
      d["then"] = v.then.map { |b| ser_binding.call(b) } unless v.then.nil?
      d["else"] = v.else_.map { |b| ser_binding.call(b) } unless v.else_.nil?
      d["results"] = v.results unless v.results.nil? || v.results.empty?
      d["count"] = v.count unless v.count.nil?
      d["iterVar"] = v.iter_var unless v.iter_var.nil?
      # Loop start/step (#121). F-0207: start is encoded as --emit-ir encodes
      # it, a bare number up to 2**53 - 1 and an "Nn" string past it.
      d["start"] = Frontend._bigint_json_value(v.start) unless v.start.nil?
      d["step"] = v.step unless v.step.nil?
      d["body"] = v.body.map { |b| ser_binding.call(b) } unless v.body.nil?
      d["value"] = v.value_ref unless v.value_ref.nil?
      d["isAutoInjectedStateCheck"] = true if v.kind == "assert" && v.is_auto_injected_state_check
      d["preimage"] = v.preimage unless v.preimage.nil?
      # Issue #123: a non-default @sighash mode threads the BIP-143 flag onto the
      # check_preimage node. Omitted for the default so existing ANF is unchanged.
      d["sighashFlag"] = v.sighash_flag if v.respond_to?(:sighash_flag) && !v.sighash_flag.nil?
      d["bindingVariant"] = v.binding_variant if v.respond_to?(:binding_variant) && !v.binding_variant.nil?
      d["satoshis"] = v.satoshis unless v.satoshis.nil?
      d["stateValues"] = v.state_values unless v.state_values.nil?
      d["scriptBytes"] = v.script_bytes unless v.script_bytes.nil?
      # N-094 follow-on: array_literal's element refs. This serializer fills the
      # +anf+ field every STATEFUL artifact carries to the SDK ANF interpreters,
      # and it had no line for +elements+ -- so a stateful contract using
      # checkMultiSig shipped {"kind":"array_literal"} with the array gone,
      # where the Go reference emits {"kind":"array_literal","elements":[...]}.
      d["elements"] = v.elements unless v.elements.nil?
      if v.kind == "raw_script"
        # Opaque opcode-byte span -- emit bytes + arities explicitly so
        # in_arity 0 / out_arity 0 survive the round-trip.
        d["bytes"] = v.bytes || ""
        d["in_arity"] = v.in_arity || 0
        d["out_arity"] = v.out_arity || 0
      end
      d
    end

    ser_binding = lambda do |b|
      d = { "name" => b.name, "value" => ser_value.call(b.value) }
      # N-498: same {file, line, column} shape and 0-based column as TS.
      unless b.source_loc.nil?
        d["sourceLoc"] = { "file" => b.source_loc.file, "line" => b.source_loc.line, "column" => b.source_loc.column }
      end
      d
    end

    out = {
      "contractName" => program.contract_name,
      "properties" => program.properties.map do |p|
        pd = { "name" => p.name, "type" => p.type, "readonly" => p.readonly }
        pd["initialValue"] = _initial_value_to_json(p.initial_value) unless p.initial_value.nil?
        # N-095: the FixedArray regrouping chain, omitted on ordinary fields.
        chain = p.synthetic_array_chain
        pd["syntheticArrayChain"] = chain unless chain.nil? || chain.empty?
        pd
      end,
      "methods" => program.methods.map do |m|
        md = {
          "name" => m.name,
          "params" => m.params.map { |p| { "name" => p.name, "type" => p.type } },
          "body" => m.body.map { |b| ser_binding.call(b) },
          "isPublic" => m.is_public,
        }
        # F-065: a non-default @sighash mode is wire data (omitted for ALL|FORKID).
        unless m.sighash_type.nil? || m.sighash_type == Frontend::SighashDirective::SIGHASH_DEFAULT
          md["sigHashType"] = m.sighash_type
        end
        md
      end,
    }
    # F-038: the base class is wire data (omitted only when unknown).
    out["parentClass"] = program.parent_class unless program.parent_class.nil? || program.parent_class.empty?
    out
  end
  private_class_method :_serialize_anf_program

  # Serialize a list of StackMethod objects to a JSON-compatible dict.
  def self._serialize_stack_methods(methods)
    ser_push_value = lambda do |v|
      return nil if v.nil?

      if v[:kind] == "bigint"
        { "kind" => "bigint", "value" => v[:big_int] }
      elsif v[:kind] == "bool"
        { "kind" => "bool", "value" => v[:bool_val] }
      elsif v[:kind] == "bytes"
        bytes_val = v[:bytes_val] || "".b
        hex = bytes_val.is_a?(String) ? bytes_val.unpack1("H*") : ""
        { "kind" => "bytes", "value" => hex }
      else
        { "kind" => v[:kind] }
      end
    end

    ser_op = nil
    ser_op = lambda do |op|
      d = { "op" => op[:op] }

      if op[:op] == "push" && !op[:value].nil?
        d["value"] = ser_push_value.call(op[:value])
      end
      if %w[roll pick].include?(op[:op]) && (op[:depth] || 0) != 0
        d["depth"] = op[:depth]
      end
      if op[:op] == "opcode"
        d["code"] = op[:code]
      end
      if op[:op] == "if"
        d["then"] = (op[:then] || []).map { |o| ser_op.call(o) }
        if op[:else_ops] && !op[:else_ops].empty?
          d["else"] = op[:else_ops].map { |o| ser_op.call(o) }
        end
      end
      if op[:op] == "placeholder"
        d["paramIndex"] = op[:param_index]
        d["paramName"] = op[:param_name]
      end
      if !op[:source_loc].nil?
        d["sourceLoc"] = {
          "file" => op[:source_loc][:file],
          "line" => op[:source_loc][:line],
          "column" => op[:source_loc][:column],
        }
      end
      d
    end

    {
      "methods" => methods.map do |m|
        {
          "name" => m[:name],
          "ops" => (m[:ops] || []).map { |op| ser_op.call(op) },
          "maxStackDepth" => m[:max_stack_depth],
        }
      end,
    }
  end
  private_class_method :_serialize_stack_methods

  # Read a file as text.
  def self._read_file(path)
    File.read(path, encoding: "utf-8")
  rescue SystemCallError => e
    raise CompilationError, "reading source file: #{e.message}"
  end
  private_class_method :_read_file
end
