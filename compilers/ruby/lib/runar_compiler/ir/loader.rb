# frozen_string_literal: true

# ANF IR loader and validator for the Runar compiler.
#
# Direct port of compilers/python/runar_compiler/ir/loader.py. Provides
# functions to load ANF IR from JSON (file path or string), validate the
# structure, and decode typed constant values.

require "json"
require "set"
require_relative "types"
# R-128 / R-165: the arity check below reads the frontend's own signature
# table rather than keeping a second copy of it.
require_relative "../frontend/typecheck"
require_relative "unknown_anf_kind_error"
require_relative "input_limits"
require_relative "required_fields"
require_relative "../frontend/reserved_names"
require_relative "../frontend/input_limits"
require_relative "stateful_scaffold"
require_relative "synthetic_array_chain"
require_relative "rabin_key_provenance"
require_relative "method_call_targets"
require_relative "preimage_rules"
require_relative "sighash_usage"
require_relative "continuation_rules"
require_relative "locktime_domain"
require_relative "ref_scope"

module RunarCompiler
  module IR
    # Maximum number of loop iterations allowed in a single loop binding.
    # Prevents resource exhaustion from malicious or accidental extremely large
    # loop counts during loop unrolling.
    MAX_LOOP_COUNT = 10_000

    # Set of all valid ANF value kinds.
    KNOWN_KINDS = Set.new(%w[
      load_param
      load_prop
      load_const
      bin_op
      unary_op
      call
      method_call
      if
      loop
      assert
      update_prop
      get_state_script
      check_preimage
      deserialize_state
      add_output
      add_raw_output
      add_data_output
      array_literal
      raw_script
    ]).freeze

    # Return true if +s+ contains only hex digits (0-9, a-f, A-F).
    # An empty string is considered valid hex.
    def self._hex_string?(s)
      s.match?(/\A[0-9a-fA-F]*\z/)
    end

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------

    # Load an ANF IR program from a JSON string.
    #
    # Parses the JSON, decodes typed constant values, and validates the
    # structure. Raises +ArgumentError+ on any error.
    #
    # Rejects oversized (>MAX_IR_BYTES) or deeply-nested (>MAX_IR_NESTING)
    # payloads with the typed IR::InputLimits::IRSizeExceededError /
    # IR::InputLimits::IRNestingExceededError BEFORE JSON.parse runs.
    # BUG-008 follow-up.
    def self.load_ir(source)
      # DoS-bound guards run before JSON.parse so a malicious payload
      # cannot exhaust memory (size) or the Ruby fiber stack (nesting)
      # inside the deserializer.
      InputLimits.assert_ir_bytes_under_limit(source)
      InputLimits.assert_ir_nesting_under_limit(source)

      begin
        # F-0713: JSON.parse defaults to max_nesting = 100, below the 512 cap
        # the pre-scan above already enforced, which made that cap unreachable.
        # The pre-scan has bounded the depth, so lift the parser's own limit.
        d = JSON.parse(source, max_nesting: false)
      rescue JSON::ParserError => e
        raise ArgumentError, "invalid IR JSON: #{e.message}"
      end

      # N-131: refuse float syntax before anything narrows it. Ruby's own
      # narrowing was silent in both directions -- Integer("1e30".to_f) is
      # where {"start":1e30} became 0 -- so the check has to happen on the
      # parsed document, not on whatever survived a to_i.
      begin
        InputLimits.assert_no_json_floats(d)
      rescue InputLimits::IRFloatValueError => e
        raise ArgumentError, e.message
      end

      # N-069: required fields present and correctly typed, with the field
      # path in the diagnostic, before anf_program_from_hash defaults anything.
      RequiredFields.assert!(d)

      # N-060 / N-065: no name the compiler mints (shared diagnostic, 7 tiers).
      Frontend::ReservedNames.assert_no_reserved_ir_names!(d)

      program = _program_from_document(d)
      _assert_program_rules!(program)
      program
    end

    # F-0251: hold a program handed over as an object to the loader's rules, and
    # return the program they were run on, for the caller to compile. That is
    # the program the loader would build from this one's --emit-ir
    # serialization: a separate copy, so nothing the caller does to its own
    # program afterwards reaches the compiler. +program+ is never changed.
    # Raises ArgumentError with the loader's words.
    #
    # Every field must be equal in the two. A field held twice (a constant or a
    # value reference, raw and decoded) whose halves disagree would otherwise
    # compile to a script the caller did not ask for. The size and nesting
    # bounds are not run: they guard the JSON decoder.
    def self.checked_program(program)
      require_relative "../cli"
      begin
        d = JSON.parse(JSON.generate(CLI._anf_to_camel_dict(program), max_nesting: false), max_nesting: false)
      rescue JSON::GeneratorError => e
        raise ArgumentError, "IR validation: #{e.message}"
      end
      begin
        InputLimits.assert_no_json_floats(d)
      rescue InputLimits::IRFloatValueError => e
        raise ArgumentError, e.message
      end
      RequiredFields.assert!(d)
      Frontend::ReservedNames.assert_no_reserved_ir_names!(d)

      loaded = _program_from_document(d)
      _match_program!(program, loaded)
      _assert_program_rules!(loaded)
      loaded
    end

    def self._match_program!(got, want)
      _match_fields!("program", got, want, %i[contract_name])
      _match_field!("program", :parent_class, got.parent_class || "", want.parent_class)
      _match_lists!("program", :properties, got.properties, want.properties) do |g, w|
        at = "property #{g.name}"
        _match_fields!(at, g, w, %i[name type readonly initial_value])
        # The frontend keys the chain by symbols, the loader by strings.
        chain = g.synthetic_array_chain&.map { |e| e.is_a?(Hash) ? e.transform_keys(&:to_s) : e }
        _match_field!(at, :synthetic_array_chain, chain, w.synthetic_array_chain)
      end
      _match_lists!("program", :methods, got.methods, want.methods) do |g, w|
        at = "method #{g.name}"
        _match_fields!(at, g, w, %i[name is_public])
        # The wire form leaves the default sighash mode out.
        mode = g.sighash_type
        mode = nil if mode == Frontend::SighashDirective::SIGHASH_DEFAULT
        _match_field!(at, :sighash_type, mode, w.sighash_type)
        _match_lists!(at, :params, g.params, w.params) { |gp, wp| _match_fields!(at, gp, wp, %i[name type]) }
        _match_bindings!(at, :body, g.body, w.body)
      end
    end

    NESTED_BINDING_FIELDS = %i[then else_ body].freeze
    # raw_value is what the other fields were decoded from; preserve is copied.
    MATCHED_VALUE_FIELDS = (ANFValue::FIELDS - NESTED_BINDING_FIELDS - %i[raw_value preserve]).freeze

    def self._match_bindings!(at, field, got, want)
      _match_lists!(at, field, got, want) do |g, w|
        here = "#{at} binding #{g.name}"
        _match_field!(here, :name, g.name, w.name)
        _match_fields!(here, g.value, w.value, MATCHED_VALUE_FIELDS)
        # The IR does not carry these two; the source map and the @embedAlways
        # dead-code opt-out need them.
        w.source_loc = g.source_loc.dup
        w.value.preserve = g.value.preserve
        NESTED_BINDING_FIELDS.each { |f| _match_bindings!(here, f, g.value.send(f), w.value.send(f)) }
      end
    end

    def self._match_lists!(at, field, got, want)
      _match_field!(at, field, got&.length, want&.length)
      (got || []).zip(want || []) { |g, w| yield g, w }
    end

    def self._match_fields!(at, got, want, fields)
      fields.each { |f| _match_field!(at, f, got.send(f), want.send(f)) }
    end

    def self._match_field!(at, field, got, want)
      return if got.eql?(want)

      raise ArgumentError, "IR validation: #{at}: #{field} does not match its serialized value " \
                           "(#{got.inspect}, serialized #{want.inspect}); decode the program with " \
                           "decode_constants (as the IR loader does) before compiling it"
    end

    # Build the typed program of a parsed IR document, constants decoded.
    def self._program_from_document(d)
      program = anf_program_from_hash(d)
      begin
        decode_constants(program)
      rescue ArgumentError => e
        raise ArgumentError, "decoding constants: #{e.message}"
      end
      program
    end

    # The rules that read the decoded program rather than the JSON document.
    def self._assert_program_rules!(program)
      # D15 / GK-BUG-015: a repeated method name, before anything looks a
      # method up by name.
      PreimageRules.assert_unique_method_names!(program)

      errors = validate_ir(program)
      unless errors.empty?
        raise ArgumentError, "IR validation: #{errors[0]}"
      end

      # N-096: a syntheticArrayChain must be one expand-fixed-arrays could have
      # written (shared rule and diagnostic, 7 tiers).
      SyntheticArrayChain.assert!(program)

      # F-0173: a method_call must name a private method (or getStateScript);
      # see method_call_targets.rb.
      MethodCallTargets.assert!(program)

      # N-205: F-286's verifyRabinSig key provenance, and the write rule for a
      # mutable key property (shared rule and diagnostics, 7 tiers).
      RabinKeyProvenance.assert!(program)

      # D18: validate_ir's N-101 scaffolding check passed; a stateful public
      # method that writes state behind raw outputs only drops its state write
      # (shared rule and diagnostic, 7 tiers; see continuation_rules.rb).
      ContinuationRules.assert!(program) if _effective_parent_class(program) == "StatefulSmartContract"

      # D15: D9 / GK-GAP-010 / D14 re-derived on the ANF (shared rule and
      # diagnostics, 7 tiers; see preimage_rules.rb).
      PreimageRules.assert!(program)

      # D26: IR input skips typecheck's locktime-domain rule (stateless and
      # stateful programs alike; see locktime_domain.rb).
      LocktimeDomain.assert!(program)

      # F-0128: IR input skips the validator's @sighash field-usage rules
      # (#123); see sighash_usage.rb.
      SighashUsage.assert!(program, _effective_parent_class(program))

      # D25: a StatefulSmartContract's continuations must be bound to their
      # input (SINGLE, or the hidden spent-outpoint field); checked last among
      # the IR frontend rules so every earlier, more specific diagnostic keeps
      # precedence. See stateful_scaffold.rb.
      if _effective_parent_class(program) == "StatefulSmartContract"
        d25_err = StatefulScaffold.continuation_binding_error(program)
        raise ArgumentError, d25_err if d25_err
      end

      # F-0164 S2: every operand names an earlier binding on its path
      # (ref_scope.rb). Last, so every earlier IR rule keeps its own
      # diagnostic. S1 runs after stack lowering (compiler.rb).
      RefScope.assert!(program)

      # F-0631: an inferred StatefulSmartContract is proven by its own nodes, so
      # keep it. Without it a contract with no mutable property got an artifact
      # with no parentClass, anf or isTerminal, and the SDK signed the wrong
      # scriptCode. The other two inferred classes are guesses and stay absent.
      stateful = "StatefulSmartContract"
      program.parent_class = stateful if _effective_parent_class(program) == stateful
    end

    # Load an ANF IR program from a JSON file on disk.
    #
    # Convenience wrapper around +load_ir+ that reads the file first.
    def self.load_ir_from_file(path)
      begin
        data = File.read(path, encoding: "utf-8")
      rescue SystemCallError => e
        raise ArgumentError, "reading IR file: #{e.message}"
      end

      load_ir(data)
    end

    # -------------------------------------------------------------------
    # Validation
    # -------------------------------------------------------------------

    # Validate the structure of a parsed ANF program.
    #
    # Returns an array of error strings (empty if valid).
    def self.validate_ir(program)
      errors = []

      # N-207 / N-408: an empty contractName, property / method / param name or
      # type, or binding name is refused by RequiredFields (required_fields.rb)
      # with one shared diagnostic, before this runs.

      # R-126 / CL-BUG-164: an add_output must name exactly one state value per
      # MUTABLE property. Counted once, up front.
      mutable_count = program.properties.count { |p| !p.readonly }

      program.methods.each do |m|
        errors.concat(_validate_bindings(m.body, m.name, mutable_count, 1))
      end

      # N-265: --ir never runs frontend/validator.rb's recursion + N-180
      # MAX_CALL_DEPTH check. Stack lowering (codegen/stack.rb's method_call
      # inlining) inlines every method_call to a private method by lowering
      # its body in place, with no cycle or depth guard, so a
      # self/mutually-recursive method recurses the host call stack until a
      # SystemStackError, and an acyclic chain past the bound recurses it
      # just as deep. Checked first, same order as Go's F-004
      # checkIRFrontendRules (recursion before parentClass).
      recursion_err = _recursion_error(program)
      errors << recursion_err if recursion_err

      # N-087: the source validator's parentClass rules, then Go F-004's
      # readonly / undeclared-property write rule. See _parent_class_error and
      # _write_error.
      pc_err = _parent_class_error(program) || _write_error(program) || _injected_binding_error(program)
      errors << pc_err if pc_err

      # N-071: --ir skips frontend/validator.rb, whose ends-with-assert rule
      # is what makes a public method's script a covenant. Stack lowering
      # leaves the method's last binding as the script result, so
      # `"body": []` compiled to an EMPTY (anyone-can-spend) script. Same rule
      # and words as Go's F-004 check; see _ends_with_terminal_assert.
      terminal_err = terminal_assert_error(program)
      errors << terminal_err if terminal_err

      # N-101: a StatefulSmartContract (declared or inferred) must carry
      # exactly the scaffolding the frontend injects into each public method.
      # Runs only on IR every check above accepted. See stateful_scaffold.rb.
      if errors.empty? && _effective_parent_class(program) == "StatefulSmartContract"
        scaffold_err = StatefulScaffold.error(program)
        errors << scaffold_err if scaffold_err
      end

      # N-113 / R-081: a contract with no public method has no spending entry
      # point and emits an EMPTY locking script -- which is anyone-can-spend,
      # not merely useless. On the real @bsv/sdk `Spend` engine under full
      # consensus rules, an empty locking script with the one-byte push-only
      # witness OP_1 (0x51) validates. Before this guard the --ir path exited 0
      # and handed the SDKs a well-formed artifact whose "script" was "".
      #
      # The source pipeline already rejects the same shape in
      # frontend/validator.rb; validate_ir is reached only from the IR loader,
      # so this closes the rule's gap on externally supplied IR.
      #
      # Appended LAST so the structural diagnostics above keep priority -- a
      # malformed binding is the more actionable error when both are present
      # (load_ir raises errors[0]). Mirrors compilers/go/ir/loader.go,
      # including the ordering.
      #
      # N-113: the CONSTRUCTOR does not count. This check mirrors
      # frontend/validator.rb, but runs over a differently-shaped list: the
      # AST keeps the constructor in its own field while ANF lowering flattens
      # it INTO `program.methods`, so one `isPublic: true` on the constructor
      # walked past the guard. It is never a spending entry point (emit and
      # stack lowering both filter it out by NAME) and the contract emitted an
      # EMPTY locking script at exit 0.
      unless program.methods.any? { |m| m.is_public && m.name != 'constructor' }
        errors << "contract #{program.contract_name} has no public methods " \
                  "— no spending entry points; an empty locking script is " \
                  "anyone-can-spend"
      end

      errors
    end

    STATEFUL_ONLY_KINDS = %w[
      add_output add_raw_output add_data_output get_state_script deserialize_state
    ].freeze

    # Every ANF value in +bindings+, nested if arms and loop bodies included.
    def self._each_value(bindings, &blk)
      (bindings || []).each do |b|
        v = b.value
        blk.call(v)
        _each_value(v.then, &blk)
        _each_value(v.else_, &blk)
        _each_value(v.body, &blk)
      end
    end

    # -------------------------------------------------------------------
    # N-265: IR method_call graph -- recursion + N-180 call-depth bound
    # -------------------------------------------------------------------
    #
    # Ported from Go's F-071 checkIRNoRecursion (compilers/go/compiler/
    # ir_frontend_rules.go), made iterative there too under this item, and
    # extended with N-180's depth bound -- Go's existing IR-path check was
    # cycle-only, and this tier had no IR-path recursion check at all. Two
    # passes, cycles checked before depth (a cyclic graph has no finite
    # depth to measure), both iterative (explicit stack, no host recursion
    # -- the Ruby fiber/thread stack's own limit is exactly what an
    # unbounded chain or cycle hit before this).

    # The first ANF method_call cycle or call-depth violation, or nil.
    #
    # Reports a cycle (a method strictly ON it, the exact "hit" a recursive
    # depth-first search would report the moment it finds a back edge)
    # before a depth violation, since a cyclic graph has no finite depth to
    # measure.
    def self._recursion_error(program)
      callees = {}
      program.methods.each do |m|
        next if m.name == "constructor"

        calls = []
        _each_value(m.body) { |v| calls << v.method if v.kind == "method_call" && v.method }
        callees[m.name] = calls
      end

      cycle = _ir_cycle_method(program.methods, callees)
      if cycle
        return "recursion detected: method '#{cycle}' calls itself directly or indirectly. " \
               "Private methods are inlined at every call site, so a cyclic call graph has " \
               "no finite lowering"
      end
      _ir_call_depth_error(program.methods, callees)
    end

    # Iterative (explicit-stack), three-state DFS over the IR method_call
    # graph. Declaration order only decides which root the search starts
    # from; the name returned is whichever back edge is found first.
    def self._ir_cycle_method(methods, callees)
      unvisited, on_stack, done_state = 0, 1, 2
      state = {}

      methods.each do |root_m|
        root = root_m.name
        next if root == "constructor"
        next if (state[root] || unvisited) != unvisited

        stack = [{ name: root, next: 0 }]
        state[root] = on_stack
        until stack.empty?
          top = stack[-1]
          calls = callees[top[:name]] || []
          if top[:next] >= calls.length
            state[top[:name]] = done_state
            stack.pop
            next
          end
          callee = calls[top[:next]]
          top[:next] += 1
          next unless callees.key?(callee)

          callee_state = state[callee] || unvisited
          return callee if callee_state == on_stack

          if callee_state == unvisited
            state[callee] = on_stack
            stack.push({ name: callee, next: 0 })
          end
        end
      end
      nil
    end

    # Iterative longest-path walk over the (by this point known-acyclic) IR
    # call graph, no host recursion. Returns the diagnostic for the first
    # method (declaration order) past MAX_CALL_DEPTH, or nil.
    def self._ir_call_depth_error(methods, callees)
      depth = {}
      done = {}

      methods.each do |root_m|
        root = root_m.name
        next if root == "constructor"
        next if done[root]

        stack = [{ name: root, next: 0, depth: 0 }]
        until stack.empty?
          top = stack[-1]
          calls = callees[top[:name]] || []
          if top[:next] < calls.length
            callee = calls[top[:next]]
            top[:next] += 1
            next unless callees.key?(callee)

            if done[callee]
              d = 1 + (depth[callee] || 0)
              top[:depth] = d if d > top[:depth]
            else
              stack.push({ name: callee, next: 0, depth: 0 })
            end
            next
          end
          finished = stack.pop
          done[finished[:name]] = true
          depth[finished[:name]] = finished[:depth]
          unless stack.empty?
            parent = stack[-1]
            d = 1 + finished[:depth]
            parent[:depth] = d if d > parent[:depth]
          end
        end
      end

      methods.each do |m|
        next if m.name == "constructor"

        d = depth[m.name] || 0
        if d > RunarCompiler::Frontend::InputLimits::MAX_CALL_DEPTH
          return RunarCompiler::Frontend::InputLimits.call_depth_message(m.name)
        end
      end
      nil
    end

    # The declared parentClass, or the N-087 fail-closed inference for IR
    # without one (see _parent_class_error).
    def self._effective_parent_class(program)
      pc = program.parent_class.to_s
      return pc unless pc.empty?

      flat = []
      program.methods.each { |m| _each_value(m.body) { |v| flat << v.kind } }
      if flat.any? { |k| STATEFUL_ONLY_KINDS.include?(k) }
        "StatefulSmartContract"
      elsif flat.include?("raw_script")
        "UnsafeSmartContract"
      else
        "SmartContract"
      end
    end

    # N-087: the source validator's parentClass rules, which --ir never ran. A
    # SmartContract property declared readonly:false got no constructor slot,
    # so `update_prop owner = x; assert(owner == x)` compiled to 76767b8777,
    # which any key spends. Checked in this order, with the diagnostics all
    # seven tiers share (conformance/negatives/ir-parent-class-cases.json):
    # (1) SmartContract / UnsafeSmartContract properties must be readonly;
    # (2) stateful-only nodes require StatefulSmartContract; (3) raw_script
    # (asm) requires UnsafeSmartContract. An absent parentClass (IR older than
    # F-038) is inferred fail-closed: StatefulSmartContract only from a
    # stateful-only node, else UnsafeSmartContract from a raw_script, else
    # SmartContract.
    def self._parent_class_error(program)
      kinds = program.methods.map do |m|
        ks = []
        _each_value(m.body) { |v| ks << v.kind }
        ks
      end
      pc = _effective_parent_class(program)
      if pc != "StatefulSmartContract"
        prop = program.properties.find { |p| !p.readonly }
        if prop
          return "Property '#{prop.name}' in #{pc} must be readonly. " \
                 "Use StatefulSmartContract for mutable state."
        end
        program.methods.zip(kinds).each do |m, ks|
          k = ks.find { |kind| STATEFUL_ONLY_KINDS.include?(kind) }
          return "'#{k}' in method '#{m.name}' is only available in StatefulSmartContract; got #{pc}" if k
        end
      end
      if pc != "UnsafeSmartContract"
        program.methods.zip(kinds).each do |m, ks|
          if ks.include?("raw_script")
            return "'raw_script' in method '#{m.name}' is only available in " \
                   "contracts extending UnsafeSmartContract; got #{pc}"
          end
        end
      end
      nil
    end

    # N-087 (port of Go F-004 checkNoReadonlyWrites): a readonly property may
    # only be written in the constructor, and an update_prop must name a
    # declared property. Otherwise a later load_prop reads the written value
    # instead of the one baked into the locking script. Go's sentences.
    def self._write_error(program)
      readonly = program.properties.to_h { |p| [p.name, p.readonly] }
      program.methods.each do |m|
        next if m.name == "constructor"

        _each_value(m.body) do |v|
          next unless v.kind == "update_prop"

          unless readonly.key?(v.name)
            return "method '#{m.name}' assigns to undeclared property '#{v.name}'"
          end
          if readonly[v.name]
            return "cannot assign to readonly property '#{v.name}' in method '#{m.name}'. " \
                   "readonly properties may only be assigned in the constructor; a later " \
                   "load_prop would read the assigned value instead of the one baked into " \
                   "the locking script"
          end
        end
      end
      nil
    end

    # F-0171: a binding NAMED like a compiler-injected parameter is how a
    # write to that parameter lowers (`txPreimage = fake` binds txPreimage),
    # and every later load_param of it then reads the binding, the
    # auto-injected continuation check included. No lowering mints one.
    # Shared sentence with frontend/validator.rb.
    def self._injected_binding_error(program)
      stateful = _effective_parent_class(program) == "StatefulSmartContract"
      walk = lambda do |bindings|
        (bindings || []).each do |b|
          return b.name if Frontend::ReservedNames.injected_param_name?(b.name.to_s, stateful)

          [b.value.then, b.value.else_, b.value.body].each do |nested|
            hit = walk.call(nested)
            return hit if hit
          end
        end
        nil
      end
      program.methods.each do |m|
        hit = walk.call(m.body)
        return "method '#{m.name}': cannot assign to compiler-injected parameter '#{hit}'; it is read-only" if hit
      end
      nil
    end

    # N-071: ANF form of the source validator's ends-with-assert rule -- the
    # last binding is an `assert`, or an `if` whose then AND else arms both end
    # that way. A terminal `raw_script` with out_arity 1 (UnsafeSmartContract's
    # asm() terminal) is also accepted, because ANF carries no parentClass.
    # N-071: the first public method that does not end with a terminal
    # assert, as the diagnostic all seven tiers share, or nil. Also run on
    # the source path right after ANF lowering (compiler.rb _lower_to_anf):
    # the source validator exempts StatefulSmartContract, whose injected
    # continuation assert ends a state-writing method, but a TERMINAL
    # stateful method gets no continuation, so a body ending in a loop, an
    # else-less `if` or a binding left the leftover stack value as the spend
    # result.
    def self.terminal_assert_error(program)
      program.methods.each do |m|
        next unless m.is_public && m.name != "constructor"
        next if _ends_with_terminal_assert(m.body)

        return "public method '#{m.name}' must end with an assert() call " \
               "(or an if/else whose arms both do, or a terminal raw_script " \
               "with out_arity 1); otherwise the value its last binding " \
               "leaves on the stack decides the spend"
      end
      nil
    end

    def self._ends_with_terminal_assert(bindings)
      last = (bindings || []).last
      return false if last.nil?

      v = last.value
      case v.kind
      when "assert" then true
      when "if" then _ends_with_terminal_assert(v.then) && _ends_with_terminal_assert(v.else_)
      when "raw_script" then v.out_arity == 1
      else false
      end
    end

    # Validate a list of ANF bindings, including nested ones.
    # Allowed argument counts per builtin, READ from the frontend's own
    # signature table so the two cannot drift. Two builtins accept more than
    # one count (an optional trailing argument the table cannot express) and
    # one is variadic by a rule; both are special-cased in typecheck for the
    # same reasons. R-128 / R-165.
    VARIABLE_ARITY = {
      "assert" => [1, 2],
      "extractPrevOutputScript" => [2, 3]
    }.freeze

    # F-0410: calls the compiler itself emits and no source program may spell.
    # `computeStateOutput` is in this tier's signature table as well (N-459).
    INTRINSIC_ARITY = {
      "__array_access" => [2],
      "computeStateOutput" => [3],
      "computeStateOutputHash" => [2]
    }.freeze

    def self._check_builtin_arity(method_name, binding)
      func_name = binding.value.func.to_s
      got = (binding.value.args || []).length

      if func_name == "merkleRootPoseidon2KB"
        # 8 leaf elements + 8 per proof level + index + depth.
        if got < 10
          return "method #{method_name} binding #{binding.name} calls " \
                 "#{func_name}() with #{got} argument(s); it takes at least 10 " \
                 "arguments (8 leaf + index + depth)"
        end
        if ((got - 10) % 8) != 0
          return "method #{method_name} binding #{binding.name} calls " \
                 "#{func_name}() with #{got} argument(s); it takes 8*depth + 10 arguments"
        end
        return nil
      end

      allowed = VARIABLE_ARITY[func_name] || INTRINSIC_ARITY[func_name]
      if allowed.nil?
        sig = ::RunarCompiler::Frontend::BUILTIN_FUNCTIONS[func_name]
        return nil if sig.nil?

        allowed = [sig.params.length]
      end
      return nil if allowed.include?(got)

      wanted = allowed.length == 1 ? allowed[0].to_s : "#{allowed[0..-2].join(', ')} or #{allowed[-1]}"
      "method #{method_name} binding #{binding.name} calls #{func_name}() with " \
        "#{got} argument(s); it takes #{wanted}"
    end

    # +enclosing_loop_count+ is the product of every loop count already
    # entered on the path from the method body down to +bindings+ (1 at the
    # top). F-283 / CL-GAP-164: the per-binding MAX_LOOP_COUNT check below
    # bounds a single loop's own count but never the PRODUCT across nesting --
    # two loops of 10_000 each, one inside the other, each pass that check
    # independently while the real unrolled work is 10_000 x 10_000 =
    # 100_000_000. A 1,175-byte payload shaped that way loaded in 0.0s and then
    # drove compile_from_ir to 5m07s / 3.7GB RSS and climbing. The new check
    # below catches that: it fires only when the single binding's own count is
    # already within MAX_LOOP_COUNT (otherwise the existing per-binding error
    # already names the problem) but the product with everything enclosing it
    # is not.
    def self._validate_bindings(bindings, method_name, mutable_count, enclosing_loop_count = 1)
      errors = []

      bindings.each do |binding|
        kind = binding.value.kind
        if kind.nil? || kind.empty?
          errors << "method #{method_name} binding #{binding.name} has empty kind"
          next
        end

        unless KNOWN_KINDS.include?(kind)
          errors << "method #{method_name} binding #{binding.name} " \
                    "has unknown kind #{kind.inspect}"
        end

        # R-128 / R-165: builtin call arity. The source pipeline type-checks
        # every call; `--ir` runs no frontend, so a wrong-arity call used to
        # reach stack lowering, where each dispatch family pops len(args) from
        # the stack MODEL and then emits a FIXED-arity opcode blob. `cat` with
        # one argument compiled to a bare OP_CAT; `assert` with none compiled
        # to an EMPTY script, dropping the contract's only guard.
        if kind == "call"
          err = _check_builtin_arity(method_name, binding)
          errors << err if err
        end

        # R-164 / CL-BUG-134: `super` outside a constructor.
        #
        # `super` emits no opcodes -- the constructor args are already on the
        # stack -- but stack lowering pushes a stackMap slot for it anyway:
        # +1 model, +0 physical. Invisible on the SOURCE path (the constructor
        # is never lowered to script) and reachable via `--ir`, where every
        # subsequent PICK/ROLL depth is off by one. Refusing beats inventing a
        # physical push for a call with no runtime meaning.
        if kind == "call" && binding.value.func == "super" && method_name != "constructor"
          errors << "super() is only valid in a constructor; method '#{method_name}' calls it. " \
                    "It emits no opcodes -- the constructor args are already on the stack -- so " \
                    "stack lowering pushes a model slot with no physical value, and every later " \
                    "PICK/ROLL depth in the method is off by one."
        end

        # R-126 / CL-BUG-164: add_output state-value arity.
        #
        # The source pipeline counts addOutput arity in the typechecker (the
        # N20 / N23 / N26 negatives). `--ir` runs no frontend, so such a node
        # reached stack lowering directly, and `_lower_add_output` serializes
        # the OP_RETURN payload with the MIN of the two lists. Under-arity
        # emitted an output carrying fewer state fields than the contract has;
        # over-arity silently dropped the surplus. Measured through each tier's
        # own --ir CLI on a two-mutable-field contract (correct arity = 1394
        # hexchars): go, rust, zig, ruby, python and java ALL accepted, emitting
        # 1388 and 1396 hexchars respectively.
        #
        # CL-BUG-164 settled the cost: every SDK's StateSerializer writes ALL
        # mutable fields, so a short-payload continuation is spendable only by a
        # hand-crafted transaction, and the successor it produces is permanently
        # unspendable because the next call's deserialize_state slices at fixed
        # offsets. The message is shared verbatim with the other six tiers.
        if kind == "add_output"
          got = (binding.value.state_values || []).length
          if got != mutable_count
            errors << "add_output in method '#{method_name}' carries #{got} state " \
                      "values, but the contract declares #{mutable_count} mutable " \
                      "properties. The output's OP_RETURN payload is serialized from " \
                      "this list while deserialize_state slices the declared properties " \
                      "at fixed offsets, so any other count commits to a state payload " \
                      "no SDK-built transaction can produce and a successor that cannot " \
                      "be spent."
          end
        end

        # Validate nested bindings
        if kind == "if"
          if binding.value.then
            errors.concat(_validate_bindings(binding.value.then, method_name, mutable_count, enclosing_loop_count))
          end
          if binding.value.else_
            errors.concat(_validate_bindings(binding.value.else_, method_name, mutable_count, enclosing_loop_count))
          end
        end

        if kind == "loop"
          count = binding.value.count || 0
          if count < 0
            errors << "method #{method_name} binding #{binding.name} " \
                      "has negative loop count #{count}"
          end
          if count > MAX_LOOP_COUNT
            errors << "method #{method_name} binding #{binding.name} " \
                      "has loop count #{count} exceeding maximum #{MAX_LOOP_COUNT}"
          end
          # F-283 / CL-GAP-164: the product check. Only meaningful once the
          # per-binding count is itself sane (non-negative and within
          # MAX_LOOP_COUNT) -- otherwise the checks above already named the
          # problem and this would just be a confusing second diagnostic for
          # the same single binding.
          effective_count = count.negative? ? 0 : count
          total_loop_count = enclosing_loop_count * effective_count
          if count >= 0 && count <= MAX_LOOP_COUNT && total_loop_count > MAX_LOOP_COUNT
            errors << "method #{method_name} binding #{binding.name} has loop count #{count} " \
                      "nested inside an enclosing loop of total count #{enclosing_loop_count}, " \
                      "producing #{total_loop_count} total iterations, exceeding maximum #{MAX_LOOP_COUNT}"
          end
          if binding.value.body
            errors.concat(_validate_bindings(binding.value.body, method_name, mutable_count, total_loop_count))
          end
        end

        if kind == "raw_script"
          body = binding.value.bytes || ""
          # N-113 / R-079: an empty span is a claim the emitter cannot honour.
          # Stack lowering models a raw_script purely from its declared arities
          # (it pops in_arity and pushes out_arity) because the bytes are
          # opaque to it, while emission writes nothing at all for a
          # zero-length span. The stack model and the script then disagree, and
          # every later PICK/ROLL depth derived from that model addresses the
          # wrong slot -- the span silently degrades to the identity function
          # and a different witness spends the output than the IR declared.
          #
          # The source path already rejects this ("asm() body must be a
          # non-empty hex string literal", frontend/validator.rb); --ir is the
          # same rule at the external-input trust boundary. All empty bodies
          # are rejected, including the degenerate in=0/out=0 case, because
          # mirroring the source validator exactly is worth more than an
          # arity-conditional rule that would differ from the rule one pass
          # earlier.
          if body.empty?
            errors << "method #{method_name} binding #{binding.name} " \
                      "raw_script has an empty bytes body but declares " \
                      "in_arity #{binding.value.in_arity || 0} / " \
                      "out_arity #{binding.value.out_arity || 0}; a span " \
                      "that emits no bytes cannot have a stack effect"
          end
          if body.length.odd?
            errors << "method #{method_name} binding #{binding.name} " \
                      "raw_script bytes have odd hex length #{body.length}"
          elsif !_hex_string?(body)
            errors << "method #{method_name} binding #{binding.name} " \
                      "raw_script bytes contain non-hex characters"
          end
          in_arity = binding.value.in_arity || 0
          if in_arity < 0
            errors << "method #{method_name} binding #{binding.name} " \
                      "raw_script has negative in_arity #{in_arity}"
          end
          out_arity = binding.value.out_arity || 0
          if out_arity < 0
            errors << "method #{method_name} binding #{binding.name} " \
                      "raw_script has negative out_arity #{out_arity}"
          end
        end
      end

      errors
    end
    private_class_method :_validate_bindings
    private_class_method :_ends_with_terminal_assert
  end
end
