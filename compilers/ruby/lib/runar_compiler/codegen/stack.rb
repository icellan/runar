# frozen_string_literal: true

# Stack IR lowering -- converts ANF IR to Stack IR (Bitcoin Script stack ops).
#
# This is the core code-generation pass of the Runar compiler.  It takes the
# A-Normal Form intermediate representation and produces a sequence of abstract
# stack-machine operations that map 1-to-1 to Bitcoin Script opcodes.
#
# Port of compilers/python/runar_compiler/codegen/stack.py

require_relative "../ir/types"
require_relative "../ir/method_call_targets"

module RunarCompiler::Codegen
  # -----------------------------------------------------------------------
  # Constants
  # -----------------------------------------------------------------------

  MAX_STACK_DEPTH = 800

  # The largest exponent pow(base, exp) computes, and therefore the largest one
  # the emitted script ACCEPTS — _lower_pow unrolls exactly this many
  # conditional multiplies and refuses anything outside
  # 0 <= exp <= POW_EXPONENT_LIMIT. The same number lives in
  # frontend/constant_fold.rb (which must decline to fold outside it); they have
  # to move together or pow means different things folded and executed (R-169).
  POW_EXPONENT_LIMIT = 32

  # Builtin function -> opcode mapping
  BUILTIN_OPCODES = {
    "sha256"        => ["OP_SHA256"],
    "ripemd160"     => ["OP_RIPEMD160"],
    "hash160"       => ["OP_HASH160"],
    "hash256"       => ["OP_HASH256"],
    "checkSig"      => ["OP_CHECKSIG"],
    "checkMultiSig" => ["OP_CHECKMULTISIG"],
    "len"           => ["OP_SIZE"],
    "cat"           => ["OP_CAT"],
    "num2bin"       => ["OP_NUM2BIN"],
    "bin2num"       => ["OP_BIN2NUM"],
    "abs"           => ["OP_ABS"],
    "min"           => ["OP_MIN"],
    "max"           => ["OP_MAX"],
    "within"        => ["OP_WITHIN"],
    "split"         => ["OP_SPLIT"],
    "left"          => ["OP_SPLIT", "OP_DROP"],
    "int2str"       => ["OP_NUM2BIN"],
    "bool"          => ["OP_0NOTEQUAL"],
    "unpack"        => ["OP_BIN2NUM"],
  }.freeze

  # Binary operator -> opcode mapping
  BINOP_OPCODES = {
    "+"   => ["OP_ADD"],
    "-"   => ["OP_SUB"],
    "*"   => ["OP_MUL"],
    "/"   => ["OP_DIV"],
    "%"   => ["OP_MOD"],
    "===" => ["OP_NUMEQUAL"],
    "!==" => ["OP_NUMEQUAL", "OP_NOT"],
    "<"   => ["OP_LESSTHAN"],
    ">"   => ["OP_GREATERTHAN"],
    "<="  => ["OP_LESSTHANOREQUAL"],
    ">="  => ["OP_GREATERTHANOREQUAL"],
    "&&"  => ["OP_BOOLAND"],
    "||"  => ["OP_BOOLOR"],
    "&"   => ["OP_AND"],
    "|"   => ["OP_OR"],
    "^"   => ["OP_XOR"],
    "<<"  => ["OP_LSHIFT"],
    ">>"  => ["OP_RSHIFT"],
  }.freeze

  # Unary operator -> opcode mapping
  UNARYOP_OPCODES = {
    "!" => ["OP_NOT"],
    "-" => ["OP_NEGATE"],
    "~" => ["OP_INVERT"],
  }.freeze

  # EC builtin function names
  EC_BUILTIN_NAMES = Set.new(%w[
    ecAdd ecMul ecMulGen
    ecNegate ecOnCurve ecModReduce
    ecEncodeCompressed ecMakePoint
    ecPointX ecPointY
  ]).freeze

  # NIST EC (P-256 / P-384) builtin function names
  NIST_EC_BUILTIN_NAMES = Set.new(%w[
    p256Add p256Mul p256MulGen p256Negate p256OnCurve p256EncodeCompressed
    p384Add p384Mul p384MulGen p384Negate p384OnCurve p384EncodeCompressed
  ]).freeze

  # ECDSA verification function names
  VERIFY_ECDSA_NAMES = Set.new(%w[verifyECDSA_P256 verifyECDSA_P384]).freeze

  # Baby Bear field arithmetic builtin function names
  BB_BUILTIN_NAMES = Set.new(%w[
    bbFieldAdd bbFieldSub bbFieldMul bbFieldInv
    bbExt4Mul0 bbExt4Mul1 bbExt4Mul2 bbExt4Mul3
    bbExt4Inv0 bbExt4Inv1 bbExt4Inv2 bbExt4Inv3
  ]).freeze

  # KoalaBear field arithmetic builtin function names
  KB_BUILTIN_NAMES = Set.new(%w[
    kbFieldAdd kbFieldSub kbFieldMul kbFieldInv
    kbExt4Mul0 kbExt4Mul1 kbExt4Mul2 kbExt4Mul3
    kbExt4Inv0 kbExt4Inv1 kbExt4Inv2 kbExt4Inv3
  ]).freeze

  # BN254 field arithmetic and G1 curve builtin function names
  BN254_BUILTIN_NAMES = Set.new(%w[
    bn254FieldAdd bn254FieldSub bn254FieldMul bn254FieldInv bn254FieldNeg
    bn254G1Add bn254G1ScalarMul bn254G1Negate bn254G1OnCurve
  ]).freeze

  # Merkle proof verification builtin function names
  MERKLE_BUILTIN_NAMES = Set.new(%w[
    merkleRootSha256 merkleRootHash256
  ]).freeze

  # -----------------------------------------------------------------------
  # StackMap -- tracks named values on the stack
  # -----------------------------------------------------------------------

  class StackMap
    attr_reader :slots

    # @param initial [Array<String>, nil] initial slot names
    def initialize(initial = nil)
      @slots = initial ? initial.dup : []
    end

    def depth
      @slots.length
    end

    # @param name [String] name to push
    def push(name)
      @slots.push(name)
    end

    # @return [String] popped name
    def pop
      raise "stack underflow" if @slots.empty?

      @slots.pop
    end

    # Return distance from top of stack to +name+.  0 = TOS.  -1 if absent.
    #
    # @param name [String]
    # @return [Integer]
    def find_depth(name)
      i = @slots.length - 1
      while i >= 0
        return @slots.length - 1 - i if @slots[i] == name

        i -= 1
      end
      -1
    end

    # @param name [String]
    # @return [Boolean]
    def has?(name)
      @slots.include?(name)
    end

    # How many slots carry the given name (F-0165).
    def count(name)
      @slots.count(name)
    end

    # Remove the entry at the given depth from top.
    #
    # @param depth_from_top [Integer]
    # @return [String] removed name
    def remove_at_depth(depth_from_top)
      index = @slots.length - 1 - depth_from_top
      raise "invalid stack depth: #{depth_from_top}" if index < 0 || index >= @slots.length

      @slots.delete_at(index)
    end

    # Peek at the entry at the given depth from top.
    #
    # @param depth_from_top [Integer]
    # @return [String]
    def peek_at_depth(depth_from_top)
      index = @slots.length - 1 - depth_from_top
      raise "invalid stack depth: #{depth_from_top}" if index < 0 || index >= @slots.length

      @slots[index]
    end

    # @return [StackMap] deep copy
    def clone
      sm = StackMap.new
      sm.instance_variable_set(:@slots, @slots.dup)
      sm
    end

    def swap
      n = @slots.length
      raise "stack underflow on swap" if n < 2

      @slots[n - 1], @slots[n - 2] = @slots[n - 2], @slots[n - 1]
    end

    def dup
      raise "stack underflow on dup" if @slots.empty?

      @slots.push(@slots.last)
    end

    # Rename a slot at a given depth from top.
    #
    # @param depth_from_top [Integer]
    # @param new_name [String, nil]
    def rename_at_depth(depth_from_top, new_name)
      idx = @slots.length - 1 - depth_from_top
      raise "invalid stack depth for rename: #{depth_from_top}" if idx < 0 || idx >= @slots.length

      @slots[idx] = new_name || ""
    end

    # @return [Set<String>] set of all non-empty slot names
    def named_slots
      result = Set.new
      @slots.each { |s| result.add(s) if s && !s.empty? }
      result
    end

    # How many slots carry each name.
    #
    # The model resolves a name to its SHALLOWEST slot, so a name held more than
    # once has one live slot and the rest are dead residue -- but they are all
    # still "the name" to a set-membership test, which is what NEW-018 turned
    # on. See +lower_if+.
    def name_counts
      counts = Hash.new(0)
      @slots.each { |s| counts[s] += 1 if s && !s.empty? }
      counts
    end

    # The depths to drop for a MULTISET of names, deepest-first.
    #
    # Takes the SHALLOWEST occurrences of a name listed more than once -- the
    # shallowest slot is the live one, and it is the one the sibling arm
    # consumed. Deepest-first so removing a deeper slot does not shift a
    # shallower one. For a name listed once this is exactly +find_depth+, which
    # also resolves to the shallowest slot.
    def drop_depths_for(names)
      need = Hash.new(0)
      names.each { |n| need[n] += 1 }
      depths = []
      (0...depth).each do |d|
        name = peek_at_depth(d)
        next if name.nil? || name.empty?
        next unless need[name] > 0

        depths << d
        need[name] -= 1
      end
      depths.sort.reverse
    end
  end

  # -----------------------------------------------------------------------
  # Use analysis -- determine last-use sites for each variable
  # -----------------------------------------------------------------------

  # @param bindings [Array<IR::ANFBinding>]
  # @return [Hash{String => Integer}]
  # X-0004 / X-0005: every name an inlined private method can put a slot
  # under: its parameters, the bindings of its body (temporaries included,
  # through if arms and loop bodies) and its loops' iteration variables. Names
  # of the methods IT calls are not included: each of those calls is inlined,
  # and hidden from, on its own. Mirrors inlinedHelperNames in
  # 05-stack-lower.ts.
  def self.inlined_helper_names(method)
    names = []
    seen = Set.new
    add = lambda { |n| names << n if seen.add?(n) }
    method.params.each { |p| add.call(p.name) }
    work = [method.body || []]
    until work.empty?
      work.pop.each do |b|
        add.call(b.name)
        v = b.value
        next if v.nil?

        case v.kind
        when "if"
          work << (v.then || [])
          work << (v.else_ || [])
        when "loop"
          add.call(v.iter_var)
          work << (v.body || [])
        end
      end
    end
    names
  end

  # The caller-scope stack slots a private method reads: every load_param
  # name that is not one of its own parameters and every load_prop name that
  # is not a contract property (this.txPreimage and currentBlockHeight() in a
  # helper lower to load_prop txPreimage, the CALLER's preimage slot),
  # including what the helpers it calls read, minus its own parameters (bound
  # by the call). Searched through if arms and loop bodies. Private methods are
  # inlined, so these are reads of the caller's slots at the call site;
  # collect_refs of a method_call is its arguments only, so without
  # _extend_last_uses_for_helpers the caller consumed its preimage before the
  # helper read it. N-264: an explicit work list over both the nesting and the
  # call graph; a call cycle (--ir only) contributes nothing. Mirrors
  # helperOuterReads in 05-stack-lower.ts.
  def self.helper_outer_reads(method, private_methods, property_names, memo)
    direct = lambda do |m|
      reads = Set.new
      callees = []
      # F-0165: each work item carries the iteration variables of the loops
      # enclosing that block of THIS method. A loop reads its iterator through
      # +load_param <iter_var>+, and that read resolves to the iterator's own
      # slot, never to a caller slot of the same name; counting it made the
      # caller protect its same-named slot across the call, so a helper local
      # of that name was left above it and answered the caller's later read.
      work = [[m.body || [], Set.new]]
      until work.empty?
        bs, iters = work.pop
        bs.each do |b|
          v = b.value
          next if v.nil?

          case v.kind
          when "load_param" then reads.add(v.name) unless iters.include?(v.name)
          when "load_prop" then reads.add(v.name) unless property_names.include?(v.name)
          when "if"
            work << [v.then || [], iters]
            work << [v.else_ || [], iters]
          when "loop" then work << [v.body || [], iters | [v.iter_var]]
          when "method_call"
            callee = private_methods[v.method]
            callees << callee if callee
          end
        end
      end
      [reads, callees]
    end

    on_path = Set.new
    stack = [[method, nil]]
    until stack.empty?
      top = stack.last
      m = top[0]
      if memo.key?(m.name)
        stack.pop
        next
      end
      if top[1].nil?
        top[1] = direct.call(m)
        on_path.add(m.name)
        top[1][1].each do |c|
          stack << [c, nil] unless memo.key?(c.name) || on_path.include?(c.name)
        end
        next
      end
      stack.pop
      reads = Set.new(top[1][0])
      top[1][1].each { |c| reads.merge(memo[c.name] || []) }
      (m.params || []).each { |p| reads.delete(p.name) }
      memo[m.name] = reads
      on_path.delete(m.name)
    end
    memo[method.name] || Set.new
  end

  def self.compute_last_uses(bindings, inherited_arrays = nil)
    last_use = {}
    # Pre-scan: map each array_literal binding to its element refs. Used to
    # propagate last-use across the array indirection (the array binding is
    # pure metadata in _lower_array_literal -- its elements must remain live
    # until the array's consumer, not until the array_literal binding itself).
    #
    # F-081: an if-arm or loop body can consume an array declared in an
    # ENCLOSING scope. Its bindings do not contain that array_literal, so the
    # enclosing scope's array metadata is seeded first; without it an element
    # reached only through the outer array had no last-use here and was
    # consumed at its first read.
    array_elems = (inherited_arrays || {}).dup
    # Followed in binding order: a name bound to a second array keeps the first
    # one's elements alive for the reads before that.
    bindings.each_with_index do |binding, i|
      # array_literal is metadata-only -- do NOT advance its elements'
      # last-use to here; defer to the array's consumer.
      if binding.value.kind == "array_literal"
        array_elems[binding.name] = Array(binding.value.elements).dup
        next
      end
      # F-081: `const sigs = [a, b]` lowers to `t = array_literal` plus the
      # alias `sigs = @ref:t`, and checkMultiSig reads the ALIAS. Without
      # following it the elements got no last-use at all and were consumed at the
      # first checkMultiSig, so a second read failed.
      target = ref_target(binding.value)
      array_elems[binding.name] = array_elems[target].dup if array_elems.key?(target)

      refs = collect_refs(binding.value)
      refs.each do |ref|
        last_use[ref] = i
        if array_elems.key?(ref)
          array_elems[ref].each { |e| last_use[e] = i }
        end
      end
    end
    last_use
  end

  # The name an +@ref:<name>+ load_const reads.
  # @return [String, nil]
  def self.ref_target(value)
    return nil unless value.kind == "load_const" && value.const_string.is_a?(String)

    value.const_string.start_with?("@ref:") ? value.const_string[5..] : nil
  end

  # F-0032: which names a binding sequence reads and rebinds, path by path.
  #
  # The two arms of an +if+ are alternatives: a rebinding in one arm only is not
  # on every path, and a read in one arm does not see the other arm's rebinding.
  # A loop body counts as run once, which gives the same three sets as running
  # it any larger number of times; a loop with a zero count binds nothing (its
  # reads are still counted, as collect_refs counts them).
  #
  # - +read_first+: read on some path before that path rebinds the name;
  # - +always_bound+: rebound on every path;
  # - +read_last+: read on some path and not rebound after that read.
  NameFlow = Struct.new(:read_first, :always_bound, :read_last) do
    # Append the flow of the code that runs next.
    def then_run(following)
      self.read_first |= following.read_first - always_bound
      self.always_bound |= following.always_bound
      self.read_last = (read_last - following.always_bound) | following.read_last
    end
  end

  # @param bindings [Array<IR::ANFBinding>]
  # @return [NameFlow]
  def self.name_flow(bindings)
    flow = NameFlow.new(Set.new, Set.new, Set.new)
    (bindings || []).each do |b|
      value = b.value
      case value.kind
      when "if"
        flow.then_run(NameFlow.new(Set[value.cond], Set.new, Set[value.cond]))
        t = name_flow(value.then)
        e = name_flow(value.else_)
        flow.then_run(NameFlow.new(
                        t.read_first | e.read_first,
                        t.always_bound & e.always_bound,
                        t.read_last | e.read_last
                      ))
      when "loop"
        f = name_flow(value.body)
        f.always_bound = Set.new if (value.count || 0).zero?
        flow.then_run(f)
      else
        refs = collect_refs(value).to_set
        flow.then_run(NameFlow.new(refs, Set.new, refs))
      end
      flow.then_run(NameFlow.new(Set.new, Set[b.name], Set.new))
    end
    flow
  end

  # F-0032: for each of +names+, the index of the last of +bindings+ that rebinds
  # it on every path, or -1.
  #
  # @param names [Set<String>]
  # @param bindings [Array<IR::ANFBinding>]
  # @return [Hash{String => Integer}]
  def self.last_rebinds(names, bindings)
    last = names.to_h { |n| [n, -1] }
    return last if last.empty?

    (bindings || []).each_with_index do |b, i|
      name_flow([b]).always_bound.each { |n| last[n] = i if last.key?(n) }
    end
    last
  end

  # F-0032: the names whose LAST read in a loop body can consume the value the
  # lap ends with: the read is not followed by a rebinding on some path.
  #
  # The last-use map knows nothing past the end of the body, so that read ROLLs
  # the slot away. When the next lap or the code after the loop still reads the
  # name, it finds the slot of an EARLIER value under the same name:
  # <tt>for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)</tt> checked
  # +e+ against the value +acc+ had before the loop, byte-identically in all
  # seven tiers. _lower_loop_task keeps such a slot when the value is live at the
  # end of the lap.
  #
  # <tt>x + x</tt> is left out: a name read by both operands is copied for each
  # of them (_operand_consume), so its slot survives anyway.
  #
  # @param body [Array<IR::ANFBinding>]
  # @return [Set<String>]
  def self.last_reads_reaching_end(body)
    reaching = Set.new
    decided = Set.new
    body.reverse_each do |b|
      f = name_flow([b])
      copied = b.value.kind == "bin_op" && b.value.left == b.value.right
      reaching |= f.read_last - decided unless copied
      decided |= f.always_bound
      decided.merge(collect_refs(b.value))
    end
    reaching
  end

  # Collect all variable references from an ANF value.
  #
  # @param value [IR::ANFValue]
  # @return [Array<String>]
  def self.collect_refs(value)
    refs = []
    kind = value.kind

    case kind
    when "load_param"
      refs << value.name
    when "load_prop", "get_state_script"
      # no refs
    when "load_const"
      if value.const_string && value.const_string.length > 5 && value.const_string[0, 5] == "@ref:"
        refs << value.const_string[5..]
      end
    when "bin_op"
      refs << value.left
      refs << value.right
    when "unary_op"
      refs << value.operand
    when "call"
      refs.concat(value.args) if value.args
    when "method_call"
      refs << value.object
      refs.concat(value.args) if value.args
    when "if"
      refs << value.cond
      (value.then || []).each { |b| refs.concat(collect_refs(b.value)) }
      (value.else_ || []).each { |b| refs.concat(collect_refs(b.value)) }
    when "loop"
      (value.body || []).each { |b| refs.concat(collect_refs(b.value)) }
    when "assert"
      refs << value.value_ref
    when "update_prop"
      refs << value.value_ref
    when "check_preimage"
      refs << value.preimage
    when "deserialize_state"
      refs << value.preimage
    when "add_output"
      refs << value.satoshis
      refs.concat(value.state_values) if value.state_values
      refs << value.preimage if value.preimage
    when "add_raw_output"
      refs << value.satoshis
      refs << value.script_bytes
    when "add_data_output"
      refs << value.satoshis
      refs << value.script_bytes
    when "array_literal"
      refs.concat(value.elements) if value.elements
    when "raw_script"
      # Opaque byte span -- no SSA operand refs. Stack effect is declared
      # via in_arity / out_arity.
    else
      # Exhaustiveness guard. A silent empty-refs fall-through would let
      # compute_last_uses miss a live operand and corrupt the stack plan.
      raise ::RunarCompiler::IR::UnknownANFKindError.new(kind, "stack-lower.collectRefs")
    end

    refs
  end

  # Collect every binding name defined anywhere in a binding sequence,
  # recursing into nested if-branches and loop bodies. Used by _lower_loop
  # to distinguish loop-internal (re)definitions from true outer-scope refs.
  #
  # @param bindings [Array<IR::ANFBinding>]
  # @return [Set<String>]
  def self.collect_deep_binding_names(bindings)
    names = Set.new
    walk = lambda do |bs|
      (bs || []).each do |b|
        names.add(b.name)
        if b.value.kind == "if"
          walk.call(b.value.then)
          walk.call(b.value.else_)
        elsif b.value.kind == "loop"
          walk.call(b.value.body)
        end
      end
    end
    walk.call(bindings)
    names
  end

  # Locals a loop body REBINDS and then READS AGAIN in the same iteration.
  #
  # compute_last_uses maps a name to the MAXIMUM index that references it, so
  # for a body like
  #
  #   t3   = acc + step     (index 1 -- reads the value carried in)
  #   acc  = @ref:t3        (index 2 -- rebinds: renames t3's slot to `acc`)
  #   t4   = wacc + acc     (index 3 -- reads the value just rebound)
  #
  # `acc` gets last-use 3. Index 1 is therefore NOT a last use and copies
  # (PICK) instead of consuming, leaving the incoming slot on the stack under
  # the same name as the rebound one; index 3 then IS the last use, and
  # find_depth resolves to the topmost match -- so it consumes the UPDATED
  # value and leaves the dead incoming one. The next iteration reads that dead
  # slot, and every iteration recomputes from the pre-loop value:
  # `for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc + acc; }`
  # produced `wacc = step*N` where the source says `step*N*(N+1)/2` -- silently
  # in a stateless contract, and as a permanently unspendable UTXO in a
  # stateful one (the covenant commits to a continuation the SDK never builds).
  # outer_refs does not cover it: `acc` is excluded there precisely because the
  # body binds it.
  #
  # The value these names hold at the end of an iteration is live at the start
  # of the next one, so _lower_loop protects them from consumption exactly like
  # an outer ref. The incoming slot each rebinding shadows is left behind and
  # drained with the rest of the frame at method exit -- a name always resolves
  # to its newest slot, so the reads stay correct.
  #
  # Both halves of the predicate are load-bearing:
  #   - read BEFORE the first rebinding: the name is carried IN from the
  #     enclosing scope, rather than being a body-private temp that merely
  #     happens to be read after it is bound;
  #   - read AFTER the last rebinding: without it the rebound value is dead at
  #     the end of the iteration and consuming it is correct. This is what
  #     keeps every shipped accumulator (`sum = sum + i`, `off = off + len`)
  #     byte-for-byte unchanged.
  #
  # NESTED loops: the scan runs over flatten_nested_loop_bodies(body), not over
  # +body+ itself. A name rebound only inside an INNER loop is bound at no
  # top-level index of the outer body, so the raw scan classified it as neither
  # an outer ref (collect_deep_binding_names excludes it -- the body does bind
  # it, deeply) nor a carried rebind, and the outer loop never marked it live.
  # The inner loop's final iteration then consumed it, because used_after_loop
  # asks the enclosing scope and the enclosing scope had not been told either,
  # so every outer iteration restarted from the slot the previous one left
  # behind: `for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }`
  # with step = 3 produced `wacc = 24` where the source says 30. Splicing the
  # inner body in at the loop's position preserves the read/rebind/read
  # ordering the inner level already sees, so the outer level draws the same
  # conclusion.
  #
  # @param body [Array<IR::ANFBinding>]
  # @return [Set<String>]
  def self.collect_loop_carried_rebinds(body)
    flat = flatten_nested_loop_bodies(body || [])
    first_bind = {}
    last_bind = {}
    flat.each_with_index do |b, i|
      first_bind[b.name] = i unless first_bind.key?(b.name)
      last_bind[b.name] = i
    end

    read_before_bind = Set.new
    read_after_bind = Set.new
    flat.each_with_index do |b, i|
      collect_refs(b.value).each do |ref|
        first = first_bind[ref]
        read_before_bind.add(ref) if !first.nil? && i < first
        last = last_bind[ref]
        read_after_bind.add(ref) if !last.nil? && i > last
      end
    end

    read_before_bind & read_after_bind
  end

  # The binding sequence with every nested +loop+ binding replaced, in place,
  # by its own (recursively flattened) body.
  #
  # Only collect_loop_carried_rebinds uses this, and only to order reads
  # against rebindings. Neither replaced binding contributes a stack slot that
  # predicate reasons about, so dropping it loses nothing; splicing the
  # sub-body in at its position is what lets an enclosing loop see a rebinding
  # one level down.
  #
  # +if+ arms ARE spliced, in +then ++ else+ order, even though they are
  # alternatives rather than a sequence. The predicate asks only "is this name
  # read, then rebound, then read again", and treating the arms as a sequence
  # can only ADD names to the carried set, never remove one -- conservative in
  # the safe direction. Without it a local rebound ONLY inside an +if+ arm was
  # bound at no index the predicate could see: neither an outer ref
  # (collect_deep_binding_names excludes it, since the body does bind it,
  # deeply) nor a carried rebind. The loop consumed it and the next iteration
  # had nothing to read, so
  # <tt>for (i<2) { if (i<5) { acc = acc + step; } wacc = wacc + acc; }</tt>
  # was REJECTED outright with <tt>Value 'acc' not found on stack</tt> -- the
  # loud face of the same gap the merged-local protection in _lower_if fixes
  # silently at K>=2.
  #
  # The +if+ binding itself is NOT re-appended after its arms. Appending it
  # would count the arms' reads a second time at an index past every arm
  # rebinding, making a local that BOTH arms rebind look "read after its last
  # rebinding" -- which protected a K=1 alias that must stay consumable.
  #
  # A body with no nested loop and no +if+ is returned entry-for-entry
  # unchanged, which is what makes this byte-neutral for every flat loop.
  #
  # @param body [Array<IR::ANFBinding>]
  # @return [Array<IR::ANFBinding>]
  def self.flatten_nested_loop_bodies(body)
    return body unless body.any? { |b| b.value.kind == "loop" || b.value.kind == "if" }

    flat = []
    body.each do |b|
      case b.value.kind
      when "loop"
        flat.concat(flatten_nested_loop_bodies(b.value.body || []))
      when "if"
        flat.concat(flatten_nested_loop_bodies(b.value.then || []))
        flat.concat(flatten_nested_loop_bodies(b.value.else_ || []))
      else
        flat << b
      end
    end
    flat
  end

  # -----------------------------------------------------------------------
  # Helpers
  # -----------------------------------------------------------------------


  # @param n [Integer]
  # @return [Hash] PushValue hash for a big integer
  def self.big_int_push(n)
    { kind: "bigint", big_int: n }
  end

  # Decode a hex string into a binary string, STRICTLY.
  #
  # N-132: this used to be a bare +[h].pack("H*")+, which cannot fail. +pack+
  # maps a non-hex character to +(c & 15) + (c >> 6) * 9+ and pads a dangling
  # nibble with a zero, so it answered every input with SOME bytes:
  #
  #   "42n" -> 0x42 0x70    ('n' is 0x6e; 0x6e & 15 = 14, + 9 = 23, << 4 = 0x70)
  #   "zz"  -> 0x33
  #   "5"   -> 0x50
  #
  # Those bytes went straight into a locking script. Go, Python, Zig and Java
  # all refuse the same inputs, so Ruby was the only tier emitting them — the
  # divergence was invisible precisely because a decoder that always succeeds
  # never shows up as an error anywhere.
  #
  # Both call sites (a property's initialValue and a load_const ByteString) want
  # the strict reading, and there is no third caller.
  #
  # +codegen/emit.rb+ defines this SAME method on this SAME module, so whichever
  # file loads last wins. Both copies are strict and identical; fixing only one
  # would be correct only by whichever require order happens to hold.
  #
  # @param h [String] hex string, even length, hex digits only
  # @return [String] binary string
  # @raise [ArgumentError] if +h+ is not well-formed hex
  def self.hex_to_bytes(h)
    raise ArgumentError, "invalid hex string length: #{h.length}" unless h.length.even?
    raise ArgumentError, "invalid hex string: #{h.inspect}" unless h.match?(/\A[0-9a-fA-F]*\z/)

    [h].pack("H*")
  end

  # -----------------------------------------------------------------------
  # EC builtin check
  # -----------------------------------------------------------------------

  # @param name [String]
  # @return [Boolean]
  def self.ec_builtin?(name)
    EC_BUILTIN_NAMES.include?(name)
  end

  # @param name [String]
  # @return [Boolean]
  def self.nist_ec_builtin?(name)
    NIST_EC_BUILTIN_NAMES.include?(name)
  end

  # @param name [String]
  # @return [Boolean]
  def self.verify_ecdsa_builtin?(name)
    VERIFY_ECDSA_NAMES.include?(name)
  end

  # @param name [String]
  # @return [Boolean]
  def self.bb_builtin?(name)
    BB_BUILTIN_NAMES.include?(name)
  end

  # @param name [String]
  # @return [Boolean]
  def self.kb_builtin?(name)
    KB_BUILTIN_NAMES.include?(name)
  end

  # @param name [String]
  # @return [Boolean]
  def self.bn254_builtin?(name)
    BN254_BUILTIN_NAMES.include?(name)
  end

  # @param name [String]
  # @return [Boolean]
  def self.merkle_builtin?(name)
    MERKLE_BUILTIN_NAMES.include?(name)
  end

  # -----------------------------------------------------------------------
  # Method analysis helpers
  # -----------------------------------------------------------------------

  # Recursively check whether `bindings` (and any private method bodies
  # they call, transitively) contain a check_preimage. 2026-04-30
  # audit finding F7: previous shallow scan missed manual
  # checkPreimage calls inside if/loop bodies and private helpers,
  # causing stack lowering to fail.
  #
  # @param bindings [Array<IR::ANFBinding>]
  # @param private_methods [Hash{String => IR::ANFMethod}, nil]
  # @param seen [Set<String>] private methods currently on the recursion stack
  # @return [Boolean]
  def self.method_uses_check_preimage?(bindings, private_methods = nil, seen = nil)
    some_reachable_binding?(bindings, private_methods, seen) { |b| b.value.kind == "check_preimage" }
  end

  # True when the block holds for some binding reachable from +bindings+
  # through if arms, loop bodies and (when +private_methods+ is given) the
  # bodies of called private methods not in +seen+.
  #
  # N-264: an explicit work list, not recursion -- a chain of D helpers each
  # calling the next under K nested ifs is D*K levels deep through those
  # edges. The answer is plain reachability, exactly what the recursive walk
  # (which pruned a method only when it was already on the current call path)
  # computed.
  def self.some_reachable_binding?(bindings, private_methods, seen)
    visited = seen ? seen.dup : [].to_set
    work = [bindings]
    until work.empty?
      work.pop.each do |b|
        return true if yield(b)

        case b.value.kind
        when "if"
          work.push(b.value.else_ || [])
          work.push(b.value.then || [])
        when "loop"
          work.push(b.value.body || [])
        when "method_call"
          next unless private_methods

          target = private_methods[b.value.method]
          if target && !visited.include?(target.name)
            visited.add(target.name)
            work.push(target.body || [])
          end
        end
      end
    end
    false
  end

  # N-055: the one diagnostic all seven tiers give an --ir program whose
  # method_call reaches a private method holding an output intrinsic. The source
  # frontend inlines such helpers before ANF, so the intrinsic always sits in the
  # public method; --ir has no delegation support.
  IR_OUTPUT_DELEGATION_ERROR = "output intrinsics must be called from the public method or an inlined helper; " \
                               "--ir method_call delegation is not supported"

  # True if bindings, at any if / loop depth, hold an output intrinsic.
  #
  # @param bindings [Array<IR::ANFBinding>]
  # @return [Boolean]
  def self.contains_output_intrinsic?(bindings)
    bindings.any? do |b|
      case b.value.kind
      when "add_output", "add_raw_output", "add_data_output" then true
      when "if" then contains_output_intrinsic?(b.value.then || []) || contains_output_intrinsic?(b.value.else_ || [])
      when "loop" then contains_output_intrinsic?(b.value.body || [])
      else false
      end
    end
  end

  # Check whether a method has add_output, add_raw_output, add_data_output,
  # or computeStateOutput/computeStateOutputHash calls (recursively).
  #
  # @param bindings [Array<IR::ANFBinding>]
  # @return [Boolean]
  def self.method_uses_code_part?(bindings)
    bindings.each do |b|
      return true if %w[add_output add_raw_output add_data_output].include?(b.value.kind)
      if b.value.kind == "call" && %w[computeStateOutput computeStateOutputHash].include?(b.value.func)
        return true
      end
      if b.value.kind == "if"
        then_bindings = b.value.then || []
        else_bindings = b.value.else_ || []
        return true if method_uses_code_part?(then_bindings) || method_uses_code_part?(else_bindings)
      end
      if b.value.kind == "loop"
        body_bindings = b.value.body || []
        return true if method_uses_code_part?(body_bindings)
      end
    end
    false
  end

  # Whether a method READS a mutable variable-length (ByteString) state field's
  # value (via load_prop). Issue #100: such a terminal method needs _codePart
  # for the preimage-relative state offset. Narrowed to the live var-length read
  # so methods that only read readonly fields (baked into the locking script) or
  # fixed-size fields keep their original terminal codegen.
  #
  # C18: the read may live entirely inside a private helper reached via a
  # `method_call`. Private methods are INLINED into the caller's stack context,
  # so that load_prop really does execute here -- recurse through private method
  # bodies (cycle-guarded via `seen`) exactly like the sibling
  # `method_uses_check_preimage?` does. Without it a public method whose only
  # var-length state read sits behind a helper silently skips `_codePart` and
  # falls back to the deploy-time constant instead of the live on-chain state.
  #
  # @param bindings [Array<IR::ANFBinding>]
  # @param var_len_props [Array<String>, Set<String>]
  # @param private_methods [Hash{String => IR::ANFMethod}, nil]
  # @param seen [Set<String>, nil] private methods currently on the recursion stack
  # @return [Boolean]
  def self.method_reads_var_len_state?(bindings, var_len_props, private_methods = nil, seen = nil)
    some_reachable_binding?(bindings, private_methods, seen) do |b|
      (b.value.kind == "load_prop" && var_len_props.include?(b.value.name)) ||
        # F-0048: getStateScript() reads every mutable property.
        (!var_len_props.empty? && get_state_script?(b.value))
    end
  end

  # True for a this.getStateScript() binding, in either ANF spelling.
  def self.get_state_script?(v)
    v.kind == "get_state_script" || (v.kind == "method_call" && v.method == "getStateScript")
  end

  # F-0048: the mutable properties +bindings+ read, at any if / loop depth and
  # through private helpers: a load_prop reads its property, a
  # getStateScript() reads every mutable property.
  def self.state_reads_in(bindings, properties, private_methods)
    mutable = properties.reject(&:readonly).map(&:name)
    reads = Set.new
    some_reachable_binding?(bindings, private_methods, nil) do |b|
      if get_state_script?(b.value)
        reads.merge(mutable)
      elsif b.value.kind == "load_prop" && mutable.include?(b.value.name)
        reads.add(b.value.name)
      end
      false
    end
    reads
  end

  # F-0048: which mutable-property slots each getStateScript() may CONSUME.
  # Recorded only for a call in the method body or an if arm of it (any
  # depth): there "later" is well defined, and a property no later binding
  # reads (+read_after+ carries what the enclosing scopes read after the arm)
  # is consumed exactly as before. A call in a loop body runs again on the
  # next iteration and a call in a private helper can be inlined at several
  # sites, so those are not recorded and copy every slot; the leftover slots
  # are removed by the method's final cleanup.
  def self.record_consumable_state_props(bindings, read_after, properties, private_methods, out)
    mutable = properties.reject(&:readonly).map(&:name)
    after = read_after.dup
    bindings.reverse_each do |b|
      v = b.value
      if get_state_script?(v)
        out[v] = mutable.reject { |n| after.include?(n) }
      elsif v.kind == "if"
        record_consumable_state_props(v.then || [], after, properties, private_methods, out)
        record_consumable_state_props(v.else_ || [], after, properties, private_methods, out)
      end
      after.merge(state_reads_in([b], properties, private_methods))
    end
  end

  # F-0048: fill +ctx.gss_consumable+ for one method; only a method holding a
  # recordable call pays for the walk (helpers are not searched: a call there
  # is never recorded).
  def self.record_gss_consumable(ctx, method, properties, private_methods)
    return unless some_reachable_binding?(method.body, nil, nil) { |b| get_state_script?(b.value) }

    record_consumable_state_props(method.body, Set.new, properties, private_methods || {}, ctx.gss_consumable)
  end

  # -----------------------------------------------------------------------
  # State-property type classification helpers
  # -----------------------------------------------------------------------

  # Fixed byte width each numeric state type occupies in the state section.
  # Single source of truth for BOTH sides of the section: the READER
  # (`numeric_state_type?`) and the state SERIALIZERS in
  # `_lower_get_state_script` / `_lower_add_output`. Those serializers used to
  # carry their own literal `prop.type == "bigint"` test and drifted from this
  # table when the reader alone was widened for RabinSig / RabinPubKey -- a
  # writer that emits a value's minimal script-number encoding into a section
  # the reader splits at a fixed width builds a continuation its own script
  # cannot re-read. `RabinSig`/`RabinPubKey` are bigint aliases.
  NUMERIC_STATE_TYPE_WIDTHS = { "bigint" => 8, "RabinSig" => 8, "RabinPubKey" => 8, "boolean" => 1 }.freeze

  # State-field types that are stored as script numbers (require OP_BIN2NUM
  # after extraction).
  NUMERIC_STATE_TYPES = NUMERIC_STATE_TYPE_WIDTHS.keys.to_set.freeze

  # State-field types that are stored with a push-data length prefix and thus
  # require `emit_push_data_decode` instead of a fixed OP_SPLIT.
  VARIABLE_LENGTH_STATE_TYPES = %w[ByteString Sig SigHashPreimage].to_set.freeze

  # Fixed byte width of a numeric state type, or 0 if it is not numeric state.
  #
  # @param t [String]
  # @return [Integer]
  def self.numeric_state_type_width(t)
    NUMERIC_STATE_TYPE_WIDTHS.fetch(t, 0)
  end

  # @param t [String]
  # @return [Boolean]
  def self.numeric_state_type?(t)
    NUMERIC_STATE_TYPES.include?(t)
  end

  # @param t [String]
  # @return [Boolean]
  def self.variable_length_state_type?(t)
    VARIABLE_LENGTH_STATE_TYPES.include?(t)
  end

  # N-045: declared byte width of each fixed-width byte type. MUST match the
  # reader's size table in _lower_deserialize_state and the shared
  # STATE_FIELD_WIDTHS table. Also the width table of the #180 / #213
  # parameter entry gate.
  FIXED_WIDTH_STATE_BYTES = {
    "PubKey" => 33,
    "Addr" => 20,
    "Ripemd160" => 20,
    "Sha256" => 32,
    "Point" => 64,
    "P256Point" => 64,
    "P384Point" => 96,
  }.freeze

  # @param t [String]
  # @return [Integer] the declared byte width, or 0 for any other type
  def self.fixed_width_state_bytes(t)
    FIXED_WIDTH_STATE_BYTES.fetch(t, 0)
  end

  # -----------------------------------------------------------------------
  # #180 / #213 / D13: which public-method parameters get a width gate
  # -----------------------------------------------------------------------

  # Built-ins that consume a PubKey's bytes without copying them anywhere: a
  # signature check, or a fixed-width digest.
  PUBKEY_VERIFY_FUNCS = %w[checkSig checkMultiSig hash160].to_set.freeze

  # Every binding reachable from +bs+, nested `if` arms and loop bodies
  # included (pre-order: the binding, then its then-arm, else-arm or body).
  def self.flatten_bindings(bs, out = [])
    bs.each do |b|
      out << b
      v = b.value
      if v.kind == "if"
        flatten_bindings(v.then || [], out)
        flatten_bindings(v.else_ || [], out)
      elsif v.kind == "loop"
        flatten_bindings(v.body || [], out)
      end
    end
    out
  end

  # The temps a value reads DIRECTLY (nested arms are visited as their own
  # bindings by `flatten_bindings`). Unlike `collect_refs` this does not
  # descend into `if` / `loop` bodies and does not count `load_param`. Every
  # kind is listed: a new ANF kind must be added here, in all seven tiers and
  # in the Lean model (`directRefs`).
  def self.direct_refs(v)
    case v.kind
    when "load_const"
      s = v.const_string
      s.is_a?(String) && s.start_with?("@ref:") ? [s[5..]] : []
    when "bin_op" then [v.left, v.right]
    when "unary_op" then [v.operand]
    when "call" then (v.args || []).dup
    when "method_call" then [v.object, *(v.args || [])]
    when "if" then [v.cond]
    when "assert", "update_prop" then [v.value_ref]
    when "check_preimage", "deserialize_state" then [v.preimage]
    when "add_output" then [v.satoshis, *(v.state_values || []), v.preimage]
    when "add_raw_output", "add_data_output" then [v.satoshis, v.script_bytes]
    when "array_literal" then (v.elements || []).dup
    when "load_param", "load_prop", "get_state_script", "loop", "raw_script" then []
    else
      raise ::RunarCompiler::IR::UnknownANFKindError.new(v.kind, "stack-lower.directRefs")
    end
  end

  # The names of the bindings whose value flows OUT of a body without being
  # referenced: the last binding of the method body (a private helper's
  # return value) and of every nested `if` arm and loop body (an arm's value,
  # e.g. a ternary). Such a temp has no direct reference to inspect, so it
  # counts as an "other use" (fail closed).
  def self.collect_value_tails(bs, out = Set.new)
    out << bs.last.name unless bs.empty?
    bs.each do |b|
      v = b.value
      if v.kind == "if"
        collect_value_tails(v.then || [], out)
        collect_value_tails(v.else_ || [], out)
      elsif v.kind == "loop"
        collect_value_tails(v.body || [], out)
      end
    end
    out
  end

  # D13: does the temp +name+ (defined in a method whose flattened body is
  # +body+) only ever reach PUBKEY_VERIFY_FUNCS -- directly, through an
  # `@ref:` alias, an array literal, or a private helper's parameter? Any
  # other use (cat, comparison, output, state write, another built-in, ...)
  # answers false, and so does a temp in +tails+ (it leaves its body as an
  # arm's or a helper's value; see `collect_value_tails`). A name already on
  # +on_path+ (branch merges re-bind locals by name) is a cycle and answers
  # false, as the Lean model's fuel-bounded walk does.
  def self.only_verified_temp?(name, body, tails, private_methods, on_path = Set.new)
    return false if tails.include?(name)
    return false if on_path.include?(name)

    on_path.add(name)
    begin
      only_verified_temp_walk?(name, body, tails, private_methods, on_path)
    ensure
      on_path.delete(name)
    end
  end

  def self.only_verified_temp_walk?(name, body, tails, private_methods, on_path)
    body.each do |b|
      v = b.value
      next unless direct_refs(v).include?(name)

      case v.kind
      when "call"
        return false unless PUBKEY_VERIFY_FUNCS.include?(v.func)
      when "load_const", "array_literal"
        return false unless only_verified_temp?(b.name, body, tails, private_methods, on_path)
      when "method_call"
        return false if v.object == name

        pm = private_methods[v.method]
        return false if pm.nil?

        (v.args || []).each_with_index do |arg, i|
          next unless arg == name

          p = pm.params[i]
          return false if p.nil? || !only_verified_param?(p.name, pm, private_methods)
        end
      else
        return false
      end
    end
    true
  end

  # Every `load_param pname` in +m+'s body satisfies `only_verified_temp?`.
  def self.only_verified_param?(pname, m, private_methods)
    body = flatten_bindings(m.body)
    tails = collect_value_tails(m.body)
    body.none? do |b|
      b.value.kind == "load_param" && b.value.name == pname &&
        !only_verified_temp?(b.name, body, tails, private_methods)
    end
  end

  # #180 / #213 / D13 -- THE rule (spec/type-system.md, "Fixed-width
  # parameters"): a public method's parameter is width-gated at entry iff its
  # type is fixed-width (`fixed_width_state_bytes`), except a `PubKey` whose
  # value only ever reaches checkSig / checkMultiSig / hash160. That exemption
  # keeps a plain P2PKH on its standard template; OP_CHECKSIG and the 20-byte
  # digest consume such a key without copying its bytes anywhere. A raw_script
  # (asm) takes its operands by stack position, so one with inputs that the
  # method reaches ends the exemption for all its keys (F-0408). `Sig` is
  # never gated (variable-width DER). Mirrored by `paramWidthGate?` in
  # runar-verification/RunarVerification/Pipeline.lean and by the TS reference
  # (`paramNeedsWidthGate` in 05-stack-lower.ts).
  def self.param_needs_width_gate?(name, type, method, private_methods)
    return false if fixed_width_state_bytes(type).zero?
    return true unless type == "PubKey"

    !only_verified_param?(name, method, private_methods) || pops_slots?(method, private_methods)
  end

  # Whether +method+ reaches an `asm()` span that pops stack slots.
  def self.pops_slots?(method, private_methods)
    some_reachable_binding?(method.body, private_methods, nil) do |b|
      b.value.kind == "raw_script" && b.value.in_arity.to_i.positive?
    end
  end

  # Marks an output of an `asm()` span that an inlined helper left on the stack.
  SPAN_OUTPUT_SUFFIX = "#" + "@asm"

  ARM_OUTPUT_MESSAGE =
    "an asm() span in an arm of an `if` leaves an output below a later value of that arm. " \
    "A conditional leaves at most one value, so the output would be dropped and a later " \
    "asm() span would pop the wrong operands. Let the arm end with the span, and give it one output."

  # F-0408: the first use of a PubKey parameter that
  # `param_needs_width_gate?` does not see.
  #
  # The gate follows `load_param` bindings, which is how every frontend reads a
  # parameter. `--ir` input can also name the parameter's slot directly, or
  # read it through a name some method on the way gave it (an inlined helper's
  # undeclared `load_param` finds whatever slot carries that name). This walk
  # follows the key by name through every method it reaches and ignores order
  # and rebinding, so it can see too many uses, never too few.
  #
  # A key named like a mutable property waits under `__param_<name>` (issue
  # #130), so there the name itself means the state slot, not the key.
  class KeyWalk
    def initialize(private_methods, properties)
      @private_methods = private_methods
      @readonly = properties.to_h { |p| [p.name, p.readonly] }
      # The methods the key may be live in, each with the names that may hold it.
      @reached = []
      # Those names over all methods: what an undeclared read may find.
      @anywhere = Set.new
      @returning = Set.new
      @changed = true
    end

    # @return [Array(String, String), nil] method and binding of the first use
    def find(method, key)
      @method = method
      @key = key
      own = @readonly.fetch(key, true) ? [key] : []
      @reached << [method, own.to_set]
      @anywhere.merge(own)
      while @changed
        @changed = false
        i = 0
        while i < @reached.length # grows while it is walked
          m, names = @reached[i]
          use = block(m.body, m, names)
          return [m.name, use] unless use.nil?

          add(@returning, m.name) if tail_holds?(m.body, m, names)
          i += 1
        end
      end
      nil
    end

    private

    def add(names, name)
      @changed = true if names.add?(name)
    end

    def reach(method)
      entry = @reached.find { |m, _| m.equal?(method) }
      if entry.nil?
        entry = [method, Set.new]
        @reached << entry
        @changed = true
      end
      entry[1]
    end

    # Does the last binding of +bs+, its value, hold the key?
    def tail_holds?(bs, m, names)
      !bs.empty? && ref_holds?(bs.last.name, m, names)
    end

    def refs_hold?(v, m, names)
      RunarCompiler::Codegen.direct_refs(v).any? { |r| ref_holds?(r, m, names) }
    end

    # Does a `load_param` / `load_prop` in +m+ yield the key?
    def read_holds?(v, m, names)
      return !@readonly[v.name] && @anywhere.include?(v.name) if v.kind == "load_prop" && @readonly.key?(v.name)
      if m.params.any? { |p| p.name == v.name }
        return names.include?(v.name) || (m.equal?(@method) && v.name == @key)
      end

      add(names, v.name) if outer_holds?(v.name)
      names.include?(v.name)
    end

    # May a slot some other method named +name+, or a hidden one (`__param_k`,
    # `k#@1`), hold the key?
    def outer_holds?(name)
      slot = name.sub(/#.*\z/m, "").delete_prefix("__param_")
      slot == @key || @anywhere.include?(slot) || @anywhere.include?(name)
    end

    # Does the operand +ref+ in +m+ yield the key?
    def ref_holds?(ref, m, names)
      names.include?(ref) ||
        (outer_holds?(ref) && (ref.include?("#") || !leaves_slot?(ref, m, Set.new)))
    end

    # Does every binding of +name+ in +m+ leave a stack slot of that name? One
    # that leaves none (an assert, an array literal, a call of a helper without
    # a result) still satisfies the IR scope rule, and an operand naming it then
    # finds an outer slot. A name no binding of +m+ has is a parameter or a loop
    # iterator, which has a slot. +seen+ holds the names already being checked.
    def leaves_slot?(name, m, seen)
      return true unless seen.add?([m.name, name])

      tail = ->(bs, of) { !bs.empty? && leaves_slot?(bs.last.name, of, seen) }
      RunarCompiler::Codegen.flatten_bindings(m.body).all? do |b|
        next true unless b.name == name

        v = b.value
        case v.kind
        when "load_const" then RunarCompiler::Codegen.direct_refs(v).all? { |r| leaves_slot?(r, m, seen) }
        when "call" then !%w[assert exit super].include?(v.func)
        when "if" then (v.results || []).empty? && tail.call(v.then || [], m) && tail.call(v.else_ || [], m)
        when "method_call"
          callee = @private_methods[v.method]
          !callee.nil? && tail.call(callee.body, callee)
        when "raw_script" then v.out_arity == 1
        when "assert", "update_prop", "deserialize_state", "array_literal", "loop" then false
        else true
        end
      end
    end

    # One pass over a block; the name of the first binding that uses the key.
    def block(bs, m, names)
      bs.each do |b|
        v = b.value
        holds = false
        if %w[load_param load_prop].include?(v.kind)
          holds = read_holds?(v, m, names)
        elsif %w[load_const array_literal].include?(v.kind)
          holds = refs_hold?(v, m, names)
        elsif v.kind == "method_call" && !names.include?(v.object) && @private_methods.key?(v.method)
          callee = @private_methods[v.method]
          callee_names = reach(callee)
          (v.args || []).zip(callee.params).each do |arg, param|
            next if param.nil? || !ref_holds?(arg, m, names)

            add(callee_names, param.name)
            add(@anywhere, param.name)
          end
          holds = @returning.include?(callee.name)
        elsif v.kind == "get_state_script"
          return b.name if @readonly.any? { |name, readonly| !readonly && @anywhere.include?(name) }
        elsif !(v.kind == "call" && PUBKEY_VERIFY_FUNCS.include?(v.func)) && refs_hold?(v, m, names)
          return b.name
        end
        blocks = case v.kind
                 when "if" then [v.then || [], v.else_ || []]
                 when "loop" then [v.body || []]
                 else []
                 end
        blocks.each do |nested|
          use = block(nested, m, names)
          return use unless use.nil?
        end
        holds = true if blocks.any? { |nested| tail_holds?(nested, m, names) }
        next unless holds

        add(names, b.name)
        add(@anywhere, b.name)
      end
      nil
    end
  end

  # F-0408: refuse an `--ir` program whose script leaves out the width gate of
  # a PubKey parameter and still copies the parameter somewhere. Run on the ANF
  # that was lowered, where the gate was decided. The source path does not run
  # it: the frontends read a parameter's value through `load_param`. Shared
  # diagnostic, 7 tiers.
  def self.assert_ir_pubkey_width_gates!(program)
    private_methods = program.methods
                             .reject { |m| m.is_public || m.name == "constructor" }
                             .to_h { |m| [m.name, m] }
    program.methods.each do |m|
      next if !m.is_public || m.name == "constructor"

      m.params.each do |p|
        next if p.type != "PubKey" || param_needs_width_gate?(p.name, p.type, m, private_methods)

        use = KeyWalk.new(private_methods, program.properties).find(m, p.name)
        next if use.nil?

        raise ArgumentError,
              "IR validation: method '#{m.name}': PubKey parameter '#{p.name}' is used by " \
              "binding '#{use[1]}' of method '#{use[0]}' " \
              "outside checkSig / checkMultiSig / hash160, and is reached there by name, " \
              "not through load_param of the parameter; " \
              "its width gate (#180/#213) would be left out"
      end
    end
  end

  # -----------------------------------------------------------------------
  # LoweringContext -- mutable state for the stack-lowering pass
  # -----------------------------------------------------------------------

  # N-264: a suspended step of the lowering. #step runs the task until it
  # either finishes (nil) or needs a nested body lowered first: it then
  # returns that child task and is stepped again once the child is done.
  # lower_bindings, _lower_if, _lower_loop and _inline_method_call build such
  # tasks; each place one used to CALL another (an if's two arms, a loop body,
  # an inlined private method's body) now RETURNS the child instead, and
  # .run_lower_tasks keeps the suspended parents on an explicit heap stack.
  #
  # Why: private methods are inlined at every call site, so F-213's
  # per-method nesting bound (128) and N-180's call-depth bound (128) compose
  # multiplicatively -- a chain of D helpers that each call the next under K
  # nested ifs is D*K nested ifs here, and the recursive lowering raised
  # SystemStackError at D=16 x 120 (user decision R106: lower iteratively).
  # Every statement runs in the same order, against the same state, as in the
  # recursive version, so the emitted ops are unchanged. An exception
  # abandons the whole method's lowering, as before.
  class LowerTask
    def initialize(&step)
      @step = step
    end

    def step
      @step.call
    end
  end

  # Run +root+ and every child it returns, depth-first, on an explicit stack.
  def self.run_lower_tasks(root)
    stack = [root]
    until stack.empty?
      child = stack.last.step
      if child
        stack.push(child)
      else
        stack.pop
      end
    end
    nil
  end

  # A task that runs +phases+ (lambdas) in order; a phase that returns a child
  # task suspends the sequence until that child is done.
  def self.seq_task(*phases)
    i = 0
    LowerTask.new do
      child = nil
      while child.nil? && i < phases.length
        child = phases[i].call
        i += 1
      end
      child
    end
  end

  class LoweringContext
    # helper_reads_memo: shared by every if-arm context of one contract.
    attr_accessor :helper_reads_memo
    # F-0048: for each getStateScript() in the method body or an if arm of it
    # (keyed by the ANF value's identity), the mutable properties it may
    # CONSUME -- those no later binding reads. Shared by every arm context.
    # A call not in the map (loop body, inlined helper) copies every slot.
    attr_accessor :gss_consumable
    attr_accessor :sm, :ops, :max_depth, :properties, :private_methods,
                  :local_bindings, :outer_protected_refs, :inside_branch,
                  # F-0130: also set on the arms of an +if+ without results that is nested
                  # in such an arm (its own, empty, results apply).
                  # F-0130: set on the arm of an +if+ that declares results,
                  # as [parent name counts, declared results]. nil everywhere
                  # else, and while an inlined helper's body is lowered. See
                  # drop_rebind_predecessors.
                  :declared_arm,
                  # F-0130: true while an inlined helper's body is lowered,
                  # and in every arm context created under it. An +if+ there
                  # never sets declared_arm: the helper's bindings are numbered
                  # from t0 again, so a name its loop body binds can also name
                  # a slot of the CALLER that is live across the call.
                  :in_inlined_helper,
                  :slots_read_by_position, :span_pops, :helper_outputs,
                  # F-0032: enclosing-loop locals whose value at the end of the
                  # sequence being lowered is read again, by the next lap or
                  # after the loop. The last-use map does not say so for a name
                  # the sequence does not read last, so _lower_if_task checks
                  # this map before it lets a stale copy of such a name win.
                  # Emits nothing.
                  :live_at_end,
                  # In an +if+ arm: how often the parent held each name when the
                  # arm began.
                  :parent_counts,
                  :current_source_loc,
                  # R-010: true when the emitter supplies the script-level
                  # OP_CODESEPARATOR, so _lower_check_preimage must not emit
                  # its own.
                  :script_level_code_separator,
                  # N-007: copied into each if-arm context (see _lower_if).
                  :renamed_params,
                  # F-081: copied into each if-arm context (see _lower_if).
                  :array_elements, :array_lengths

    # OP_PUSH_TX on-chain signature derivation (BUG-100 fix).
    #
    # The insecure legacy checkPreimage accepted a witness signature over the
    # real spending transaction and checked it against pubkey G, never reading
    # the pushed preimage -- so the preimage was decoupled from the tx. This
    # derives the ECDSA signature FROM the preimage on-chain (s =
    # Any-S: nonce k=1 so r = Gx, signing key d = Gx^-1 mod n so r*d == 1,
    # giving s = z + 1 mod n for z = hash256(preimage); low-S, minimal DER split
    # by SIZE OP_0NOTEQUAL OP_SPLIT; C=1, ports #170, original design
    # brendan-elas, #167), so OP_CHECKSIG passes only when hash256(preimage)
    # equals the real tx sighash. 422 bytes; `@bindingVariant all` selects a
    # 376-byte form.
    #
    # The construction compiles to a FIXED byte sequence identical across all
    # seven tiers; it is the canonical output of the TypeScript reference
    # (packages/runar-compiler/src/passes/oppushtx-codegen.ts). Emitted as a
    # single opaque raw_bytes op (peephole barrier). The cross-tier conformance
    # suite guards that this constant matches every other tier byte-for-byte.
    CHECK_PREIMAGE_BINDING_HEX =
      "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad"
    CHECK_PREIMAGE_BINDING_BYTES = [CHECK_PREIMAGE_BINDING_HEX].pack("H*")

    # The `@bindingVariant all` blob (376 bytes; ports #170): s = z + 1 with no
    # mod-n and no low-S fixup, so it is only spendable when the spending tx has
    # nVersion > 1. Same C=1 key and tail as the default.
    CHECK_PREIMAGE_BINDING_ALL_HEX =
      "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e8b82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad"
    CHECK_PREIMAGE_BINDING_ALL_BYTES = [CHECK_PREIMAGE_BINDING_ALL_HEX].pack("H*")

    # The blob's tail, everything AFTER the appended BIP-143 sighash flag byte:
    #
    #   ... 7c7e   01     41     7e     21 <33-byte pubkey>   ad
    #              ^^     ^^     ^^     ^^^^^^^^^^^^^^^^^^^   ^^
    #        OP_DATA_1  flag   OP_CAT   PUSH(33) Any-S pubkey  OP_CHECKSIGVERIFY
    #
    # Issue #123 rewrites ONLY the flag byte for a non-default @sighash mode;
    # every other byte is byte-identical to the pinned cross-tier constant
    # (matching the TS reference, whose procedural blob differs only in this
    # appended flag byte).
    SIGHASH_FLAG_TAIL_HEX =
      "7e" \
      "21" "038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218" \
      "ad"

    # Byte offset of the sighash flag inside CHECK_PREIMAGE_BINDING_BYTES.
    #
    # DERIVED from the blob itself rather than hardcoded: locate the unique
    # `OP_CAT || PUSH(pubkey) || OP_CHECKSIGVERIFY` tail and step back one byte. If
    # the pinned constant is ever regenerated with a different layout this
    # raises at load time — instead of silently pointing the setbyte below at
    # an unrelated opcode, which would corrupt every non-default-sighash
    # contract with no test failure to show for it.
    SIGHASH_FLAG_BYTE_OFFSET = begin
      tail = [SIGHASH_FLAG_TAIL_HEX].pack("H*")
      idx = CHECK_PREIMAGE_BINDING_BYTES.index(tail)
      raise "check_preimage binding blob changed: sighash-flag tail not found" if idx.nil?
      unless CHECK_PREIMAGE_BINDING_BYTES.index(tail, idx + 1).nil?
        raise "check_preimage binding blob changed: sighash-flag tail is not unique"
      end

      offset = idx - 1
      unless CHECK_PREIMAGE_BINDING_BYTES.getbyte(offset) == 0x41 &&
             CHECK_PREIMAGE_BINDING_BYTES.getbyte(offset - 1) == 0x01
        raise "check_preimage binding blob changed: byte @#{offset} is not an OP_DATA_1-pushed 0x41 sighash flag"
      end
      offset
    end

    # Return the check_preimage binding blob for a given BIP-143 sighash flag.
    # For the default 0x41 (or nil) this is the pinned constant unchanged; for a
    # non-default mode only the single appended sighash flag byte differs.
    # SIGHASH_FLAG_BYTE_OFFSET has already been validated against the blob's
    # actual layout at load time, so no per-call re-check is needed.
    #
    # Ports #170: only the exact +binding_variant+ "all" selects the compact
    # blob. Its flag byte sits at the same distance from the end of the blob
    # as in the default (identical tail), so the offset is taken from the end.
    def self.check_preimage_binding_bytes(sighash_flag = nil, binding_variant = nil)
      base = binding_variant == "all" ? CHECK_PREIMAGE_BINDING_ALL_BYTES : CHECK_PREIMAGE_BINDING_BYTES
      return base if sighash_flag.nil? || (sighash_flag & 0xff) == 0x41

      bytes = base.dup
      offset = SIGHASH_FLAG_BYTE_OFFSET - CHECK_PREIMAGE_BINDING_BYTES.bytesize + base.bytesize
      bytes.setbyte(offset, sighash_flag & 0xff)
      bytes.freeze
    end

    # @param params [Array<String>, nil] initial stack parameter names
    # @param properties [Array<IR::ANFProperty>]
    def initialize(params, properties)
      @sm = StackMap.new(params || [])
      @ops = []
      @max_depth = 0
      @properties = properties
      @private_methods = {}
      @script_level_code_separator = false
      @local_bindings = {}
      @array_lengths = {}
      @array_elements = {}
      # The binding list being lowered; lower_binding_task's index points into it.
      @current_body = []
      @outer_protected_refs = nil
      # Memo for helper_outer_reads, per private method name.
      @helper_reads_memo = {}
      @gss_consumable = {}.compare_by_identity
      @inside_branch = false
      @declared_arm = nil
      @in_inlined_helper = false
      # True when the public method being lowered reaches an `asm()` span that
      # pops slots (raw_script with in_arity above 0), in every arm context too.
      # Such a span finds its operands by position, so an inlined helper may
      # leave only its result. See _drop_helper_leftovers.
      @slots_read_by_position = false
      # Names of slots that hold an output of an `asm()` span, in the method being
      # lowered. A call or an `if` whose result is such a slot adds its own name,
      # so the output is still known after it was renamed.
      @span_outputs = Set.new
      # Names of the slots that `asm()` spans popped in this context, without the
      # own slots of inlined helpers. _lower_if_task keeps those the arm
      # inherited.
      @span_pops = []
      # While helpers are inlined in this context: the name a slot had in the body
      # the context lowers, or nil for a slot that one of the helpers owns. A name
      # that is not in the map stands for itself.
      @slot_origins = {}
      # How many outputs of `asm()` spans helpers left; numbers the next one.
      @helper_outputs = 0
      @live_at_end = {}
      @parent_counts = Hash.new(0)
      @current_source_loc = nil

      # #130 (stack layer): a method param whose name collides with a MUTABLE
      # property gets a duplicate stackMap slot once deserialize_state pushes
      # that property under the same name. Name lookups resolve to the
      # shallowest match (the deserialized property), so load_param would read
      # stale on-chain state instead of the witness value. Rename the colliding
      # param's slot to a reserved, collision-proof name up front and remember
      # the mapping so _lower_load_param targets the real param slot. Only
      # mutable properties are deserialized onto the stack, so readonly shadows
      # (handled purely by ANF resolution) never enter this map, and
      # non-colliding contracts get an empty map -- byte-identical output.
      @renamed_params = {}
      mutable_prop_names = (properties || []).reject(&:readonly).map(&:name)
      (params || []).each do |name|
        next unless mutable_prop_names.include?(name)

        renamed = "__param_#{name}"
        @sm.rename_at_depth(@sm.find_depth(name), renamed)
        @renamed_params[name] = renamed
      end

      _track_depth
    end

    # -----------------------------------------------------------------
    # Emit helpers
    # -----------------------------------------------------------------

    # Emit a StackOp hash to the ops list.
    #
    # @param op [Hash] StackOp hash
    def emit_op(op)
      if @current_source_loc && op[:source_loc].nil?
        op[:source_loc] = @current_source_loc
      end
      @ops << op
      _track_depth
    end

    # Emit a push operation with a bigint value.
    #
    # @param n [Integer]
    def emit_push_int(n)
      emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(n) })
    end

    # Emit a push operation with a bytes value.
    #
    # @param bytes_val [String] binary string
    def emit_push_bytes(bytes_val)
      emit_op({ op: "push", value: { kind: "bytes", bytes_val: bytes_val } })
    end

    # Emit a push operation with a bool value.
    #
    # @param val [Boolean]
    def emit_push_bool(val)
      emit_op({ op: "push", value: { kind: "bool", bool_val: val } })
    end

    # Emit an opcode.
    #
    # @param code [String] e.g. "OP_ADD"
    def emit_opcode(code)
      emit_op({ op: "opcode", code: code })
    end

    # Emit a dup operation.
    def emit_dup
      emit_op({ op: "dup" })
      @sm.dup
    end

    # Emit a drop operation.
    def emit_drop
      emit_op({ op: "drop" })
      @sm.pop
    end

    # Emit a swap operation.
    def emit_swap
      emit_op({ op: "swap" })
      @sm.swap
    end

    # Emit a nip (remove second-from-top).
    def emit_nip
      emit_op({ op: "nip" })
      @sm.remove_at_depth(1)
    end

    # Emit a roll with explicit depth push.
    #
    # @param depth [Integer]
    def emit_roll(depth)
      emit_push_int(depth)
      @sm.push("")
      emit_op({ op: "roll", depth: depth })
      @sm.pop # remove depth literal
      rolled = @sm.remove_at_depth(depth)
      @sm.push(rolled)
    end

    # Emit a pick with explicit depth push.
    #
    # @param depth [Integer]
    def emit_pick(depth)
      emit_push_int(depth)
      @sm.push("")
      emit_op({ op: "pick", depth: depth })
      @sm.pop # remove depth literal
      picked = @sm.peek_at_depth(depth)
      @sm.push(picked)
    end

    # -----------------------------------------------------------------
    # Varint encoding helper
    # -----------------------------------------------------------------

    # Emit Bitcoin varint encoding of the length on top of the stack.
    #
    # Expects stack: [..., script, len]
    # Leaves stack:  [..., script, varint_bytes]
    #
    # Bitcoin varint format:
    #   len < 0xfd:        1 byte (len itself)
    #   len <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
    #   len <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
    #   otherwise:         0xff + 8 bytes LE                (9 bytes — never
    #                                                        used in practice
    #                                                        for BSV scripts)
    #
    # We must support all four shapes; emitting a 3-byte varint for a script
    # whose length exceeds 0xffff produces a truncated value that no longer
    # matches what the BSV node uses for hashOutputs, breaking the
    # state-continuation hash equality assertion downstream.
    #
    # OP_NUM2BIN uses sign-magnitude encoding so high-bit values need an
    # extra sign byte; we generate one extra byte and then SPLIT off the
    # unsigned low bytes to get the correct unsigned varint payload.
    def emit_varint_encoding
      # Stack: [..., script, len]

      # emit_num_to_low_bytes: [..., len] -> [..., low_n_bytes]. Uses
      # NUM2BIN(n+1) then SPLIT(n) DROP to drop the sign byte.
      emit_num_to_low_bytes = lambda do |n_bytes|
        emit_push_int(n_bytes + 1)
        @sm.push("")
        emit_opcode("OP_NUM2BIN")
        @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(n_bytes)
        @sm.push("")
        emit_opcode("OP_SPLIT")
        @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" })
        @sm.pop
      end

      # emit_prefix: [..., script, low_bytes] -> [..., script, prefix||low_bytes].
      emit_prefix = lambda do |prefix_byte|
        emit_push_bytes([prefix_byte].pack("C"))
        @sm.push("")
        emit_op({ op: "swap" })
        @sm.swap
        @sm.pop; @sm.pop
        emit_opcode("OP_CAT")
        @sm.push("")
      end

      # IF len < 253: 1-byte varint.
      emit_op({ op: "dup" })
      @sm.dup
      emit_push_int(253)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF")
      @sm.pop
      sm_at_1byte = @sm.clone
      emit_num_to_low_bytes.call(1)
      emit_opcode("OP_ELSE")
      @sm = sm_at_1byte.clone

      # ELSE-IF len <= 0xffff: 0xfd + 2-byte LE.
      emit_op({ op: "dup" })
      @sm.dup
      emit_push_int(0x10000)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF")
      @sm.pop
      sm_at_3byte = @sm.clone
      emit_num_to_low_bytes.call(2)
      emit_prefix.call(0xfd)
      emit_opcode("OP_ELSE")
      @sm = sm_at_3byte.clone

      # ELSE-IF len <= 0xffffffff: 0xfe + 4-byte LE.
      emit_op({ op: "dup" })
      @sm.dup
      emit_push_int(0x100000000)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF")
      @sm.pop
      sm_at_5byte = @sm.clone
      emit_num_to_low_bytes.call(4)
      emit_prefix.call(0xfe)
      emit_opcode("OP_ELSE")
      @sm = sm_at_5byte.clone

      # ELSE: 0xff + 8-byte LE. (>= 4 GiB script — practically unreachable on
      # BSV but kept for spec completeness so we never silently truncate.)
      emit_num_to_low_bytes.call(8)
      emit_prefix.call(0xff)

      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
      # --- Stack: [..., script, varint] ---
    end

    # -----------------------------------------------------------------
    # Push-data encode/decode helpers
    # -----------------------------------------------------------------

    # Emit push-data encoding for a ByteString value on top of the stack.
    #
    # Expects stack: [..., bs_value]
    # Leaves stack:  [..., pushdata_encoded_value]
    def emit_push_data_encode
      emit_opcode("OP_SIZE")
      @sm.push("")
      emit_op({ op: "dup" })
      @sm.push(@sm.peek_at_depth(0))
      emit_push_int(76)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")

      emit_opcode("OP_IF")
      @sm.pop
      sm_after_outer_if = @sm.clone

      # THEN: len <= 75
      emit_push_int(2)
      @sm.push("")
      emit_opcode("OP_NUM2BIN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_push_int(1)
      @sm.push("")
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")
      sm_end_target = @sm.clone

      emit_opcode("OP_ELSE")
      @sm = sm_after_outer_if.clone

      emit_op({ op: "dup" })
      @sm.push(@sm.peek_at_depth(0))
      emit_push_int(256)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")

      emit_opcode("OP_IF")
      @sm.pop
      sm_after_inner_if = @sm.clone

      # THEN: 76-255 -> 0x4c + 1-byte
      emit_push_int(2)
      @sm.push("")
      emit_opcode("OP_NUM2BIN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_push_int(1)
      @sm.push("")
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop
      emit_push_bytes([0x4C].pack("C"))
      @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")

      emit_opcode("OP_ELSE")
      @sm = sm_after_inner_if

      # ELSE: >= 256
      emit_op({ op: "dup" })
      @sm.push(@sm.peek_at_depth(0))
      emit_push_int(65536)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")

      emit_opcode("OP_IF")
      @sm.pop
      sm_after_pd4_if = @sm.clone

      # THEN: 256-65535 -> 0x4d + 2-byte LE
      emit_push_int(4)
      @sm.push("")
      emit_opcode("OP_NUM2BIN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_push_int(2)
      @sm.push("")
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop
      emit_push_bytes([0x4D].pack("C"))
      @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")

      emit_opcode("OP_ELSE")
      @sm = sm_after_pd4_if

      # ELSE: >= 65536 -> 0x4e + 4-byte LE (N-044: this arm was missing, so
      # the length was silently truncated mod 65536). NUM2BIN 5 + SPLIT 4
      # gives the unsigned 4-byte LE length.
      emit_push_int(5)
      @sm.push("")
      emit_opcode("OP_NUM2BIN")
      @sm.pop; @sm.pop; @sm.push("")
      emit_push_int(4)
      @sm.push("")
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop
      emit_push_bytes([0x4E].pack("C"))
      @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT")
      @sm.push("")

      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
      @sm = sm_end_target
    end

    # Emit push-data decoding for a ByteString state field.
    #
    # Expects stack: [..., state_bytes]
    # Leaves stack:  [..., data, remaining_state]
    #
    # Accepts exactly the headers +emit_push_data_encode+ writes: < 76 (the
    # header is the length), 0x4c (1-byte length), 0x4d (2-byte LE), 0x4e
    # (4-byte LE); any other header fails the script. The header and every
    # length are read UNSIGNED (+_emit_unsigned_bin2num+) -- bare OP_BIN2NUM
    # read 0x80 as 0 and 0x81..0xff as negative (N-044).
    def emit_push_data_decode
      emit_push_int(1)
      @sm.push("")
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      _emit_unsigned_bin2num # [..., rest, hb]
      emit_op({ op: "dup" })
      @sm.push(@sm.peek_at_depth(0))
      emit_push_int(76)
      @sm.push("")
      emit_opcode("OP_LESSTHAN")
      @sm.pop; @sm.pop; @sm.push("")

      emit_opcode("OP_IF")
      @sm.pop
      sm_after_outer_if = @sm.clone

      # THEN: hb < 76 -> direct length
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      sm_end_target = @sm.clone

      emit_opcode("OP_ELSE")
      @sm = sm_after_outer_if.clone

      # ELSE: map the header to its length width (1, 2 or 4).
      emit_op({ op: "dup" })
      @sm.push(@sm.peek_at_depth(0))
      emit_push_int(76)
      @sm.push("")
      emit_opcode("OP_NUMEQUAL")
      @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF")
      @sm.pop
      sm_after_pd1_if = @sm.clone
      # 0x4c -> width 1
      emit_op({ op: "drop" }); @sm.pop
      emit_push_int(1)
      @sm.push("")
      sm_width = @sm.clone

      emit_opcode("OP_ELSE")
      @sm = sm_after_pd1_if
      emit_op({ op: "dup" })
      @sm.push(@sm.peek_at_depth(0))
      emit_push_int(77)
      @sm.push("")
      emit_opcode("OP_NUMEQUAL")
      @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF")
      @sm.pop
      sm_after_pd2_if = @sm.clone
      # 0x4d -> width 2
      emit_op({ op: "drop" }); @sm.pop
      emit_push_int(2)
      @sm.push("")

      emit_opcode("OP_ELSE")
      @sm = sm_after_pd2_if
      # 0x4e -> width 4; any other header fails the script
      emit_push_int(78)
      @sm.push("")
      emit_opcode("OP_NUMEQUALVERIFY")
      @sm.pop; @sm.pop
      emit_push_int(4)
      @sm.push("")

      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
      @sm = sm_width
      # [..., rest, width]
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      _emit_unsigned_bin2num # [..., rest2, len]
      emit_opcode("OP_SPLIT")
      @sm.pop; @sm.pop; @sm.push(""); @sm.push("")

      emit_opcode("OP_ENDIF")
      @sm = sm_end_target
    end

    # Fail the script unless the value on top (the rest of the state section
    # after the last field) is empty, and pop it: the last state field must
    # consume the state section exactly (N-044).
    def emit_assert_state_consumed
      emit_push_int(0)
      @sm.push("")
      emit_opcode("OP_EQUALVERIFY")
      @sm.pop; @sm.pop
    end

    # Assert that the value on top of the stack has exactly the declared width
    # of its fixed-width type (Sha256, PubKey, Addr, Ripemd160, Point,
    # P256Point, P384Point):
    #
    #   [..., value] OP_SIZE <width> OP_NUMEQUALVERIFY -> [..., value]
    #
    # No-op for every other type. Two callers:
    #
    # - N-045, state writes: before a fixed-width state value is committed to
    #   a continuation. The writer copies these values as they are and the next
    #   spend's reader slices each at its declared width, so a wrong-width value
    #   shifts every later field.
    # - #180 / #213, public-method parameters: `emit_fixed_width_param_gate`,
    #   at method entry (this includes the compiler-injected `_changePKH`).
    def emit_fixed_width_check(type)
      width = RunarCompiler::Codegen.fixed_width_state_bytes(type)
      return if width.zero?

      emit_opcode("OP_SIZE")
      @sm.push("")
      emit_push_int(width)
      @sm.push("")
      emit_opcode("OP_NUMEQUALVERIFY")
      @sm.pop; @sm.pop
    end

    # -----------------------------------------------------------------
    # bring_to_top
    # -----------------------------------------------------------------

    # Move +name+ to TOS.  ROLL if +consume+, else PICK (copy).
    #
    # @param name [String]
    # @param consume [Boolean]
    # #180 / #213 -- enforce a fixed-width parameter's declared width on-chain.
    #
    # A public method's witness items are arbitrary bytes. A `Point` /
    # `Sha256` / `Ripemd160` / ... parameter that the body splices into a
    # script (`cat` into `addRawOutput`, a state write, the change output)
    # could otherwise carry extra bytes, opcodes included. The
    # compiler-injected `_changePKH` (Ripemd160) is such a parameter: without
    # the gate a spender extended it so the covenant's change output
    # serialised as the change output followed by an extra output of the
    # spender's choosing (#213).
    #
    # Emitted at the unlocking boundary for each parameter
    # `param_needs_width_gate?` selects, in declaration order together with the
    # boolean gate:
    #
    #   <copy of param>  OP_SIZE <width> OP_NUMEQUALVERIFY  OP_DROP
    #
    # Net stack effect is zero.
    def emit_fixed_width_param_gate(name, type)
      slot = @renamed_params.fetch(name, name)
      bring_to_top(slot, false)
      emit_fixed_width_check(type)
      emit_op({ op: "drop" })
      @sm.pop
      _track_depth
    end

    # W3 / BoolBamboozle -- enforce the `boolean` ABI domain on-chain.
    #
    # The source type `boolean` denotes {true, false}, but a witness item is
    # arbitrary bytes. Nothing used to check the domain, and comparisons lower
    # to OP_NUMEQUAL, so a raw spender pushing OP_2 matched neither
    # `=== true` nor `=== false`: an exhaustive-looking two-arm split took
    # NEITHER arm and every guard inside both arms was skipped.
    #
    # Emitted once per `boolean` parameter of a PUBLIC method, at the unlocking
    # boundary, before any of the method body runs. Private helpers inherit the
    # guarantee because their arguments come from an already-gated caller.
    #
    #   <copy of param>  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
    #                    OP_BOOLOR OP_VERIFY
    #
    # OP_EQUAL (bytewise), not OP_NUMEQUAL: the ABI encoding is exactly the
    # empty item or {0x01}, so non-minimal spellings of 0/1 are rejected too,
    # and an over-long witness item fails cleanly instead of overflowing the
    # script-number decoder.
    #
    # Deliberately NOT OP_0NOTEQUAL: canonicalising to truthiness would map 2
    # onto true and silently run an arm the author never authorised for it.
    #
    # Net stack effect is zero.
    def emit_boolean_param_gate(name)
      slot = @renamed_params.fetch(name, name)

      # Copy of the witness value on top; the original stays in its slot.
      bring_to_top(slot, false)

      emit_op({ op: "dup" })
      @sm.dup

      emit_push_int(0)
      @sm.push("")
      emit_op({ op: "opcode", code: "OP_EQUAL" })
      @sm.pop
      @sm.pop
      @sm.push("") # isFalse

      emit_op({ op: "swap" })
      @sm.swap

      emit_push_int(1)
      @sm.push("")
      emit_op({ op: "opcode", code: "OP_EQUAL" })
      @sm.pop
      @sm.pop
      @sm.push("") # isTrue

      emit_op({ op: "opcode", code: "OP_BOOLOR" })
      @sm.pop
      @sm.pop
      @sm.push("")

      emit_op({ op: "opcode", code: "OP_VERIFY" })
      @sm.pop

      _track_depth
    end

    def bring_to_top(name, consume)
      depth = @sm.find_depth(name)
      raise "value #{name.inspect} not found on stack" if depth < 0

      if depth == 0
        unless consume
          emit_op({ op: "dup" })
          @sm.dup
        end
        return
      end

      if depth == 1 && consume
        emit_op({ op: "swap" })
        @sm.swap
        return
      end

      if consume
        if depth == 2
          # ROT is ROLL 2
          emit_op({ op: "rot" })
          removed = @sm.remove_at_depth(2)
          @sm.push(removed)
        else
          emit_push_int(depth)
          @sm.push("") # temporary depth literal on stack map
          emit_op({ op: "roll", depth: depth })
          @sm.pop # remove depth literal
          rolled = @sm.remove_at_depth(depth)
          @sm.push(rolled)
        end
      else
        if depth == 1
          emit_op({ op: "over" })
          picked = @sm.peek_at_depth(1)
          @sm.push(picked)
        else
          emit_push_int(depth)
          @sm.push("") # temporary depth literal
          emit_op({ op: "pick", depth: depth })
          @sm.pop # remove depth literal
          picked = @sm.peek_at_depth(depth)
          @sm.push(picked)
        end
      end

      _track_depth
    end

    # Drain branch-private residue from below TOS at the end of a branch
    # body, so both branches converge to a layout the parent stack model can
    # faithfully describe before OP_ENDIF (issue #36).
    #
    # A slot is residue when its name is NOT in pre_if_names (the snapshot of
    # the parent's named slots taken before the branch ran). This catches
    # both anonymous slots (empty-named, pushed by intrinsics like substr's
    # OP_SPLIT residue) and named branch-local bindings that lingered past
    # their last-use (e.g. dead-code load_const intermediates the optimizer
    # didn't fold). Slots whose name was already in pre_if_names are kept.
    # Process deepest-first so removing a deeper slot doesn't shift a
    # shallower slot's depth-from-top.
    #
    # @param pre_if_names [Set<String>] parent named slots before the branch
    # The call or `if` +b+ has just been lowered as a statement: refuse it when it
    # left a value on top that nothing reads (a returned value that is not used, or
    # the last local of a helper or an arm; ANF cannot tell the two apart). An `asm()`
    # span would pop it as an operand. An output of a span is meant to stay.
    def _refuse_unread_result(b, last_uses)
      return unless @slots_read_by_position && %w[method_call if].include?(b.value.kind)
      return if last_uses.key?(b.name) || @sm.depth.zero? || @sm.peek_at_depth(0) != b.name
      return if _leaves_span_output?

      raise "nothing reads the value that a call or an `if` leaves here, and an asm() span in this method " \
            "pops its operands by position, so it could pop that value. To pass it to the span, assign it: " \
            "`const v = this.f(x);`. If not, remove the local that the called method or the arm ends with."
    end

    # Physically remove the stack slot +depth+ places below the top.
    def drop_slot_at_depth(depth)
      if depth == 0
        emit_op({ op: "drop" })
        @sm.pop
        return
      end
      if depth == 1
        emit_op({ op: "nip" })
        @sm.remove_at_depth(1)
        return
      end
      emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(depth) })
      @sm.push("")
      emit_op({ op: "roll", depth: depth })
      @sm.pop
      rolled = @sm.remove_at_depth(depth)
      @sm.push(rolled)
      emit_op({ op: "drop" })
      @sm.pop
    end

    def drain_branch_private_residue(pre_if_names)
      drain_depths = []
      d = 1
      while d < @sm.depth
        name = @sm.peek_at_depth(d)
        if name.nil? || name.empty?
          drain_depths << d
        elsif !pre_if_names.include?(name)
          drain_depths << d
        end
        d += 1
      end
      return if drain_depths.empty?

      if @slots_read_by_position && drain_depths.any? { |at| _span_output?(@sm.peek_at_depth(at)) }
        raise ARM_OUTPUT_MESSAGE
      end
      drain_depths.sort! { |a, b| b <=> a }
      drain_depths.each do |depth|
        if depth == 1
          emit_op({ op: "nip" })
          @sm.remove_at_depth(1)
        else
          emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(depth) })
          @sm.push("")
          emit_op({ op: "roll", depth: depth })
          @sm.pop
          rolled = @sm.remove_at_depth(depth)
          @sm.push(rolled)
          emit_op({ op: "drop" })
          @sm.pop
        end
      end
    end

    # F-0130: a loop body in the arm of an +if+ that declares results has just
    # bound +name+. When +name+ is an enclosing name that is not one of those
    # results, drop the slots it supersedes, so the arm goes on holding the
    # name exactly as often as the parent does, the new value on top.
    #
    # An arm rebinds such a name in place when the rebinding consumes the old
    # slot. A loop body often cannot: a local it rebinds and reads back
    # (`acc += 1n; b = acc;`) is loop-carried, so the old slot is COPIED, and a
    # plain assignment (`x = i;`) never reads the old slot at all. The arm then
    # held the name once more than the parent, the live value on top of the
    # stale one. +inherited_slots+ matches a name's DEEPEST occurrences to the
    # parent, so the trim to the declared results kept the stale slot and
    # dropped the live one, and everything after the +if+ read the pre-+if+
    # value: a script that accepts what the source rejects, byte-identical in
    # all seven tiers.
    #
    # Done here, at the rebinding, because this is the one place the new slot
    # is known to BE that name's new value: a block-scoped shadow has its own
    # ANF name (`x@1`), and an inlined helper's parameters and locals, which
    # can share a caller's name, are lowered with +declared_arm+ cleared (and
    # an +if+ inside the helper never sets it, see +in_inlined_helper+).
    # Dropping the extra same-named slots at the end of the arm instead cannot
    # tell a rebinding from such a helper leftover.
    #
    # Emits nothing outside such an arm, for a result, or for a name the arm
    # still holds no more often than the parent.
    def drop_rebind_predecessors(name)
      return if @declared_arm.nil?

      parent_counts, results = @declared_arm
      return if results.include?(name)

      held = parent_counts[name]
      return if held.zero?

      drop_superseded_slots(name, held)
    end

    # +name+ has just been bound, on top of the stack: drop the slots under it
    # that carry the same name, shallowest first, until +held+ are left. Emits
    # nothing when +name+ is not on top.
    def drop_superseded_slots(name, held)
      return if @sm.depth.zero? || @sm.peek_at_depth(0) != name

      loop do
        count = 0
        predecessor = -1
        (0...@sm.depth).each do |d|
          next if @sm.peek_at_depth(d) != name

          count += 1
          predecessor = d if count == 2
        end
        return if count <= held

        drop_slot_at_depth(predecessor)
      end
    end

    # The slots this arm inherited from the parent, as arm stack indices
    # (bottom = 0) in the arm's current order. A slot is matched to the parent
    # by name and multiplicity: for each name, the deepest
    # min(parent count, arm count) occurrences. Everything else the arm holds
    # (its results, a rebound local's new value) is not inherited.
    def inherited_slots(parent)
      parent_counts = parent.name_counts
      seen = Hash.new(0)
      inherited = []
      @sm.slots.each_with_index do |n, i|
        next if n.nil? || n.empty?

        inherited << i if seen[n] < parent_counts[n]
        seen[n] += 1
      end
      inherited
    end

    # The parent's order for the slots this arm inherited: the parent's named
    # slots, bottom first, keeping for each name only its deepest occurrences,
    # as many as the arm inherited. Phase 2 drops the SHALLOWEST occurrence of a
    # name a sibling consumed, and the post-ENDIF reconcile removes the parent's
    # shallowest occurrence, so this is exactly the order the parent goes on
    # modelling after OP_ENDIF.
    def parent_order(parent)
      want = Hash.new(0)
      inherited_slots(parent).each { |i| want[@sm.slots[i]] += 1 }
      order = []
      parent.slots.each do |n|
        next if n.nil? || n.empty? || want[n].zero?

        order << n
        want[n] -= 1
      end
      order
    end

    # The arm slots to roll to the top, in turn, so that the inherited slots
    # stand in +order+ (names, bottom first) with everything else above them in
    # its current order. The longest run at the bottom already in place stays.
    # Same-named slots keep their relative order, so a name held twice keeps its
    # dead-below-live layout.
    def alignment_rolls(parent, order)
      inherited = inherited_slots(parent)
      by_name = Hash.new { |h, k| h[k] = [] }
      inherited.each { |i| by_name[@sm.slots[i]] << i }
      taken = Hash.new(0)
      target = order.map do |n|
        idx = by_name[n][taken[n]]
        taken[n] += 1
        idx
      end
      in_set = inherited.to_h { |i| [i, true] }
      @sm.depth.times { |i| target << i unless in_set[i] }
      # Slots never rolled keep their relative order and sink to the bottom, so
      # the longest increasing prefix of +target+ stays and the rest is rolled.
      keep = 0
      keep += 1 while keep < target.length && (keep.zero? || target[keep] > target[keep - 1])
      target[keep..]
    end

    # Put this arm's inherited slots in +order+ (issue #178): see
    # +alignment_rolls+. Emits nothing when they already are.
    def align_inherited_layout(parent, order)
      rolls = alignment_rolls(parent, order)
      LoweringContext.roll_sequence(@sm.depth, rolls).each do |depth|
        case depth
        when 0
          next
        when 1
          emit_op({ op: "swap" })
          @sm.swap
        when 2
          emit_op({ op: "rot" })
          @sm.push(@sm.remove_at_depth(2))
        else
          emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(depth) })
          @sm.push("")
          emit_op({ op: "roll", depth: depth })
          @sm.pop
          @sm.push(@sm.remove_at_depth(depth))
        end
      end
    end

    # Replay +rolls+ (arm indices, in turn) over a stack of +depth+ slots and
    # return the depth each one rolls from.
    def self.roll_sequence(depth, rolls)
      current = (0...depth).to_a
      rolls.map do |index|
        pos = current.index(index)
        current.delete_at(pos)
        current << index
        current.length - 1 - pos
      end
    end

    # -----------------------------------------------------------------
    # resolve_ref -- resolve a binding name to bring it to top of stack
    # -----------------------------------------------------------------

    # Resolve a reference: bring the named value to TOS, consuming it
    # if this is its last use.
    #
    # @param ref [String] variable name
    # @param binding_index [Integer] current binding index
    # @param last_uses [Hash{String => Integer}]
    def resolve_ref(ref, binding_index, last_uses)
      is_last = _is_last_use(ref, binding_index, last_uses)
      bring_to_top(ref, is_last)
    end

    # -----------------------------------------------------------------
    # lower_bindings
    # -----------------------------------------------------------------

    # Lower a list of ANF bindings to stack operations.
    #
    # @param bindings [Array<IR::ANFBinding>]
    # @param terminal_assert [Boolean]
    def lower_bindings(bindings, terminal_assert, inherited_arrays = nil)
      RunarCompiler::Codegen.run_lower_tasks(_lower_bindings_task(bindings, terminal_assert, inherited_arrays))
    end

    # lower_bindings as a resumable LowerTask (N-264). The setup below runs
    # when the task is built, which is immediately before its first step.
    # The caller-scope slots +method+ reads (see helper_outer_reads).
    def _helper_reads(method)
      @helper_reads_memo ||= {}
      RunarCompiler::Codegen.helper_outer_reads(
        method, @private_methods, Set.new((@properties || []).map(&:name)), @helper_reads_memo
      )
    end

    # A method_call to a private method at binding i (anywhere inside it, if
    # arms and loop bodies included) is a use, at i, of every caller-scope slot
    # the helper reads, so the caller keeps that slot on the stack through the
    # call. Only ever moves a last use LATER, and only for a slot a helper
    # reads. Mirrors extendLastUsesForHelpers.
    def _extend_last_uses_for_helpers(bindings, last_uses)
      # N-264: an explicit work list over the nesting, not recursion.
      bindings.each_with_index do |b, i|
        work = [b.value]
        until work.empty?
          v = work.pop
          next if v.nil?

          case v.kind
          when "method_call"
            callee = @private_methods[v.method]
            next unless callee

            _helper_reads(callee).each do |n|
              last_uses[n] = i if (last_uses[n] || -1) < i
            end
          when "if"
            (v.then || []).each { |x| work << x.value }
            (v.else_ || []).each { |x| work << x.value }
          when "loop"
            (v.body || []).each { |x| work << x.value }
          end
        end
      end
    end

    def _lower_bindings_task(bindings, terminal_assert, inherited_arrays = nil)
      @local_bindings = {}
      bindings.each { |b| @local_bindings[b.name] = true }
      last_uses = RunarCompiler::Codegen.compute_last_uses(bindings, inherited_arrays)
      _extend_last_uses_for_helpers(bindings, last_uses)

      # Protect parent-scope refs that are still needed after this scope
      if @outer_protected_refs
        @outer_protected_refs.each do |ref|
          last_uses[ref] = bindings.length
        end
      end

      # Find terminal binding index.
      # Only an assert that IS the last binding may leave its value as the
      # result (N-005): any later binding (e.g. a terminal asm() raw_script
      # with out_arity 1) pushes its own result, the cleanup NIPs the assert's
      # value away, and the check is never enforced. Such an assert gets
      # OP_VERIFY.
      last_assert_idx = -1
      terminal_if_idx = -1
      if terminal_assert
        last_binding = bindings.last
        if last_binding && last_binding.value.kind == "if"
          terminal_if_idx = bindings.length - 1
        elsif last_binding && last_binding.value.kind == "assert"
          last_assert_idx = bindings.length - 1
        end
      end

      i = 0
      awaiting_child = false
      LowerTask.new do
        if awaiting_child
          awaiting_child = false
          _refuse_unread_result(bindings[i], last_uses) if i < bindings.length - 1
          @current_source_loc = nil
          i += 1
        end
        child = nil
        while i < bindings.length
          binding = bindings[i]
          # Propagate source location from ANF binding to StackOps
          @current_source_loc = binding.source_loc
          child =
            if binding.value.kind == "assert" && i == last_assert_idx
              # Terminal assert: leave value on stack instead of OP_VERIFY
              _lower_assert(binding.value.value_ref, i, last_uses, true)
              nil
            elsif binding.value.kind == "if" && i == terminal_if_idx
              # Terminal if: propagate terminalAssert into both branches
              _lower_if_task(
                binding.name, binding.value.cond,
                binding.value.then, binding.value.else_,
                binding.value.results || [],
                i, last_uses, true
              )
            else
              @current_body = bindings
              lower_binding_task(binding, i, last_uses)
            end
          break if child

          @current_source_loc = nil
          i += 1
        end
        awaiting_child = true if child
        child
      end
    end

    # Lower bindings but never consume protected names.
    #
    # @param bindings [Array<IR::ANFBinding>]
    # @param protected_names [Set<String>]
    def lower_bindings_protected(bindings, protected_names)
      last_uses = RunarCompiler::Codegen.compute_last_uses(bindings)

      # Ensure protected names are never consumed
      protected_names.each do |name|
        last_uses[name] = (1 << 31) - 1
      end

      bindings.each_with_index do |binding, i|
        @current_source_loc = binding.source_loc
        @current_body = bindings
        lower_binding(binding, i, last_uses)
        @current_source_loc = nil
      end
    end

    # -----------------------------------------------------------------
    # lower_binding -- dispatch on ANF value kind
    # -----------------------------------------------------------------

    # Lower a single ANF binding to stack operations.
    #
    # @param binding [IR::ANFBinding]
    # @param binding_index [Integer]
    # @param last_uses [Hash{String => Integer}]
    def lower_binding(binding, binding_index, last_uses)
      RunarCompiler::Codegen.run_lower_tasks(
        LowerTask.new { lower_binding_task(binding, binding_index, last_uses) }
      )
    end

    # Lowers +binding+; for a binding that lowers a nested body (an inlined
    # private call, an if, a loop) returns the task that does so instead, for
    # the caller to run (N-264). Otherwise returns nil.
    def lower_binding_task(binding, binding_index, last_uses)
      name = binding.name
      value = binding.value
      kind = value.kind
      _forget_arrays(name, kind == "array_literal" ||
                           @array_elements.key?(RunarCompiler::Codegen.ref_target(value)))

      case kind
      when "load_param"
        _lower_load_param(name, value.name, binding_index, last_uses)
      when "load_prop"
        _lower_load_prop(name, value.name)
      when "load_const"
        _lower_load_const(name, value, binding_index, last_uses)
      when "bin_op"
        _lower_bin_op(name, value.op, value.left, value.right, binding_index, last_uses, value.result_type)
      when "unary_op"
        _lower_unary_op(name, value.op, value.operand, binding_index, last_uses)
      when "call"
        _lower_call(name, value.func, value.args || [], binding_index, last_uses)
      when "method_call"
        return _lower_method_call_task(name, value.object, value.method, value.args || [], binding_index, last_uses, value)
      when "assert"
        _lower_assert(value.value_ref, binding_index, last_uses, false)
      when "update_prop"
        _lower_update_prop(value.name, value.value_ref, binding_index, last_uses)

      # --- Advanced kinds ---
      when "if"
        return RunarCompiler::Codegen.seq_task(
          lambda do
            _lower_if_task(name, value.cond, value.then, value.else_, value.results || [], binding_index, last_uses)
          end,
          lambda do
            [value.then, value.else_].each do |arm|
              RunarCompiler::Codegen.collect_deep_binding_names(arm || []).each { |n| _forget_arrays(n, false) }
            end
            nil
          end
        )
      when "loop"
        return _lower_loop_task(name, value.count, value.body, value.iter_var, value.start, value.step, binding_index, last_uses)
      when "check_preimage"
        _lower_check_preimage(name, value.preimage, value.sighash_flag, binding_index, last_uses,
                              value.binding_variant)
      when "deserialize_state"
        _lower_deserialize_state(value.preimage, binding_index, last_uses)
      when "add_output"
        _lower_add_output(name, value.satoshis, value.state_values || [], value.preimage, binding_index, last_uses)
      when "add_raw_output"
        _lower_add_raw_output(name, value.satoshis, value.script_bytes, binding_index, last_uses)
      when "add_data_output"
        # Wire shape is identical to add_raw_output; the distinction only
        # matters at the continuation-hash composition stage in ANF.
        _lower_add_raw_output(name, value.satoshis, value.script_bytes, binding_index, last_uses)
      when "get_state_script"
        _lower_get_state_script(name, value)
      when "array_literal"
        _lower_array_literal(name, value.elements || [], binding_index, last_uses)
      when "raw_script"
        _lower_raw_script(name, value.bytes || "", value.in_arity || 0, value.out_arity || 1)
      else
        # Exhaustiveness guard. A silent no-op would emit a binding name
        # with no producing ops, corrupting downstream stack tracking.
        raise ::RunarCompiler::IR::UnknownANFKindError.new(kind, "stack-lower.lowerBinding")
      end
      nil
    end

    private

    # -----------------------------------------------------------------
    # Private helpers
    # -----------------------------------------------------------------

    def _track_depth
      @max_depth = @sm.depth if @sm.depth > @max_depth
    end

    def _is_last_use(ref, current_index, last_uses)
      last = last_uses[ref]
      return true if last.nil?

      last <= current_index
    end

    # Consume-vs-copy decision for one operand of a multi-operand ANF value.
    #
    # `operands` is the FULL operand-ref list of the value (including `ref`
    # itself). The load may consume (ROLL / move) the ref only when this
    # binding is the ref's last use AND the ref occurs exactly once in the
    # operand list. A ref read at more than one operand position of the same
    # value must be copied (PICK / DUP) at EVERY position: a consume-mode
    # bring_to_top of a ref already on top of the stack is a no-op, so two
    # consume-mode loads of the same ref would leave a single slot for an
    # opcode that pops one item per operand (e.g. `t := x + x` underflowing
    # OP_ADD), or silently pair the opcode with the wrong slot. The original
    # then stays on the stack and the existing method epilogue cleans it up.
    # Unreachable from the frontend (every operand gets a fresh temp);
    # reachable via compile_from_ir hand-written ANF.
    def _operand_consume(ref, operands, binding_index, last_uses)
      return false unless _is_last_use(ref, binding_index, last_uses)

      operands.count(ref) <= 1
    end

    # -----------------------------------------------------------------
    # load_param
    # -----------------------------------------------------------------

    def _lower_load_param(binding_name, param_name, binding_index, last_uses)
      # The parameter is already on the stack under its original name -- or, for
      # a param that shadows a mutable property, under a reserved renamed slot
      # (#130) so it is not confused with the deserialized property slot.
      slot_name = @renamed_params.fetch(param_name, param_name)
      if @sm.has?(slot_name)
        is_last = _is_last_use(param_name, binding_index, last_uses)
        bring_to_top(slot_name, is_last)
        @sm.pop
        @sm.push(binding_name)
      else
        # Parameter no longer on the stack -- a compiler invariant violation
        # (historically caused by unrolled loops consuming outer refs; see
        # _lower_loop). Silently emitting OP_0 here produced scripts that
        # compiled, passed the env-based interpreter, and then failed on
        # chain -- fail loudly instead.
        raise "Stack lowering: method parameter '#{param_name}' is not on the stack " \
              "at a post-consumption reference (stack: [#{@sm.slots.join(', ')}]). " \
              "Refusing to emit a silent OP_0 placeholder."
      end
    end

    # -----------------------------------------------------------------
    # load_prop
    # -----------------------------------------------------------------

    def _lower_load_prop(binding_name, prop_name)
      prop = @properties.find { |p| p.name == prop_name }

      # N-016: only a MUTABLE property ever lives on the stack
      # (deserialize_state / update_prop). A readonly property is a deploy-time
      # constant, so a slot that merely shares its name is a param, local or
      # temp -- reading it made `this.target` return whatever that slot held.
      if (prop.nil? || !prop.readonly) && @sm.has?(prop_name)
        # Property has been updated -- use the stack value
        bring_to_top(prop_name, false)
        @sm.pop
      elsif prop && !prop.initial_value.nil?
        _push_property_value(prop.initial_value, prop.name)
      else
        # Property value will be provided at deployment time; emit placeholder.
        # Initialized properties are excluded from the constructor, so the
        # deploy-time slot index counts only non-initialized props.
        # F-097: test presence with nil?, not truthiness -- `false` is a
        # legitimate initializer and must not count as a constructor param.
        ctor_props = @properties.reject { |p| !p.initial_value.nil? }
        param_index = ctor_props.find_index { |p| p.name == prop_name }
        # #119 tail (H1): a property that reaches the placeholder fallback with
        # no matching constructor slot (param_index nil) has no deploy-time
        # bytes of its own. The previous behaviour coerced it onto slot 0 (the
        # non-initialized-prop count), silently splicing an UNRELATED
        # constructor argument's placeholder into the locking script -- a
        # silent-wrong-code path. Fail loudly instead. (A real constructor-param
        # property -- readonly or a mutable state field whose initial value is
        # spliced at deploy -- has param_index >= 0 and is unaffected.)
        if param_index.nil?
          loc = ""
          if @current_source_loc && !@current_source_loc.file.to_s.empty?
            loc = " at #{@current_source_loc.file}:#{@current_source_loc.line}:#{@current_source_loc.column}"
          end
          raise "Stack lowering: property '#{prop_name}'#{loc} is neither on the stack, " \
                "initialized, nor a constructor parameter, so it has no deploy-time " \
                "slot. Refusing to emit a placeholder for an unrelated constructor " \
                "argument (slot 0). Known constructor-param properties: " \
                "[#{ctor_props.map(&:name).join(', ')}]."
        end
        emit_op({ op: "placeholder", param_index: param_index, param_name: prop_name })
      end
      @sm.push(binding_name)
    end

    def _push_property_value(val, prop_name)
      case val
      when true, false
        emit_push_bool(val)
      when Integer
        emit_push_int(val)
      when Float
        emit_push_int(val.to_i)
      when String
        emit_push_bytes(RunarCompiler::Codegen.hex_to_bytes(val))
      else
        # F-258 / CL-BUG-151: a property initializer is supposed to be a
        # literal (bool/int/float/str) -- the language only allows
        # BigIntLiteral / BoolLiteral / ByteStringLiteral initializers.
        # `--ir` skips the frontend that enforces that, so a hand-written
        # IR file can hand this an array or object. Silently pushing 0
        # compiled a working-looking script whose property always reads
        # as 0 -- fail loudly instead.
        raise "Stack lowering: property '#{prop_name}' has a non-literal initializer " \
              "of type #{val.class} (#{val.inspect}). Refusing to emit a silent OP_0 " \
              "placeholder."
      end
    end

    # -----------------------------------------------------------------
    # load_const
    # -----------------------------------------------------------------

    def _lower_load_const(binding_name, value, binding_index, last_uses)
      # Handle @ref: aliases (ANF variable aliasing)
      if value.const_string && value.const_string.length > 5 && value.const_string[0, 5] == "@ref:"
        ref_name = value.const_string[5..]
        # Special case: aliasing an array_literal (metadata-only binding,
        # not present in the stack-map). Copy the array metadata under the
        # new binding name and emit no stack moves.
        if @array_elements.key?(ref_name)
          @array_elements[binding_name] = @array_elements[ref_name].dup
          @array_lengths[binding_name] = @array_lengths[ref_name] if @array_lengths.key?(ref_name)
          return
        end
        if @sm.has?(ref_name)
          # CRITICAL: Only consume (ROLL) if the ref target is a local binding
          # in the current scope.  Outer-scope refs must be copied (PICK) so
          # the parent stackMap stays in sync.
          consume = @local_bindings[ref_name] && _is_last_use(ref_name, binding_index, last_uses)
          bring_to_top(ref_name, consume)
          @sm.pop
          @sm.push(binding_name)
        else
          # Referenced value no longer on the stack -- a compiler invariant
          # violation (see _lower_load_param for the loop-consumption history).
          # Fail loudly instead of silently emitting OP_0.
          raise "Stack lowering: value '#{ref_name}' referenced by '#{binding_name}' is not " \
                "on the stack (stack: [#{@sm.slots.join(', ')}]). " \
                "Refusing to emit a silent OP_0 placeholder."
        end
        return
      end

      # Handle @this marker -- compile-time concept, not a runtime value
      if value.const_string == "@this"
        emit_push_int(0)
        @sm.push(binding_name)
        return
      end

      if !value.const_bool.nil?
        emit_push_bool(value.const_bool)
      elsif !value.const_int.nil?
        emit_push_int(value.const_int)
      elsif !value.const_string.nil?
        emit_push_bytes(RunarCompiler::Codegen.hex_to_bytes(value.const_string))
      else
        # Fallback: push 0
        emit_push_int(0)
      end
      @sm.push(binding_name)
    end

    # The integer literal +ref+ holds at +binding_index+ of the body being
    # lowered, or nil (F-0404). The last binding of the name before that index
    # must be that literal, and nothing nested in between may bind the name. A
    # name bound only outside the body (a parameter, an enclosing scope, the
    # caller of an inlined helper) has no literal here.
    #
    # @param ref [String]
    # @param binding_index [Integer]
    # @return [Integer, nil]
    def literal_int_at(ref, binding_index)
      (binding_index - 1).downto(0) do |i|
        b = @current_body[i]
        return b.value.kind == "load_const" ? b.value.const_int : nil if b.name == ref
        return nil if binds_nested?(b.value, ref)
      end
      nil
    end

    # Whether an if arm or loop body inside +value+, at any depth, binds +name+,
    # or a loop iterates it.
    def binds_nested?(value, name)
      return true if value.kind == "loop" && value.iter_var == name

      [value.then, value.else_, value.body].any? do |body|
        (body || []).any? { |b| b.name == name || binds_nested?(b.value, name) }
      end
    end

    # -----------------------------------------------------------------
    # bin_op
    # -----------------------------------------------------------------

    def _lower_bin_op(binding_name, op, left, right, binding_index, last_uses, result_type)
      left_consume = _operand_consume(left, [left, right], binding_index, last_uses)
      bring_to_top(left, left_consume)

      right_consume = _operand_consume(right, [left, right], binding_index, last_uses)
      bring_to_top(right, right_consume)

      @sm.pop
      @sm.pop

      # For equality operators, choose OP_EQUAL vs OP_NUMEQUAL based on operand type
      if result_type == "bytes" && %w[=== !==].include?(op)
        emit_opcode("OP_EQUAL")
        emit_opcode("OP_NOT") if op == "!=="
      elsif result_type == "bytes" && op == "+"
        # ByteString concatenation: + on byte types emits OP_CAT, not OP_ADD.
        emit_opcode("OP_CAT")
      else
        opcodes = BINOP_OPCODES[op]
        raise "unknown binary operator: #{op}" if opcodes.nil?

        opcodes.each { |code| emit_opcode(code) }
      end

      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # unary_op
    # -----------------------------------------------------------------

    def _lower_unary_op(binding_name, op, operand, binding_index, last_uses)
      is_last = _is_last_use(operand, binding_index, last_uses)
      bring_to_top(operand, is_last)
      @sm.pop

      opcodes = UNARYOP_OPCODES[op]
      raise "unknown unary operator: #{op}" if opcodes.nil?

      opcodes.each { |code| emit_opcode(code) }

      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # call
    # -----------------------------------------------------------------

    def _lower_call(binding_name, func_name, args, binding_index, last_uses)
      # Special handling for assert
      if func_name == "assert"
        if args && !args.empty?
          is_last = _is_last_use(args[0], binding_index, last_uses)
          bring_to_top(args[0], is_last)
          @sm.pop
          emit_opcode("OP_VERIFY")
          # No result slot: OP_VERIFY leaves nothing behind, and a
          # model-only slot puts every later PICK/ROLL one item too
          # deep (F-072). Same model as the dedicated assert lowering.
        end
        return
      end

      # exit(condition) => condition OP_VERIFY — same as assert
      if func_name == "exit"
        if args && !args.empty?
          is_last = _is_last_use(args[0], binding_index, last_uses)
          bring_to_top(args[0], is_last)
          @sm.pop
          emit_opcode("OP_VERIFY")
          # No result slot: OP_VERIFY leaves nothing behind, and a
          # model-only slot puts every later PICK/ROLL one item too
          # deep (F-072). Same model as the dedicated assert lowering.
        end
        return
      end

      # super() in constructor
      if func_name == "super"
        # No opcode, so no stack slot either (F-072).
        return
      end

      # checkMultiSig(sigs, pks) -- special handling for OP_CHECKMULTISIG.
      if func_name == "checkMultiSig" && args.length == 2
        _lower_check_multi_sig(binding_name, args, binding_index, last_uses)
        return
      end

      # reverseBytes
      if func_name == "reverseBytes"
        _lower_reverse_bytes(binding_name, args, binding_index, last_uses)
        return
      end

      # substr
      if func_name == "substr"
        _lower_substr(binding_name, args, binding_index, last_uses)
        return
      end

      # b[i] on a ByteString
      if func_name == "__array_access"
        _lower_array_access(binding_name, args, binding_index, last_uses)
        return
      end

      # WOTS+
      if func_name == "verifyWOTSPlus"
        _lower_verify_wots_plus(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "verifyWOTS"
        _lower_verify_wots(binding_name, args, binding_index, last_uses)
        return
      end

      # SLH-DSA
      if func_name.start_with?("verifySLHDSA_SHA2_")
        param_key = func_name["verifySLHDSA_".length..]
        _lower_verify_slh_dsa(binding_name, param_key, args, binding_index, last_uses)
        return
      end

      # SHA-256 partial verification builtins
      if func_name == "sha256Compress"
        _lower_sha256_compress(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "sha256Finalize"
        _lower_sha256_finalize(binding_name, args, binding_index, last_uses)
        return
      end

      # BLAKE3 builtins
      if func_name == "blake3Compress"
        _lower_blake3_compress(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "blake3Hash"
        _lower_blake3_hash(binding_name, args, binding_index, last_uses)
        return
      end

      # EC builtins
      if RunarCompiler::Codegen.ec_builtin?(func_name)
        _lower_ec_builtin(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # NIST EC builtins (P-256 / P-384)
      if RunarCompiler::Codegen.nist_ec_builtin?(func_name)
        _lower_nist_ec_builtin(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # ECDSA verification builtins
      if RunarCompiler::Codegen.verify_ecdsa_builtin?(func_name)
        _lower_verify_ecdsa(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # Baby Bear field arithmetic builtins
      if RunarCompiler::Codegen.bb_builtin?(func_name)
        _lower_bb_builtin(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # KoalaBear field arithmetic builtins
      if RunarCompiler::Codegen.kb_builtin?(func_name)
        _lower_kb_builtin(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # BN254 field arithmetic and G1 curve builtins
      if RunarCompiler::Codegen.bn254_builtin?(func_name)
        _lower_bn254_builtin(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # Poseidon2 KoalaBear Merkle root
      if func_name == "merkleRootPoseidon2KB"
        _lower_merkle_root_poseidon2_kb(binding_name, args, binding_index, last_uses)
        return
      end

      # Merkle proof verification builtins
      if RunarCompiler::Codegen.merkle_builtin?(func_name)
        _lower_merkle_root(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # Rabin signature verification
      if func_name == "verifyRabinSig"
        _lower_verify_rabin_sig(binding_name, args, binding_index, last_uses)
        return
      end

      # Math builtins with specialized lowering
      if %w[safediv safemod].include?(func_name)
        _lower_safe_div_mod(binding_name, func_name, args, binding_index, last_uses)
        return
      end
      if func_name == "clamp"
        _lower_clamp(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "pow"
        _lower_pow(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "mulDiv"
        _lower_mul_div(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "percentOf"
        _lower_percent_of(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "sqrt"
        _lower_sqrt(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "gcd"
        _lower_gcd(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "divmod"
        _lower_divmod(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "log2"
        _lower_log2(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "sign"
        _lower_sign(binding_name, args, binding_index, last_uses)
        return
      end
      if func_name == "right"
        _lower_right(binding_name, args, binding_index, last_uses)
        return
      end

      # pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
      # cast: an unlocking argument is spender-chosen and may be padded, so
      # OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
      if func_name == "pack"
        if args && !args.empty?
          arg = args[0]
          bring_to_top(arg, _is_last_use(arg, binding_index, last_uses))
          emit_opcode("OP_BIN2NUM")
          emit_opcode("OP_SIZE")
          @sm.push("")
          _track_depth
          emit_opcode("OP_NUM2BIN")
          @sm.pop
          @sm.pop
          @sm.push(binding_name)
        end
        return
      end

      # toByteString() is a type-level cast -- a no-op at the script level
      if func_name == "toByteString"
        if args && !args.empty?
          arg = args[0]
          is_last = _is_last_use(arg, binding_index, last_uses)
          bring_to_top(arg, is_last)
          @sm.pop
          @sm.push(binding_name)
        end
        return
      end

      # computeStateOutputHash(preimage, stateBytes)
      if func_name == "computeStateOutputHash"
        _lower_compute_state_output_hash(binding_name, args, binding_index, last_uses)
        return
      end

      # computeStateOutput(preimage, stateBytes, newAmount)
      if func_name == "computeStateOutput"
        _lower_compute_state_output(binding_name, args, binding_index, last_uses)
        return
      end

      # buildChangeOutput(pkh, amount)
      if func_name == "buildChangeOutput"
        _lower_build_change_output(binding_name, args, binding_index, last_uses)
        return
      end

      # Preimage field extractors
      if func_name.length > 7 && func_name[0, 7] == "extract"
        _lower_extractor(binding_name, func_name, args, binding_index, last_uses)
        return
      end

      # General builtin: push args in order, then emit opcodes
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end

      # Pop all args
      args.length.times { @sm.pop }

      opcodes = BUILTIN_OPCODES[func_name]
      if opcodes.nil?
        # R-124 / CL-BUG-162. This used to push OP_0 and carry on. The
        # placeholder does not stay unused: it is pushed where the call's
        # result belongs, so it becomes the value the contract asserts on, and
        # a name this tier does not know compiles into an unconditionally FALSE
        # spend rather than a rejected program. Reproduced through `--ir` with
        # `toByteString` renamed: Ruby and Go both emitted 7c00827700a077 --
        # the `00` is the placeholder -- while Java refused.
        #
        # Unreachable from source (the typechecker rejects unknown functions
        # first), reachable from `--ir`, which runs no frontend. This file
        # already refuses exactly this in two other places, in these words.
        raise "Stack lowering: call to unknown function '#{func_name}' " \
              "(binding '#{binding_name}'). Refusing to emit a silent OP_0 placeholder -- " \
              "the value would become the contract's assert operand, making the spend " \
              "unconditionally false rather than rejecting the program."
      end

      opcodes.each { |code| emit_opcode(code) }

      # Some builtins leave more on the runtime stack than the binding names.
      if func_name == "split"
        # OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued -- it
        # binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all seven
        # typecheckers) -- so the left half is dropped here, exactly as `substr`,
        # `right` and `__array_access` already drop the halves they do not bind.
        #
        # It used to be recorded as an anonymous slot instead. Nothing ever consumed
        # that slot -- it is unnameable, because no surface parser accepts array
        # destructuring -- so every later bringToTop had to step over it and any read
        # after a split resolved to the wrong slot.
        # conformance/split_residue_execution_test.go spends the result.
        emit_opcode("OP_NIP")
        @sm.push(binding_name)
      elsif func_name == "len"
        emit_opcode("OP_NIP")  # remove original value, keep only size
        @sm.push(binding_name)
      else
        @sm.push(binding_name)
      end

      _track_depth
    end

    # -----------------------------------------------------------------
    # method_call
    # -----------------------------------------------------------------

    # Returns the inlining task for a private-method call (N-264), else nil.
    def _lower_method_call_task(binding_name, obj, method_name, args, binding_index, last_uses, value = nil)
      # Check if this is a private method call that should be inlined
      private_method = @private_methods[method_name]
      if private_method
        # Consume the @this object reference
        if @sm.has?(obj)
          bring_to_top(obj, true)
          emit_op({ op: "drop" })
          @sm.pop
        end
        return _inline_method_call_task(binding_name, private_method, args, binding_index, last_uses)
      end

      # F-0173: a method_call that names no private method used to fall
      # through to the builtin of that name, as if it were a call, skipping
      # every IR rule keyed on kind "call". The source path reaches it too
      # (`this.<publicName>(...)`), so it is refused here, not only in the IR
      # gate (ir/method_call_targets.rb). getStateScript is not exempt: the
      # frontend lowers `this.getStateScript()` to the get_state_script kind.
      raise RuntimeError, RunarCompiler::IR::MethodCallTargets.message(method_name)
    end

    # _inline_method_call as a LowerTask (N-264): the arguments are bound now,
    # the body is lowered in THIS context as a child task, then the result is
    # renamed and the caller's hidden names are restored.
    def _inline_method_call_task(binding_name, method, args, binding_index, last_uses)
      # N-055: see Codegen::IR_OUTPUT_DELEGATION_ERROR.
      raise RunarCompiler::Codegen::IR_OUTPUT_DELEGATION_ERROR if RunarCompiler::Codegen.contains_output_intrinsic?(method.body)

      # N-111: arity is checked HERE, for the same reason lowerCheckMultiSig
      # checks its own -- checking in the lowerer rather than the typechecker also
      # covers the `--ir` input path, which never runs a typecheck.
      #
      # The binding loop below skips every argument past the last parameter. Skipped
      # is not the same as ignored: a surplus argument never reaches
      # operandConsume/bringToTop, so a ref that would otherwise have been CONSUMED
      # at this call site stays live on the stack and every later depth shifts under
      # it. The emitted script changes, with no diagnostic.
      #
      # Measured on the checked-in `multi-method` golden, whose `computeThreshold`
      # takes two parameters:
      #
      #   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
      #   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
      #
      # All seven tiers agreed on BOTH, which is why no parity gate saw it -- the
      # tiers were identical and identically wrong. A surplus ref naming a binding
      # that does not exist at all (`tZZZ`) was likewise accepted silently.
      #
      # Only the surplus side is checked. Too FEW arguments already fails, naming
      # the unbound parameter ("method parameter 'b' is not on the stack at a
      # post-consumption reference"); that path works and is pinned by existing
      # tests.
      if args.length > method.params.length
        plural = method.params.length == 1 ? "" : "s"
        raise "method_call to '#{method.name}' passes #{args.length} arguments but " \
              "'#{method.name}' declares #{method.params.length} parameter#{plural}: " \
              "surplus arguments are not bound to any parameter, and leaving them " \
              "unconsumed on the stack silently changes the emitted script"
      end

      # Bring all args to top and rename them to the method param names.
      # X-0004: each bound argument waits under a placeholder until every
      # argument is on top, so a later argument that names a caller slot
      # (`h(a, i)` with the caller's `i`) can never resolve to an earlier
      # parameter of the same name.
      args.each_with_index do |arg, i|
        next unless i < method.params.length

        param_name = method.params[i].name
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
        @sm.pop
        @sm.push(param_name + "#" + "@arg")
      end
      args.each_index { |i| @sm.rename_at_depth(args.length - 1 - i, method.params[i].name) }

      # X-0004 / X-0005: the caller's slots that carry one of the helper's own
      # names are out of the helper's sight while its body is lowered.
      hidden_names, own_names, suffix = _hide_caller_slots(method, args.length)
      hidden = [hidden_names, suffix]
      caller_slots = @slots_read_by_position ? _slot_names[0...(@sm.depth - args.length)] : []

      # A caller-scope slot the helper reads and the caller reads again after
      # this call must survive the helper's body: protect it exactly as
      # lower_if protects a parent-scope ref still needed after the +if+. One
      # whose last caller use IS this call may be consumed by the helper's own
      # last read.
      prev_protected = @outer_protected_refs
      prev_declared_arm = @declared_arm # F-0130, restored after the body
      prev_in_inlined_helper = @in_inlined_helper
      prev_live_at_end = @live_at_end # F-0032
      # The helper's arrays and the caller's share no names either way.
      prev_arrays = [@array_elements, @array_lengths]
      # The caller's own bindings, for its `@ref:` aliases after the call: with
      # the helper's names left here, each of them was copied and the original
      # stayed on the stack.
      prev_local_bindings = @local_bindings
      prev_span_outputs = @span_outputs
      protected_refs = Set.new(prev_protected || [])
      _helper_reads(method).each do |n|
        protected_refs.add(n) if (last_uses[n] || -1) > binding_index && @sm.has?(n)
      end
      # An enclosing +if+ protects names of its own scope. A parameter or local of
      # the helper that shares one gives up its slot at its last read as always;
      # kept, it would be an operand of the next `asm()` span.
      protected_refs -= own_names if @slots_read_by_position
      prev_origins = @slot_origins
      origins = prev_origins.dup
      hidden_names.each { |n| origins[n + suffix] = prev_origins.fetch(n, n) }
      own_names.each { |n| origins[n] = nil }

      RunarCompiler::Codegen.seq_task(
        lambda do
          @outer_protected_refs = protected_refs if !protected_refs.empty? || @slots_read_by_position
          # F-0130: the helper's own bindings are not rebindings of the
          # caller's names, even where they share one. See
          # drop_rebind_predecessors.
          @declared_arm = nil
          @in_inlined_helper = true
          @live_at_end = {}
          @array_elements = {}
          @array_lengths = {}
          @span_outputs = Set.new
          @slot_origins = origins
          _lower_bindings_task(method.body, false)
        end,
        lambda do
          @live_at_end = prev_live_at_end
          @array_elements, @array_lengths = prev_arrays
          @local_bindings = prev_local_bindings
          @in_inlined_helper = prev_in_inlined_helper
          @declared_arm = prev_declared_arm
          @outer_protected_refs = prev_protected
          @slot_origins = prev_origins
          _inline_method_call_tail(binding_name, method, hidden, caller_slots, prev_span_outputs)
          nil
        end
      )
    end

    def _inline_method_call_tail(binding_name, method, hidden, caller_slots, prev_span_outputs)
      hidden_names, suffix = hidden
      # The last binding's result should be on top of the stack. It is
      # identified here, by position, before any renaming below.
      result_on_top = method.body && !method.body.empty? && @sm.depth > 0 &&
                      @sm.peek_at_depth(0) == method.body.last.name
      top_is_span_output = _leaves_span_output?
      _drop_helper_leftovers(caller_slots, result_on_top) if @slots_read_by_position
      @span_outputs = prev_span_outputs
      @span_outputs.add(binding_name) if result_on_top && top_is_span_output

      # X-0004 / X-0005: what the helper left below its result under a name it
      # hid from the caller (an unread parameter, an unread local) must not
      # answer the caller's later read of that name once the caller's slots
      # are back under their names. It is renamed to a name no source
      # identifier can spell; the epilogue still removes it as before.
      ((result_on_top ? 1 : 0)...@sm.depth).each do |d|
        n = @sm.peek_at_depth(d)
        @sm.rename_at_depth(d, "#{n}##{method.name}") if hidden_names.include?(n)
      end

      # Rename the result to the calling binding name.
      if result_on_top
        @sm.pop
        @sm.push(binding_name)
      end

      # The caller's hidden slots get their names back.
      (0...@sm.depth).each do |d|
        n = @sm.peek_at_depth(d)
        @sm.rename_at_depth(d, n[0...(n.length - suffix.length)]) if n.is_a?(String) && n.end_with?(suffix)
      end
    end

    # An `asm()` span popped the slot +name+.
    def _note_span_pop(name)
      name = name.to_s
      origin = @slot_origins.fetch(name, name)
      @span_pops << origin unless origin.nil?
    end

    # An arm of an +if+ in a method whose slots are read by position: the slots
    # of the enclosing scope (+parent+) that its `asm()` spans popped, sorted, and
    # how many span outputs it leaves.
    def _arm_span_effect(parent)
      pops = @span_pops.select { |n| parent.has?(n) }.sort
      outputs = _slot_names.uniq.select { |n| _span_output?(n) }
                           .sum { |n| [0, @sm.count(n) - parent.count(n)].max }
      [pops, outputs]
    end
    protected :_arm_span_effect

    # OP_ENDIF needs the same slots from both arms. Where only one arm has an
    # `asm()` span that pops a slot of the enclosing scope or leaves an output,
    # the other would have to drop that slot or push a made-up output, and the
    # next span would pop a value the source never put there. Refuse instead.
    def _refuse_unequal_span_effects(then_ctx, else_ctx)
      then_pops, then_outputs = then_ctx._arm_span_effect(@sm)
      else_pops, else_outputs = else_ctx._arm_span_effect(@sm)
      raise ARM_OUTPUT_MESSAGE if then_outputs > 1 || else_outputs > 1

      if then_outputs != else_outputs || then_pops != else_pops
        raise "the arms of an `if` have asm() spans with different effects on the stack: only one arm " \
              "leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` " \
              "counts as an arm that does neither). The other path would get an operand the source does " \
              "not have. Give both arms spans with the same effect, or move the span out of the `if`."
      end
      then_ctx.span_pops.each { |n| _note_span_pop(n) }
      @helper_outputs = [then_ctx.helper_outputs, else_ctx.helper_outputs].max
    end

    # Whether the slot +name+ holds an output of an `asm()` span.
    def _span_output?(name)
      name.is_a?(String) && (name.end_with?(SPAN_OUTPUT_SUFFIX) || @span_outputs.include?(name))
    end

    # Whether the top slot, the result an +if+ arm or a helper leaves, is a span
    # output.
    def _leaves_span_output?
      @sm.depth.positive? && _span_output?(@sm.peek_at_depth(0))
    end
    protected :_leaves_span_output?

    # The slot names, bottom first.
    def _slot_names
      (0...@sm.depth).map { |d| @sm.peek_at_depth(d) }.reverse
    end

    # Drop what an inlined helper leaves on the stack besides its result: an
    # unread parameter or local. Everywhere else the method epilogue removes it,
    # but an `asm()` span in the caller would pop it as if it were a value the
    # caller computed. The outputs of a span in the helper stay: leaving them
    # there is what the span declares.
    #
    # +caller_slots+ are the slots below the helper's arguments when its body
    # started. The body can consume some of them; what is left of them is still
    # at the bottom, in the same order.
    def _drop_helper_leftovers(caller_slots, result_on_top)
      slots = _slot_names
      own = 0
      c = 0
      while own < slots.length
        c += 1 while c < caller_slots.length && caller_slots[c] != slots[own]
        break if c >= caller_slots.length

        c += 1
        own += 1
      end
      (own...(slots.length - (result_on_top ? 1 : 0))).each do |i|
        depth = slots.length - 1 - i
        n = slots[i].to_s
        next if n.end_with?(SPAN_OUTPUT_SUFFIX)

        if _span_output?(n)
          @helper_outputs += 1
          @sm.rename_at_depth(depth, "#{n}##{@helper_outputs}" + SPAN_OUTPUT_SUFFIX)
        else
          drop_slot_at_depth(depth)
        end
      end
    end

    # X-0004 / X-0005: rename, for the duration of an inlined helper's body,
    # every CALLER slot whose name is also one of the helper's own names (its
    # parameters, its bindings including temporaries and arm-local ones, its
    # loops' iteration variables; see Codegen.inlined_helper_names).
    #
    # Private helpers are inlined into the caller's stack, and slots are found
    # by name, shallowest first. While the two methods shared one namespace, a
    # name of the helper could resolve to, consume, or "rebind" a caller slot:
    # an arm-local `let i` of the helper was merged as a rebind of the caller's
    # `i` and consumed it (X-0005), and after the call a helper slot left under
    # its name (an unread parameter or local) answered the caller's later read
    # (X-0004). Hiding the caller's slot removes the collision before the body
    # is lowered instead of repairing it afterwards. This replaces the old
    # __shadowed_ renaming, which only covered the topmost caller slot named
    # like a parameter.
    #
    # Exempt (still visible) unless the name is one of the helper's
    # parameters: a name the helper reads from its caller's scope
    # (_helper_reads, e.g. txPreimage) and a contract property name, both of
    # which the body has to find on the caller's side. The +arg_count+
    # parameter slots on top are the helper's own and are never hidden.
    #
    # The hidden name is the original plus "#@<level>", where level is one
    # more than the deepest level already on the stack, so a helper inlined
    # inside another helper (or inside one of its arms, whose stack is a copy)
    # can never confuse its hidden slots with the outer call's. Only names
    # change: no opcode is emitted. With no shared name nothing is renamed.
    # Mirrors hideCallerSlots in 05-stack-lower.ts.
    def _hide_caller_slots(method, arg_count)
      helper_names = Set.new(RunarCompiler::Codegen.inlined_helper_names(method))
      params = Set.new(method.params.map(&:name))
      exempt = Set.new(_helper_reads(method)) | Set.new((@properties || []).map(&:name))
      level = 0
      (0...@sm.depth).each do |d|
        n = @sm.peek_at_depth(d)
        m = n.is_a?(String) ? /#@(\d+)\z/.match(n) : nil
        level = [level, m[1].to_i].max if m
      end
      suffix = "#@#{level + 1}"
      names = Set.new
      (arg_count...@sm.depth).each do |d|
        n = @sm.peek_at_depth(d)
        next if n.nil? || n.empty? || !helper_names.include?(n)
        next if !params.include?(n) && exempt.include?(n)

        @sm.rename_at_depth(d, n + suffix)
        names.add(n)
      end
      own = helper_names.select { |n| params.include?(n) || !exempt.include?(n) }.to_set
      [names, own, suffix]
    end

    # -----------------------------------------------------------------
    # if (basic structure -- full implementation in Part 2)
    # -----------------------------------------------------------------


    # +results+ is the +if+ node's declared result slots, deepest first (see
    # IR::ANFValue#results). Empty for an +if+ that carries at most one
    # result, and then every path below behaves exactly as it did before the
    # multi-result contract existed.
    # _lower_if as a LowerTask (N-264): everything up to the then-arm runs when
    # the task is built (immediately before its first step); each arm is
    # lowered as a child task; the reconciliation after them is unchanged.
    def _lower_if_task(binding_name, cond, then_bindings, else_bindings, results,
                       binding_index, last_uses, terminal_assert = false)
      then_bindings ||= []
      else_bindings ||= []
      results ||= []

      # The ANF wire format has no version field, and --ir / --ir-parity are
      # documented surfaces that feed a checked-in ANF JSON straight into this
      # pass. An ANF produced BEFORE the multi-result node carries the trailing
      # +__merge$+ block WITHOUT results -- back then the block was a naming
      # CONVENTION this pass recognised, and no tier recognises it any more. It
      # deserialises cleanly, the declared count is 0, and the result count
      # falls back to then_depth - parent_depth, which counts the arm's
      # untrimmed block residue as results. Refuse it: the block can only be
      # emitted by _append_branch_results, which only runs for an +if+ that
      # declares results. Emits no opcodes.
      if results.empty?
        stale = (then_bindings + else_bindings).find do |b|
          b.name.start_with?(::RunarCompiler::IR::MERGED_LOCAL_TEMP_PREFIX)
        end
        if stale
          raise ArgumentError,
                "ANF produced by a pre-multi-result compiler: the conditional's " \
                "arm carries a " \
                "'#{::RunarCompiler::IR::MERGED_LOCAL_TEMP_PREFIX}' block but the " \
                "node declares no results (binding '#{stale.name}'). That block " \
                "used to be a naming convention this pass inferred results from; " \
                "it is now a declared contract, and no tier reads the convention " \
                "any more. Recompile the source with the current compiler instead " \
                "of reusing the stored ANF. binding='#{binding_name}'."
        end
      end

      # Result slots are identified BY NAME -- two identically-named results are
      # indistinguishable, so the layout assertion would be satisfied by
      # coincidence while one value silently replaced the other. ANF lowering
      # refuses the source shape; this guards the --ir path.
      if results.length > 1 && results.uniq.length != results.length
        raise ArgumentError,
              "Internal codegen error: the conditional declares duplicate result " \
              "names [#{results.join(', ')}]. Result slots are matched by name, " \
              "so duplicates cannot be told apart and one value would silently " \
              "replace the other. binding='#{binding_name}'."
      end

      # NEW-015: does an ARM read the condition again?
      #
      # +last_uses+ is keyed by the index of the ENCLOSING binding, and
      # +collect_refs+ deliberately recurses into +then+ / +else+ so an arm-only
      # ref is not dropped early. Both facts together mean an arm's read of the
      # condition lands on THIS binding's index -- indistinguishable from a ref
      # used only as the condition. +_is_last_use+ then said "yes, consume it",
      # +bring_to_top+ ROLLed the slot away, and the arm looked for a value that
      # was no longer there:
      #
      #     let f: boolean = c > 0n;
      #     assert(f ? c > 10n : !f);
      #     #  Value 'f' not found on stack (stack has 1 items: [c])
      #
      # Legal source, accepted by validate and typecheck, rejected here -- so
      # there was no diagnostic a developer could act on. It only ever bit when
      # the condition local was DEAD after the +if+; one that stayed live was
      # already covered by the <tt>last_idx > binding_index</tt> rule below,
      # which is why the shape looked like it worked. <tt>&&</tt> / <tt>||</tt>
      # desugar to this node, so <tt>f || !f</tt> routes through the same path.
      cond_read_in_arms = (then_bindings + else_bindings).any? do |b|
        RunarCompiler::Codegen.collect_refs(b.value).include?(cond)
      end

      is_last = !cond_read_in_arms && _is_last_use(cond, binding_index, last_uses)
      bring_to_top(cond, is_last)
      @sm.pop # OP_IF consumes the condition

      # Identify parent-scope items still needed after this if-expression.
      protected_refs = Set.new
      last_uses.each do |ref, last_idx|
        protected_refs.add(ref) if last_idx > binding_index && @sm.has?(ref)
      end

      # A condition the arms re-read was PICKed just above, so the slot survived
      # OP_IF. Protect it for the same reason the merged-local block below is
      # protected: only ONE arm may hold the read, so letting that arm consume
      # the slot would leave the two arms at different depths over a name the
      # parent still models.
      protected_refs.add(cond) if cond_read_in_arms && @sm.has?(cond)

      # The K>=2 merged-local block reads every merged local in BOTH arms, and
      # that read is RECONCILIATION, not a use: it is what makes each arm leave
      # exactly K equally-named result slots for the N>=2 reconcile below to
      # adopt. So the merged locals must be copied, never consumed -- regardless
      # of whether the ENCLOSING scope reads them again.
      #
      # _append_merged_local_results (ANF lowering) states that as its premise:
      # "pass 1 always COPIES ... because a local live after the +if+ is in
      # outer_protected_refs". Enclosing-scope liveness is the wrong question,
      # and the premise silently failed for every merged local whose last
      # enclosing use IS this +if+ -- which is EVERY merged local of an +if+ in
      # a loop body, since the body's last-use map ends at the +if+ itself.
      #
      # What happened then: pass 1 ROLLED instead of picking, the arm's stack
      # effect stopped being +K, the arms ended at different depths, phase 3
      # padded the shortfall with EMPTY pushes, the N-result layout check saw an
      # unnamed slot where it needed the merged name, and control fell through
      # to the single-slot fallback push(binding_name) -- ONE stackMap name
      # registered for K physical results, with acc/wacc still naming the dead
      # pre-+if+ slots.
      # <tt>for (i<2) { if (i<5) { acc = acc + step; wacc = wacc + acc; } }</tt>
      # with step = 3 produced wacc = 3 where the source says 9: silently in a
      # stateless contract, and as a permanently unspendable UTXO in a stateful
      # one.
      #
      # Byte-neutral for every program whose merged locals were already live
      # after the +if+: those names are already protected above, which is
      # precisely why those programs compiled correctly.
      #
      # Now driven by the node's DECLARED results instead of by recognising a
      # trailing +__merge$+ block, so an arm-written property is protected on
      # the same footing as a rebound local.
      results.each do |name|
        protected_refs.add(name) if @sm.has?(name)
      end

      # F-0032: names an enclosing loop reads again although nothing after this
      # +if+ in its body does, unless the rest of the body rebinds them.
      live_after = @live_at_end.select { |_, last| last <= binding_index }.keys.to_set
      read_later = protected_refs | live_after
      arm_parent_counts = @sm.name_counts

      # Snapshot parent stackMap names before branches run
      pre_if_names = @sm.named_slots

      # Lower then-branch
      then_ctx = LoweringContext.new(nil, @properties)
      then_ctx.sm = @sm.clone
      then_ctx.outer_protected_refs = protected_refs
      then_ctx.inside_branch = true
      # F-0130: see drop_rebind_predecessors. An +if+ that declares results
      # trims its arms down to them, so its arms get the rule. An +if+ WITHOUT
      # results nested in such an arm gets it too, against its own parent's
      # counts: whatever its arms leave behind flows straight into the
      # enclosing arm's trim, results of the enclosing +if+ included. So does
      # an +if+ with an else-arm (issue #280): its arms must leave the same
      # slots, and only the arm with the loop holds the extra copy. Every other
      # +if+ keeps its existing paths.
      declared_arm =
        if (!results.empty? || !else_bindings.empty? || !@declared_arm.nil?) && !terminal_assert && !@in_inlined_helper
          [arm_parent_counts, results]
        end
      then_ctx.declared_arm = declared_arm
      then_ctx.in_inlined_helper = @in_inlined_helper
      then_ctx.slots_read_by_position = @slots_read_by_position
      then_ctx.helper_outputs = @helper_outputs
      then_ctx.live_at_end = RunarCompiler::Codegen.last_rebinds(live_after, then_bindings)
      then_ctx.parent_counts = arm_parent_counts
      then_ctx.private_methods = @private_methods
      then_ctx.helper_reads_memo = @helper_reads_memo
      then_ctx.gss_consumable = @gss_consumable # F-0048
      # R-010: branch arms lower in a FRESH context, so the contract-level
      # OP_CODESEPARATOR decision has to be carried in explicitly. Without this a
      # checkPreimage inside an if-branch emits a stray per-method separator,
      # which executes AFTER the script-level one and re-narrows scriptCode.
      then_ctx.script_level_code_separator = @script_level_code_separator
      # N-007 / issue #130: the arm's cloned stack carries the parent's reserved
      # `__param_<name>` slot for a param that shadows a mutable property, so the
      # arm must resolve load_param through the same map. A fresh context starts
      # with it EMPTY, and the arm then read the same-named deserialized PROPERTY
      # slot -- the stale on-chain state -- in place of the caller's witness
      # argument.
      then_ctx.renamed_params = @renamed_params.dup
      # F-081: the same holds for array_literal metadata. An array declared
      # before the `if` is visible in the arm, and `checkMultiSig(sigs, pks)`
      # there needs its element refs; a fresh context has none and failed with
      # "array_literal metadata missing". Copied, so an arm-local array does
      # not leak out.
      then_ctx.array_elements = @array_elements.transform_values(&:dup)
      then_ctx.array_lengths = @array_lengths.dup
      else_ctx = nil
      RunarCompiler::Codegen.seq_task(
        -> { then_ctx._lower_bindings_task(then_bindings, terminal_assert, @array_elements) },
        lambda do

        then_ctx.drain_branch_private_residue(pre_if_names)

        if terminal_assert && then_ctx.sm.depth > 1
          excess = then_ctx.sm.depth - 1
          excess.times do
            then_ctx.emit_op({ op: "nip" })
            then_ctx.sm.remove_at_depth(1)
          end
        end
        # N-072: under a terminal assert the arm's one remaining slot is its
        # VERDICT, which nothing reads by name. It must not keep the name of the
        # parent local it asserted (`const x = a; if (c) { assert(x); } else
        # { assert(b); }`): phase 1 below would then see "the else-arm consumed
        # `x`, the then-arm did not", DROP the verdict to match, and phase 3 pad
        # the depth back with OP_0 -- an arm that always fails.
        if terminal_assert && then_ctx.sm.depth >= 1
          then_ctx.sm.pop
          then_ctx.sm.push("")
        end

        # Lower else-branch
        else_ctx = LoweringContext.new(nil, @properties)
        else_ctx.sm = @sm.clone
        else_ctx.outer_protected_refs = protected_refs
        else_ctx.inside_branch = true
        else_ctx.declared_arm = declared_arm # F-0130, see then_ctx
        else_ctx.in_inlined_helper = @in_inlined_helper
        else_ctx.slots_read_by_position = @slots_read_by_position
        else_ctx.helper_outputs = @helper_outputs
        else_ctx.live_at_end = RunarCompiler::Codegen.last_rebinds(live_after, else_bindings)
        else_ctx.parent_counts = arm_parent_counts
        else_ctx.private_methods = @private_methods
        else_ctx.helper_reads_memo = @helper_reads_memo
        else_ctx.gss_consumable = @gss_consumable # F-0048
        else_ctx.script_level_code_separator = @script_level_code_separator
        else_ctx.renamed_params = @renamed_params.dup # N-007, see then_ctx above
        else_ctx.array_elements = @array_elements.transform_values(&:dup) # F-081, see then_ctx above
        else_ctx.array_lengths = @array_lengths.dup
          else_ctx._lower_bindings_task(else_bindings, terminal_assert, @array_elements)
        end,
        lambda do

        else_ctx.drain_branch_private_residue(pre_if_names)

        if terminal_assert && else_ctx.sm.depth > 1
          excess = else_ctx.sm.depth - 1
          excess.times do
            else_ctx.emit_op({ op: "nip" })
            else_ctx.sm.remove_at_depth(1)
          end
        end
        # N-072, see then_ctx above
        if terminal_assert && else_ctx.sm.depth >= 1
          else_ctx.sm.pop
          else_ctx.sm.push("")
        end

        _refuse_unequal_span_effects(then_ctx, else_ctx) if @slots_read_by_position && !terminal_assert

        # Balance stack between branches
        #
        # NEW-018: counted by MULTIPLICITY, not by name-set membership.
        #
        # A parent stack legitimately holds the same name in more than one slot --
        # a loop rebinding a local leaves one slot per unrolled iteration, all
        # named +acc+, of which only the shallowest is ever read (the model
        # resolves a name to its shallowest slot). When an arm ROLLs that live slot
        # away, the name is STILL in the arm's name SET because the dead residue
        # slot beneath it carries the same name -- so the set-difference this phase
        # used to compute saw nothing consumed, emitted no matching drop in the
        # sibling, and left the two arms one slot apart.
        #
        # Phase 3 then "fixed" the depth with an anonymous pad. A pad restores the
        # COUNT but not the POSITION: the arm that lost a slot from the middle of
        # the region gets a placeholder next to its result, while the sibling still
        # holds the real value in the original slot. The two arms leave
        # positionally different stacks, the parent adopts one of them, and every
        # slot the other arm holds below the result is off by one:
        #
        #     let acc = p; let wacc = 0n;
        #     for (...) for (...) { acc = acc + p; wacc = wacc + acc; }
        #     let br0 = 0n; const sib0 = p;
        #     if (p === 0n) { br0 = p; }
        #     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
        #
        # The inner conditional is the CONDITION of the outer one. Its then-arm
        # consumes the live +acc+; the parent holds +acc+ twice, so phase 1 missed
        # it and the arms came back as <tt>[t . br0 sib0 ...]</tt> against
        # <tt>[t br0 sib0 acc ...]</tt>. With p = 1 the source ACCEPTS and the AST
        # interpreter accepts; the script engines reject the spend with "The top
        # stack element must be truthy after script evaluation" -- an ordinary
        # contract deployed to a permanently unspendable UTXO. It needs no
        # <tt>&&</tt>: a plain nested ternary reaches it, and <tt>a && b && c</tt>
        # is left-associative, so it is also what blocked the short-circuit
        # desugar.
        #
        # Counting occurrences instead makes the sibling drop its matching slot,
        # both arms end at the same depth with the same layout, and no pad is
        # needed at all. Byte-neutral for every parent stack with no duplicated
        # name.
        pre_if_counts = @sm.name_counts
        then_counts = then_ctx.sm.name_counts
        else_counts = else_ctx.sm.name_counts
        consumed_names = []
        else_consumed_names = []
        pre_if_counts.each do |name, held|
          # An arm can also hold MORE copies of a name than the parent: two
          # conditionals in a row that rebind it leave a slot each. The sibling
          # then drops every copy beyond the ones the other arm still has, not one
          # per slot the other arm lost. The same number unless the arm has extras.
          in_then = then_counts[name]
          in_else = else_counts[name]
          if in_then < [held, in_else].min
            (in_else - in_then).times { consumed_names << name }
          elsif in_else < [held, in_then].min
            (in_then - in_else).times { else_consumed_names << name }
          end
        end

        # F-0032: matching the arms drops the SHALLOWEST slot of the name in the
        # sibling, its live value. That is only right for a name nothing reads
        # again. Checked rather than assumed. Emits no opcodes.
        (consumed_names + else_consumed_names).each do |name|
          next unless read_later.include?(name)

          raise "internal codegen error: one arm of the conditional gives up a slot of " \
                "'#{name}', which is read after it, so the other arm would lose the live " \
                "value and keep an earlier copy. binding='#{binding_name}'."
        end

        # Phase 2: perform ALL drops before any placeholder pushes.
        if consumed_names.any?
          depths = else_ctx.sm.drop_depths_for(consumed_names)
          depths.each do |d|
            if d == 0
              else_ctx.emit_op({ op: "drop" })
              else_ctx.sm.pop
            elsif d == 1
              else_ctx.emit_op({ op: "nip" })
              else_ctx.sm.remove_at_depth(1)
            else
              else_ctx.emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(d) })
              else_ctx.sm.push("")
              else_ctx.emit_op({ op: "roll", depth: d })
              else_ctx.sm.pop
              rolled = else_ctx.sm.remove_at_depth(d)
              else_ctx.sm.push(rolled)
              else_ctx.emit_op({ op: "drop" })
              else_ctx.sm.pop
            end
          end
        end
        if else_consumed_names.any?
          depths = then_ctx.sm.drop_depths_for(else_consumed_names)
          depths.each do |d|
            if d == 0
              then_ctx.emit_op({ op: "drop" })
              then_ctx.sm.pop
            elsif d == 1
              then_ctx.emit_op({ op: "nip" })
              then_ctx.sm.remove_at_depth(1)
            else
              then_ctx.emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(d) })
              then_ctx.sm.push("")
              then_ctx.emit_op({ op: "roll", depth: d })
              then_ctx.sm.pop
              rolled = then_ctx.sm.remove_at_depth(d)
              then_ctx.sm.push(rolled)
              then_ctx.emit_op({ op: "drop" })
              then_ctx.sm.pop
            end
          end
        end

        # Issue #178: both arms now hold the same inherited slots, but not
        # necessarily in the parent's ORDER. Rebinding a local that is dead after
        # the +if+ consumes its slot and pushes the new value on top
        # (+w = w - 1n+ turns [w k] into [k w]); a nested +if+ without +else+
        # that rebinds a live local leaves the new value on top of its
        # neighbours. Everything below reads the arms by position and the parent
        # goes on modelling its own order, so a read of a moved slot on that path
        # took its neighbour's value.
        #
        # Roll each arm's inherited slots back into the parent's pre-+if+ order:
        # the same contract the #149 +sink_below+ repair keeps for declared
        # results, one layer earlier, so the parent's model of every slot it does
        # not adopt stays "the depth it recorded before the branch" on every
        # path. Emits nothing for an arm already in that order. Before the result
        # trim, which removes the slots just beneath the results and so needs
        # every inherited slot below them.
        inherited_order = then_ctx.parent_order(@sm)
        else_inherited_order = else_ctx.parent_order(@sm)
        unless inherited_order == else_inherited_order
          raise "internal codegen error: the conditional's arms inherit different " \
                "parent slots (#{inherited_order.inspect} after the then-arm, " \
                "#{else_inherited_order.inspect} after the else-arm); " \
                "binding=#{binding_name.inspect}"
        end
        then_ctx.align_inherited_layout(@sm, inherited_order)
        else_ctx.align_inherited_layout(@sm, inherited_order)

        # Branch-merged locals: trim each arm down to exactly its K result slots.
        #
        # ANF lowering ends both arms with an identical K-binding block that
        # rebinds every merged local from a +__merge$<i>+ temp (see
        # _append_merged_local_results). That block leaves the K live values on
        # top in the same canonical order in both arms -- but BENEATH them each
        # arm still holds whatever its own body produced, and those differ per
        # arm, which is exactly what the N>=2 reconcile further down compares.
        # Everything beneath the K results is dead: the block copied each merged
        # local before rebinding it, and a branch-local binding is not visible
        # after the +if+.
        #
        # Runs AFTER the phase-2 consumption drops, so both arms have given up the
        # same parent slots and share one base depth.
        #
        # NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. Phase 1
        # now makes both arms give up the same slot of a name the parent holds
        # twice, so the base depth has to count that slot as given up too --
        # otherwise +target_depth+ is one too high, the trim below does nothing,
        # and the layout assertion fires on a well-formed program.
        n_declared = results.length
        if n_declared >= 1
          still_held_counts = then_ctx.sm.name_counts
          consumed_from_parent = pre_if_counts.sum { |name, held| [0, held - still_held_counts[name]].max }
          target_depth = @sm.depth - consumed_from_parent + n_declared
          [then_ctx, else_ctx].each do |arm_ctx|
            while arm_ctx.sm.depth > target_depth
              # X-0032: the trim assumes every slot beneath the results is dead.
              # A local the arm reassigns only inside a NESTED conditional is not
              # among +results+, its new value sits here and an earlier copy stays
              # deeper; dropping it leaves every later read on the earlier copy.
              # Refuse (emits no opcodes). Same rule as the TS reference.
              doomed = arm_ctx.sm.peek_at_depth(n_declared)
              if doomed && !doomed.empty? && read_later.include?(doomed) &&
                 !results.include?(doomed) && arm_ctx.sm.count(doomed) > 1
                raise "conditional reassigns local '#{doomed}' only inside a nested " \
                      "conditional of one arm, so '#{doomed}' is not among the values the " \
                      "conditional merges and its new value would be discarded in favour " \
                      "of an earlier copy. Refusing rather than emit a script that checks " \
                      "the wrong value: also assign '#{doomed}' directly in that arm, after " \
                      "the nested conditional."
              end
              arm_ctx.drop_slot_at_depth(n_declared)
            end
          end

          # The declared contract, checked rather than assumed: after the trim,
          # each arm's top N slots must BE the declared results, in the declared
          # order (results[0] deepest). _append_branch_results is what makes this
          # true; if it ever stops being true the arms disagree on layout, which
          # is precisely the failure that produced the 2026-08 miscompile family.
          # Emits no opcodes.
          [["then", then_ctx], ["else", else_ctx]].each do |label, arm_ctx|
            if arm_ctx.sm.depth != target_depth
              raise "internal codegen error: branch result layout mismatch -- the " \
                    "#{label}-arm of the conditional ends at depth #{arm_ctx.sm.depth}, " \
                    "but its #{n_declared} declared result(s) require depth " \
                    "#{target_depth}; binding=#{binding_name.inspect}"
            end
            n_declared.times do |i|
              want = results[n_declared - 1 - i]
              got = arm_ctx.sm.peek_at_depth(i)
              next if got == want

              raise "internal codegen error: branch result layout mismatch -- the " \
                    "#{label}-arm of the conditional holds #{got.inspect} where the " \
                    "node declares #{want.inspect} (slot #{n_declared - 1 - i} of " \
                    "[#{results.join(', ')}]); every later operand would resolve to " \
                    "the wrong slot; binding=#{binding_name.inspect}"
            end
          end
        end

        # Besides its value, an arm can leave unread locals of a private method
        # called there: the last one is on top when the method returns nothing, and
        # one named like a leftover of an earlier call is not drained. When the arms
        # leave different ones, phase 3 or the depth check after OP_ENDIF refuses, so
        # drop them. The value is the slot named like the arm's last binding. When
        # only one arm has one, the conditional has no value: drop that slot too. A
        # slot of a property is state, which no use list names: leave it to the checks.
        if n_declared.zero? && !terminal_assert && !@slots_read_by_position &&
           !then_bindings.empty? && !else_bindings.empty?
          arm_counts = then_ctx.sm.name_counts
          base = @sm.depth - pre_if_counts.sum { |name, held| [0, held - arm_counts[name]].max }
          a, b = [then_ctx, else_ctx].map do |c|
            (0...[0, c.sm.depth - base].max).map { |d| c.sm.peek_at_depth(d).to_s }
          end
          differ = a.length != b.length || (a.length >= 2 && (a.include?("") || a != b))
          keep = a.first == then_bindings.last.name && b.first == else_bindings.last.name ? 1 : 0
          if differ && (keep == 1 || !last_uses.key?(binding_name)) &&
             (a.drop(keep) + b.drop(keep)).none? do |n|
               !n.empty? && (read_later.include?(n) || (@properties || []).any? { |p| p.name == n })
             end
            [then_ctx, else_ctx].each do |arm_ctx|
              arm_ctx.drop_slot_at_depth(keep) while arm_ctx.sm.depth > base + keep
            end
          end
        end

        # Phase 3: depth-balance reconciliation after ALL drops.
        #
        # Compensate the FULL depth difference between the branches -- NOT just a
        # single item. A conditional write of N state fields leaves N result
        # values on the then-branch, so the (empty) else-branch must preserve N
        # old values. Issue #99 Bug 1: the previous single-shot check only balanced
        # a 1-item difference, leaving N>=2 conditional writes imbalanced by (N-1).
        while then_ctx.sm.depth > else_ctx.sm.depth
          result_depth = then_ctx.sm.depth - else_ctx.sm.depth - 1
          then_name = then_ctx.sm.peek_at_depth(result_depth)
          if else_bindings.empty? && then_name && !then_name.empty? && else_ctx.sm.has?(then_name)
            var_depth = else_ctx.sm.find_depth(then_name)
            if var_depth == 0
              else_ctx.emit_op({ op: "dup" })
            else
              else_ctx.emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(var_depth) })
              else_ctx.sm.push("")
              else_ctx.emit_op({ op: "pick", depth: var_depth })
              else_ctx.sm.pop
            end
            else_ctx.sm.push(then_name)
          else
            # N-262: padding an EMPTY else arm is the legitimate #99 fallback;
            # padding a NON-EMPTY one writes a placeholder the post-ENDIF code
            # reads as a value. Same sentence as Go's R-161 guard.
            unless else_bindings.empty?
              raise "internal codegen error: conditional needs #{then_ctx.sm.depth - else_ctx.sm.depth} " \
                    "placeholder push(es) to balance a NON-EMPTY else arm (then depth #{then_ctx.sm.depth} " \
                    "!= else depth #{else_ctx.sm.depth}); an empty push there becomes a value the " \
                    "post-ENDIF code reads (see GitHub issue #99 and the OP_0-in-the-taken-arm shape); " \
                    "binding=\"#{binding_name}\""
            end
            else_ctx.emit_op({ op: "push", value: { kind: "bytes", bytes_val: "".b } })
            else_ctx.sm.push("")
          end
        end
        while else_ctx.sm.depth > then_ctx.sm.depth
          unless then_bindings.empty?
            raise "internal codegen error: conditional needs #{else_ctx.sm.depth - then_ctx.sm.depth} " \
                  "placeholder push(es) to balance a NON-EMPTY then arm (else depth #{else_ctx.sm.depth} " \
                  "!= then depth #{then_ctx.sm.depth}); binding=\"#{binding_name}\""
          end
          then_ctx.emit_op({ op: "push", value: { kind: "bytes", bytes_val: "".b } })
          then_ctx.sm.push("")
        end

        # Layer B -- branch-balance invariant (#99 Bug 1 guard). After
        # reconciliation the two arms of an OP_IF/OP_ELSE MUST leave the stack at
        # identical depth; otherwise the post-ENDIF code (generated against a
        # single assumed depth) is only correct for the branch the spender does
        # not take, producing a silently-unspendable script.
        if then_ctx.sm.depth != else_ctx.sm.depth
          raise "internal codegen error: conditional emitted stack-imbalanced " \
                "branches (then depth #{then_ctx.sm.depth} != else depth " \
                "#{else_ctx.sm.depth}); would produce an unspendable script " \
                "(see GitHub issue #99); binding=#{binding_name.inspect}"
        end

        # Layer D: equal depth is not enough, the arms must agree slot by slot on
        # every name the parent can read after OP_ENDIF. A slot only one arm names
        # is skipped: a phase-3 placeholder, or the +if+'s own value, which each
        # arm binds under its own temporary. Two different parent names at the
        # same depth mean one path reads its neighbour's value (#178). Emits no
        # opcodes.
        then_ctx.sm.depth.times do |d|
          tn = then_ctx.sm.peek_at_depth(d)
          en = else_ctx.sm.peek_at_depth(d)
          next if tn.nil? || tn.empty? || en.nil? || en.empty? || tn == en
          next unless pre_if_names.include?(tn) && pre_if_names.include?(en)

          raise "internal codegen error: conditional arms leave different stack " \
                "layouts (depth #{d} holds #{tn.inspect} after the then-arm and " \
                "#{en.inspect} after the else-arm), so every later read of either " \
                "slot would take the wrong value on one path (see GitHub issue " \
                "#178); binding=#{binding_name.inspect}"
        end

        # NEW-018 needs the arms' post-branch name MULTISET. Snapshotted here
        # because the arms' op lists are consumed immediately after this point.
        post_branch_counts = then_ctx.sm.name_counts

        then_ops = then_ctx.ops
        else_ops = else_ctx.ops

        if_op = { op: "if", then: then_ops }
        if_op[:else_ops] = else_ops if else_ops.any?
        emit_op(if_op)

        # Physical slots this method drops AFTER OP_ENDIF, while reconciling the
        # parent stackMap against the arms' results. Counted because the invariant
        # at the end of _lower_if cannot compare the two depths directly: the
        # post-ENDIF reconcile legitimately ROLL/DROPs stale slots out from under
        # the results, so those drops have to be added back before comparing.
        post_endif_drops = 0

        # Reconcile parent stackMap
        #
        # NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. When
        # the arms consume the live slot of a name the parent holds twice, the
        # parent must give up one slot too -- the set test kept both, so the parent
        # modelled one more slot than the arms physically left and the adopt below
        # saw arm_depth == parent_depth and pushed nothing at all.
        pre_if_counts.each do |name, held|
          excess = held - post_branch_counts[name]
          while excess > 0 && @sm.has?(name)
            @sm.remove_at_depth(@sm.find_depth(name))
            excess -= 1
          end
        end

        # #178: what the parent still models is exactly the slots both arms
        # inherited, and the arms were rolled into the parent's order above.
        # Checked rather than assumed. Emits no opcodes.
        modelled = @sm.slots.reject { |n| n.nil? || n.empty? }
        unless modelled == inherited_order
          raise "internal codegen error: after OP_ENDIF the parent models " \
                "#{modelled.inspect} but both arms leave their inherited slots as " \
                "#{inherited_order.inspect}; binding=#{binding_name.inspect}"
        end

        # C27: the N>=2 result reconcile below also applies when the else-branch
        # is PRESENT and BOTH arms wrote the same N mutable fields (each branch
        # runs `this.a = ...; this.b = ...`). This is the else-present twin of the
        # empty-else fix (#99 Bug 1). Without it, lower_if falls through to
        # `push(binding_name)` further down -- registering ONE stackMap name for N
        # physical results -- so the state serialization emits against the wrong
        # slot (OP_NUM2BIN on a byte string) and the continuation is unspendable (a
        # funds-safety bug). Only fire when both arms leave the identical top-N
        # property names in the identical order, so a single post-ENDIF reconcile
        # is valid regardless of which branch the spender takes. The single-field
        # same-property case (N==1, "turn flip") is unaffected -- it still takes
        # the dedicated path below. An empty ("") slot name is not a real match.
        n_results = then_ctx.sm.depth - @sm.depth
        else_matches_then_n_result_layout =
          !else_bindings.empty? &&
          n_results >= 2 &&
          (else_ctx.sm.depth - @sm.depth == n_results) &&
          (0...n_results).all? { |i|
            tn = then_ctx.sm.peek_at_depth(i)
            !tn.nil? && !tn.empty? &&
              tn == else_ctx.sm.peek_at_depth(i)
          }

        # X-0032, zero-result route: the fallback below registers the arms' top
        # slot under the +if+'s own name. When that slot is a local an arm
        # reassigned only inside a nested conditional, the parent keeps the
        # earlier copy under the local's name and every later read takes it.
        # Refuse (emits no opcodes). Same rule as the TS reference.
        refuse_stale_fallback_adopt = lambda do
          [then_ctx, else_ctx].each do |arm_ctx|
            top = arm_ctx.sm.depth > 0 ? arm_ctx.sm.peek_at_depth(0) : nil
            next if top.nil? || top.empty? || top == binding_name
            next unless read_later.include?(top) && @sm.has?(top)

            raise "conditional reassigns local '#{top}' only inside a nested " \
                  "conditional of one arm, so '#{top}' is not among the values the " \
                  "conditional merges and its new value would be discarded in favour " \
                  "of an earlier copy. Refusing rather than emit a script that checks " \
                  "the wrong value: also assign '#{top}' directly in that arm, after " \
                  "the nested conditional."
          end
        end

        # The if expression may produce a result value on top.
        if n_declared >= 1
          # DECLARED RESULTS. Both arms were normalised by _append_branch_results
          # and the layout check above proved they hold exactly +results+, so the
          # parent adopts them BY THE DECLARED ORDER -- no counting of trailing
          # +__merge$+ bindings, no comparison of arm depths, no inference of
          # which names are still live. results[0] is the deepest slot, matching
          # the order pass 2 of the normalisation rebound them in.
          #
          # Then each parent slot the block shadows (the pre-+if+ binding of a
          # merged local, the stale value of a written property) is physically
          # rolled out from under the results, exactly as the pre-existing N>=2
          # reconcile did -- which is why the four +__merge$+ goldens keep their
          # bytes.
          results.each { |name| @sm.push(name) }
          # How far below the result block the deepest stale slot sat. Adopting a
          # result puts it ON TOP, but its pre-+if+ binding lived at depth +d+,
          # i.e. BENEATH the +d - n_declared+ slots in between. Removing the stale
          # copy does not reorder those in-between slots, so after the loop the
          # adopted result has crossed them: the layout is rotated even though the
          # NAME SET and the DEPTH are both unchanged. That is invisible to the
          # reconcile's name-set check and to Layer C's depth check, and it is the
          # whole of issue #149 -- see +sink_below+ below.
          sink_below = 0
          (n_declared - 1).downto(0) do |i|
            name = results[i]
            d = n_declared
            while d < @sm.depth
              if @sm.peek_at_depth(d) == name
                emit_push_int(d)
                @sm.push("")
                emit_op({ op: "roll", depth: d })
                @sm.pop
                rolled = @sm.remove_at_depth(d)
                @sm.push(rolled)
                emit_op({ op: "drop" })
                @sm.pop
                post_endif_drops += 1
                crossed = d - n_declared
                if crossed < sink_below
                  sink_below -= 1
                else
                  sink_below = crossed
                end
                break
              end
              d += 1
            end
          end

          # Restore the inherited layout: sink the whole result block back under
          # the +sink_below+ slots it just crossed, so BOTH paths of the enclosing
          # +if+ leave the same slot order and every post-OP_ENDIF read resolves
          # against the layout it was generated for. Rolling the deepest item of
          # the +n_declared + sink_below+ window to the top, +sink_below+ times,
          # lifts those slots back above the results while preserving their own
          # relative order.
          # Applied unconditionally, NOT gated on this +if+'s own else. The
          # asymmetry that makes #149 unspendable belongs to the ENCLOSING +if+
          # (whose fall-through path keeps the pre-+if+ layout), and +lower_if+
          # has no view of its parent here. Gating on +else_bindings.empty?+ was
          # measured and is WRONG: the #149 inner +if+ has a real else, so the
          # gate disables the repair exactly where it is needed. Restoring the
          # pre-+if+ order unconditionally keeps the parent's own model -- names
          # at the depths it recorded before the branch -- true on every path.
          if sink_below.positive?
            window_size = n_declared + sink_below
            # F-0031: the lift is only sound for slots the results do not shadow.
            # `x = x + 1n` copies `x` when the name is read again later, so the
            # previous value stays behind as a dead slot still NAMED `x`. Lifted
            # above the adopted result `x` it would win every later read. Leave the
            # results on top then: the stack map already describes that layout, and
            # an enclosing arm rolls its inherited slots back into its parent's
            # order itself (#178).
            result_shadowed = (n_declared...window_size).any? { |d| results.include?(@sm.peek_at_depth(d)) }
            lifts = result_shadowed ? 0 : sink_below
            lifts.times do
              emit_push_int(window_size - 1)
              @sm.push("")
              emit_op({ op: "roll", depth: window_size - 1 })
              @sm.pop
              lifted = @sm.remove_at_depth(window_size - 1)
              @sm.push(lifted)
            end
          end
        elsif then_ctx.sm.depth > @sm.depth &&
              n_results >= 2 &&
              (else_bindings.empty? || else_matches_then_n_result_layout)
          # #99 Bug 1: a conditional write of N>=2 state fields leaves N result
          # values on top; record them in their on-stack order, then remove the
          # N stale old property values beneath them.
          result_count = then_ctx.sm.depth - @sm.depth
          (result_count - 1).downto(0) do |i|
            name = then_ctx.sm.peek_at_depth(i)
            @sm.push(name.nil? || name.empty? ? binding_name : name)
          end
          result_names = (0...result_count).map { |i| @sm.peek_at_depth(i) }
          result_names.each do |name|
            next if name.nil? || name.empty?

            d = result_count
            while d < @sm.depth
              if @sm.peek_at_depth(d) == name
                emit_push_int(d)
                @sm.push("")
                emit_op({ op: "roll", depth: d })
                @sm.pop
                rolled = @sm.remove_at_depth(d)
                @sm.push(rolled)
                emit_op({ op: "drop" })
                @sm.pop
                post_endif_drops += 1
                break
              end
              d += 1
            end
          end
        elsif then_ctx.sm.depth > @sm.depth
          then_top = then_ctx.sm.peek_at_depth(0)
          else_top = else_ctx.sm.depth > 0 ? else_ctx.sm.peek_at_depth(0) : ""
          is_property = @properties.any? { |p| p.name == then_top }
          if is_property && then_top && then_top == else_top && then_top != binding_name && @sm.has?(then_top)
            # Both branches did update_prop for the same property
            @sm.push(then_top)
            (1...@sm.depth).each do |d|
              next unless @sm.peek_at_depth(d) == then_top

              if d == 1
                emit_op({ op: "nip" })
                @sm.remove_at_depth(1)
              else
                emit_push_int(d)
                @sm.push("")
                emit_op({ op: "roll", depth: d })
                @sm.pop
                rolled = @sm.remove_at_depth(d)
                @sm.push(rolled)
                emit_op({ op: "drop" })
                @sm.pop
              end
              post_endif_drops += 1
              break
            end
          elsif then_top && !is_property && else_bindings.empty? && then_top != binding_name && @sm.has?(then_top)
            # If-without-else: then-branch reassigned a local variable
            @sm.push(then_top)
            (1...@sm.depth).each do |d|
              next unless @sm.peek_at_depth(d) == then_top

              if d == 1
                emit_op({ op: "nip" })
                @sm.remove_at_depth(1)
              else
                emit_push_int(d)
                @sm.push("")
                emit_op({ op: "roll", depth: d })
                @sm.pop
                rolled = @sm.remove_at_depth(d)
                @sm.push(rolled)
                emit_op({ op: "drop" })
                @sm.pop
              end
              post_endif_drops += 1
              break
            end
          else
            refuse_stale_fallback_adopt.call
            @sm.push(binding_name)
          end
        elsif else_ctx.sm.depth > @sm.depth
          refuse_stale_fallback_adopt.call
          @sm.push(binding_name)
        else
          # Otherwise a void if -- don't push phantom
        end

        # Layer C -- branch result-depth invariant.
        #
        # The stackMap is the compiler's ONLY model of the stack, so a stackMap
        # that names FEWER slots than the arms physically left is not detectable
        # anywhere downstream: every later operand silently resolves N slots off.
        # That single failure mode produced the whole 2026-08 branch/loop
        # miscompile family -- wrong-but-accepted state continuations at best, and
        # scripts the interpreter rejects outright (locked funds) at worst.
        #
        # What must hold when _lower_if returns: the parent stackMap describes
        # exactly the physical stack. Both arms ended at arm_depth (the
        # branch-balance guard above proves they agree), OP_ENDIF changes nothing,
        # and the only physical effect after it is the post_endif_drops stale-slot
        # drops the reconcile emitted. So:
        #
        #     @sm.depth + post_endif_drops == arm_depth
        #
        # The naive @sm.depth == arm_depth is WRONG -- the reconcile legitimately
        # ROLL/DROPs stale slots out from under the results, which is exactly what
        # post_endif_drops counts.
        #
        # A failure here is always a codegen bug, never a user error. Emits no
        # opcodes: byte-neutral by construction. Same genre as the branch-balance
        # guard (#99), added for the same reason.
        arm_depth = then_ctx.sm.depth
        if @sm.depth + post_endif_drops != arm_depth
          raise "internal codegen error: branch result depth mismatch -- the " \
                "parent stack model does not describe the physical stack after " \
                "OP_ENDIF (stackMap depth #{@sm.depth} + #{post_endif_drops} " \
                "post-ENDIF drop(s) != arm depth #{arm_depth}); the arms leave " \
                "#{arm_depth - @sm.depth - post_endif_drops} more physical " \
                "slot(s) than the compiler recorded, so every later operand " \
                "would resolve to the wrong slot and the script would be wrong " \
                "or unspendable; binding=#{binding_name.inspect}"
        end

        if @sm.depth.positive? && @sm.peek_at_depth(0) == binding_name &&
           (then_ctx._leaves_span_output? || else_ctx._leaves_span_output?)
          @span_outputs.add(binding_name)
        end

        _track_depth

        @max_depth = then_ctx.max_depth if then_ctx.max_depth > @max_depth
        @max_depth = else_ctx.max_depth if else_ctx.max_depth > @max_depth
          nil
        end
      )
    end

    # -----------------------------------------------------------------
    # loop
    # -----------------------------------------------------------------

    # _lower_loop as a LowerTask (N-264): the loop is unrolled exactly as
    # before, but a body binding that lowers a nested body (if / inlined call /
    # inner loop) runs as a child task. The setup runs when the task is built,
    # immediately before its first step.
    def _lower_loop_task(binding_name, count, body, iter_var, start = 0, step = 1, loop_binding_index = nil, enclosing_last_uses = nil)
      body ||= []
      count ||= 0
      # Iteration i binds iterVar = start + i*step (#121). Older ANF payloads
      # without start/step describe zero-start counting-up loops.
      start ||= 0
      step ||= 1

      # Names (re)defined anywhere inside the loop body, nested branches
      # included. A name the body itself binds is NOT an outer ref --
      # reassigned locals (e.g. `off = off + ...` inside an if) flow through
      # _lower_if's branch-reassignment reconciliation, not through the
      # protection here.
      deep_body_binding_names = RunarCompiler::Codegen.collect_deep_binding_names(body)

      # Collect body binding names (top-level only) for the local-bindings merge.
      body_binding_names = {}
      body.each { |b| body_binding_names[b.name] = true }

      # Collect ALL outer-scope refs used anywhere in the body -- including
      # refs that only occur inside nested if-branches (collect_refs recurses).
      # The previous top-level-only scan missed nested references: a const
      # defined before the loop and referenced only inside an if-branch was
      # consumed by the first iteration, making iteration 2 fail with
      # "Value 'X' not found on stack".
      outer_refs = Set.new
      body.each do |b|
        RunarCompiler::Codegen.collect_refs(b.value).each do |ref|
          outer_refs.add(ref) if ref != iter_var && !deep_body_binding_names.include?(ref)
        end
      end
      # An inlined helper's caller-scope reads are outer refs of the body too
      # (see _extend_last_uses_for_helpers): the next iteration reads them.
      helper_uses = {}
      _extend_last_uses_for_helpers(body, helper_uses)
      helper_uses.each_key do |ref|
        outer_refs.add(ref) if ref != iter_var && !deep_body_binding_names.include?(ref)
      end

      # A local the body REBINDS and then READS AGAIN in the same iteration is
      # carried across iterations through the rebound slot, so it must survive
      # the body exactly like an outer ref. deep_body_binding_names above
      # excludes it precisely because the body binds it -- which is what made
      # the updated value consumable. See collect_loop_carried_rebinds.
      RunarCompiler::Codegen.collect_loop_carried_rebinds(body).each do |ref|
        outer_refs.add(ref) if ref != iter_var
      end

      # F-0032: the body's rebound locals whose value is still read once a lap
      # ends, by the next lap (+live_mid+) or after the last one (+live_final+).
      # What the enclosing scope reads is asked precisely: a read that comes after
      # a rebinding there does not see this loop's value.
      flow = RunarCompiler::Codegen.name_flow(body)
      enclosing = @current_body
      after = RunarCompiler::Codegen.name_flow(enclosing[((loop_binding_index || -1) + 1)..])
      live_mid = Set.new
      live_final = Set.new
      deep_body_binding_names.each do |n|
        next if n == iter_var

        read_after_loop =
          after.read_first.include?(n) ||
          (!after.always_bound.include?(n) &&
            (@live_at_end.include?(n) || ((enclosing_last_uses || {})[n] || -1) >= enclosing.length))
        live_final.add(n) if read_after_loop
        live_mid.add(n) if read_after_loop || flow.read_first.include?(n)
      end
      end_of_mid_lap = RunarCompiler::Codegen.last_rebinds(live_mid, body)
      end_of_final_lap = RunarCompiler::Codegen.last_rebinds(live_final, body)
      reaching = RunarCompiler::Codegen.last_reads_reaching_end(body)
      # A name collect_loop_carried_rebinds already protects keeps the slot each
      # rebinding shadows, as it always did. For the others the superseded slot is
      # dropped at the rebinding, so that a later +if+ cannot pick a stale copy.
      # An arm goes on holding the name as often as its parent does: the reconcile
      # in _lower_if_task counts same-named slots.
      drop_superseded = {}
      reaching.each do |n|
        next if outer_refs.include?(n)
        next unless live_final.include?(n) || (count > 1 && live_mid.include?(n))

        drop_superseded[n] = [1, @parent_counts[n]].max
      end

      # F-081: an outer array_literal binding is metadata only -- its ELEMENTS
      # are the stack slots. Protecting the array name protects nothing, so
      # the first iteration consumed the elements and the second failed with
      # "value 't0' not found on stack". Protect the elements themselves.
      outer_arrays = @array_elements.transform_values(&:dup)
      outer_refs.to_a.each do |ref|
        outer_arrays.fetch(ref, []).each { |e| outer_refs.add(e) }
      end

      # Temporarily extend localBindings with body binding names
      prev_local_bindings = @local_bindings
      new_local_bindings = prev_local_bindings.dup
      new_local_bindings.merge!(body_binding_names)
      @local_bindings = new_local_bindings

      i = 0
      j = -1 # body index within iteration i; -1: iteration not begun
      lu = nil
      loop_loc = nil
      awaiting_child = false
      shadowed = 0 # F-0165: slots named like the iterator before this lap pushed it
      prev_live_at_end = nil
      LowerTask.new do
        if awaiting_child
          awaiting_child = false
          _refuse_unread_result(body[j], lu)
          drop_rebind_predecessors(body[j].name) # F-0130
          drop_superseded_slots(body[j].name, drop_superseded[body[j].name]) if drop_superseded.key?(body[j].name) # F-0032
          @current_source_loc = loop_loc
          j += 1
        end
        child = nil
        while child.nil?
          if j.negative?
            break if i >= count

            # Push the iteration variable value (in case the loop body uses it).
            # Iteration i binds start + i*step (#121); zero-start counting-up loops
            # (start=0, step=1) reduce to i, preserving byte-for-byte lowering.
            # F-0165: slots already carrying the iterator's name belong to an
            # enclosing scope (an inlined helper's loop named like a caller local).
            shadowed = @sm.count(iter_var)
            emit_push_int(start + i * step)
            @sm.push(iter_var)

            lu = RunarCompiler::Codegen.compute_last_uses(body, outer_arrays)
            _extend_last_uses_for_helpers(body, lu)

            # Prevent outer-scope refs from being consumed by setting their
            # last-use beyond any body binding index:
            #  - non-final iterations: always (the next iteration re-reads them);
            #  - final iteration: when the enclosing scope still references them
            #    AFTER the loop. Previously the final iteration consumed every
            #    outer ref at its last body use, so a method param (or const)
            #    referenced after the loop was gone from the stack and was
            #    silently lowered to an OP_0/empty push -- compilation succeeded,
            #    the env-based interpreter passed, but the emitted Script failed
            #    at runtime (silent interpreter <-> Script divergence).
            is_final_iteration = i == count - 1
            outer_refs.each do |ref_name|
              used_after_loop =
                !enclosing_last_uses.nil? &&
                !loop_binding_index.nil? &&
                (enclosing_last_uses[ref_name] || -1) > loop_binding_index
              lu[ref_name] = body.length if !is_final_iteration || used_after_loop
            end
            live = is_final_iteration ? live_final : live_mid
            (reaching & live).each { |n| lu[n] = body.length }
            prev_live_at_end = @live_at_end
            @live_at_end = is_final_iteration ? end_of_final_lap : end_of_mid_lap

            # F-259: each body binding's ops carry that binding's own location (a
            # binding without one keeps the loop's). The iteration-variable push
            # above and the cleanup below stay on the loop's location.
            loop_loc = @current_source_loc
            j = 0
          end
          while j < body.length
            b = body[j]
            @current_source_loc = b.source_loc unless b.source_loc.nil?
            @current_body = body
            child = lower_binding_task(b, j, lu)
            break if child

            drop_rebind_predecessors(b.name) # F-0130
            drop_superseded_slots(b.name, drop_superseded[b.name]) if drop_superseded.key?(b.name) # F-0032
            @current_source_loc = loop_loc
            j += 1
          end
          break if child

          @live_at_end = prev_live_at_end

          # Clean up the iteration variable if it was not consumed
          #
          # R-186 / R-292: it is not always on TOP when that happens. A body whose
          # last binding LEAVES a value -- the accumulator `sum = sum + x`, which
          # rebinds `sum` in place and ends holding it -- buries the iteration
          # variable one slot down. Dropping only at depth 0 left one slot behind
          # per iteration, until the leak alone crossed MAX_STACK_DEPTH and the
          # compiler refused a contract with a working set of three. Removing it
          # wherever it sits is the same operation drain_branch_private_residue
          # performs, spelled the same way.
          #
          # F-0165: inside an inlined helper, only when the body left the
          # iterator's OWN slot. A name lookup alone also finds an enclosing
          # slot of the same name -- the caller's local -- and dropped it once
          # the body had consumed the iterator. The iterator is pushed above
          # every such slot and every lookup of the name resolves to it while
          # it lives, so when the count exceeds `shadowed` the shallowest match
          # is the iterator. With no collision `shadowed` is 0: the old
          # condition. Outside a helper the name test is kept as it was: the
          # frontend alpha-renames a same-method collision (N-046), so only
          # hand-built --ir reaches one, and its pinned bytes (F-0092) stay put.
          own_slot_left =
            if @in_inlined_helper
              @sm.count(iter_var) > shadowed
            else
              @sm.has?(iter_var)
            end
          if own_slot_left
            depth = @sm.find_depth(iter_var)
            if depth == 0
              emit_op({ op: "drop" })
              @sm.pop
            elsif depth == 1
              emit_op({ op: "nip" })
              @sm.remove_at_depth(1)
            else
              emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(depth) })
              @sm.push("")
              emit_op({ op: "roll", depth: depth })
              @sm.pop
              rolled = @sm.remove_at_depth(depth)
              @sm.push(rolled)
              emit_op({ op: "drop" })
              @sm.pop
            end
          end
          i += 1
          j = -1
        end
        if child
          awaiting_child = true
          next child
        end

        # Restore localBindings
        @local_bindings = prev_local_bindings

        # NOTE: loops are statements, not expressions -- they don't produce a
        # physical stack value.  Do NOT push a dummy stackMap entry.
        _ = binding_name
        _track_depth
        nil
      end
    end

    # -----------------------------------------------------------------
    # assert
    # -----------------------------------------------------------------

    def _lower_assert(value_ref, binding_index, last_uses, terminal)
      is_last = _is_last_use(value_ref, binding_index, last_uses)
      bring_to_top(value_ref, is_last)
      unless terminal
        # Non-terminal assert: verify and consume
        @sm.pop
        emit_opcode("OP_VERIFY")
      end
      # Terminal assert: leave value on stack for Bitcoin Script's
      # final truthiness check.
      _track_depth
    end

    # -----------------------------------------------------------------
    # update_prop
    # -----------------------------------------------------------------

    def _lower_update_prop(prop_name, value_ref, binding_index, last_uses)
      is_last = _is_last_use(value_ref, binding_index, last_uses)
      bring_to_top(value_ref, is_last)
      @sm.pop
      @sm.push(prop_name)

      # When NOT inside an if-branch, remove the old property entry from
      # the stack.
      unless @inside_branch
        (1...@sm.depth).each do |d|
          next unless @sm.peek_at_depth(d) == prop_name

          if d == 1
            emit_op({ op: "nip" })
            @sm.remove_at_depth(1)
          else
            emit_push_int(d)
            @sm.push("")
            emit_op({ op: "roll", depth: d })
            @sm.pop
            rolled = @sm.remove_at_depth(d)
            @sm.push(rolled)
            emit_op({ op: "drop" })
            @sm.pop
          end
          break
        end
      end

      _track_depth
    end

    # -----------------------------------------------------------------
    # Specialized call lowering
    # -----------------------------------------------------------------

    def _lower_check_multi_sig(binding_name, args, binding_index, last_uses)
      raise "checkMultiSig expects 2 arguments" unless args.length == 2

      sigs_ref = args[0]
      pks_ref = args[1]
      sig_elems = @array_elements[sigs_ref]
      pk_elems = @array_elements[pks_ref]
      if sig_elems.nil? || pk_elems.nil?
        raise "checkMultiSig: array_literal metadata missing (sigs=#{sigs_ref.inspect}, pks=#{pks_ref.inspect})"
      end

      # Degenerate thresholds are rejected here, not defended against with
      # extra opcodes -- emitting a runtime guard would move bytes for every
      # existing valid contract. Checking in the lowerer (rather than the
      # typechecker) also covers the --ir input path, which never runs a
      # typecheck.
      if sig_elems.empty?
        raise "checkMultiSig requires at least one signature: the signature array is " \
              "empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts " \
              "unconditionally (anyone-can-spend)"
      end
      if pk_elems.empty?
        raise "checkMultiSig requires at least one public key: the public key array is empty"
      end
      if sig_elems.length > pk_elems.length
        raise "checkMultiSig signature count (#{sig_elems.length}) cannot exceed public " \
              "key count (#{pk_elems.length}): the resulting script is unspendable"
      end

      # Dummy OP_0 (historical CHECKMULTISIG off-by-one).
      emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(0) })
      @sm.push(nil)

      # Bring each sig element to TOS in declaration order.
      # A ref repeated across the combined element list (e.g. the same
      # pubkey twice) must be copied at every position -- see _operand_consume.
      msig_operands = sig_elems + pk_elems

      sig_elems.each do |sig|
        consume = _operand_consume(sig, msig_operands, binding_index, last_uses)
        bring_to_top(sig, consume)
      end

      # Push nSigs.
      emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(sig_elems.length) })
      @sm.push(nil)

      # Bring each pubkey element to TOS in declaration order.
      pk_elems.each do |pk|
        consume = _operand_consume(pk, msig_operands, binding_index, last_uses)
        bring_to_top(pk, consume)
      end

      # Push nPKs.
      emit_op({ op: "push", value: RunarCompiler::Codegen.big_int_push(pk_elems.length) })
      @sm.push(nil)

      # OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
      consumed = 1 + sig_elems.length + 1 + pk_elems.length + 1
      consumed.times { @sm.pop }

      emit_opcode("OP_CHECKMULTISIG")
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_reverse_bytes(binding_name, args, binding_index, last_uses)
      raise "reverseBytes requires 1 argument" unless args.length == 1

      # Bring data to top of stack
      is_last = _is_last_use(args[0], binding_index, last_uses)
      bring_to_top(args[0], is_last)
      @sm.pop

      # From here to the closing OP_EQUALVERIFY the symbolic stack model is left
      # ALONE: the accumulator and the shrinking remainder are transients that
      # exist only inside the unrolled loop, and the sequence is net zero on
      # the real stack (one ByteString in, one ByteString out). Modelling them
      # -- pushing a placeholder and calling @sm.swap -- permuted the
      # placeholder with the real name underneath it, and the closing pop
      # then discarded that name instead of the placeholder, which is how a
      # live method parameter went missing (N-056). Every peer tier does the
      # same nothing here: go/codegen/stack.go#lowerReverseBytes,
      # 05-stack-lower.ts#lowerReverseBytes.

      # Push OP_0 as empty accumulator. `emit_push_int` (not a bare
      # `value: 0`): the peephole pass reads `value[:kind]`, so an unwrapped
      # Integer raises `no implicit conversion of Symbol into Integer` there.
      emit_push_int(0)

      # Swap so data is on top: stack = [result, data]
      emit_op({ op: "swap" })

      # 520-iteration unrolled loop
      520.times do
        # DUP data
        emit_op({ op: "dup" })
        # OP_SIZE -> [result, data, data, len]
        emit_opcode("OP_SIZE")
        # NIP -> [result, data, len]
        emit_op({ op: "nip" })
        # IF len > 0
        emit_op({ op: "if", then: [
          { op: "push", value: { kind: "bigint", big_int: 1 } },
          { op: "opcode", code: "OP_SPLIT" },
          { op: "swap" },
          { op: "rot" },
          { op: "opcode", code: "OP_CAT" },
          { op: "swap" },
        ] })
      end

      # Stack: [reversed_result, remainder]. D12 BM-F3: the remainder is empty
      # only when the input fit in the 520 unrolled iterations. It used to be
      # dropped unchecked, so a longer input "reversed" to the reverse of its
      # first 520 bytes and the rest was silently discarded. Fail closed
      # instead: the script aborts unless the remainder is empty (OP_0
      # OP_EQUALVERIFY consumes it).
      emit_push_int(0)
      emit_opcode("OP_EQUALVERIFY")

      @sm.push(binding_name)
      _track_depth
    end

    # __array_access(data, index): the unsigned value of the byte of data at
    # index (F-1420). OP_SPLIT fails when index is negative or past the end,
    # and the second one when index is the length.
    #
    #   OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM
    def _lower_array_access(binding_name, args, binding_index, last_uses)
      raise "__array_access requires 2 arguments (object, index)" if args.length < 2

      data, index = args[0], args[1]
      bring_to_top(data, _operand_consume(data, args, binding_index, last_uses))
      bring_to_top(index, _operand_consume(index, args, binding_index, last_uses))

      # [data, index] -> [left, right]
      @sm.pop; @sm.pop
      emit_opcode("OP_SPLIT")
      @sm.push(""); @sm.push("")

      # [left, right] -> [right]
      emit_op({ op: "nip" })
      @sm.pop
      right_part = @sm.pop
      @sm.push(right_part)

      emit_push_int(1); @sm.push("")

      # [right, 1] -> [byte, rest]
      @sm.pop; @sm.pop
      emit_opcode("OP_SPLIT")
      @sm.push(""); @sm.push("")

      # [byte, rest] -> [byte]
      emit_op({ op: "drop" })
      @sm.pop; @sm.pop
      @sm.push("")

      _emit_unsigned_bin2num
      @sm.pop

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_substr(binding_name, args, binding_index, last_uses)
      raise "substr requires 3 arguments" if args.length < 3

      data, start, length = args[0], args[1], args[2]

      bring_to_top(data, _operand_consume(data, args, binding_index, last_uses))
      bring_to_top(start, _operand_consume(start, args, binding_index, last_uses))

      # Split at start position
      @sm.pop; @sm.pop
      emit_opcode("OP_SPLIT")
      @sm.push("")  # left (discard)
      @sm.push("")  # right (keep)

      # NIP
      emit_op({ op: "nip" })
      @sm.pop
      right_part = @sm.pop
      @sm.push(right_part)

      # Push length
      bring_to_top(length, _operand_consume(length, args, binding_index, last_uses))

      # Split at length
      @sm.pop; @sm.pop
      emit_opcode("OP_SPLIT")
      @sm.push("")  # result (keep)
      @sm.push("")  # remainder (discard)

      # DROP remainder
      emit_op({ op: "drop" })
      @sm.pop; @sm.pop

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_verify_wots(binding_name, args, binding_index, last_uses)
      require_relative "wots"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      RunarCompiler::Codegen::WOTS.emit_verify_wots(emit_fn)
      @sm.push(binding_name)
      _track_depth
    end

    # RFC 8391 WOTS+ with the XMSS L-tree (wots_plus.rb); same operand
    # handling as _lower_verify_wots.
    def _lower_verify_wots_plus(binding_name, args, binding_index, last_uses)
      require_relative "wots_plus"
      raise "verifyWOTSPlus requires 3 arguments: msg, sig, pubkey" if args.length < 3

      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      RunarCompiler::Codegen::WOTSPlus.emit_verify_wots_plus(emit_fn)
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_verify_slh_dsa(binding_name, param_key, args, binding_index, last_uses)
      require_relative "slh_dsa"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      SLHDSA.emit_verify_slh_dsa(emit_fn, param_key)
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_sha256_compress(binding_name, args, binding_index, last_uses)
      require_relative "sha256"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      SHA256Codegen.emit_sha256_compress(emit_fn)
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_sha256_finalize(binding_name, args, binding_index, last_uses)
      require_relative "sha256"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      SHA256Codegen.emit_sha256_finalize(emit_fn)
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_blake3_compress(binding_name, args, binding_index, last_uses)
      require_relative "blake3"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      Blake3.emit_blake3_compress(emit_fn)
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_blake3_hash(binding_name, args, binding_index, last_uses)
      require_relative "blake3"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }
      emit_fn = ->(op) { emit_op(op) }
      Blake3.emit_blake3_hash(emit_fn)
      @sm.push(binding_name)
      _track_depth
    end

    def _lower_ec_builtin(binding_name, func_name, args, binding_index, last_uses)
      require_relative "ec"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      EC.dispatch_ec_builtin(func_name, emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_nist_ec_builtin(binding_name, func_name, args, binding_index, last_uses)
      require_relative "p256_p384"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      NISTEC.dispatch_nist_ec_builtin(func_name, emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_verify_ecdsa(binding_name, func_name, args, binding_index, last_uses)
      require_relative "p256_p384"
      if args.length < 3
        raise "#{func_name} requires 3 arguments: msg, sig, pubkey"
      end
      # Bring all 3 args to top in order: msg, sig, pubkey
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      @sm.pop # pubkey
      @sm.pop # sig
      @sm.pop # msg

      emit_fn = ->(op) { emit_op(op) }
      NISTEC.dispatch_verify_ecdsa(func_name, emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_bb_builtin(binding_name, func_name, args, binding_index, last_uses)
      require_relative "babybear"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      BabyBear.dispatch_bb_builtin(func_name, emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_kb_builtin(binding_name, func_name, args, binding_index, last_uses)
      require_relative "koalabear"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      KoalaBear.dispatch_kb_builtin(func_name, emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_bn254_builtin(binding_name, func_name, args, binding_index, last_uses)
      require_relative "bn254"
      args.each do |arg|
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      args.length.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      BN254.dispatch_bn254_builtin(func_name, emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_merkle_root_poseidon2_kb(binding_name, args, binding_index, last_uses)
      require_relative "poseidon2_merkle"
      # args: [leaf_0..leaf_7, sib0_0..sib0_7, ..., sib(D-1)_0..sib(D-1)_7, index, depth]
      # depth must be a compile-time constant (last argument)
      n_args = args.length
      raise "merkleRootPoseidon2KB requires at least 10 arguments, got #{n_args}" if n_args < 10

      # Extract depth constant from ANF binding (last arg)
      depth_arg = args[n_args - 1]
      depth = literal_int_at(depth_arg, binding_index)
      if depth.nil?
        raise "merkleRootPoseidon2KB: depth (last argument) must be a compile-time constant " \
              "integer literal. Got a runtime value for '#{depth_arg}'."
      end
      # The bound is 32, not 64 (Go R-172 / Rust N-237 / Python F-260): the
      # emitter (Poseidon2Merkle.emit_poseidon2_merkle_root) refuses anything
      # above 32 itself -- its roll counts grow quadratically in depth -- so a
      # gate at 64 let 33..64 pass this check only to die inside the emitter
      # under a message naming emit_poseidon2_merkle_root, not the builtin a
      # caller actually wrote. merkleRootSha256/merkleRootHash256 keep 1..64:
      # their emitter carries no bound of its own.
      if depth < 1 || depth > 32
        raise "merkleRootPoseidon2KB: depth must be between 1 and 32, got #{depth}"
      end

      # Validate argument count: 8 leaf + depth*8 proof + 1 index + 1 depth
      expected_args = 8 + depth * 8 + 1 + 1
      unless n_args == expected_args
        raise "merkleRootPoseidon2KB: expected #{expected_args} arguments " \
              "(8 leaf + #{depth}*8 proof + index + depth), got #{n_args}"
      end

      # Remove depth from the real stack FIRST (compile-time constant, not runtime).
      # A depth binding that is read again stays.
      if @sm.has?(depth_arg) && _operand_consume(depth_arg, args, binding_index, last_uses)
        bring_to_top(depth_arg, true)
        emit_op({ op: "drop" })
        @sm.pop
      end

      # Bring all runtime args (leaf*8 + proof*depth*8 + index) to stack top in order
      runtime_arg_count = n_args - 1 # all except depth
      gate_fn = ->(op) { emit_op(op) }
      runtime_arg_count.times do |i|
        arg = args[i]
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
        # F-0046: every leaf/sibling limb must be canonical (0 <= x < p); the
        # index (last runtime arg) has its own R-120 gate. Mirrors Go.
        Poseidon2Merkle.emit_poseidon2_kb_canonical_limb_gate(gate_fn) if i < runtime_arg_count - 1
      end
      # Pop all runtime args — the codegen consumes them and produces 8 results
      runtime_arg_count.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      Poseidon2Merkle.emit_poseidon2_merkle_root(emit_fn, depth)

      # The codegen leaves 8 elements on the stack (root_0..root_7, root_7 on
      # top). The type system returns a single bigint, so pack all eight
      # limbs into one Script integer (CL-BUG-099 / R-056, matching Go's
      # EmitPoseidon2RootPack) rather than keeping root_7 alone behind seven
      # OP_NIPs -- which authenticated against a single ~31-bit field element.
      Poseidon2Merkle.emit_poseidon2_root_pack(emit_fn)

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_merkle_root(binding_name, func_name, args, binding_index, last_uses)
      require_relative "merkle"
      # args: [leaf, proof, index, depth]
      # depth must be a compile-time constant
      raise "#{func_name} requires exactly 4 arguments (leaf, proof, index, depth)" if args.length != 4

      # Extract depth constant from ANF binding
      depth_arg = args[3]
      depth = literal_int_at(depth_arg, binding_index)
      if depth.nil?
        raise "#{func_name}: depth (4th argument) must be a compile-time constant integer literal. " \
              "Got a runtime value for '#{depth_arg}'."
      end
      if depth < 1 || depth > 64
        raise "#{func_name}: depth must be between 1 and 64, got #{depth}"
      end

      # Remove depth from the real stack FIRST (compile-time constant, not runtime).
      # A depth binding that is read again stays.
      if @sm.has?(depth_arg) && _operand_consume(depth_arg, args, binding_index, last_uses)
        bring_to_top(depth_arg, true)
        emit_op({ op: "drop" })
        @sm.pop
      end

      # Bring leaf, proof, index to stack top for the codegen
      3.times do |i|
        arg = args[i]
        consume = _operand_consume(arg, args, binding_index, last_uses)
        bring_to_top(arg, consume)
      end
      # Pop the 3 args -- the codegen consumes them and produces 1 result
      3.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }

      if func_name == "merkleRootSha256"
        Merkle.emit_merkle_root_sha256(emit_fn, depth)
      else
        Merkle.emit_merkle_root_hash256(emit_fn, depth)
      end

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_safe_div_mod(binding_name, func_name, args, binding_index, last_uses)
      # safediv(a, b) / safemod(a, b): assert b != 0, then div/mod
      raise "#{func_name} requires 2 arguments" if args.length < 2

      consume_a = _operand_consume(args[0], args, binding_index, last_uses)
      bring_to_top(args[0], consume_a)
      consume_b = _operand_consume(args[1], args, binding_index, last_uses)
      bring_to_top(args[1], consume_b)

      # DUP b, check non-zero, then divide/mod
      emit_opcode("OP_DUP"); @sm.push("")
      emit_opcode("OP_0NOTEQUAL")
      emit_opcode("OP_VERIFY")
      @sm.pop

      @sm.pop; @sm.pop
      emit_opcode(func_name == "safediv" ? "OP_DIV" : "OP_MOD")

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_clamp(binding_name, args, binding_index, last_uses)
      # clamp(val, lo, hi) -> min(max(val, lo), hi)
      raise "clamp requires 3 arguments" if args.length < 3

      bring_to_top(args[0], _operand_consume(args[0], args, binding_index, last_uses))
      bring_to_top(args[1], _operand_consume(args[1], args, binding_index, last_uses))

      @sm.pop; @sm.pop
      emit_opcode("OP_MAX"); @sm.push("")

      bring_to_top(args[2], _operand_consume(args[2], args, binding_index, last_uses))

      @sm.pop; @sm.pop
      emit_opcode("OP_MIN")

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_pow(binding_name, args, binding_index, last_uses)
      raise "pow requires 2 arguments" if args.length < 2

      consume_base = _operand_consume(args[0], args, binding_index, last_uses)
      bring_to_top(args[0], consume_base)
      consume_exp = _operand_consume(args[1], args, binding_index, last_uses)
      bring_to_top(args[1], consume_exp)

      @sm.pop; @sm.pop

      # THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the `pow` half).
      # The 32 rounds below compute base^min(exp, 32). Before this guard an
      # exponent outside 0..32 returned that CLAMPED value with no error, while
      # frontend/constant_fold.rb computed the true power for exp <= 256 — so
      # for 33 <= exp <= 256 the fold-ON and fold-OFF scripts accepted mutually
      # exclusive inputs. A negative exponent was a third disagreement: script
      # returned 1, interpreter threw, folder declined. Six bytes per callsite
      # refuse the whole outside.
      emit_opcode("OP_DUP")                                                        # base exp exp
      emit_op({ op: "push", value: { kind: "bigint", big_int: 0 } })               # base exp exp 0
      emit_op({ op: "push", value: { kind: "bigint", big_int: POW_EXPONENT_LIMIT + 1 } }) # ... 33
      emit_opcode("OP_WITHIN")                                                     # base exp (0<=exp<33)
      emit_opcode("OP_VERIFY")                                                     # base exp

      emit_op({ op: "swap" })                              # exp base
      emit_op({ op: "push", value: { kind: "bigint", big_int: 1 } })  # exp base 1(acc)

      POW_EXPONENT_LIMIT.times do |i|
        emit_op({ op: "push", value: { kind: "bigint", big_int: 2 } })
        # R-166/R-191: this was the one depth-less `{ op: "pick" }` in the file.
        # Everywhere else `pick` carries the depth it was picked at (see
        # emit_pick, which pushes the literal and then records depth:), so a
        # depth-less one is a different op wearing the same name. The depth here
        # is the literal 2 pushed on the line above, exactly as the TS reference
        # and the go / python / java tiers spell it: a raw OP_PICK.
        emit_opcode("OP_PICK")
        emit_op({ op: "push", value: { kind: "bigint", big_int: i } })
        emit_opcode("OP_GREATERTHAN")
        emit_op({ op: "if", then: [
          { op: "over" },
          { op: "opcode", code: "OP_MUL" },
        ] })
      end
      emit_op({ op: "nip" })  # exp result
      emit_op({ op: "nip" })  # result

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_mul_div(binding_name, args, binding_index, last_uses)
      raise "mulDiv requires 3 arguments" if args.length < 3

      consume_a = _operand_consume(args[0], args, binding_index, last_uses)
      bring_to_top(args[0], consume_a)
      consume_b = _operand_consume(args[1], args, binding_index, last_uses)
      bring_to_top(args[1], consume_b)

      @sm.pop; @sm.pop
      emit_opcode("OP_MUL"); @sm.push("")

      consume_c = _operand_consume(args[2], args, binding_index, last_uses)
      bring_to_top(args[2], consume_c)

      @sm.pop; @sm.pop
      emit_opcode("OP_DIV")

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_percent_of(binding_name, args, binding_index, last_uses)
      # percentOf(amount, bps) -> (amount * bps) / 10000
      raise "percentOf requires 2 arguments" if args.length < 2

      consume_a = _operand_consume(args[0], args, binding_index, last_uses)
      bring_to_top(args[0], consume_a)
      consume_b = _operand_consume(args[1], args, binding_index, last_uses)
      bring_to_top(args[1], consume_b)

      @sm.pop; @sm.pop
      emit_opcode("OP_MUL"); @sm.push("")

      emit_push_int(10_000); @sm.push("")

      @sm.pop; @sm.pop
      emit_opcode("OP_DIV")

      @sm.push(binding_name)
      _track_depth
    end

    # sqrt(n) — integer square root via Newton's method, 256 rounds.
    #
    # Algorithm, identical to the constant folder and the reference interpreter so
    # that all three agree at every input (R-169):
    #
    #     guess = n
    #     repeat 256 times:
    #       next  = (guess + n / guess) / 2
    #       guess = min(guess, next)        # the convergence break
    #
    # OP_MIN IS the break. Bitcoin Script has no loops, so the rounds are unrolled
    # and unconditional; what stops them changing the answer is that the Newton
    # sequence seeded at guess = n is strictly DECREASING while guess > isqrt(n)
    # and non-decreasing once guess == isqrt(n). Clamping each round to the running
    # minimum makes isqrt(n) a fixed point and every post-convergence round a
    # no-op. Without the clamp the iteration reaches isqrt(n) and then OSCILLATES
    # between it and isqrt(n)+1, so a fixed round count returns whichever side the
    # parity lands on — sqrt(8) = 3, sqrt(63) = 8.
    #
    # 256 matches the folder's bound, because seeded at guess = n the iterate only
    # halves per round until it nears sqrt(n): a correct answer needs ~log2(n)/2
    # rounds (20 for 32-bit, 37 for 64-bit, 135 for 256-bit). The previous 16 was
    # short by an unbounded margin, not a tuning margin — sqrt(10^12) came out as
    # 15280627.
    #
    # DOMAIN: exact for every 0 <= n < 2^497, and both ends are ENFORCED, because
    # outside them the iteration returns a wrong number rather than failing:
    #
    #     OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
    #     OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n fits in 62 bytes
    #
    # A minimally-encoded script number of at most 62 bytes is at most 2^495 - 1,
    # so the enforced domain is 0 <= n < 2^495. The upper guard is not theoretical:
    # a 500-byte n ran to completion on the real ScriptVM and returned a wrong root
    # with no error. A negative n is a fixed point of the min-clamped recurrence
    # and would come back as n itself, so it is refused too — the folder declines
    # and the interpreter throws on the same bound, leaving all three in agreement.
    def _lower_sqrt(binding_name, args, binding_index, last_uses)
      raise "sqrt requires 1 argument" if args.empty?

      is_last = _is_last_use(args[0], binding_index, last_uses)
      bring_to_top(args[0], is_last)
      @sm.pop

      # Domain guards; both leave n on the stack.
      emit_opcode("OP_DUP")
      emit_op({ op: "push", value: { kind: "bigint", big_int: 0 } })
      emit_opcode("OP_GREATERTHANOREQUAL")
      emit_opcode("OP_VERIFY")
      emit_opcode("OP_SIZE")
      emit_op({ op: "push", value: { kind: "bigint", big_int: 63 } })
      emit_opcode("OP_LESSTHAN")
      emit_opcode("OP_VERIFY")

      emit_opcode("OP_DUP")

      # Build Newton iteration ops for the then-branch
      newton_ops = []
      newton_ops << { op: "opcode", code: "OP_DUP" }  # n guess(=n)

      sqrt_iterations = 256
      sqrt_iterations.times do
        newton_ops << { op: "over" }
        newton_ops << { op: "over" }
        newton_ops << { op: "opcode", code: "OP_DIV" }
        newton_ops << { op: "over" }
        newton_ops << { op: "opcode", code: "OP_ADD" }
        newton_ops << { op: "push", value: { kind: "bigint", big_int: 2 } }
        newton_ops << { op: "opcode", code: "OP_DIV" }
        newton_ops << { op: "opcode", code: "OP_MIN" }
      end

      newton_ops << { op: "nip" }  # result (drop n)

      emit_op({ op: "if", then: newton_ops })

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_gcd(binding_name, args, binding_index, last_uses)
      raise "gcd requires 2 arguments" if args.length < 2

      consume_a = _operand_consume(args[0], args, binding_index, last_uses)
      bring_to_top(args[0], consume_a)
      consume_b = _operand_consume(args[1], args, binding_index, last_uses)
      bring_to_top(args[1], consume_b)

      @sm.pop; @sm.pop

      # Stack: a b -> |a| |b|
      emit_opcode("OP_ABS")
      emit_op({ op: "swap" })
      emit_opcode("OP_ABS")
      emit_op({ op: "swap" })

      gcd_iterations = 256
      gcd_iterations.times do
        emit_opcode("OP_DUP")
        emit_opcode("OP_0NOTEQUAL")
        emit_op({ op: "if", then: [
          { op: "opcode", code: "OP_TUCK" },
          { op: "opcode", code: "OP_MOD" },
        ] })
      end

      # Stack: a b. b != 0 means 256 rounds were not enough, and a is a
      # partial remainder, not the gcd: abort (F-0049).
      emit_opcode("OP_NOT")
      emit_opcode("OP_VERIFY")

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_divmod(binding_name, args, binding_index, last_uses)
      raise "divmod requires 2 arguments" if args.length < 2

      consume_a = _operand_consume(args[0], args, binding_index, last_uses)
      bring_to_top(args[0], consume_a)
      consume_b = _operand_consume(args[1], args, binding_index, last_uses)
      bring_to_top(args[1], consume_b)

      @sm.pop; @sm.pop

      emit_opcode("OP_2DUP")
      emit_opcode("OP_DIV")
      emit_opcode("OP_ROT")
      emit_opcode("OP_ROT")
      emit_opcode("OP_MOD")
      emit_op({ op: "drop" })

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_log2(binding_name, args, binding_index, last_uses)
      raise "log2 requires 1 argument" if args.empty?

      is_last = _is_last_use(args[0], binding_index, last_uses)
      bring_to_top(args[0], is_last)
      @sm.pop

      # Exact floor(log2(n)) for every n > 0; n <= 0 aborts (N-103, user
      # decision R86). No iteration cap: the bit length is read off the minimal
      # Script-number encoding.
      #
      #   OP_BIN2NUM                              n        (minimal re-encoding)
      #   OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
      #   OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
      #   OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
      #   OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
      #   7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
      #   OP_NIP                                  b + #{c : t >= c}
      #
      # t = 0 only as the sign-padding byte, where n's bit length is exactly
      # 8(s-1). Mirrors 05-stack-lower.ts#lowerLog2.
      emit_opcode("OP_BIN2NUM")
      emit_opcode("OP_DUP")
      emit_op({ op: "push", value: { kind: "bigint", big_int: 0 } })
      emit_opcode("OP_GREATERTHAN")
      emit_opcode("OP_VERIFY")
      emit_opcode("OP_SIZE")
      emit_opcode("OP_1SUB")
      emit_opcode("OP_TUCK")
      emit_opcode("OP_SPLIT")
      emit_opcode("OP_NIP")
      emit_opcode("OP_BIN2NUM")
      emit_opcode("OP_SWAP")
      emit_op({ op: "push", value: { kind: "bigint", big_int: 8 } })
      emit_opcode("OP_MUL")
      emit_opcode("OP_1SUB")
      [1, 2, 4, 8, 16, 32, 64].each do |c|
        emit_opcode("OP_OVER")
        emit_op({ op: "push", value: { kind: "bigint", big_int: c } })
        emit_opcode("OP_GREATERTHANOREQUAL")
        emit_opcode("OP_ADD")
      end
      emit_opcode("OP_NIP")

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_sign(binding_name, args, binding_index, last_uses)
      raise "sign requires 1 argument" if args.empty?

      is_last = _is_last_use(args[0], binding_index, last_uses)
      bring_to_top(args[0], is_last)
      @sm.pop

      emit_opcode("OP_DUP")
      emit_op({ op: "if", then: [
        { op: "opcode", code: "OP_DUP" },
        { op: "opcode", code: "OP_ABS" },
        { op: "swap" },
        { op: "opcode", code: "OP_DIV" },
      ] })

      @sm.push(binding_name)
      _track_depth
    end

    def _lower_right(binding_name, args, binding_index, last_uses)
      # right(bs, n) -> last n bytes of bs
      if args.length >= 2
        consume_bs = _operand_consume(args[0], args, binding_index, last_uses)
        bring_to_top(args[0], consume_bs)
        consume_n = _operand_consume(args[1], args, binding_index, last_uses)
        bring_to_top(args[1], consume_n)

        # Stack: [bs, n]
        # Compute skip = SIZE - n, then SPLIT, NIP
        emit_op({ op: "swap" }); @sm.swap
        emit_opcode("OP_SIZE")
        @sm.push("")
        # Stack: [n, bs, size]
        emit_op({ op: "rot" })
        # Stack: [bs, size, n]
        temp = @sm.remove_at_depth(2)
        @sm.push(temp)
        emit_opcode("OP_SUB")
        @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT")
        @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" })
        @sm.remove_at_depth(1)
        @sm.pop
      end
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # check_preimage (OP_PUSH_TX)
    # -----------------------------------------------------------------

    # Strip the BIP-143 scriptCode varint length prefix.
    #
    #   [..., varint || scriptCode]  ->  [..., scriptCode]
    #
    # All four varint shapes must be handled; stripping only the 1- and 3-byte
    # forms corrupts extraction for scripts whose scriptCode exceeds 65,535
    # bytes (e.g. embedded BN254 verifiers) and surfaces as
    # `Invalid OP_SPLIT range` on regtest.
    # Convert the 4-byte little-endian field on top of the stack to an
    # UNSIGNED script number.
    #
    # nVersion, nSequence, nLockTime and the trailing sighash type are unsigned
    # 32-bit wire fields, but a Bitcoin script number is sign-magnitude: the
    # high bit of the LAST byte is the sign. A bare OP_BIN2NUM therefore reads
    # `feffffff` (0xfffffffe, the SDK's non-final default) as -2147483646 and
    # `ffffffff` (the finality sentinel) as -2147483647, which makes
    # `extractSequence(p) < 0xffffffff` true for the exact value it exists to
    # exclude (W1 / FinalCountdown). Appending a zero byte first makes the
    # value a five-byte non-negative number, so the whole 0..2**32-1 range
    # reads as itself. Same trick _emit_strip_script_code_varint already uses
    # for 0xfd/0xfe/0xff.
    def _emit_unsigned_bin2num
      emit_push_bytes([0].pack("C"))
      @sm.push("")
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_BIN2NUM")
    end

    def _emit_strip_script_code_varint
      emit_push_int(1); @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      # Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't read
      # as negative script numbers.
      emit_push_bytes([0].pack("C"))
      @sm.push("")
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_BIN2NUM")
      # Stack: [..., rest, fb_num]

      # emit_drop_more_varint_bytes drops `n` additional varint bytes
      # from the top of stack `rest`. [..., rest] -> [..., rest_minus_n].
      emit_drop_more_varint_bytes = lambda do |n|
        emit_push_int(n); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
      end

      # IF fb_num < 253: 1-byte varint, drop fb_num.
      emit_op({ op: "dup" }); @sm.dup
      emit_push_int(253); @sm.push("")
      emit_opcode("OP_LESSTHAN"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF"); @sm.pop
      sm_at_1byte_if = @sm.clone
      # THEN: 1-byte varint
      emit_op({ op: "drop" }); @sm.pop
      emit_opcode("OP_ELSE")
      @sm = sm_at_1byte_if.clone
      # ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
      emit_op({ op: "dup" }); @sm.dup
      emit_push_int(254); @sm.push("")
      emit_opcode("OP_NUMEQUAL"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF"); @sm.pop
      sm_at_fe_if = @sm.clone
      # THEN: 5-byte varint (0xfe + 4 bytes LE).
      emit_op({ op: "drop" }); @sm.pop
      emit_drop_more_varint_bytes.call(4)
      emit_opcode("OP_ELSE")
      @sm = sm_at_fe_if.clone
      # ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
      emit_op({ op: "dup" }); @sm.dup
      emit_push_int(255); @sm.push("")
      emit_opcode("OP_NUMEQUAL"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_IF"); @sm.pop
      sm_at_ff_if = @sm.clone
      # THEN: 9-byte varint (0xff + 8 bytes LE).
      emit_op({ op: "drop" }); @sm.pop
      emit_drop_more_varint_bytes.call(8)
      emit_opcode("OP_ELSE")
      @sm = sm_at_ff_if.clone
      # ELSE: fb_num must be 253 (0xfd) — 3-byte varint.
      emit_op({ op: "drop" }); @sm.pop
      emit_drop_more_varint_bytes.call(2)
      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
      emit_opcode("OP_ENDIF")
    end

    # Byte length of the serialized state section (excluding the OP_RETURN
    # separator) when every mutable property is fixed-size, else nil.
    #
    # Mirrors the size table in _lower_deserialize_state; a ByteString property
    # makes the section variable-length and its exact length un-pinnable at
    # compile time.
    FIXED_STATE_FIELD_SIZES = {
      "bigint" => 8, "RabinSig" => 8, "RabinPubKey" => 8,
      "boolean" => 1, "PubKey" => 33, "Addr" => 20, "Ripemd160" => 20,
      "Sha256" => 32, "Point" => 64, "P256Point" => 64, "P384Point" => 96
    }.freeze

    # R-010 -- whether the deployed locking script carries a trailing
    # `OP_RETURN || state` section at all.
    #
    # NOT the same question as "is the state section empty". A
    # StatefulSmartContract with zero mutable properties compiles to an artifact
    # with no state fields, and the SDK's get_locking_script appends neither the
    # separator nor any payload -- the deployed script IS the code part.
    # _fixed_state_section_length answers 0 for that shape, which reads as "a
    # fixed section of length zero" and made clause 8a pin SIZE(rest) == 1 for a
    # remainder that is always empty, locking the contract's funds.
    def _has_state_section
      @properties.any? { |prop| !prop.readonly }
    end

    # Only meaningful when _has_state_section is true: with no mutable
    # properties the sum is vacuously 0, which means "no section", not "an empty
    # section".
    def _fixed_state_section_length
      total = 0
      @properties.each do |prop|
        next if prop.readonly

        size = FIXED_STATE_FIELD_SIZES[prop.type]
        return nil if size.nil?

        total += size
      end
      total
    end

    # Bind the spender-supplied `_codePart` witness to the executing script
    # (R-010 / CL-BUG-091).
    #
    # `_codePart` is the locking script minus the trailing `OP_RETURN || state`
    # section. It is pushed by the spender and OP_CAT'd verbatim as the script
    # prefix of every reconstructed state-continuation output, so an
    # unauthenticated `_codePart` is a complete break: the spender picks the
    # script the contract's own funds move to.
    #
    # With the OP_CODESEPARATOR hoisted to offset 1 of the locking script, the
    # BIP-143 scriptCode carried in the (already tx-bound) preimage is
    #
    #   scriptCode = lockingScript[2..] = codePart[2..] || 0x6a || state
    #
    # so the whole of `_codePart` is recoverable from it:
    #
    #   codePart == 0x61ab || scriptCode[0, SIZE(codePart) - 2]
    #
    # plus a pin on the split point, without which a spender could claim a
    # SHORTER code part whose bytes are a genuine prefix — in the degenerate
    # case just the two prologue bytes, which turns the continuation output
    # into a bare OP_RETURN that anyone can spend.
    #
    # Consumes nothing: [..., preimage] in, [..., preimage] out, aborting the
    # script via OP_EQUALVERIFY when the witness does not match.
    def _emit_code_part_authentication
      # 1. Work on a copy — the caller still needs the preimage.
      emit_op({ op: "dup" }); @sm.dup

      # 2. Drop the fixed 104-byte BIP-143 header.
      emit_push_int(104); @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")

      # 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 +
      #    hashOutputs 32 + nLocktime 4 + sighashType 4).
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_push_int(52); @sm.push("")
      emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop

      # 4. Strip the length varint. Stack: [..., preimage, scriptCode]
      _emit_strip_script_code_varint

      # 5. Copy the witness code part up.
      bring_to_top("_codePart", false)
      @sm.rename_at_depth(0, "")

      # 6. n = SIZE(codePart) - 2 (the two prologue bytes scriptCode omits).
      emit_opcode("OP_SIZE"); @sm.push("")

      # 6a. R-095 -- pin SIZE(codePart) itself on the VARIABLE-length-state path.
      #
      #     Clause 8a below pins the split point through the REMAINDER's length,
      #     which only works while the state section is a compile-time constant.
      #     With a ByteString state field it is not, 8a is skipped, and the only
      #     surviving constraint on where the code part ENDS is 8b's
      #     `rest[0] == 0x6a` -- which a genuine PREFIX of the executing script
      #     satisfies at any offset whose byte happens to be 0x6a. The state's
      #     length is unknown at compile time; the CODE's is not, so pin that
      #     instead. See the TypeScript tier for the full argument.
      #
      #     Net stack effect is ZERO (the emitted sequence DUPs, compares and
      #     VERIFYs), so the stack map is untouched.
      if _has_state_section && _fixed_state_section_length.nil?
        # delta / exact are refined by Codegen._pin_code_part_length once every
        # method has been lowered; the defaults are the SAFE ones: exact=false
        # makes the length a deploy-time slot (N-051) that the SDK fills with
        # the real deployed code-part length.
        emit_op({ op: "verify_code_part_len", code_part_len_delta: 0, code_part_len_exact: false })
      end

      emit_push_int(2); @sm.push("")
      emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")

      # 7. Reorder to [..., codePart, scriptCode, n].
      emit_op({ op: "rot" })
      rotated = @sm.remove_at_depth(2)
      @sm.push(rotated)
      emit_op({ op: "swap" }); @sm.swap

      # 8. Split scriptCode at n into the claimed code tail and the rest.
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")

      # 8a. Pin the split point. Variable-length state layouts are pinned by
      #     clause 6a instead, from the CODE side. R-010: with no mutable
      #     properties there is no state section and no separator -- the
      #     deployed script is exactly the code part, so the remainder must be
      #     EMPTY.
      has_state = _has_state_section
      fixed_state_len = has_state ? _fixed_state_section_length : 0
      unless fixed_state_len.nil?
        rest_len = has_state ? 1 + fixed_state_len : 0
        emit_opcode("OP_SIZE"); @sm.push("")
        emit_push_int(rest_len); @sm.push("")
        emit_opcode("OP_NUMEQUALVERIFY"); @sm.pop; @sm.pop
      end
      # 8b. When a state section exists, the byte immediately after the code
      #     part must be the OP_RETURN separator. With no state section clause
      #     8a has already pinned the remainder to zero bytes, which is strictly
      #     stronger than any byte test.
      if has_state
        emit_push_int(1); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop
        emit_push_bytes([0x6a].pack("C")); @sm.push("")
        emit_opcode("OP_EQUALVERIFY"); @sm.pop; @sm.pop
      else
        # Clause 8a consumed the remainder's SIZE but not the remainder; with 8b
        # skipped it is dead and must still be dropped so the stack shape
        # matches the state-bearing path.
        emit_op({ op: "drop" }); @sm.pop
      end

      # 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR).
      emit_push_bytes([0x61, 0xab].pack("C*")); @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      # 10. Byte-for-byte or the script dies here.
      emit_opcode("OP_EQUALVERIFY"); @sm.pop; @sm.pop
    end

    def _lower_check_preimage(binding_name, preimage, sighash_flag, binding_index, last_uses, binding_variant = nil)
      # OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to the
      # current spending transaction. The signature is DERIVED FROM THE PREIMAGE
      # ON CHAIN (Optimal OP_PUSH_TX): s = (hash256(preimage) + r)*k^-1 mod n,
      # with fixed nonce k and privkey d=1 (pubkey = G). OP_CHECKSIG(sig, G) then
      # passes iff hash256(preimage) equals the node's real tx sighash --
      # closing BUG-100. The unlocking script pushes ONLY <preimage> (no witness
      # signature). See CHECK_PREIMAGE_BINDING_BYTES for the construction.

      # R-010 / CL-BUG-091: OP_CODESEPARATOR placement. The separator used to sit
      # at each method's entry, so the BIP-143 scriptCode covered only the code
      # AFTER it -- leaving the dispatch preamble and every preceding method
      # body invisible to the running script, and those are exactly the bytes
      # the spender-supplied `_codePart` claims to reproduce. When any method of
      # this contract carries `_codePart`, the separator is emitted ONCE at
      # offset 1 of the locking script instead (see Emit.emit in emit.rb).
      unless @script_level_code_separator
        # No `_codePart` anywhere in this contract, so nothing needs
        # authenticating: keep the pre-R-010 layout -- a separator right here,
        # at the method's entry, which keeps scriptCode (and the preimage) small.
        emit_opcode("OP_CODESEPARATOR")
      end

      # Step 1: Bring the preimage to the top (kept for field extractors below).
      is_last = _is_last_use(preimage, binding_index, last_uses)
      bring_to_top(preimage, is_last)

      # Step 2: Derive + verify the signature on-chain (single opaque raw_bytes
      # blob). For the default ALL|FORKID (sighash_flag nil/0x41) the blob is
      # byte-identical to the pinned cross-tier constant; issue #123 lets a
      # method declare a non-default mode, which only changes the appended
      # sighash flag byte. Declared in=1/out=1 so the static analyzer keeps the
      # depth consistent; net stack effect is zero.
      emit_op({ op: "raw_bytes", raw_bytes: LoweringContext.check_preimage_binding_bytes(sighash_flag, binding_variant), in_arity: 1, out_arity: 1 })

      # R-010: the preimage is now proven to be THIS transaction's preimage, so
      # its scriptCode field is authentic. Pin the spender-supplied `_codePart`
      # to it before any continuation output is built from it.
      _emit_code_part_authentication if @sm.has?("_codePart")

      # Preimage remains on top. Rename for field extractors.
      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # Preimage field extractors
    # -----------------------------------------------------------------

    def _lower_extractor(binding_name, func_name, args, binding_index, last_uses)
      raise "#{func_name} requires 1 argument" if args.nil? || args.empty?

      arg = args[0]
      is_last = _is_last_use(arg, binding_index, last_uses)
      bring_to_top(arg, is_last)
      @sm.pop # consume the preimage from stack map

      case func_name
      when "extractVersion"
        emit_push_int(4); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop
        _emit_unsigned_bin2num # UNSIGNED 32-bit wire field (W1)

      when "extractHashPrevouts"
        emit_push_int(4); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(32); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop

      when "extractHashSequence"
        emit_push_int(36); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(32); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop

      when "extractOutpoint"
        emit_push_int(68); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(36); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop

      when "extractSigHashType"
        emit_opcode("OP_SIZE"); @sm.push(""); @sm.push("")
        emit_push_int(4); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        _emit_unsigned_bin2num # UNSIGNED 32-bit wire field (W1)

      when "extractLocktime"
        emit_opcode("OP_SIZE"); @sm.push(""); @sm.push("")
        emit_push_int(8); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(4); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop
        _emit_unsigned_bin2num # UNSIGNED 32-bit wire field (W1)

      when "extractOutputHash", "extractOutputs"
        emit_opcode("OP_SIZE"); @sm.push(""); @sm.push("")
        emit_push_int(40); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(32); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop

      when "extractAmount"
        emit_opcode("OP_SIZE"); @sm.push(""); @sm.push("")
        emit_push_int(52); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(8); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop
        emit_opcode("OP_BIN2NUM")

      when "extractSequence"
        emit_opcode("OP_SIZE"); @sm.push(""); @sm.push("")
        emit_push_int(44); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(4); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop
        _emit_unsigned_bin2num # UNSIGNED 32-bit wire field (W1)

      when "extractScriptCode"
        emit_push_int(104); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SIZE"); @sm.push("")
        emit_push_int(52); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop

      when "extractInputIndex"
        emit_push_int(100); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_push_int(4); @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "drop" }); @sm.pop
        emit_opcode("OP_BIN2NUM")

      else
        raise "unknown extractor: #{func_name}"
      end

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # get_state_script
    # -----------------------------------------------------------------

    def _lower_get_state_script(binding_name, value = nil)
      state_props = @properties.reject(&:readonly)

      if state_props.empty?
        emit_push_bytes("".b)
        @sm.push(binding_name)
        return
      end

      # F-0048: a slot is consumed only when nothing after this call reads
      # the property. That always holds for the auto-injected continuation
      # (the last reader), so its bytes are unchanged; a user call followed by
      # a read copies, or every later read fell back to the deploy-time
      # placeholder and the continuation to a literal 0.
      consumable = (value && @gss_consumable[value]) || []
      first = true
      state_props.each do |prop|
        if @sm.has?(prop.name)
          bring_to_top(prop.name, consumable.include?(prop.name))
        elsif !prop.initial_value.nil?
          _push_property_value(prop.initial_value, prop.name)
          @sm.push("")
        else
          emit_push_int(0)
          @sm.push("")
        end

        # N-045: a fixed-width byte value must have its declared width.
        emit_fixed_width_check(prop.type)

        # Convert numeric/boolean values to fixed-width bytes via OP_NUM2BIN.
        # The width MUST come from `numeric_state_type_width` -- the same table
        # the reader splits on -- or this continuation cannot be re-read.
        numeric_width = RunarCompiler::Codegen.numeric_state_type_width(prop.type)
        if numeric_width.positive?
          emit_push_int(numeric_width); @sm.push("")
          emit_opcode("OP_NUM2BIN"); @sm.pop
        elsif RunarCompiler::Codegen.variable_length_state_type?(prop.type)
          # Push-data length prefix -- MUST match what the deserializer decodes.
          emit_push_data_encode
        end

        unless first
          @sm.pop; @sm.pop
          emit_opcode("OP_CAT")
          @sm.push("")
        end
        first = false
      end

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # deserialize_state
    # -----------------------------------------------------------------

    def _lower_deserialize_state(preimage_ref, binding_index, last_uses)
      state_props = []
      prop_sizes = []
      has_variable_length = false

      @properties.each do |p|
        next if p.readonly

        state_props << p
        sz = case p.type
             when "bigint" then 8
             # RabinSig / RabinPubKey are bigint aliases — same 8-byte layout.
             when "RabinSig", "RabinPubKey" then 8
             when "boolean" then 1
             when "PubKey" then 33
             when "Addr" then 20
             # Ripemd160 is 20 bytes (same underlying shape as Addr).
             when "Ripemd160" then 20
             when "Sha256" then 32
             when "Point" then 64
             # P-256 point: x[32] || y[32] = 64 bytes (same shape as Point).
             when "P256Point" then 64
             # P-384 point: x[48] || y[48] = 96 bytes.
             when "P384Point" then 96
             # ByteString-typed variable-length fields — treated the same
             # as ByteString (push-data-prefixed in state).
             when "ByteString", "Sig", "SigHashPreimage"
               has_variable_length = true
               -1
             else
               raise "deserialize_state: unsupported type: #{p.type}"
             end
        prop_sizes << sz
      end

      return if state_props.empty?

      is_last = _is_last_use(preimage_ref, binding_index, last_uses)
      bring_to_top(preimage_ref, is_last)

      # 1. Skip first 104 bytes (header), drop prefix
      emit_push_int(104); @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")

      # 2. Drop tail 44 bytes
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_push_int(44); @sm.push("")
      emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop

      # 3. Drop amount (last 8 bytes)
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_push_int(8); @sm.push("")
      emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop

      if !has_variable_length
        state_len = prop_sizes.sum

        # 4. Extract last stateLen bytes
        emit_opcode("OP_SIZE"); @sm.push("")
        emit_push_int(state_len); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")

        # 5. Split fixed-size fields
        _split_fixed_state_fields(state_props, prop_sizes)
      elsif !@sm.has?("_codePart")
        # Variable-length state but _codePart not available (terminal method)
        emit_op({ op: "drop" }); @sm.pop
      else
        # Variable-length path: strip varint, use _codePart to find state.
        #
        # BIP-143 scriptCode is prefixed by a Bitcoin varint:
        #   length < 0xfd:        1 byte (length itself)
        #   length <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
        #   length <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
        #   otherwise:            0xff + 8 bytes LE                (9 bytes)
        #
        # We must support all four shapes, otherwise scripts whose
        # scriptCode exceeds 65,535 bytes (e.g. embedded BN254 verifiers)
        # silently strip too few varint bytes and corrupt the subsequent
        # state-extraction OP_SPLITs — this surfaces as
        # `Invalid OP_SPLIT range` on regtest.
        _emit_strip_script_code_varint

        # Compute skip = SIZE(_codePart) - codeSepIdx
        bring_to_top("_codePart", false)
        emit_opcode("OP_SIZE"); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
        emit_op({ op: "push_codesep_index" }); @sm.push("")
        emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")

        # Split scriptCode at skip to get state
        emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
        emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")

        # Parse variable-length state fields
        _parse_variable_length_state_fields(state_props, prop_sizes)
      end

      _track_depth
    end

    def _split_fixed_state_fields(state_props, prop_sizes)
      if state_props.length == 1
        prop = state_props[0]
        emit_opcode("OP_BIN2NUM") if RunarCompiler::Codegen.numeric_state_type?(prop.type)
        @sm.pop
        @sm.push(prop.name)
      else
        state_props.each_with_index do |prop, i|
          sz = prop_sizes[i]
          if i < state_props.length - 1
            emit_push_int(sz); @sm.push("")
            emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
            emit_op({ op: "swap" }); @sm.swap
            emit_opcode("OP_BIN2NUM") if RunarCompiler::Codegen.numeric_state_type?(prop.type)
            emit_op({ op: "swap" }); @sm.swap
            @sm.pop; @sm.pop
            @sm.push(prop.name); @sm.push("")
          else
            emit_opcode("OP_BIN2NUM") if RunarCompiler::Codegen.numeric_state_type?(prop.type)
            @sm.pop
            @sm.push(prop.name)
          end
        end
      end
    end

    def _parse_variable_length_state_fields(state_props, prop_sizes)
      if state_props.length == 1
        prop = state_props[0]
        if RunarCompiler::Codegen.variable_length_state_type?(prop.type)
          emit_push_data_decode
          emit_assert_state_consumed # the remainder must be empty (N-044)
        elsif RunarCompiler::Codegen.numeric_state_type?(prop.type)
          emit_opcode("OP_BIN2NUM")
        end
        @sm.pop
        @sm.push(prop.name)
      else
        state_props.each_with_index do |prop, i|
          if i < state_props.length - 1
            if RunarCompiler::Codegen.variable_length_state_type?(prop.type)
              emit_push_data_decode
              @sm.pop; @sm.pop
              @sm.push(prop.name); @sm.push("")
            else
              sz = prop_sizes[i]
              emit_push_int(sz); @sm.push("")
              emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
              emit_op({ op: "swap" }); @sm.swap
              emit_opcode("OP_BIN2NUM") if RunarCompiler::Codegen.numeric_state_type?(prop.type)
              emit_op({ op: "swap" }); @sm.swap
              @sm.pop; @sm.pop
              @sm.push(prop.name); @sm.push("")
            end
          else
            # Last field: it must consume the state section exactly (N-044).
            if RunarCompiler::Codegen.variable_length_state_type?(prop.type)
              emit_push_data_decode
              emit_assert_state_consumed
            else
              emit_push_int(prop_sizes[i]); @sm.push("")
              emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
              emit_assert_state_consumed
              emit_opcode("OP_BIN2NUM") if RunarCompiler::Codegen.numeric_state_type?(prop.type)
            end
            @sm.pop
            @sm.push(prop.name)
          end
        end
      end
    end

    # -----------------------------------------------------------------
    # add_output
    # -----------------------------------------------------------------

    def _lower_add_output(binding_name, satoshis, state_values, _preimage, binding_index, last_uses)
      state_props = @properties.reject(&:readonly)
      output_operands = [satoshis] + state_values

      # Step 1: Bring _codePart to top (PICK -- never consume)
      bring_to_top("_codePart", false)

      # Step 2: Append OP_RETURN byte (0x6a) -- but ONLY when there is a state
      # section for it to separate. R-010: with zero mutable properties the
      # SDK's get_locking_script emits the bare code and stops, so a separator
      # here would make the continuation output one byte longer than the script
      # the SDK deploys.
      unless state_props.empty?
        emit_push_bytes([0x6A].pack("C"))
        @sm.push("")
        emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")
      end

      # Step 3: Serialize each state value and concatenate
      (0...[state_values.length, state_props.length].min).each do |i|
        value_ref = state_values[i]
        prop = state_props[i]

        consume = _operand_consume(value_ref, output_operands, binding_index, last_uses)
        bring_to_top(value_ref, consume)

        # N-045: a fixed-width byte value must have its declared width.
        emit_fixed_width_check(prop.type)

        # Same table as the reader -- see `numeric_state_type_width`.
        numeric_width = RunarCompiler::Codegen.numeric_state_type_width(prop.type)
        if numeric_width.positive?
          emit_push_int(numeric_width); @sm.push("")
          emit_opcode("OP_NUM2BIN"); @sm.pop
        elsif RunarCompiler::Codegen.variable_length_state_type?(prop.type)
          # Push-data length prefix -- MUST match what the deserializer decodes.
          emit_push_data_encode
        end

        @sm.pop; @sm.pop
        emit_opcode("OP_CAT"); @sm.push("")
      end

      # Step 4: Compute varint prefix for the full script length
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_varint_encoding

      # Step 5: Prepend varint to script: SWAP CAT
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT"); @sm.push("")

      # Step 6: Prepend satoshis as 8-byte LE
      sat_consume = _operand_consume(satoshis, output_operands, binding_index, last_uses)
      bring_to_top(satoshis, sat_consume)
      emit_push_int(8); @sm.push("")
      emit_opcode("OP_NUM2BIN"); @sm.pop
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT"); @sm.push("")

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # add_raw_output
    # -----------------------------------------------------------------

    def _lower_add_raw_output(binding_name, satoshis, script_bytes, binding_index, last_uses)
      # Step 1: Bring scriptBytes to top
      script_consume = _operand_consume(script_bytes, [satoshis, script_bytes], binding_index, last_uses)
      bring_to_top(script_bytes, script_consume)

      # Step 2: Compute varint prefix for script length
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_varint_encoding

      # Step 3: Prepend varint to script: SWAP CAT
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT"); @sm.push("")

      # Step 4: Prepend satoshis as 8-byte LE
      sat_consume = _operand_consume(satoshis, [satoshis, script_bytes], binding_index, last_uses)
      bring_to_top(satoshis, sat_consume)
      emit_push_int(8); @sm.push("")
      emit_opcode("OP_NUM2BIN"); @sm.pop
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT"); @sm.push("")

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # array_literal
    # -----------------------------------------------------------------

    # +name+ is bound again, here or in an arm of a conditional that just ended:
    # an array holding it as an element now names the wrong value, and an array
    # called +name+ is gone unless this binding replaces it (+binds_array+).
    # Pass 4 never leaves such an array to be read; if one is, the read is
    # refused.
    def _forget_arrays(name, binds_array)
      @array_elements.delete_if { |array, elems| elems.include?(name) || (array == name && !binds_array) }
      @array_lengths.keep_if { |array, _| @array_elements.key?(array) }
    end

    def _lower_array_literal(binding_name, elements, _binding_index, _last_uses)
      # Metadata-only. Array literals in Rúnar today only feed into
      # checkMultiSig. Pre-laying the elements onto the runtime stack here
      # would desync the stack-map from the runtime stack (the map can only
      # model one slot per binding, but an array binding spans N runtime
      # slots). _lower_check_multi_sig pulls each element to TOS at the use site.
      @array_lengths[binding_name] = elements.length
      @array_elements[binding_name] = elements.dup
    end

    # -----------------------------------------------------------------
    # raw_script
    # -----------------------------------------------------------------

    # Lower a raw_script ANF node to a single opaque raw_bytes StackOp.
    #
    # The bytes pass through verbatim -- the emit pass writes them as-is, and
    # the peephole optimizer must not bridge across them. Stack-tracker
    # bookkeeping consumes in_arity items and pushes out_arity items named
    # after the binding so downstream PICK/ROLL/DROP refer to the correct
    # logical slot.
    def _lower_raw_script(binding_name, bytes_hex, in_arity, out_arity)
      if @sm.depth < in_arity
        raise "raw_script binding '#{binding_name}' requires #{in_arity} " \
              "stack items but only #{@sm.depth} are present"
      end
      unless bytes_hex.match?(/\A[0-9a-fA-F]*\z/) && bytes_hex.length.even?
        raise "raw_script binding '#{binding_name}' has invalid hex bytes: #{bytes_hex.inspect}"
      end
      bytes = [bytes_hex].pack("H*")
      emit_op({ op: "raw_bytes", raw_bytes: bytes, in_arity: in_arity, out_arity: out_arity })
      in_arity.times { _note_span_pop(@sm.pop) }
      out_arity.times do |i|
        slot_name = out_arity == 1 ? binding_name : "#{binding_name}##{i}"
        @sm.push(slot_name)
        @span_outputs.add(slot_name)
      end
      _track_depth
    end

    # -----------------------------------------------------------------
    # compute_state_output_hash
    # -----------------------------------------------------------------

    def _lower_compute_state_output_hash(binding_name, args, binding_index, last_uses)
      preimage_ref = args[0]
      state_bytes_ref = args[1]

      # Bring stateBytes to stack first
      state_consume = _operand_consume(state_bytes_ref, [preimage_ref, state_bytes_ref], binding_index, last_uses)
      bring_to_top(state_bytes_ref, state_consume)

      # Extract amount from preimage for the continuation output
      pre_consume = _operand_consume(preimage_ref, [preimage_ref, state_bytes_ref], binding_index, last_uses)
      bring_to_top(preimage_ref, pre_consume)

      # Extract amount: last 52 bytes, take 8 bytes at offset 0
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_push_int(52); @sm.push("")
      emit_opcode("OP_SUB"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "nip" }); @sm.pop; @sm.pop; @sm.push("")
      emit_push_int(8); @sm.push("")
      emit_opcode("OP_SPLIT"); @sm.pop; @sm.pop; @sm.push(""); @sm.push("")
      emit_op({ op: "drop" }); @sm.pop

      # Save amount to altstack
      emit_opcode("OP_TOALTSTACK"); @sm.pop

      # Bring _codePart to top (PICK -- never consume)
      bring_to_top("_codePart", false)

      # Append OP_RETURN + stateBytes. F-0052: the separator only when
      # there is a state section (as lower_add_output, R-010).
      if _has_state_section
        emit_push_bytes([0x6A].pack("C")); @sm.push("")
        emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")
      end

      emit_op({ op: "swap" }); @sm.swap
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      # Compute varint prefix for script length
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_varint_encoding

      # Prepend varint to script
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT"); @sm.push("")

      # Prepend amount from altstack
      emit_opcode("OP_FROMALTSTACK"); @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      # Hash with SHA256d
      emit_opcode("OP_HASH256")

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # compute_state_output (raw bytes, no hash)
    # -----------------------------------------------------------------

    def _lower_compute_state_output(binding_name, args, binding_index, last_uses)
      preimage_ref = args[0]
      state_bytes_ref = args[1]
      new_amount_ref = args[2]

      cso_operands = [preimage_ref, state_bytes_ref, new_amount_ref]

      # Consume preimage ref (no longer needed)
      pre_consume = _operand_consume(preimage_ref, cso_operands, binding_index, last_uses)
      bring_to_top(preimage_ref, pre_consume)
      emit_op({ op: "drop" }); @sm.pop

      # Step 1: Convert _newAmount to 8-byte LE and save to altstack
      amount_consume = _operand_consume(new_amount_ref, cso_operands, binding_index, last_uses)
      bring_to_top(new_amount_ref, amount_consume)
      emit_push_int(8); @sm.push("")
      emit_opcode("OP_NUM2BIN"); @sm.pop; @sm.pop; @sm.push("")
      emit_opcode("OP_TOALTSTACK"); @sm.pop

      # Step 2: Bring stateBytes to stack
      state_consume = _operand_consume(state_bytes_ref, cso_operands, binding_index, last_uses)
      bring_to_top(state_bytes_ref, state_consume)

      # Step 3: Bring _codePart to top (PICK -- never consume)
      bring_to_top("_codePart", false)

      # Step 4: Append OP_RETURN + stateBytes. F-0052: the separator only when
      # there is a state section (as lower_add_output, R-010).
      if _has_state_section
        emit_push_bytes([0x6A].pack("C")); @sm.push("")
        emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")
      end
      emit_op({ op: "swap" }); @sm.swap
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      # Step 5: Compute varint prefix for script length
      emit_opcode("OP_SIZE"); @sm.push("")
      emit_varint_encoding

      # Prepend varint to script
      emit_op({ op: "swap" }); @sm.swap
      @sm.pop; @sm.pop
      emit_opcode("OP_CAT"); @sm.push("")

      # Step 6: Prepend _newAmount (8-byte LE) from altstack
      emit_opcode("OP_FROMALTSTACK"); @sm.push("")
      emit_op({ op: "swap" }); @sm.swap
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # -----------------------------------------------------------------
    # build_change_output
    # -----------------------------------------------------------------

    def _lower_build_change_output(binding_name, args, binding_index, last_uses)
      pkh_ref = args[0]
      amount_ref = args[1]

      # Step 1: Build P2PKH locking script with length prefix
      # Push prefix: varint(25) + OP_DUP + OP_HASH160 + OP_PUSHBYTES_20 = 0x1976a914
      emit_push_bytes([0x19, 0x76, 0xa9, 0x14].pack("C*"))
      @sm.push("")

      # Push the 20-byte PKH
      bring_to_top(pkh_ref, _operand_consume(pkh_ref, [pkh_ref, amount_ref], binding_index, last_uses))
      # CAT: prefix || pkh
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      # Push suffix: OP_EQUALVERIFY + OP_CHECKSIG = 0x88ac
      emit_push_bytes([0x88, 0xac].pack("C*"))
      @sm.push("")
      # CAT: (prefix || pkh) || suffix
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      # Step 2: Prepend amount as 8-byte LE
      bring_to_top(amount_ref, _operand_consume(amount_ref, [pkh_ref, amount_ref], binding_index, last_uses))
      emit_push_int(8); @sm.push("")
      emit_opcode("OP_NUM2BIN"); @sm.pop
      emit_op({ op: "swap" }); @sm.swap
      emit_opcode("OP_CAT"); @sm.pop; @sm.pop; @sm.push("")

      @sm.pop
      @sm.push(binding_name)
      _track_depth
    end

    # Lower verifyRabinSig(msg, sig, padding, pubKey).
    # The 10-opcode emission delegates to the standalone Rabin module.
    #
    # Stack input (bottom->top): msg sig padding pubKey -> Stack output: bool
    def _lower_verify_rabin_sig(binding_name, args, binding_index, last_uses)
      raise "verifyRabinSig requires 4 arguments" if args.length < 4

      require_relative "rabin"

      args.each do |arg|
        bring_to_top(arg, _operand_consume(arg, args, binding_index, last_uses))
      end

      4.times { @sm.pop }

      emit_fn = ->(op) { emit_op(op) }
      RunarCompiler::Codegen::Rabin.emit_verify_rabin_sig(emit_fn)

      @sm.push(binding_name)
      _track_depth
    end
  end

  # -----------------------------------------------------------------------
  # Module-level entry points
  # -----------------------------------------------------------------------

  # Convert an ANF program to a list of StackMethod hashes.
  #
  # Private methods are inlined at call sites rather than compiled separately.
  # The constructor is skipped since it's not emitted to Bitcoin Script.
  #
  # @param program [IR::ANFProgram] the ANF program
  # @return [Array<Hash>] list of stack method hashes
  def self.lower_to_stack(program)
    _lower_to_stack_inner(program)
  rescue RuntimeError
    raise
  rescue ::RunarCompiler::IR::UnknownANFKindError
    # Typed dispatch-site guards must surface untouched so callers (and
    # the F-003 regression test) can identify the missed kind directly.
    raise
  rescue => e
    # R-171: everything reaching here is an INTERNAL error, by construction --
    # the tier's deliberate refusals raise RuntimeError and are re-raised
    # untouched above, as is the typed unknown-kind guard. So a TypeError or
    # NoMethodError arriving here is a bug in this file, not a diagnosis of the
    # author's contract, and saying "stack lowering: undefined method `foo' for
    # nil" sends them to rewrite code that is fine.
    #
    # Says so now, and keeps the error CLASS -- the single most useful fact in a
    # bug report, and the one the old message discarded. `raise ... , e.backtrace`
    # preserves the frame that actually failed instead of restarting the trace
    # here; Ruby sets `cause` to the original either way. Same distinction R-138
    # drew for the Rust tier between a refusal and an internal error.
    raise RuntimeError,
          "stack lowering: internal error (#{e.class}): #{e.message} " \
          "-- this is a compiler bug, not a problem with the contract",
          e.backtrace
  end

  # Refuse a method that uses the array a private method returned.
  #
  # An array has no stack slot: only the body that builds it knows the names of its
  # elements. Such a call used to reach checkMultiSig when a temporary of the caller
  # happened to have the name of an array in the helper, which could be another array
  # than the returned one: the wrong keys could sign. A call whose result is ignored
  # is legal.
  # @api private
  def self._refuse_returned_arrays(program, private_methods)
    # The private methods whose last binding is an array. Repeated until it stops
    # growing, for a method that returns the result of another one.
    returning = Set.new
    size = -1
    while size != returning.size
      size = returning.size
      private_methods.each do |name, m|
        returning.add(name) if !returning.include?(name) && _ends_in_array?(m.body || [], returning)
      end
    end
    return if returning.empty?

    # N-264: explicit work lists, here and in _ends_in_array?, not recursion.
    # The hash is binding => the private method whose array it is.
    work = program.methods.reverse.select { |m| m.is_public && m.name != "constructor" }
                  .map { |m| [m.name, m.body, {}] }
    seen = Set.new
    until work.empty?
      method, body, results = work.pop
      (body || []).each do |b|
        value = b.value
        used = results.empty? ? nil : collect_refs(value).find { |ref| results.key?(ref) }
        if used
          raise "method '#{method}' uses the array that private method '#{results[used]}' returns, but the elements " \
                "of a returned array are not known at compile time: build the array in the method that uses it"
        end
        results.delete(b.name)
        case value.kind
        when "if"
          work.push([method, value.then, results.dup], [method, value.else_, results.dup])
          helper = _helper_array_at_end(value, returning)
          results[b.name] = helper if helper
        when "loop"
          work.push([method, value.body, results.dup])
        when "method_call"
          results[b.name] = value.method if returning.include?(value.method)
          if private_methods.key?(value.method) && seen.add?(value.method)
            work.push([value.method, private_methods[value.method].body, {}])
          end
        end
      end
    end
  end
  private_class_method :_refuse_returned_arrays

  # The private method whose array is the value of an arm of +value+, as in
  # <tt>c ? this.mk() : [a, b]</tt>.
  # @api private
  def self._helper_array_at_end(value, returning)
    work = [value]
    until work.empty?
      value = work.pop
      return value.method if value.kind == "method_call" && returning.include?(value.method)
      next unless value.kind == "if"

      [value.else_, value.then].each { |arm| work.push(arm.last.value) unless arm.nil? || arm.empty? }
    end
    nil
  end
  private_class_method :_helper_array_at_end

  # Whether the last binding of +body+ can be an array; +returning+ are the
  # methods that return one.
  # @api private
  def self._ends_in_array?(body, returning)
    # [body, i, up]: binding +i+ of +body+, which is an arm of the binding at +up+.
    work = [[body, body.length - 1, nil]]
    seen = Set.new.compare_by_identity
    until work.empty?
      at = work.pop
      stmts, i, = at
      next if i.negative? || !seen.add?(stmts[i])

      value = stmts[i].value
      case value.kind
      when "array_literal"
        return true
      when "method_call"
        return true if returning.include?(value.method)
      when "if"
        [value.then || [], value.else_ || []].each { |arm| work.push([arm, arm.length - 1, at]) }
      when "load_const"
        target = ref_target(value)
        scope = target && at
        while scope
          stmts, i, up = scope
          j = (i - 1).downto(0).find { |k| stmts[k].name == target }
          if j
            work.push([stmts, j, up])
            break
          end
          scope = up
        end
      end
    end
    false
  end
  private_class_method :_ends_in_array?

  # @api private
  def self._lower_to_stack_inner(program)
    # Build map of private methods for inlining
    private_methods = {}
    program.methods.each do |m|
      private_methods[m.name] = m if !m.is_public && m.name != "constructor"
    end
    _refuse_returned_arrays(program, private_methods)

    methods = []

    # R-010 / CL-BUG-091: OP_CODESEPARATOR placement is a CONTRACT-level
    # decision, taken before any method is lowered.
    #
    #   * If any method authenticates a `_codePart` witness, the contract gets a
    #     single separator at offset 1 of the locking script (emitted by
    #     Emit.emit) and NO per-method ones, so scriptCode spans the whole
    #     script and every byte of `_codePart` is recoverable from it.
    #   * Otherwise nothing needs authenticating, and each checkPreimage keeps
    #     its own separator at the method's entry -- the pre-R-010 layout, which
    #     keeps the preimage small and, for a stateless contract, keeps a user
    #     checkSig on the near side of the separator where the SDK's signing
    #     path expects it.
    #
    # The two schemes are never mixed: a per-method separator emitted after the
    # script-level one would win and re-narrow scriptCode.
    script_level_code_separator = program.methods.any? do |m|
      (m.name == "constructor" || m.is_public) &&
        _compute_uses_code_part(m, program.properties, private_methods)
    end

    program.methods.each do |method|
      # Skip constructor and private methods
      next if method.name == "constructor"
      next if !method.is_public && method.name != "constructor"

      sm = _lower_method_with_private_methods(method, program.properties, private_methods,
                                              script_level_code_separator)
      methods << sm
    end

    _pin_code_part_length(methods, program.properties)

    methods
  end
  private_class_method :_lower_to_stack_inner

  # Baked value width, in bytes, of every fixed-size constructor-arg type.
  # Mirrors the "raw"-encoded entries of the shared STATE_FIELD_WIDTHS table.
  CONSTRUCTOR_SLOT_VALUE_BYTES = {
    "PubKey" => 33,
    "Sha256" => 32,
    "Addr" => 20,
    "Ripemd160" => 20,
    "Point" => 64,
    "P256Point" => 64,
    "P384Point" => 96
  }.freeze

  # Byte length of the push header encodePushData puts in front of an N-byte
  # payload: the length byte itself up to 75, then OP_PUSHDATA1 / 2 / 4.
  #
  # @api private
  def self._push_header_len(value_bytes)
    return 1 if value_bytes <= 75
    return 2 if value_bytes <= 0xff
    return 3 if value_bytes <= 0xffff

    5
  end

  # Deploy-time byte GROWTH of the single OP_0 placeholder a constructor slot
  # of this type occupies in the template. A type that is absent has no
  # compile-time width.
  #
  # Mirrors the SDK's encodeArg: a fixed-size data type bakes as
  # <push header><N value bytes> over a 1-byte placeholder, so it grows the
  # script by _push_header_len(N) + N - 1.
  #
  # The header is NOT always one byte, and this table used to assume it was.
  # P384Point is 96 bytes -- past the 75-byte direct-push ceiling -- so the SDK
  # bakes it through OP_PUSHDATA1 as `4c 60 || <96>` and it grows the script by
  # 97, not 96. Under-counting by one emits an `exact` pin one byte short, and
  # every honest spend of such a contract fails OP_VERIFY with the funds already
  # locked. Deriving the header from the width keeps the next type above 75
  # bytes from repeating that silently.
  #
  # A boolean bakes as a single OP_TRUE/OP_0 opcode, the same width as the
  # placeholder, so it grows the script by nothing. `bigint`
  # (minimally-encoded Script number) and `ByteString` (arbitrary-length data
  # push) depend on the VALUE, which the compiler never sees -- those are
  # absent here and turn the pin into a deploy-time slot (N-051) that the SDK
  # fills in.
  CONSTRUCTOR_SLOT_GROWTH = CONSTRUCTOR_SLOT_VALUE_BYTES
                            .transform_values { |n| _push_header_len(n) + n - 1 }
                            .merge("boolean" => 0)
                            .freeze

  # R-095 -- resolve :code_part_len_delta / :code_part_len_exact on every
  # verify_code_part_len op.
  #
  # A constructor slot exists only where a property is actually LOADED, and a
  # method is lowered before the methods after it, so no single method knows the
  # contract's full placeholder set. This runs once the whole program is lowered
  # and counts the placeholders that were really emitted, so an unused readonly
  # property contributes nothing -- over-counting would inflate the pin and make
  # every honest spend unspendable.
  #
  # Stack ops are plain Hashes, so the pins collected here are the live objects
  # and are mutated in place.
  #
  # @api private
  def self._pin_code_part_length(methods, properties)
    pins = []
    placeholders = []

    # N-264: pre-order over nested if arms on an explicit stack -- inlined
    # private methods nest D*K if-ops here, too deep to recurse on.
    walk = lambda do |root|
      stack = [[root, 0]]
      until stack.empty?
        frame = stack.last
        ops, i = frame
        if i >= ops.length
          stack.pop
          next
        end
        frame[1] = i + 1
        op = ops[i]
        case op[:op]
        when "if"
          stack.push([op[:else_ops] || [], 0])
          stack.push([op[:then] || op[:then_ops] || [], 0])
        when "placeholder"
          placeholders << op[:param_index]
        when "verify_code_part_len"
          pins << op
        end
      end
    end

    # Mirror Emit.emit's own filter exactly: the constructor StackMethod is
    # never emitted, so the placeholders it carries never become deploy-time
    # slots and must not be counted. (_lower_to_stack_inner already drops the
    # constructor; the guard keeps the two filters aligned if that changes.)
    methods.each do |m|
      next if m[:name] == "constructor"

      walk.call(m[:ops] || [])
    end
    return if pins.empty?

    # Matches the paramIndex space _lower_load_prop assigns.
    ctor_props = properties.select { |p| p.initial_value.nil? }

    delta = 0
    exact = true
    placeholders.each do |param_index|
      prop = param_index.is_a?(Integer) && param_index >= 0 ? ctor_props[param_index] : nil
      growth = prop.nil? ? nil : CONSTRUCTOR_SLOT_GROWTH[prop.type]
      if growth.nil?
        # No compile-time width: the emitter records the length field as a
        # deploy-time `codePartLenSlots` entry (N-051) and the SDK patches it.
        exact = false
      else
        delta += growth
      end
    end

    pins.each do |pin|
      pin[:code_part_len_delta] = delta
      pin[:code_part_len_exact] = exact
    end
  end
  private_class_method :_pin_code_part_length

  # @api private
  # Whether a method's unlocking script carries the `_codePart` implicit
  # parameter: it verifies a preimage AND either builds a continuation output or
  # reads variable-length state (issue #100).
  #
  # Hoisted out of _lower_method_with_private_methods because R-010 needs the
  # answer for EVERY method before lowering ANY of them -- OP_CODESEPARATOR
  # placement is a contract-level decision (see _lower_to_stack_inner).
  def self._compute_uses_code_part(method, properties, private_methods)
    return false unless method_uses_check_preimage?(method.body, private_methods)

    # This predicate MUST agree with the branch the deserializer actually takes,
    # and that branch keys off a CONTRACT-level fact: `has_variable_length` --
    # does ANY mutable property carry a push-data length prefix. When one does,
    # the state section can only be located via the `_codePart`-relative offset,
    # so the WHOLE deserialization is gated on `_codePart`; without it the pass
    # hits its "no _codePart" shortcut, pushes NO mutable property, and every
    # `load_prop` falls through to the DEPLOY-TIME constructor placeholder
    # instead of the live on-chain value.
    #
    # Two narrower versions of this question have already been wrong here:
    #   R-015 (CL-BUG-138) asked the wrong TYPE question -- "is it literally
    #   ByteString" rather than what `variable_length_state_type?` says.
    #   R-074 asked the wrong SCOPE question -- "does this method read a
    #   var-length property", when reading the fixed-size SIBLING of one is
    #   just as gated. A terminal read of a `bigint` next to a `ByteString`
    #   authorised against the deploy-time value forever.
    # So ask the deserializer's own question: if the contract has var-length
    # state, EVERY mutable-property read needs `_codePart`.
    mutable_props = properties.reject(&:readonly)
    reads_need_code_part =
      if mutable_props.any? { |p| RunarCompiler::Codegen.variable_length_state_type?(p.type) }
        mutable_props.map(&:name)
      else
        []
      end
    method_uses_code_part?(method.body) ||
      method_reads_var_len_state?(method.body, reads_need_code_part, private_methods)
  end

  def self._lower_method_with_private_methods(method, properties, private_methods,
                                              script_level_code_separator = false)
    param_names = method.params.map(&:name)

    # _codePart is needed for continuation builders (add_output/add_raw_output)
    # OR when the method reads a mutable variable-length (ByteString) state
    # field -- the deserialization needs it for the preimage-relative offset
    # (issue #100).
    #
    # BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
    # preimage (see _lower_check_preimage), so NO _opPushTxSig witness item is
    # pushed -- the unlocking script provides only the preimage (and _codePart
    # when needed).
    uses_code_part = _compute_uses_code_part(method, properties, private_methods)
    param_names = ["_codePart"] + param_names if uses_code_part

    ctx = LoweringContext.new(param_names, properties)
    ctx.slots_read_by_position = pops_slots?(method, private_methods)
    ctx.private_methods = private_methods
    # R-010: when the emitter places the script-level separator,
    # _lower_check_preimage must NOT emit a per-method one -- a later separator
    # would win and re-narrow scriptCode, undoing the `_codePart` authentication.
    ctx.script_level_code_separator = script_level_code_separator

    # W3 / BoolBamboozle: a public method's `boolean` parameters arrive from the
    # unlocking script as arbitrary bytes. Pin each of them to the ABI domain
    # {empty, 0x01} before a single body opcode runs -- see
    # `emit_boolean_param_gate`. Constructor args are baked into the locking
    # script by the assembler, never pushed by a spender, so only public methods
    # need the gate.
    #
    # #180 / #213: likewise pin each fixed-width parameter to its declared width
    # (see `emit_fixed_width_param_gate` / `param_needs_width_gate?`). One loop,
    # in declaration order, so every tier and the Lean model agree on the order.
    if method.is_public
      method.params.each do |p|
        if p.type == "boolean"
          ctx.emit_boolean_param_gate(p.name)
        elsif RunarCompiler::Codegen.param_needs_width_gate?(p.name, p.type, method, private_methods)
          ctx.emit_fixed_width_param_gate(p.name, p.type)
        end
      end
    end

    record_gss_consumable(ctx, method, properties, private_methods) # F-0048
    # Pass terminalAssert=true for public methods
    ctx.lower_bindings(method.body, method.is_public)

    # Clean up excess stack items below the top-of-stack boolean (CLEANSTACK).
    # Excess items can come from deserialize_state (stateful methods reading
    # mutable fields) or from readonly-field-binding patterns in all-readonly
    # terminal methods. The depth > 1 guard keeps this a no-op for already-clean
    # methods.
    if method.is_public && ctx.sm.depth > 1
      excess = ctx.sm.depth - 1
      excess.times do
        ctx.emit_op({ op: "nip" })
        ctx.sm.remove_at_depth(1)
      end
    end

    if ctx.max_depth > MAX_STACK_DEPTH
      raise RuntimeError,
            "method '#{method.name}' exceeds maximum stack depth of #{MAX_STACK_DEPTH} " \
            "(actual: #{ctx.max_depth}). Simplify the contract logic"
    end

    { name: method.name, ops: ctx.ops, max_stack_depth: ctx.max_depth, uses_code_part: uses_code_part,
      needs_code_separator: script_level_code_separator }
  end
  private_class_method :_lower_method_with_private_methods

  # Lower a single method (no private method inlining). Useful for testing.
  #
  # @api private
  def self.lower_method(method, properties)
    param_names = method.params.map(&:name)

    ctx = LoweringContext.new(param_names, properties)
    record_gss_consumable(ctx, method, properties, nil) # F-0048
    ctx.lower_bindings(method.body, method.is_public)

    # Clean up excess stack items below the top-of-stack boolean (CLEANSTACK).
    # Excess items can come from deserialize_state (stateful methods reading
    # mutable fields) or from readonly-field-binding patterns in all-readonly
    # terminal methods. The depth > 1 guard keeps this a no-op for already-clean
    # methods.
    if method.is_public && ctx.sm.depth > 1
      excess = ctx.sm.depth - 1
      excess.times do
        ctx.emit_op({ op: "nip" })
        ctx.sm.remove_at_depth(1)
      end
    end

    if ctx.max_depth > MAX_STACK_DEPTH
      raise RuntimeError,
            "method '#{method.name}' exceeds maximum stack depth of #{MAX_STACK_DEPTH} " \
            "(actual: #{ctx.max_depth}). Simplify the contract logic"
    end

    { name: method.name, ops: ctx.ops, max_stack_depth: ctx.max_depth }
  end
  private_class_method :lower_method

  # --- CONTINUED IN PART 2 (lower_binding advanced kinds) ---
end
