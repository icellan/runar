# frozen_string_literal: true

require 'spec_helper'
require 'runar/analyzer'

# F-0151: PathAnalyzer consumed the per-path `choices` vector with the wrong
# cursor on nested OP_IF / OP_NOTIF.
#
# spec/script-analyzer-format.md §7.4 ("Consumption model") is normative:
# walk the script with a single serial cursor, read choices[cursor] each time
# an OP_IF / OP_NOTIF is DYNAMICALLY ENCOUNTERED, and never advance the cursor
# for an IF/NOTIF that sits inside a skipped body. The canonical TS reference
# (packages/runar-testing/src/analyzer/path-analyzer.ts collectPathOpcodes)
# does exactly that, and NOTIF is treated like IF (true => THEN body).
#
# The Ruby tier added `count_ifs` of the skipped THEN body to the cursor when
# an IF was taken false (after it had already walked the ELSE body), so every
# IF that came after the skipped one read a later choice slot than the spec
# and every other tier. That changes the collected opcodes of a path, and with
# them `has_check_sig`, `stack_depth_at_end` and the per-path findings.
#
# What this spec proves:
#   - for 20 deterministically generated nested scripts (2-3 levels, IF and
#     NOTIF, nesting in THEN / ELSE / both, sibling IFs after a nested one)
#     and every choice vector, `collect_path_opcodes` equals an independent
#     tree-walking oracle of §7.4, and each analyzed path's `has_check_sig`
#     agrees with the oracle's opcode list;
#   - literal per-path values captured from the TS reference for three
#     hand-written scripts (anchors the oracle outside this file).
# What it does not prove:
#   - that §7.4's split indexing/consumption semantics is the "right" design
#     (it is the frozen cross-tier contract; the description still names
#     IFs in source order by design);
#   - anything about other tiers' analyzers, or about unbalanced scripts
#     (those keep the existing UNBALANCED_IF_ENDIF behaviour, pinned in
#     path_analyzer_spec.rb).
RSpec.describe 'F-0151 PathAnalyzer nested IF choice cursor' do
  pa = Runar::Analyzer::PathAnalyzer
  parser = Runar::Analyzer::ScriptParser

  # ---- Independent oracle: parse into a tree, then walk it with a cursor.
  # Node: [:op, byte] or [:if, then_nodes, else_nodes_or_nil].
  parse_tree = lambda do |bytes|
    pos = 0
    parse_seq = nil
    parse_seq = lambda do
      seq = []
      while pos < bytes.length
        b = bytes[pos]
        case b
        when 0x63, 0x64
          pos += 1
          then_nodes = parse_seq.call
          else_nodes = nil
          if bytes[pos] == 0x67
            pos += 1
            else_nodes = parse_seq.call
          end
          raise 'oracle: expected OP_ENDIF' unless bytes[pos] == 0x68
          pos += 1
          seq << [:if, then_nodes, else_nodes]
        when 0x67, 0x68
          return seq
        else
          seq << [:op, b]
          pos += 1
        end
      end
      seq
    end
    tree = parse_seq.call
    raise 'oracle: trailing bytes' unless pos == bytes.length
    tree
  end

  oracle_collect = lambda do |tree, choices|
    out = []
    cursor = 0
    walk = nil
    walk = lambda do |seq|
      seq.each do |node|
        if node[0] == :op
          out << node[1]
        else
          choice = cursor < choices.length ? choices[cursor] : true
          cursor += 1
          if choice
            walk.call(node[1])
          elsif node[2]
            walk.call(node[2])
          end
        end
      end
    end
    walk.call(tree)
    out
  end

  # ---- Deterministic script generator (single-byte opcodes only).
  # Leaves are OP_1..OP_16 (distinct per script) or OP_CHECKSIG (0xac).
  build = lambda do |shape|
    leaf = 0x50
    emit = nil
    emit = lambda do |s|
      case s
      when :leaf then leaf += 1; format('%02x', leaf)
      when :sig then 'ac'
      when Array
        kind, then_s, else_s = s
        h = (kind == :notif ? '64' : '63') + then_s.map { |x| emit.call(x) }.join
        h += '67' + else_s.map { |x| emit.call(x) }.join if else_s
        h + '68'
      end
    end
    shape.map { |x| emit.call(x) }.join
  end

  shapes = []
  %i[if notif].each do |outer|
    inner2 = [:if, [:leaf], nil]
    inner2e = [:if, [:leaf], [:sig]]
    trailer = [:if, [:leaf], [:sig]]
    # nested in THEN, outer has ELSE, sibling IF after
    shapes << [[outer, [inner2], [:leaf]], trailer]
    shapes << [[outer, [inner2e], [:leaf]], trailer]
    # nested in THEN, outer has no ELSE, sibling IF after
    shapes << [[outer, [inner2], nil], trailer]
    # nested in ELSE only
    shapes << [[outer, [:leaf], [inner2e]], trailer]
    # nested in both arms
    shapes << [[outer, [inner2], [inner2e]], trailer]
    # three levels deep in THEN, sibling after
    shapes << [[outer, [[:if, [[:notif, [:leaf], nil]], [:leaf]]], [:leaf]], trailer]
    # two nested IFs in THEN then a sibling inside the outer THEN
    shapes << [[outer, [inner2, [:if, [:sig], [:leaf]]], [:leaf]], trailer]
    # three-level, middle taken false must not shift the trailer
    shapes << [[outer, [[:if, [[:if, [:leaf], nil]], [:leaf]]], [:leaf]], [:if, [:leaf], [:sig]], :leaf]
    # nested then sibling at top level, no trailer ELSE
    shapes << [[outer, [inner2e], nil], [:if, [:sig], nil]]
    # deep ELSE nesting plus trailer
    shapes << [[outer, [:sig], [[:notif, [inner2], [:leaf]]]], trailer]
  end

  it 'generates at least 15 nested scripts' do
    expect(shapes.length).to be >= 15
  end

  shapes.each_with_index do |shape, si|
    hex = build.call(shape)
    it "generated script ##{si} (#{hex}) matches the §7.4 oracle on every path" do
      ops = parser.parse(hex)
      tree = parse_tree.call([hex].pack('H*').bytes)
      n = pa.if_op_indices(ops).length
      res = pa.analyze(ops)
      expect(res[:paths].length).to eq(1 << n)
      (1 << n).times do |combo|
        choices = Array.new(n) { |b| ((combo >> b) & 1) == 1 }
        expected = oracle_collect.call(tree, choices)
        actual = pa.collect_path_opcodes(ops, choices).map { |o| o[:opcode] }
        expect(actual).to eq(expected), "choices=#{choices.inspect}"
        path = res[:paths][combo]
        expect(path[:branch_choices]).to eq(choices)
        expect(path[:has_check_sig]).to eq(expected.include?(0xac)), "choices=#{choices.inspect}"
      end
    end
  end

  # ---- Literal anchors from the TS reference (analyzeScript in
  # packages/runar-testing), captured at HEAD 7fae45d96.
  ts_anchors = {
    # IF [ IF OP_1 ENDIF ] ELSE OP_2 ENDIF  IF OP_3 ELSE OP_CHECKSIG ENDIF
    '63635168675268635367ac68' => {
      2 => [false, 2], 4 => [true, 0], 5 => [false, 1], 6 => [false, 2]
    },
    # same with the outer IF replaced by NOTIF (NOTIF behaves like IF here)
    '64635168675268635367ac68' => {
      2 => [false, 2], 4 => [true, 0], 5 => [false, 1], 6 => [false, 2]
    },
    # three levels: IF [ IF [ IF OP_1 ENDIF ] ELSE OP_2 ENDIF ] ELSE OP_3 ENDIF
    #               IF OP_4 ELSE OP_CHECKSIG ENDIF
    '6363635168675268675368635467ac68' => {
      2 => [false, 2], 4 => [true, 0], 5 => [false, 2], 10 => [false, 2], 11 => [false, 1]
    }
  }

  ts_anchors.each do |hex, by_id|
    it "matches TS reference hasCheckSig/stackDepthAtEnd for #{hex}" do
      res = pa.analyze(parser.parse(hex))
      by_id.each do |id, (sig, depth)|
        path = res[:paths][id]
        expect([path[:has_check_sig], path[:stack_depth_at_end]]).to eq([sig, depth]), "path #{id}"
      end
    end
  end
end
