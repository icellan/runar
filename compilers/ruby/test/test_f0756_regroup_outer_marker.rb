# frozen_string_literal: true

require_relative "test_helper"

# F-0756: the FixedArray regrouper decided whether a follower belongs to the
# head's run by the follower's INNERMOST marker and its type only. The grouped
# entry then inherited the head's remaining chain, so a follower whose outer
# markers named a different array was folded into the head's array and its own
# ancestry silently discarded -- one logical field published for leaves that
# never belonged together.
#
# Pass 3b cannot produce such a chain, and the --ir loader refuses it earlier
# (IR::SyntheticArrayChain), so the regrouper is reached with it only from a
# caller-built program; this test drives the regrouper directly.
#
# Proves: a run whose matching inner siblings disagree on an outer marker is
# refused with an error naming the entry and the outer marker, and a
# well-formed nested expansion still regroups into one array of arrays.
# Does not prove: that the other tiers refuse it -- Go's regroupOnePass uses the
# same follower predicate as this tier did and was not changed.
class TestF0756RegroupOuterMarker < Minitest::Test
  def entry(name, chain)
    { name: name, type: "bigint", chain: chain }
  end

  def m(base, index, length)
    { base: base, index: index, length: length }
  end

  def regroup(entries)
    RunarCompiler.send(:_regroup_synthetic_runs, entries)
  end

  def test_well_formed_nested_expansion_regroups_to_one_array
    entries = [
      entry("g__0__0", [m("g", 0, 2), m("g__0", 0, 2)]),
      entry("g__0__1", [m("g", 0, 2), m("g__0", 1, 2)]),
      entry("g__1__0", [m("g", 1, 2), m("g__1", 0, 2)]),
      entry("g__1__1", [m("g", 1, 2), m("g__1", 1, 2)]),
    ]
    out = regroup(entries)
    assert_equal ["g"], out.map { |e| e[:name] }
    assert_equal "FixedArray<FixedArray<bigint, 2>, 2>", out.first[:type]
  end

  # b__0 sits under outer marker p[0] but b__1 claims q[0]. The second row
  # (d, e) is well formed, so before the fix the grouped "b" kept the head's
  # p[0] chain, the p run completed with "b2", and the whole thing regrouped
  # into one p array with c's ancestry (q) discarded and no diagnostic.
  def test_inner_siblings_with_different_outer_markers_are_refused
    entries = [
      entry("a", [m("p", 0, 2), m("b", 0, 2)]),
      entry("c", [m("q", 0, 2), m("b", 1, 2)]),
      entry("d", [m("p", 1, 2), m("b2", 0, 2)]),
      entry("e", [m("p", 1, 2), m("b2", 1, 2)]),
    ]
    err = assert_raises(ArgumentError) { regroup(entries) }
    assert_includes err.message, "malformed synthetic-array chain"
    assert_includes err.message, '"c"'
    assert_match(/outer marker/, err.message)
  end

  def test_inner_siblings_with_a_different_outer_index_are_refused
    entries = [
      entry("a", [m("p", 0, 2), m("b", 0, 2)]),
      entry("c", [m("p", 1, 2), m("b", 1, 2)]),
      entry("d", [m("p", 1, 2), m("b2", 0, 2)]),
      entry("e", [m("p", 0, 2), m("b2", 1, 2)]),
    ]
    err = assert_raises(ArgumentError) { regroup(entries) }
    assert_match(/outer marker/, err.message)
  end
end
