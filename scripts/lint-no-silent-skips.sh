#!/usr/bin/env bash
# Mirror of the `lint-no-silent-skips` CI job. Composite lint covering:
#   1. Zig silent-skip patterns (catch + log + bare return), all Zig sources.
#   2. Active TODO/FIXME/XXX/todo!/unimplemented! markers in source code.
#   3. Test-skip surface markers cross-checked against docs/test-skips.md
#      (every test file that uses a skip surface MUST be enumerated there).
#
# Keep this and the corresponding step in .github/workflows/ci.yml in sync —
# if you add a new pattern in either place, mirror it in the other.
set -e
cd "$(dirname "$0")/.."

fail=0

# ---------------------------------------------------------------------------
# 1. Zig silent-skip patterns
#
# Zig tests live beside the code they test, so every .zig file under these
# roots is scanned, not only *_test.zig (F-0292). `zig-pkg` is the fetch cache
# of third-party packages.
# ---------------------------------------------------------------------------
zig_roots=( compilers packages integration examples conformance )

# Prints the matching lines. A missing root is an error to grep, so the caller
# tests the output, not the exit status.
zig_hits() {
  grep -rn --include='*.zig' \
    --exclude-dir=zig-pkg --exclude-dir=.zig-cache --exclude-dir=.zig-global-cache \
    --exclude-dir=.zig-local-cache --exclude-dir=zig-out --exclude-dir=node_modules \
    -e "$1" "${zig_roots[@]}" 2>/dev/null || true
}
check_zig() {
  local hits
  hits=$(zig_hits "$1")
  if [ -n "$hits" ]; then
    echo "$hits"
    echo "::error::$2"
    fail=1
  fi
}
check_zig 'skipping test\|skipping,' \
  "silent-skip pattern reintroduced (catch + log + bare return reports as PASS)"
check_zig 'Could not compile.*{any}' \
  "silent compile-failure log reintroduced -- use 'try compile.compileContract(...)' instead"
check_zig 'unexpectedly succeeded' \
  "silent-pass-on-unexpected-success reintroduced -- use 'return error.TestUnexpectedResult'"

# ---------------------------------------------------------------------------
# 2. Active TODO/FIXME/XXX/todo!/unimplemented! markers (source AND docs)
#
# We don't ship deferred work as a TODO comment in source code OR markdown
# documentation: deferred items go in the project tracker, not in the repo.
# Docs that need to *describe* the marker convention (e.g. test-skips.md)
# do so via prose without using the literal markers. Generated build dirs
# are excluded.
# ---------------------------------------------------------------------------
roots=( compilers packages conformance integration examples scripts .github tests docs runar-verification README.md )
exclude_re='(/dist/|/target/|/build/|/node_modules/|\.zig-cache|/\.gradle/|/zig-out/|/coverage/|/\.venv/|/site-packages/|/__pycache__/|\.egg-info/|/vendor/|/runar-verification/\.lake/)'
include_re='\.(go|rs|ts|tsx|py|zig|rb|java|sh|yml|yaml|md|markdown)$'

# `XXX\b` matches the word XXX but not `\uXXXX` etc. The leading `\b` keeps
# `unimplemented!` from matching `unimplemented_macro` etc.
markers='\bTODO\b|\bFIXME\b|\bXXX\b|\btodo!|\bunimplemented!'

# A reviewer finding ID of the form `<UPPERCASE-PREFIX>-TODO-<digits>` — e.g.
# `CL-TODO-001`, `GK-TODO-001` — is a CITATION of an external review report,
# not deferred work. The two files carrying those IDs today are the FIX for the
# findings they name (`conformance/negatives/N33-number-type.runar.ts`,
# `tests/r303-scriptvm-availability-notes.test.ts`). Hyphens are non-word
# characters, so `\bTODO\b` matches inside the ID.
#
# The exception is deliberately as small as it can be: strip ONLY that exact
# shape, then re-test the line against the UNCHANGED `$markers`. So the rule
# itself is never weakened — a line that also carries a bare marker still
# fails, because only the citation was removed from view. The self-test below
# gates the loosening.
finding_id_re='[A-Z][A-Z0-9]*-TODO-[0-9][0-9]*'

# Is this hit line an ACTIVE marker? Returns 0 when it is.
line_has_active_marker() {
  printf '%s\n' "$1" | sed -E "s/$finding_id_re//g" | grep -qE "$markers"
}

# Self-test for the rule above. A gate that has never been watched fire is
# indistinguishable from no gate, and this one decides what counts as deferred
# work, so it states its own boundary cases: a bare marker must fire, and a
# citation must not. `expect_marker <fire|silent> <line>`.
marker_selftest_fail=0
expect_marker() {
  local want="$1" line="$2" got
  if line_has_active_marker "$line"; then got=fire; else got=silent; fi
  if [ "$got" != "$want" ]; then
    echo "MARKER SELF-TEST FAILED: expected $want, got $got, for: $line"
    marker_selftest_fail=1
  fi
}
expect_marker fire   'src/a.ts:3:// TODO: finish this'
expect_marker fire   'src/a.ts:3:// FIXME: broken'
expect_marker silent 'src/a.ts:1:// R-301 (XX-TODO-001): the `number` type.'
expect_marker fire   'src/a.ts:1:// XX-TODO-001 is cited here, and TODO: still deferred'
if [ "$marker_selftest_fail" -ne 0 ]; then
  echo "::error::marker self-test failed — the TODO rule no longer draws the line it claims to."
  fail=1
else
  echo "OK — marker self-test: bare markers fire, a <PREFIX>-TODO-<n> finding ID does not."
fi

# Self-references plus the runar-verification subproject's Markdown planning
# docs. That subproject is a long-running formal-verification effort that
# tracks its axiom-discharge work in-repo via `TODO.md` / `PATH2_PLAN.md`
# (referenced from its README + TRUST_MANIFEST). "TODO" is legitimate
# planning vocabulary there and the file is literally named `TODO.md`, so the
# blanket "no TODO markers in Markdown" rule does not apply to those docs.
# Code/config under runar-verification/ (.sh, .yml, .lean is not even in
# include_re) is still checked.
#
# ci.yml is checked too, except for the `name:` line of the job that runs this
# lint: branch protection matches that string, so it cannot be reworded here.
# The exemption is the whole line, so anything added to it fires (F-0292).
marker_self_re='(scripts/lint-no-silent-skips\.sh|^\.github/workflows/ci\.yml:[0-9]+:    name: Lint — no silent test skips, no active TODO markers$|^runar-verification/.*\.(md|markdown):)'

# Discover both directory roots and explicit file roots.
candidate_paths=$(for r in "${roots[@]}"; do
  if [ -d "$r" ]; then
    find "$r" -type f 2>/dev/null
  elif [ -f "$r" ]; then
    echo "$r"
  fi
done)

hits=$(
  echo "$candidate_paths" \
    | grep -E "$include_re" \
    | grep -vE "$exclude_re" \
    | xargs grep -nE "$markers" 2>/dev/null \
    | grep -vE "$marker_self_re" || true
)
# Re-test each hit through the same predicate the self-test exercises, so a
# finding-ID citation drops out and everything else survives verbatim.
found=""
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  if line_has_active_marker "$hit"; then
    found="$found$hit"$'\n'
  fi
done <<< "$hits"
if [ -n "$found" ]; then
  echo "::error::TODO/FIXME/XXX/todo!/unimplemented! markers found in source code:"
  echo "$found"
  echo ""
  echo "Active markers are forbidden — finish the work or remove the comment."
  fail=1
fi

# ---------------------------------------------------------------------------
# 3. Test-skip site-level cross-check against docs/test-skips.md
#
# Every skip surface marker MUST have an exact `file:line` row in the
# inventory (or, as a fallback, a row referencing the same file plus the
# test's enclosing function name when line drift is too noisy). The audit
# logic lives in scripts/audit-test-skips.py — it also reports stale
# inventory rows that point to lines no longer carrying a skip.
# ---------------------------------------------------------------------------
if ! python3 scripts/audit-test-skips.py --self-test; then
  echo "::error::audit-test-skips.py self-test failed — an integrity gate no longer fires."
  fail=1
fi
if ! python3 scripts/audit-test-skips.py; then
  echo "::error::test-skip inventory drift — see scripts/audit-test-skips.py output above."
  fail=1
fi

# ---------------------------------------------------------------------------
# 4. conformance/runtime-vectors/hashes.json `_consumers` integrity
#
# Every entry MUST be a real test file in the repo. The historical "(future)"
# placeholder convention is forbidden — if the consumer test isn't shipped,
# the JSON entry has no business being in the list.
# ---------------------------------------------------------------------------
vectors_json="conformance/runtime-vectors/hashes.json"
if [ -f "$vectors_json" ]; then
  # A manifest that does not parse, or whose `_consumers` is missing, not a
  # list, empty or holds a non-string, is a lint failure -- it must not read as
  # "no consumers to check". Python's own error stays visible on stderr.
  if ! consumers=$(python3 -c "
import json, sys
path = sys.argv[1]
try:
    d = json.load(open(path))
except (OSError, ValueError) as e:
    sys.exit('%s: cannot read/parse manifest: %s' % (path, e))
c = d.get('_consumers') if isinstance(d, dict) else None
if not isinstance(c, list) or not c or not all(isinstance(x, str) for x in c):
    sys.exit('%s: _consumers must be a non-empty list of file paths' % path)
for x in c:
    print(x)
" "$vectors_json"); then
    echo "::error::$vectors_json is not a valid runtime-vector manifest (see above)."
    fail=1
    consumers=""
  fi
  consumer_problems=""
  while IFS= read -r path; do
    [ -z "$path" ] && continue
    if echo "$path" | grep -qE '\(future\)|TODO|FIXME'; then
      consumer_problems="$consumer_problems  marker in entry: $path"$'\n'
      continue
    fi
    if [ ! -f "$path" ]; then
      consumer_problems="$consumer_problems  missing file: $path"$'\n'
    fi
  done <<< "$consumers"
  if [ -n "$consumer_problems" ]; then
    echo "::error::conformance/runtime-vectors/hashes.json _consumers field is stale:"
    printf "%s" "$consumer_problems"
    echo "Either ship the missing consumer test or drop the entry."
    fail=1
  fi
fi

exit $fail
