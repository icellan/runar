#!/usr/bin/env bash
set -euo pipefail

# Usage: ./scripts/release.sh [--dry-run | --check] [--skip-tests] [--skip rust|python|ruby]... <new-version>
#
# Full release flow: verify, bump versions, tag the Go modules, push, publish.
# Set RUNAR_RELEASE_REVIEWER=gh:<handle>: the bump names that person in the
# provenance entries of the goldens it regenerates (F-0086).
#
# --- Composition contract with scripts/bump-version.sh -----------------------
# bump-version.sh OWNS `git add -u` (after refusing a tree with tracked
# changes, so it stages only its own rewrites), `git commit` and
# `git tag v<version>`; see its bump_version() tail. This script must NOT repeat them. It used to, and
# under `set -euo pipefail` the duplicate `git commit` exits 1 ("nothing to
# commit, working tree clean") and the duplicate `git tag` exits 128 ("tag
# already exists") — aborting the release *after* the bump was committed and
# tagged locally and *before* anything was pushed or published. A half-finished
# release is worse than no release: the tag exists on one machine only, and the
# next attempt trips over it again.
#
# --- All refs or none, and resumable (F-0297) --------------------------------
# The branch and the three release tags go out in ONE `git push --atomic` to the
# remote and branch Step 0 verified, so a rejected ref leaves the remote as it
# was. There is no non-atomic fallback: a remote without atomic support refuses
# the push. If a release stops after the bump was committed, run the same
# command again. With package.json already at <new-version> the bump is not
# repeated; Step 0 instead requires HEAD to be that bump commit, at its upstream
# or exactly one commit ahead of it, and every release tag that already exists,
# locally or on the remote, to name HEAD. Anything else is refused.
#
# --- Verification gate -------------------------------------------------------
# Nothing is committed, tagged, pushed or published until every gate has
# passed. The gates run FIRST, before bump-version.sh mutates anything, so a
# failure costs nothing but time.
#
# The gates, in order (cheapest first):
#
#   1. toolchains  Every interpreter/compiler the suites below shell out to
#                  must be on PATH. A missing toolchain must ABORT, never
#                  skip: `pnpm run examples:zig` with no `zig` installed is
#                  not a passing tier, it is an unmeasured one.
#   2. lint        pnpm run lint:silent-skips
#   3. typecheck   pnpm run typecheck
#   4. conformance The 7-tier golden suite, run directly rather than through
#                  `pnpm run conformance:ts` so it can be COUNT-asserted (see
#                  assert_conformance_summary) and so the concurrency cap can
#                  be pinned. The runner's default limiter is cpus/4 while
#                  each task spawns seven compilers, which has OOM-killed
#                  release machines; RUNAR_CONFORMANCE_CONCURRENCY=1 unless
#                  the operator overrode it.
#   5. script-size conformance/runner/script-size-check.ts (>10% growth against
#                  conformance/script-size-baseline.json), invoked directly and
#                  count-asserted — see assert_script_size_summary for why the
#                  `pnpm --filter` form was a no-op.
#   6. test:all    build + unit + conformance + examples + e2e + wallet-client,
#                  after gate_native_outputs has checked that the Go / Rust /
#                  Zig / Java compiler outputs exist, and with
#                  RUNAR_REQUIRE_NATIVE_COMPILERS=1 so no cross-tier block
#                  can skip (F-0154).
#
# Gate 6 is `pnpm run test:all`, not `pnpm run test:ci`. test:all itself needs
# the mock wallet and a regtest node for wallet-client:all (see README.md).
# test:ci additionally runs the integration suites
# (`RUNAR_INTEGRATION_STRICT=1 integration:all`) and needs a Lean toolchain
# (`lean:verify`); a gate that cannot run on a release
# machine is a gate everyone disables. Those two run in CI, on the commit this
# script pushes.
#
# --- Exit status is not enough ----------------------------------------------
# This repo has repeatedly produced vacuous passes: `go test` prints nothing on
# success without -v and says `ok ... [no tests to run]` when a -run filter
# matches nothing; `cargo test` reports `0 passed; 0 failed; N filtered out`;
# `zig build test` prints a spurious `failed command:` line even on success.
# So gate 4 asserts on the conformance runner's reported COUNTS — every fixture
# on disk must appear in the passed column — and treats a missing summary line
# as a failure rather than as silence.
#
# --- Flags -------------------------------------------------------------------
# --dry-run     Print the exact command sequence, prefixed `[dry-run] `, and
#               execute none of it — not the gates either. Fast, offline,
#               and what tests/release-script.test.ts drives to assert the
#               ordering of the plan.
# --check       Actually RUN every gate, then print (and not execute) the
#               commit/tag/push/publish steps. This is the mode that answers
#               "would a release pass right now?" without releasing. The
#               <new-version> argument is optional here; it only labels the
#               printed plan.
# --skip-tests  Skip the verification gates. Opt-out, never the default, and
#               loudly warned. Nothing in this script skips a gate on its own.
# --skip <tier> Release without uploading that tier (rust, python or ruby;
#               repeatable). Passed to publish-all.sh, which reports it.
#
# The publisher's own pre-flight (publish-all.sh --preflight: publish tools and
# npm login) runs before anything is built, committed or pushed, and under
# --skip-tests too (F-0298). Without it a missing twine or gem was found only
# after the release tags were public.

usage() {
  echo "Usage: $0 [--dry-run | --check] [--skip-tests] [--skip rust|python|ruby]... <new-version>"
  echo "       $0 --check            # run every gate, release nothing"
  echo "Example: $0 0.4.0"
}

DRY_RUN=""
CHECK=""
SKIP_TESTS=""
PUBLISH_ARGS=()
RESUME=""
BARE_CHECK=""
NEW=""

# RUNAR_RELEASE_ROOT exists for the sourced-library path below, where $0 is
# the sourcing shell rather than this file.
ROOT="${RUNAR_RELEASE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"

# Every side-effecting command goes through mutate/mutate_in; every
# verification command goes through gate/gate_in. In --dry-run neither runs.
# In --check the gates run for real and the mutations are printed.
# tests/release-script.test.ts asserts that no bare git/publish invocation
# bypasses this guard.
mutate() {
  if [ -n "$DRY_RUN" ] || [ -n "$CHECK" ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

gate() {
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

gate_in() {
  local dir="$1"; shift
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] (cd $dir && $*)"
  else
    ( cd "$ROOT/$dir" && "$@" )
  fi
}

# --- Gate: toolchains --------------------------------------------------------
# Fail closed. `pnpm run examples:ruby` on a box with no ruby is a red suite,
# not a green one, but it is a red suite discovered forty minutes in — and the
# temptation is then to --skip-tests. Discover it in two seconds instead.
GATE_TOOLCHAINS=(pnpm npx node go cargo python3 zig ruby bundle gradle git)

gate_toolchains() {
  local missing=()
  local t
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] command -v ${GATE_TOOLCHAINS[*]}  # abort if any is missing"
    return 0
  fi
  for t in "${GATE_TOOLCHAINS[@]}"; do
    command -v "$t" >/dev/null 2>&1 || missing+=("$t")
  done
  if [ ${#missing[@]} -gt 0 ]; then
    echo "FAIL: missing toolchains: ${missing[*]}" >&2
    echo "      The release gates shell out to all seven tiers. A tier whose" >&2
    echo "      toolchain is absent is UNMEASURED, not passing — aborting" >&2
    echo "      rather than releasing on a partial verification." >&2
    return 1
  fi
  echo "  ok: toolchains present (${GATE_TOOLCHAINS[*]})"
}

# --- Gate: native compiler outputs -------------------------------------------
# F-0154. The runar-testing files that drive the Go / Rust / Zig / Java CLIs
# SKIP a block whose binary is not built, unless CI=true, GITHUB_ACTIONS=true or
# RUNAR_REQUIRE_NATIVE_COMPILERS=1 says skipping is not allowed. Before that gate
# existed they were this release's only hard check that the native CLIs were
# built: Step 2 builds TS + Rust only, gate_toolchains checks commands rather
# than outputs, and the conformance runner only warns on a missing binary. So
# check the four outputs here, and run the suite with the require flag set
# (turbo forwards it; see turbo.json).
NATIVE_OUTPUTS=(
  "compilers/go/runar-go|cd compilers/go && go build -o runar-go ."
  "compilers/rust/target/release/runar-compiler-rust|cd compilers/rust && cargo build --release"
  "compilers/zig/zig-out/bin/runar-zig|cd compilers/zig && zig build -Doptimize=ReleaseSafe"
  "compilers/java/build/libs/*.jar|cd compilers/java && ./gradlew jar"
)

gate_native_outputs() {
  local entry path build missing=()
  if [ -n "$DRY_RUN" ]; then
    for entry in "${NATIVE_OUTPUTS[@]}"; do
      echo "[dry-run] test -e ${entry%%|*}  # else abort: ${entry#*|}"
    done
    return 0
  fi
  for entry in "${NATIVE_OUTPUTS[@]}"; do
    path="${entry%%|*}"
    build="${entry#*|}"
    # compgen -G expands the jar glob; a plain path matches itself if it exists.
    compgen -G "$ROOT/$path" >/dev/null || missing+=("$path (build: $build)")
  done
  if [ ${#missing[@]} -gt 0 ]; then
    echo "FAIL: native compiler outputs not built:" >&2
    for entry in "${missing[@]}"; do echo "      $entry" >&2; done
    echo "      The cross-tier test files would skip them; a skipped tier is" >&2
    echo "      UNMEASURED, not passing — aborting rather than releasing on it." >&2
    return 1
  fi
  echo "  ok: native compiler outputs present (go, rust, zig, java)"
}

# --- Gate: release checkout --------------------------------------------------
# F-0088. What gets tagged and published is HEAD plus the version bump, so HEAD
# must be exactly what the operator means to release:
#   * a clean tree (tracked AND untracked: anything untracked would sit next to
#     the build the gates verify, and used to be swept into the release commit);
#   * on the release branch (RUNAR_RELEASE_BRANCH, default main);
#   * identical to its upstream after a fetch. Ahead means unreviewed local
#     commits ship; behind means `git push` is rejected AFTER bump-version.sh
#     has already committed and tagged locally (the half-finished release the
#     composition contract above warns about);
#   * no v$NEW / Go-module tag yet, here or on the remote: bump-version.sh would
#     commit, then die on `git tag`, or the push would be rejected.
# When resuming (see the top of this file) HEAD is the bump commit instead, and
# the tags may exist if they name it.
# Runs first, under --skip-tests too: it is integrity, not a test gate.
RELEASE_BRANCH="${RUNAR_RELEASE_BRANCH:-main}"

# Where the release is pushed. Step 0 replaces these with the branch's
# configured upstream; the defaults only label a --dry-run plan.
RELEASE_REMOTE=origin
RELEASE_REF="refs/heads/$RELEASE_BRANCH"
RELEASE_HEAD=""
RELEASE_UPSTREAM=""

release_tags() {
  printf '%s\n' "v$1" "compilers/go/v$1" "packages/runar-go/v$1"
}

# ls_remote_commit <ls-remote output> <refname>: the commit it names there, or
# nothing. An annotated tag is listed twice; the peeled `^{}` line has its commit.
ls_remote_commit() {
  printf '%s\n' "$1" | awk -v ref="$2" '$2 == ref { sha = $1 } $2 == ref "^{}" { peeled = $1 } END { print (peeled ? peeled : sha) }'
}

gate_release_checkout() {
  local new="$1"
  local dirty branch remote ref urls remote_refs head upstream t sha local_tag remote_tag
  if [ -n "$DRY_RUN" ]; then
    if [ -n "$RESUME" ]; then
      echo "[dry-run] git fetch, then require: clean tree, branch $RELEASE_BRANCH, HEAD is the v$new bump commit, at its upstream or one ahead, existing v$new tags name HEAD  # abort otherwise"
    else
      echo "[dry-run] git fetch, then require: clean tree, branch $RELEASE_BRANCH, HEAD == its upstream, no v$new tags  # abort otherwise"
    fi
    return 0
  fi
  if ! dirty=$(git -C "$ROOT" status --porcelain); then
    echo "FAIL: $ROOT is not a git checkout." >&2
    return 1
  fi
  if [ -n "$dirty" ]; then
    echo "FAIL: the working tree is not clean:" >&2
    echo "$dirty" >&2
    echo "      Commit, discard or remove these before releasing." >&2
    return 1
  fi
  branch=$(git -C "$ROOT" symbolic-ref --quiet --short HEAD || true)
  if [ "$branch" != "$RELEASE_BRANCH" ]; then
    echo "FAIL: HEAD is on '${branch:-detached HEAD}', not the release branch '$RELEASE_BRANCH'." >&2
    echo "      (override with RUNAR_RELEASE_BRANCH=<branch>)" >&2
    return 1
  fi
  remote=$(git -C "$ROOT" config "branch.$branch.remote" || true)
  ref=$(git -C "$ROOT" config "branch.$branch.merge" || true)
  # A remote of `.` is another branch of this checkout, not a published upstream.
  if [ -z "$remote" ] || [ "$remote" = "." ] || [ -z "$ref" ] || ! git -C "$ROOT" rev-parse --verify --quiet '@{upstream}' >/dev/null; then
    echo "FAIL: branch '$branch' has no upstream; the release would push and tag an unpublished commit." >&2
    return 1
  fi
  urls=$(git -C "$ROOT" remote get-url --push --all "$remote")
  if [ "$(printf '%s\n' "$urls" | wc -l | tr -d ' ')" -ne 1 ]; then
    echo "FAIL: remote '$remote' has more than one push URL; one push cannot update them all or none." >&2
    return 1
  fi
  if ! git -C "$ROOT" fetch --quiet "$remote"; then
    echo "FAIL: could not fetch '$remote' to compare HEAD with its upstream." >&2
    return 1
  fi
  # The push URL may differ from the fetch URL; ask the one that gets the refs.
  if ! remote_refs=$(git -C "$ROOT" ls-remote "$urls"); then
    echo "FAIL: could not list the refs of '$remote' at its push URL." >&2
    return 1
  fi
  head=$(git -C "$ROOT" rev-parse HEAD)
  upstream=$(git -C "$ROOT" rev-parse '@{upstream}')
  if [ "$(ls_remote_commit "$remote_refs" "$ref")" != "$upstream" ]; then
    echo "FAIL: $ref at the push URL of '$remote' is not the fetched upstream ($upstream)." >&2
    return 1
  fi
  if [ -n "$RESUME" ]; then
    if [ "$(git -C "$ROOT" log -1 --format=%s HEAD)" != "chore: bump all compiler and package versions to $new" ]; then
      echo "FAIL: package.json is already at $new, but HEAD ($head) is not the version-bump commit." >&2
      echo "      Only a release that stopped after its own bump can be resumed." >&2
      return 1
    fi
    if [ "$head" != "$upstream" ] && [ "$(git -C "$ROOT" rev-parse 'HEAD^')" != "$upstream" ]; then
      echo "FAIL: the v$new bump commit ($head) is neither its upstream nor directly on top of it ($upstream)." >&2
      echo "      If v$new is already pushed, check out the tag and run scripts/publish-all.sh." >&2
      echo "      If it is not, drop the bump commit and its local tags, pull, and release again." >&2
      return 1
    fi
  elif [ "$head" != "$upstream" ]; then
    echo "FAIL: HEAD ($head) is not its upstream ($upstream)." >&2
    echo "      Pull or push first; release only a commit the upstream already has." >&2
    return 1
  fi
  # A bare `--check` labels its plan with the current, already-released
  # version, whose tags exist by design; only a real target is checked.
  if [ -z "$BARE_CHECK" ]; then
    for t in $(release_tags "$new"); do
      for sha in "$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$t^{commit}" || true)" \
                 "$(ls_remote_commit "$remote_refs" "refs/tags/$t")"; do
        [ -n "$sha" ] || continue
        if [ -z "$RESUME" ]; then
          echo "FAIL: tag $t already exists (at $sha)." >&2
          return 1
        elif [ "$sha" != "$head" ]; then
          echo "FAIL: tag $t names $sha, not HEAD ($head); this is not the release being resumed." >&2
          return 1
        fi
      done
      # Same commit, but the remote rejects a push of a different tag object
      # (annotated there, lightweight here) every time. A missing local tag is
      # created lightweight, so its object would be HEAD itself.
      remote_tag=$(printf '%s\n' "$remote_refs" | awk -v ref="refs/tags/$t" '$2 == ref { print $1 }')
      local_tag=$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$t" || echo "$head")
      if [ -n "$remote_tag" ] && [ "$remote_tag" != "$local_tag" ]; then
        echo "FAIL: tag $t on '$remote' names HEAD but is a different tag object ($remote_tag)," >&2
        echo "      so pushing the local one would be rejected. Take the remote's tag, then retry:" >&2
        echo "        git fetch --force $remote refs/tags/$t:refs/tags/$t" >&2
        return 1
      fi
    done
  fi
  RELEASE_REMOTE="$remote"
  RELEASE_REF="$ref"
  RELEASE_HEAD="$head"
  RELEASE_UPSTREAM="$upstream"
  if [ -n "$RESUME" ]; then
    echo "  ok: resuming v$new: clean $RELEASE_BRANCH at its bump commit $head, existing v$new tags name it"
  else
    echo "  ok: clean $RELEASE_BRANCH at $head, in sync with its upstream, no v$new tags"
  fi
}

# The gates between Step 0 and the bump take long. Look again right before the
# first mutation: a branch that moved would have the push rejected with the bump
# already committed locally.
gate_checkout_unmoved() {
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] git fetch, then require: HEAD and its upstream unchanged since Step 0  # abort otherwise"
    return 0
  fi
  if ! git -C "$ROOT" fetch --quiet "$RELEASE_REMOTE"; then
    echo "FAIL: could not fetch '$RELEASE_REMOTE' again before the bump." >&2
    return 1
  fi
  if [ "$(git -C "$ROOT" rev-parse HEAD)" != "$RELEASE_HEAD" ] || [ "$(git -C "$ROOT" rev-parse '@{upstream}')" != "$RELEASE_UPSTREAM" ]; then
    echo "FAIL: HEAD or its upstream moved while the gates ran; they verified $RELEASE_HEAD." >&2
    echo "      Nothing was committed or tagged. Start the release again." >&2
    return 1
  fi
}

# Create a release tag on HEAD. When resuming it may exist. Step 0 checked it,
# but the gates have run since, so check again here that it names HEAD: a pushed
# tag on the wrong commit is hard to take back.
create_tag() {
  if [ -n "$RESUME" ] && [ -z "$DRY_RUN" ] && git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$1" >/dev/null; then
    if [ "$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$1^{commit}" || true)" != "$(git -C "$ROOT" rev-parse HEAD)" ]; then
      echo "FAIL: tag $1 no longer names HEAD. Nothing was pushed." >&2
      return 1
    fi
    echo "  tag $1 already exists on HEAD"
  else
    mutate git tag "$1"
  fi
}

# --- Gate: 7-tier golden conformance ----------------------------------------
# Number of fixtures on disk. Every one of them must land in the passed column;
# a run that quietly matched fewer is a filtered run, and a filtered run is not
# a release gate.
conformance_fixture_count() {
  find "$ROOT/conformance/tests" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' '
}

# assert_conformance_summary <log-file> <expected-fixture-count>
#
# Parses the runner's "Summary: N passed, N failed, N skipped (N total)" line
# and rejects anything short of a full green board. Split out from the run
# itself so tests can feed it a captured log — including the vacuous ones an
# exit-code check would wave through.
assert_conformance_summary() {
  local log="$1" expected="$2"
  local summary passed failed

  # Strip ANSI colour before matching; the runner colours the summary line.
  summary=$(sed -e $'s/\033\\[[0-9;]*m//g' "$log" \
    | grep -E '^Summary: [0-9]+ passed, [0-9]+ failed' | tail -1 || true)

  if [ -z "$summary" ]; then
    echo "FAIL: the conformance runner printed no Summary line." >&2
    echo "      No verdict was produced, so there is nothing to pass. Treating" >&2
    echo "      silence as failure (see the vacuous-pass note at the top)." >&2
    return 1
  fi

  passed=$(echo "$summary" | sed -E 's/^Summary: ([0-9]+) passed.*/\1/')
  failed=$(echo "$summary" | sed -E 's/^Summary: [0-9]+ passed, ([0-9]+) failed.*/\1/')

  echo "  runner said: $summary"

  if [ "$failed" -ne 0 ]; then
    echo "FAIL: $failed conformance fixture(s) failed." >&2
    return 1
  fi
  if [ "$passed" -lt "$expected" ]; then
    echo "FAIL: only $passed of $expected fixtures passed." >&2
    echo "      A short run is not a green run — every fixture under" >&2
    echo "      conformance/tests/ must be exercised by a release gate." >&2
    return 1
  fi
  echo "  ok: $passed/$expected fixtures passed, 0 failed"
}

gate_conformance_golden() {
  local expected log status
  expected=$(conformance_fixture_count)

  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] (cd conformance && RUNAR_CONFORMANCE_CONCURRENCY=${RUNAR_CONFORMANCE_CONCURRENCY:-1} npx tsx runner/index.ts)  # assert $expected passed / 0 failed"
    return 0
  fi

  log=$(mktemp -t runar-release-conformance.XXXXXX)
  echo "  running 7-tier golden conformance ($expected fixtures, concurrency ${RUNAR_CONFORMANCE_CONCURRENCY:-1})"
  # `if !` so set -e does not abort before the counts are read; pipefail makes
  # the pipeline carry the runner's status rather than tee's.
  if ! ( cd "$ROOT/conformance" && npx tsx runner/index.ts ) 2>&1 | tee "$log"; then
    status=1
  else
    status=0
  fi

  # Both checks run: a non-zero exit and a short board are different failures
  # and the operator should see whichever applies.
  if [ "$status" -ne 0 ]; then
    echo "FAIL: conformance runner exited non-zero." >&2
    echo "      (exit 1 = tiers disagreed or a golden did not match;" >&2
    echo "       exit 2 = harness fault, the run measured nothing)" >&2
    assert_conformance_summary "$log" "$expected" || true
    rm -f "$log"
    return 1
  fi
  assert_conformance_summary "$log" "$expected" || { rm -f "$log"; return 1; }
  rm -f "$log"
}

# --- Gate: script-size baseline ----------------------------------------------
# Run from conformance/ rather than via `pnpm --filter runar-conformance`:
# conformance/ is NOT a pnpm workspace member (pnpm-workspace.yaml lists only
# packages/* and integration/ts), so the filter matches no project and pnpm
# exits 0 having run nothing — the exact vacuous pass this gate exists to
# prevent. Verified: `pnpm --filter runar-conformance run script-size-check`
# prints "No projects matched the filters" and returns 0.
assert_script_size_summary() {
  local log="$1" expected="$2"
  local summary fail missing total

  summary=$(sed -e $'s/\033\\[[0-9;]*m//g' "$log" | grep -E '^Summary:' | tail -1 || true)

  if [ -z "$summary" ]; then
    echo "FAIL: the script-size check printed no Summary line — no verdict." >&2
    return 1
  fi

  # The whole line must match, total included: a summary that stops at
  # `missing=N` would leave the unparsed line in $total, and the numeric
  # comparison below would then error out instead of failing the gate.
  if ! echo "$summary" | grep -Eq '^Summary: ok=[0-9]+ warn=[0-9]+ fail=[0-9]+ missing=[0-9]+ \(total=[0-9]+\)$'; then
    echo "FAIL: the script-size check printed a malformed Summary line: $summary" >&2
    return 1
  fi

  echo "  checker said: $summary"
  fail=$(echo "$summary" | sed -E 's/.* fail=([0-9]+).*/\1/')
  missing=$(echo "$summary" | sed -E 's/.* missing=([0-9]+).*/\1/')
  total=$(echo "$summary" | sed -E 's/.*\(total=([0-9]+)\).*/\1/')

  if [ "$fail" -ne 0 ] || [ "$missing" -ne 0 ]; then
    echo "FAIL: script-size regression check: fail=$fail missing=$missing." >&2
    return 1
  fi
  if [ "$total" -lt "$expected" ]; then
    echo "FAIL: script-size check covered $total of $expected fixtures." >&2
    return 1
  fi
  echo "  ok: $total/$expected fixtures within the size baseline"
}

gate_script_size() {
  local expected log
  expected=$(conformance_fixture_count)

  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] (cd conformance && npx tsx runner/script-size-check.ts)  # assert fail=0 missing=0 over $expected fixtures"
    return 0
  fi

  log=$(mktemp -t runar-release-script-size.XXXXXX)
  echo "  running script-size baseline check ($expected fixtures)"
  if ! ( cd "$ROOT/conformance" && npx tsx runner/script-size-check.ts ) 2>&1 | tee "$log"; then
    echo "FAIL: script-size check exited non-zero." >&2
    assert_script_size_summary "$log" "$expected" || true
    rm -f "$log"
    return 1
  fi
  assert_script_size_summary "$log" "$expected" || { rm -f "$log"; return 1; }
  rm -f "$log"
}

# --- Gate: provenance sign-off -----------------------------------------------
# F-0086: bump-version.sh regenerates the goldens that carry the version. It names
# RUNAR_RELEASE_REVIEWER in their provenance entries, and refuses an entry that no
# one has really reviewed. It does so only after the long gates have run, so both
# are checked here too.
gate_release_reviewer() {
  local REVIEWER_ERE='^(gh:[A-Za-z0-9][A-Za-z0-9-]*|[Ss]iggi)$'
  if [ -n "$RESUME" ]; then return 0; fi
  if ! [[ "${RUNAR_RELEASE_REVIEWER:-}" =~ $REVIEWER_ERE ]]; then
    if [ -z "$DRY_RUN" ] && [ -z "$CHECK" ]; then
      echo "FAIL: set RUNAR_RELEASE_REVIEWER=gh:<handle> to the person who makes this release." >&2
      echo "      The version bump names them in the provenance entries it re-pins." >&2
      return 1
    fi
    echo "  note: a real release needs RUNAR_RELEASE_REVIEWER=gh:<handle>"
  fi
  gate node "$ROOT/scripts/bump-provenance.mjs" --preflight "$OLD"
}

# Sourcing this file with RUNAR_RELEASE_LIB=1 defines the helpers above and
# runs nothing else, so the gate logic can be unit-tested without a release.
if [ "${RUNAR_RELEASE_LIB:-}" = "1" ]; then
  return 0
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)   DRY_RUN=1; shift ;;
    --check)     CHECK=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --skip)
      # publish-all.sh validates the tier, in its pre-flight below.
      if [ $# -lt 2 ]; then usage >&2; exit 1; fi
      PUBLISH_ARGS+=(--skip "$2"); shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    -*)          echo "Unknown flag: $1" >&2; usage >&2; exit 1 ;;
    *)
      if [ -n "$NEW" ]; then
        echo "Unexpected argument: $1" >&2
        usage >&2
        exit 1
      fi
      NEW="$1"; shift ;;
  esac
done

if [ -n "$DRY_RUN" ] && [ -n "$CHECK" ]; then
  echo "Error: --dry-run and --check are mutually exclusive." >&2
  echo "       --dry-run prints the plan; --check runs the gates." >&2
  usage >&2
  exit 1
fi

cd "$ROOT"

OLD=$(grep '"version"' package.json | head -1 | sed 's/.*"version": "\([^"]*\)".*/\1/')

# F-0088: bump-version.sh strips one leading `v` and tags v<stripped>. Strip it
# here too, before Step 0, so the tag-exists gate, the Go module tags, the push
# and the bump all name the same version. Unnormalised, `release.sh v1.2.3`
# checked for tag `vv1.2.3`, missed an existing `v1.2.3`, and bump-version.sh
# committed and then died on `git tag`.
NEW="${NEW#v}"

# --check exists to answer "would a release pass right now?", which needs no
# target version. Anything else does.
if [ -z "$NEW" ]; then
  if [ -n "$CHECK" ]; then
    NEW="$OLD"
    BARE_CHECK=1
  else
    usage >&2
    exit 1
  fi
fi

# Plain semver (optional -prerelease / +build), as Cargo.toml and
# pyproject.toml require. Rejects `vv1.2.3` (still prefixed after the strip).
# The semver.org grammar, identical to bump-version.sh's SEMVER_ERE (a test pins
# that they match): no leading zeros in numeric identifiers, hyphens allowed
# inside identifiers. A newline is refused separately (grep is line-based), so
# `--check` cannot pass a version the real release then dies on (F-0828).
SEMVER_ERE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
case "$NEW" in
  *$'\n'*) NEW_HAS_NEWLINE=1 ;;
  *) NEW_HAS_NEWLINE= ;;
esac
if [ -n "$NEW_HAS_NEWLINE" ] || ! printf '%s\n' "$NEW" | grep -Eq "$SEMVER_ERE"; then
  echo "Error: '$NEW' is not a version (expected e.g. 1.2.3 or 1.2.3-rc.1)." >&2
  usage >&2
  exit 1
fi

# The target version is already in the checkout: finish that release (F-0297).
if [ "$NEW" = "$OLD" ] && [ -z "$BARE_CHECK" ]; then
  RESUME=1
fi

echo "=== Release v$NEW (current: v$OLD) ==="
if [ -n "$RESUME" ]; then
  echo "=== RESUME — package.json is already at $NEW; the bump is not repeated ==="
fi
if [ -n "$DRY_RUN" ]; then
  echo "=== DRY RUN — no command below is executed ==="
fi
if [ -n "$CHECK" ]; then
  echo "=== CHECK — gates run for real; nothing is committed, tagged, pushed or published ==="
fi
echo ""

# --- Step 0: Release checkout ------------------------------------------------
echo "--- Step 0: Release checkout ---"
gate_release_checkout "$NEW"
gate_release_reviewer
echo ""

# --- Step 1: Toolchains ------------------------------------------------------
# First, because it costs two seconds and every step below assumes it. A
# release box missing `ruby` should learn that now, not forty minutes into a
# build it is going to throw away.
echo "--- Step 1: Toolchains ---"
if [ -n "$SKIP_TESTS" ]; then
  echo "  WARNING: --skip-tests — publishing without running the toolchain"
  echo "  WARNING: check, lint, typecheck, conformance, the script-size"
  echo "  WARNING: baseline or the test suite. You are on your own."
else
  gate_toolchains
fi
# The expansion guards an empty array against `set -u` in bash 3.2 (macOS).
gate "$ROOT/scripts/publish-all.sh" --preflight ${PUBLISH_ARGS[@]+"${PUBLISH_ARGS[@]}"}
echo ""

# --- Step 2: Build -----------------------------------------------------------
# Before the bump, so a broken tree fails before anything is committed.
echo "--- Step 2: Build ---"
gate pnpm run build
gate_in compilers/rust cargo build --release
echo ""

# --- Step 3: Verify ----------------------------------------------------------
echo "--- Step 3: Verify ---"
if [ -n "$SKIP_TESTS" ]; then
  echo "  (skipped)"
else
  # The runner sizes its limiter at cpus/4 while each task spawns seven
  # compilers; on a release box that has been an OOM kill. Pin it for every
  # gate below (test:all runs the conformance suites too), unless overridden.
  export RUNAR_CONFORMANCE_CONCURRENCY="${RUNAR_CONFORMANCE_CONCURRENCY:-1}"
  gate pnpm run lint:silent-skips
  gate pnpm run typecheck
  gate_conformance_golden
  gate_script_size
  gate_native_outputs
  gate env RUNAR_REQUIRE_NATIVE_COMPILERS=1 pnpm run test:all
fi
echo ""

if [ -n "$CHECK" ]; then
  if [ -n "$SKIP_TESTS" ]; then
    echo "--- Gates SKIPPED (--skip-tests). The steps below are printed, not executed. ---"
  else
    echo "--- Gates passed. The steps below are printed, not executed. ---"
  fi
  echo ""
fi

# --- Step 4: Bump versions ---------------------------------------------------
# bump-version.sh also stages, commits and creates the v$NEW tag. Do not repeat
# any of those below — see the composition contract at the top of this file.
echo "--- Step 4: Bump versions (commits and tags v$NEW) ---"
gate_checkout_unmoved
if [ -n "$RESUME" ]; then
  echo "  (resuming: HEAD is already the bump commit)"
  create_tag "v$NEW"
else
  mutate "$ROOT/scripts/bump-version.sh" "$NEW"
fi
echo ""

# --- Step 5: Tag the Go modules ----------------------------------------------
# Go modules are versioned by path-prefixed tags, which bump-version.sh does
# not create. v$NEW is NOT re-created here; it already exists.
echo "--- Step 5: Tag Go modules ---"
create_tag "compilers/go/v$NEW"
create_tag "packages/runar-go/v$NEW"
echo ""

# --- Step 6: Push ------------------------------------------------------------
# One atomic push with explicit refs: all four move, or none does.
echo "--- Step 6: Push ---"
if ! mutate git push --atomic --no-follow-tags "$RELEASE_REMOTE" "HEAD:$RELEASE_REF" \
  "refs/tags/v$NEW" "refs/tags/compilers/go/v$NEW" "refs/tags/packages/runar-go/v$NEW"; then
  echo "FAIL: the push failed. It is atomic: the remote took all release refs or none." >&2
  echo "      Nothing was published." >&2
  echo "      The bump commit and tags exist locally. Fix the cause, then run the" >&2
  echo "      same command again to finish v$NEW." >&2
  exit 1
fi
echo ""

# --- Step 7: Publish ---------------------------------------------------------
echo "--- Step 7: Publish ---"
mutate "$ROOT/scripts/publish-all.sh" ${PUBLISH_ARGS[@]+"${PUBLISH_ARGS[@]}"}

if [ -n "$CHECK" ]; then
  echo ""
  if [ -n "$SKIP_TESTS" ]; then
    echo "=== CHECK complete — gates were SKIPPED, so nothing was verified. ==="
  else
    echo "=== CHECK complete — every gate passed. Nothing was released. ==="
  fi
fi
