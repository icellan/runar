#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./scripts/bump-version.sh <new-version>   Bump all package versions
#                                             (needs RUNAR_RELEASE_REVIEWER=gh:<handle>)
#   ./scripts/bump-version.sh --sync-locks    Regenerate all Cargo.lock files
#   ./scripts/bump-version.sh --check         Verify all versions are consistent

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# --- Shared definitions ---

TS_FILES=(
  "$ROOT/package.json"
  "$ROOT/packages/runar-lang/package.json"
  "$ROOT/packages/runar-compiler/package.json"
  "$ROOT/packages/runar-ir-schema/package.json"
  "$ROOT/packages/runar-testing/package.json"
  "$ROOT/packages/runar-sdk/package.json"
  "$ROOT/packages/runar-cli/package.json"
  "$ROOT/packages/decompiler/package.json"
)

RUST_TOMLS=(
  "$ROOT/compilers/rust/Cargo.toml"
  "$ROOT/packages/runar-rs/Cargo.toml"
  "$ROOT/packages/runar-rs-macros/Cargo.toml"
)

RUST_LOCK_DIRS=(
  "$ROOT/compilers/rust"
  "$ROOT/packages/runar-rs"
  "$ROOT/packages/runar-rs-macros"
  "$ROOT/examples/rust"
  "$ROOT/examples/end2end-example/rust"
  "$ROOT/integration/rust"
)

PY_FILES=(
  "$ROOT/packages/runar-py/pyproject.toml"
  "$ROOT/compilers/python/pyproject.toml"
)

# Compiler version strings (schema + per-language)
COMPILER_VERSION_FILES=(
  "$ROOT/packages/runar-compiler/src/artifact/assembler.ts"
  "$ROOT/compilers/go/compiler/compiler.go"
  "$ROOT/compilers/rust/src/artifact.rs"
  "$ROOT/compilers/zig/src/codegen/emit.zig"
  "$ROOT/compilers/ruby/lib/runar_compiler/compiler.rb"
  "$ROOT/compilers/python/runar_compiler/compiler.py"
)

# Package manifests for Zig and Ruby
ZIG_ZON="$ROOT/packages/runar-zig/build.zig.zon"
RUBY_GEMSPEC="$ROOT/packages/runar-rb/runar.gemspec"

get_current_version() {
  grep '"version"' "$ROOT/package.json" | head -1 | sed 's/.*"version": "\([^"]*\)".*/\1/'
}

# In-place sed for both BSD and GNU. Only an attached suffix means the same to
# both (`-i ''` is BSD only), so write backups and remove them. Arguments that
# name an existing file are the files that were edited.
sed_i() {
  sed -i.sedbak "$@"
  local a
  for a in "$@"; do
    if [ -f "$a" ]; then rm -f "$a.sedbak"; fi
  done
}

# --- sync-locks: regenerate all Cargo.lock files ---

sync_locks() {
  echo "Syncing all Cargo.lock files..."
  for d in "${RUST_LOCK_DIRS[@]}"; do
    if [ -f "$d/Cargo.lock" ]; then
      (cd "$d" && cargo update --workspace)
      echo "  ✓ $(echo "$d" | sed "s|$ROOT/||")/Cargo.lock"
    fi
  done
  echo ""
  echo "Done."
}

# --- check: verify all versions are consistent ---

# check_exact FILE ERE...  (called from check_versions; reads $expected, sets $ok)
# Each ERE has exactly one capture group around the version. Every value any of
# them captures in FILE must equal $expected exactly, and at least one must be
# captured. A missing FILE fails the check (F-0828): a listed file that was
# deleted or renamed must not quietly leave the gate.
check_exact() {
  local f="$1"; shift
  local rel="${f#"$ROOT"/}" found=0 ere v matches
  if [ ! -f "$f" ]; then
    echo "  ✗ $rel: file missing"
    ok=false
    return 0
  fi
  for ere in "$@"; do
    # Here-string, not `< <(sed ...)`: bash 3.2 (macOS's /bin/bash) leaks the
    # process-substitution pipe fd rather than closing it once the loop ends,
    # so a function called this many times over the course of --check
    # eventually exhausts open fds (see the N-172 note below, by the sdk_input
    # loop). A here-string reads from a temp file instead of a FIFO, which
    # sidesteps the bug. `|| true`: under `<(sed ...)`, the substitution's own
    # exit status was never checked by `set -e`; `var=$(sed ...)` IS checked,
    # so this keeps the same "a file simply not containing this shape is not
    # fatal" behaviour (sed itself exits 0 here even on zero `-n ...p` matches
    # — this guards a future sed/grep swap-in, not today's command).
    # `|` delimits: the shapes contain `/` (`</version>`) but never `|`.
    matches="$(sed -nE "s|.*${ere}.*|\1|p" "$f" || true)"
    if [ -n "$matches" ]; then
      while IFS= read -r v; do
        found=1
        if [ "$v" != "$expected" ]; then
          echo "  ✗ $rel: $v"
          ok=false
        fi
      done <<< "$matches"
    fi
  done
  if [ "$found" -eq 0 ]; then
    echo "  ✗ $rel: no version string found"
    ok=false
  fi
}

check_versions() {
  local expected
  expected=$(get_current_version)
  if [ -z "$expected" ]; then
    echo "Error: could not detect version from root package.json"
    exit 1
  fi

  echo "Expected version: $expected"
  local ok=true
  # Shared semver shape (one capture group around the whole thing where used
  # bare): digits.digits.digits, optionally followed by a -/.  /+ prerelease
  # or build identifier run. Declared here so it is available to the N-080
  # checks below as well as the compiler-version-file sweep further down.
  local semver='[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z]+)*'

  # TypeScript
  for f in "${TS_FILES[@]}"; do
    if [ -f "$f" ]; then
      local v
      v=$(grep '"version"' "$f" | head -1 | sed 's/.*"version": "\([^"]*\)".*/\1/' || true)
      if [ "$v" != "$expected" ]; then
        echo "  ✗ $(echo "$f" | sed "s|$ROOT/||"): ${v:-no version string found}"
        ok=false
      fi
    else
      echo "  ✗ ${f#"$ROOT"/}: file missing"
      ok=false
    fi
  done

  # Rust Cargo.toml (Cargo versions never have 'v' prefix)
  for f in "${RUST_TOMLS[@]}"; do
    if [ -f "$f" ]; then
      local v
      v=$(grep '^version' "$f" | head -1 | sed 's/version = "\([^"]*\)".*/\1/' || true)
      if [ "$v" != "$expected" ] && [ "$v" != "${expected#v}" ]; then
        echo "  ✗ $(echo "$f" | sed "s|$ROOT/||"): ${v:-no version string found}"
        ok=false
      fi
    else
      echo "  ✗ ${f#"$ROOT"/}: file missing"
      ok=false
    fi
  done

  # Rust inter-crate deps
  for dep in runar-lang-macros runar-compiler-rust; do
    local v
    # Anchor on the dependency line. An unanchored match also picks up prose
    # comments that mention the crate, which makes $v multi-line and the
    # comparison below permanently false.
    # `|| true`: under `set -euo pipefail` a grep that matches nothing would
    # abort the whole check with no diagnostic (F-0828); an empty $v is
    # reported below instead.
    v=$(grep "^$dep = " "$ROOT/packages/runar-rs/Cargo.toml" 2>/dev/null | sed 's/.*version = "\([^"]*\)".*/\1/' || true)
    if [ -z "$v" ]; then
      echo "  ✗ packages/runar-rs/Cargo.toml dep $dep: no \`$dep = { version = ... }\` line found"
      ok=false
    elif [ "$v" != "$expected" ]; then
      echo "  ✗ packages/runar-rs/Cargo.toml dep $dep: $v"
      ok=false
    fi
  done

  # Cargo.lock files
  for d in "${RUST_LOCK_DIRS[@]}"; do
    if [ -f "$d/Cargo.lock" ]; then
      if grep -q "runar-compiler-rust" "$d/Cargo.lock"; then
        local v
        v=$(grep -A1 'name = "runar-compiler-rust"' "$d/Cargo.lock" | grep 'version' | sed 's/.*"\([^"]*\)".*/\1/')
        if [ -n "$v" ] && [ "$v" != "$expected" ]; then
          echo "  ✗ $(echo "$d" | sed "s|$ROOT/||")/Cargo.lock (runar-compiler-rust $v)"
          ok=false
        fi
      fi
    fi
  done

  # Python
  for f in "${PY_FILES[@]}"; do
    if [ -f "$f" ]; then
      local v
      v=$(grep '^version' "$f" | head -1 | sed 's/version = "\([^"]*\)".*/\1/' || true)
      if [ "$v" != "$expected" ]; then
        echo "  ✗ $(echo "$f" | sed "s|$ROOT/||"): ${v:-no version string found}"
        ok=false
      fi
    else
      echo "  ✗ ${f#"$ROOT"/}: file missing"
      ok=false
    fi
  done

  # Java + sdk-output fixtures + ordinals tests + READMEs. Each file is read
  # with the exact line shapes bump_version rewrites in it, and every captured
  # value must equal $expected. F-085: this used to be a substring sweep that
  # only looked at lines containing `0.N.M` and dropped any line containing
  # $expected as a substring, so in the 1.x family every drift (`1.0.1`,
  # `2.0.0`, `1.0.0-rc.10`) passed. A file in which none of its shapes match
  # also fails: a renamed field must not quietly leave the gate.
  local gradle_shapes=('version = "([^"]*)"' 'build\.runar:runar-java[a-z-]*:([^"'"'"']*)')
  local artifact_shapes=('"version": "runar-v([^"]*)"' '"compilerVersion": "([^"]*)"')
  local g
  for g in \
    "$ROOT/compilers/java/build.gradle.kts" \
    "$ROOT/packages/runar-java/build.gradle.kts" \
    "$ROOT/examples/java/build.gradle.kts" \
    "$ROOT/examples/end2end-example/java/build.gradle.kts" \
    "$ROOT/integration/java/build.gradle.kts" \
    "$ROOT/conformance/anf-interpreter/drivers/java/build.gradle.kts" \
    "$ROOT/conformance/sdk-output/tools/java-driver/build.gradle.kts"; do
    check_exact "$g" "${gradle_shapes[@]}"
  done
  check_exact "$ROOT/compilers/java/src/main/java/runar/compiler/Version.java" 'VALUE = "([^"]*)"'
  check_exact "$ROOT/packages/runar-java/README.md" \
    'build\.runar:runar-java[a-z-]*:([^"'"'"']*)' '<version>([^<]*)</version>'
  check_exact "$ROOT/packages/runar-java/src/test/resources/artifacts/stateful-counter.runar.json" \
    "${artifact_shapes[@]}"
  check_exact "$ROOT/conformance/sdk-output/runner/sdk-runner.ts" 'java-sdk-driver-([^/"'"'"']*)-all\.jar'
  # The ordinals fixtures also carry `version: 'runar-v0.1.0'`, a hand-written
  # artifact field bump never rewrites; only compilerVersion is compared.
  check_exact "$ROOT/packages/runar-sdk/src/__tests__/ordinals-contract.test.ts" "compilerVersion: '([^']*)'"
  check_exact "$ROOT/packages/runar-py/tests/test_ordinals.py" "compiler_version='([^']*)'"
  check_exact "$ROOT/packages/runar-rb/spec/sdk/ordinals_spec.rb" "'compilerVersion'[[:space:]]*=> '([^']*)'"
  # The README's `.version = "0.1.0"` is the consumer's example manifest, not ours.
  check_exact "$ROOT/packages/runar-zig/README.md" \
    'runar-zig-v([^/ )"]*)\.tar\.gz' 'SDK is at \*\*v([^*]*)\*\*'
  local sdk_input sdk_input_list
  sdk_input_list="$(find "$ROOT/conformance/sdk-output/tests" -name 'input.json' 2>/dev/null || true)"
  if [ -n "$sdk_input_list" ]; then
    while IFS= read -r sdk_input; do
      check_exact "$sdk_input" "${artifact_shapes[@]}"
    done <<< "$sdk_input_list"
  fi

  # N-172 (R87 user decision 2026-10-12): the "frozen" version pins carried
  # by the sdk-vertical conformance fixtures and the Go/Zig SDK pin-test
  # fixtures. The sdk-vertical fixtures are golden-like: bump_version does not
  # find-and-replace them, it regenerates them and re-pins their provenance
  # entries (F-0086, user decision 2026-12-28). --check reads them all here.
  # Read the file list via a here-string, not `< <(find ...)`: bash 3.2
  # (macOS's /bin/bash) corrupts its process-substitution fd table once
  # enough NESTED process substitutions accumulate (an outer `<(find ...)`
  # while-loop whose body calls check_exact, itself opening more `<(sed ...)`
  # substitutions per file) — reproduced as a deterministic SIGTRAP on this
  # exact script once the sdk-output loop above plus ~40 more files pushed
  # the count over the edge. A here-string reads from a temp file instead of
  # a FIFO, which sidesteps the bug.
  # `|| true`: under `set -e`, an assignment's status is find's status, and a
  # missing directory makes find exit non-zero — which must not abort the
  # whole check.
  local sv_file sv_list
  sv_list="$(find "$ROOT/conformance/sdk-vertical/cases" -mindepth 2 -maxdepth 2 -name 'input.json' 2>/dev/null || true)"
  if [ -n "$sv_list" ]; then
    while IFS= read -r sv_file; do
      check_exact "$sv_file" "${artifact_shapes[@]}"
    done <<< "$sv_list"
  fi
  sv_list="$(find "$ROOT/conformance/sdk-vertical/artifacts" -maxdepth 1 -name '*.json' 2>/dev/null || true)"
  if [ -n "$sv_list" ]; then
    while IFS= read -r sv_file; do
      check_exact "$sv_file" "${artifact_shapes[@]}"
    done <<< "$sv_list"
  fi
  check_exact "$ROOT/packages/runar-go/sdk_unsound_primitives_test.go" \
    'Version:[[:space:]]*"runar-v([^"]*)"' 'CompilerVersion:[[:space:]]*"([^"]*)-go"'
  check_exact "$ROOT/packages/runar-go/sdk_codepart_length_pin_test.go" "${artifact_shapes[@]}"
  # sdk_contract.zig escapes its embedded JSON quotes (\"), unlike the plain
  # Go/TS shapes above, and pins the PinFixture artifact TWICE (the function
  # and the N-051 deploy-time constant) — both occurrences are read. The
  # `runar-v<semver>` anchor also keeps this from ever matching the file's
  # many UNRELATED dummy schema values ("version":"1", not escaped-quote,
  # no "runar-v" prefix) used only to exercise the artifact-JSON parser.
  check_exact "$ROOT/packages/runar-zig/src/sdk_contract.zig" \
    '\\"version\\":\\"runar-v([^\\"]*)\\"' '\\"compilerVersion\\":\\"([^\\"]*)\\"'

  # Zig package manifest, Ruby gemspec, and the embedded compiler-version
  # strings (R-211). bump_version rewrites all eight of these files; until now
  # check_versions read none of them, so a partial bump or a bad merge that left
  # one behind passed the gate. The compiler-version strings are the ones that
  # bite: they are stamped into every artifact as schemaVersion / compilerVersion,
  # so a tier left behind emits artifacts labelled with a version that was never
  # released, on a field the conformance suite compares across tiers.
  if [ -f "$ZIG_ZON" ]; then
    local zv
    zv=$(grep '\.version' "$ZIG_ZON" | head -1 | sed 's/.*\.version = "\([^"]*\)".*/\1/' || true)
    if [ -z "$zv" ]; then
      echo "  ✗ packages/runar-zig/build.zig.zon: no version string found"
      ok=false
    elif [ "$zv" != "$expected" ]; then
      echo "  ✗ packages/runar-zig/build.zig.zon: $zv"
      ok=false
    fi
  else
    echo "  ✗ packages/runar-zig/build.zig.zon: file missing"
    ok=false
  fi

  if [ -f "$RUBY_GEMSPEC" ]; then
    local gv
    gv=$(grep 'spec\.version' "$RUBY_GEMSPEC" | head -1 | sed "s/.*'\([^']*\)'.*/\1/" || true)
    if [ -z "$gv" ]; then
      echo "  ✗ packages/runar-rb/runar.gemspec: no version string found"
      ok=false
    elif [ "$gv" != "$expected" ]; then
      echo "  ✗ packages/runar-rb/runar.gemspec: $gv"
      ok=false
    fi
  else
    echo "  ✗ packages/runar-rb/runar.gemspec: file missing"
    ok=false
  fi

  # Ruby Gemfile.lock files (path gem version). N-080: `--check` read none of
  # these, so a hand-edit or a bump that silently failed to rewrite one (see
  # the matching note in bump_version below) could drift forever. RubyGems
  # normalizes a hyphenated prerelease to dot-pre-dot form
  # (Gem::Version.new("1.0.0-rc.1").to_s == "1.0.0.pre.rc.1"), so the
  # committed lockfile spells it that way, not as the raw semver string
  # everywhere else in this script compares against.
  local rubygems_expected
  rubygems_expected=$(printf '%s' "$expected" | sed -E 's/-/.pre./')
  local lockfile
  for lockfile in \
    "$ROOT/packages/runar-rb/Gemfile.lock" \
    "$ROOT/integration/ruby/Gemfile.lock" \
    "$ROOT/examples/ruby/Gemfile.lock" \
    "$ROOT/examples/end2end-example/ruby/Gemfile.lock"; do
    local rel="${lockfile#"$ROOT"/}" found=0 v matches
    if [ ! -f "$lockfile" ]; then
      echo "  ✗ $rel: file missing"
      ok=false
      continue
    fi
    # Here-string, not `< <(sed ...)`: see the N-172 note above the sv_list
    # loop — a bash-3.2 leaked-fd issue, not specific to any one call site.
    matches="$(sed -nE "s/.*runar-lang \(([^)]*)\).*/\1/p" "$lockfile" || true)"
    if [ -n "$matches" ]; then
      while IFS= read -r v; do
        found=1
        if [ "$v" != "$rubygems_expected" ]; then
          echo "  ✗ $rel: $v"
          ok=false
        fi
      done <<< "$matches"
    fi
    if [ "$found" -eq 0 ]; then
      echo "  ✗ $rel: no version string found"
      ok=false
    fi
  done

  # N-080: the hard-coded version expectations in the per-tier compiler test
  # suites. bump_version rewrites these with a blind `runar-v$OLD` -> `runar-v$NEW`
  # substitution; --check never read them back.
  # Note: $semver itself contains a parenthesized group, so each ERE below has
  # two capture groups, not the "exactly one" check_exact's header describes.
  # \1 still lands on the outer (first-opened) group, which is the one that
  # spans the whole version — this is deliberate, not a bug to "simplify".
  check_exact "$ROOT/compilers/go/compiler/compiler_test.go" "runar-v(${semver})"
  check_exact "$ROOT/compilers/go/compiler/integration_test.go" "runar-v(${semver})"
  check_exact "$ROOT/compilers/rust/tests/compiler_tests.rs" "runar-v(${semver})"
  check_exact "$ROOT/compilers/python/tests/test_compiler.py" "runar-v(${semver})"

  # assembler.test.ts: the `.version` assertion is unique in the file and safe
  # for check_exact. The `.compilerVersion` DEFAULT assertion is NOT —
  # `uses default compiler version` (track $expected) sits right next to
  # `allows overriding compiler version` (a fixed '1.2.3' fixture that must
  # never be compared against $expected), and both share the identical
  # `expect(artifact.compilerVersion).toBe('...')` shape. A line-only regex
  # cannot tell them apart, so this reads the DEFAULT block by name instead.
  local assembler_test="$ROOT/packages/runar-compiler/src/__tests__/assembler.test.ts"
  check_exact "$assembler_test" "artifact\.version\)\.toBe\('runar-v([^']*)'\)"
  if [ -f "$assembler_test" ]; then
    local dcv
    dcv=$(awk '/uses default compiler version/{f=1} f && /\.toBe\(/{print; exit}' "$assembler_test" \
      | sed -E "s/.*\.toBe\('([^']*)'\).*/\1/")
    local rel="${assembler_test#"$ROOT"/}"
    if [ -z "$dcv" ]; then
      echo "  ✗ $rel: no default compiler version assertion found"
      ok=false
    elif [ "$dcv" != "$expected" ]; then
      echo "  ✗ $rel: $dcv"
      ok=false
    fi
  fi

  # Every `runar-v<semver>` and `<semver>-<tier>` token in the six files must be
  # $expected. Matching the tokens rather than each tier's syntax keeps this
  # working when a tier renames its constant. F-085: the token's prerelease part
  # may itself contain `-` (`1.0.0-rc.1-go`), which the old token regex could
  # not parse, so an rc-family compilerVersion drift went unread; and the TS
  # tier stamps an unsuffixed DEFAULT_COMPILER_VERSION that no token matched.
  # ($semver is declared once, near the top of this function.)
  for f in "${COMPILER_VERSION_FILES[@]}"; do
    if [ ! -f "$f" ]; then
      echo "  ✗ ${f#"$ROOT"/}: file missing"
      ok=false
      continue
    fi
    local found=0 bad matches
    # Here-string, not `< <(...)`: see the N-172 note above the sv_list loop
    # — a bash-3.2 leaked-fd issue, not specific to any one call site. The
    # `[ -z "$bad" ] && continue` below already tolerates the single empty
    # line a `<<<` of a truly-empty capture feeds to `read`.
    matches="$( { grep -vE '^[[:space:]]*(//|#|\*|/\*)' "$f" 2>/dev/null \
                  | grep -oE "runar-v${semver}|${semver}-(go|rust|zig|ruby|python|ts)" \
                  | sed -E 's/^runar-v//; s/-(go|rust|zig|ruby|python|ts)$//'
                sed -nE "s/.*DEFAULT_COMPILER_VERSION = '([^']*)'.*/\1/p" "$f"
              } | sort -u || true)"
    while IFS= read -r bad; do
      [ -z "$bad" ] && continue
      found=1
      if [ "$bad" != "$expected" ]; then
        echo "  ✗ $(echo "$f" | sed "s|$ROOT/||"): $bad"
        ok=false
      fi
    # Comment lines are excluded: assembler.ts documents the field with
    # `e.g. "runar-v0.1.0"`, which is an illustration and not a stamped version.
    # Flagging it would make the gate cry wolf at every release.
    done <<< "$matches"
    if [ "$found" -eq 0 ]; then
      echo "  ✗ $(echo "$f" | sed "s|$ROOT/||"): no version string found"
      ok=false
    fi
  done

  # F-1169: the SDK READMEs' "Versioning and stability" sections once said
  # "the crate version is `0.5.x`" and promised a `0.x.y` stability line while
  # the packages were at 1.0.0-rc.1. Their prose is not rewritten by
  # bump_version, so --check flags a 0.x version claim instead of letting it
  # drift again. Matched shapes: version is `0.<n>`, `0.<n>.x`, `0.x.y`, and
  # "Pre-1.0 stability".
  local readme_stale_re='version is `0\.|`0\.[0-9]+\.x`|`0\.x\.y`|[Pp]re-1\.0 stability'
  local sdk_readme
  for sdk_readme in \
    "$ROOT/packages/runar-rs/README.md" \
    "$ROOT/packages/runar-rb/README.md" \
    "$ROOT/packages/runar-py/README.md"; do
    # A missing README is skipped, not failed: the throwaway trees the
    # r211/N-080/N-172 tests build hold only the files those tests are about.
    [ -f "$sdk_readme" ] || continue
    local stale_hits
    stale_hits="$(grep -nE "$readme_stale_re" "$sdk_readme" || true)"
    if [ -n "$stale_hits" ]; then
      echo "  ✗ ${sdk_readme#"$ROOT"/}: stale 0.x version claim (expected $expected):"
      echo "$stale_hits" | sed 's/^/      /'
      ok=false
    fi
  done

  if $ok; then
    echo "  All versions consistent."
  else
    echo ""
    echo "Run ./scripts/bump-version.sh $expected to fix."
    exit 1
  fi
}

# --- bump: main version bump logic ---

bump_version() {
  # Strip leading 'v' — Cargo.toml and pyproject.toml require plain semver.
  local NEW="${1#v}"
  # F-0828: NEW is spliced into sed expressions, a git tag and a commit message.
  # Anything that is not a semver (`1.0`, or a value holding `/`, `&` or a
  # space) must be refused before the first rewrite.
  # The semver.org grammar: no leading zeros in numeric identifiers, hyphens
  # allowed inside prerelease/build identifiers. release.sh carries the same
  # SEMVER_ERE (tests/f0828-bump-version-diagnostics.test.ts pins that they
  # match), so `release.sh --check` cannot pass a version this refuses. A
  # newline is refused separately: grep matches line by line.
  local SEMVER_ERE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
  case "$NEW" in
    *$'\n'*) NEW_HAS_NEWLINE=1 ;;
    *) NEW_HAS_NEWLINE= ;;
  esac
  if [ -n "$NEW_HAS_NEWLINE" ] || ! printf '%s\n' "$NEW" | grep -Eq "$SEMVER_ERE"; then
    echo "Error: '$1' is not a valid semver version (expected X.Y.Z, optionally -prerelease and +build)."
    exit 1
  fi
  local OLD
  OLD=$(get_current_version)
  if [ -z "$OLD" ]; then
    echo "Error: could not detect current version from package.json"
    exit 1
  fi

  if [ "$OLD" = "$NEW" ]; then
    echo "Already at version $NEW — did you mean --sync-locks?"
    exit 1
  fi

  # F-0088: the release commit is staged with `git add -u`, i.e. every tracked
  # file that changed. That equals "exactly the files this function rewrote"
  # only if nothing tracked was modified or staged beforehand, so refuse such a
  # tree here, before the first rewrite. Untracked files are allowed: `add -u`
  # never stages them (this used to be `git add -A`, which committed and tagged
  # stray .pid logs, scratch dirs and old .gem files along with the release).
  local dirty
  if ! dirty=$(git -C "$ROOT" status --porcelain --untracked-files=no); then
    echo "Error: $ROOT is not a git checkout; cannot commit and tag a release."
    exit 1
  fi
  if [ -n "$dirty" ]; then
    echo "Error: the working tree has uncommitted changes to tracked files:"
    echo "$dirty"
    echo "Commit or discard them first; the release commit must hold only the bump."
    exit 1
  fi

  # F-0086: the bump re-pins the provenance entries of the goldens that carry
  # the version, and names the person who releases in them. There is no default
  # and nothing is taken from the git config. release.sh carries the same
  # REVIEWER_ERE (tests/f0088-release-integrity.test.ts pins that they match).
  # `[[ =~ ]]` matches the whole value; grep would accept one good line of many.
  local REVIEWER_ERE='^(gh:[A-Za-z0-9][A-Za-z0-9-]*|[Ss]iggi)$'
  if ! [[ "${RUNAR_RELEASE_REVIEWER:-}" =~ $REVIEWER_ERE ]]; then
    echo "Error: set RUNAR_RELEASE_REVIEWER=gh:<handle> to the person who makes this release."
    echo "The bump regenerates goldens, and their provenance entries record who did it."
    exit 1
  fi
  # The entries keep their reviewer, so each must already name a real review.
  node "$ROOT/scripts/bump-provenance.mjs" --preflight "$OLD"

  # Until the commit below, a failure leaves only unstaged rewrites.
  trap 'echo "FAIL: the bump stopped. Nothing was staged, committed or tagged. Discard the rewrites with: git restore ." >&2' EXIT

  echo "Bumping $OLD → $NEW"
  echo ""

  # TypeScript (npm) packages
  for f in "${TS_FILES[@]}"; do
    if [ -f "$f" ]; then
      sed_i "s/\"version\": \"$OLD\"/\"version\": \"$NEW\"/" "$f"
      echo "  ✓ $(basename "$(dirname "$f")")/package.json"
    fi
  done

  # Rust crates
  for f in "${RUST_TOMLS[@]}"; do
    if [ -f "$f" ]; then
      sed_i "s/^version = \"$OLD\"/version = \"$NEW\"/" "$f"
      echo "  ✓ $(echo "$f" | sed "s|$ROOT/||")"
    fi
  done

  # Rust inter-crate dependencies
  sed_i "s/runar-lang-macros = { version = \"$OLD\"/runar-lang-macros = { version = \"$NEW\"/" \
    "$ROOT/packages/runar-rs/Cargo.toml"
  sed_i "s/runar-compiler-rust = { version = \"$OLD\"/runar-compiler-rust = { version = \"$NEW\"/" \
    "$ROOT/packages/runar-rs/Cargo.toml"
  echo "  ✓ packages/runar-rs/Cargo.toml (inter-crate deps)"

  # Go: runar-go requires compilers/go, and release.sh tags both on the release
  # commit, so the required version is the one being released (F-0295).
  # integration/go requires it too and reaches runar-go through a replace: left
  # behind, its GOWORK=off build stops at "updates to go.mod needed".
  local gomod
  for gomod in "$ROOT/packages/runar-go/go.mod" "$ROOT/integration/go/go.mod"; do
    sed_i "s|\(github\.com/icellan/runar/compilers/go\) v$OLD\$|\1 v$NEW|" "$gomod"
    echo "  ✓ ${gomod#"$ROOT"/} (compilers/go requirement)"
  done

  # Regenerate all Cargo.lock files
  sync_locks

  # Python packages
  for f in "${PY_FILES[@]}"; do
    if [ -f "$f" ]; then
      sed_i "s/^version = \"$OLD\"/version = \"$NEW\"/" "$f"
      echo "  ✓ $(echo "$f" | sed "s|$ROOT/||")"
    fi
  done

  # Zig package version
  if [ -f "$ZIG_ZON" ]; then
    sed_i "s/\.version = \"$OLD\"/\.version = \"$NEW\"/" "$ZIG_ZON"
    echo "  ✓ packages/runar-zig/build.zig.zon"
  fi

  # Ruby gem version
  if [ -f "$RUBY_GEMSPEC" ]; then
    sed_i "s/spec\.version.*=.*'$OLD'/spec.version       = '$NEW'/" "$RUBY_GEMSPEC"
    echo "  ✓ packages/runar-rb/runar.gemspec"
  fi

  # Ruby Gemfile.lock files (path gem version). N-080: a literal `runar-lang
  # ($OLD)` match misses a lockfile bundler already normalized to RubyGems'
  # dot-pre-dot spelling (Gem::Version.new("1.0.0-rc.1").to_s ==
  # "1.0.0.pre.rc.1"), silently leaving it at the old version. Match whatever
  # spelling is on disk and always write the RubyGems-canonical one for $NEW.
  local new_rubygems
  new_rubygems=$(printf '%s' "$NEW" | sed -E 's/-/.pre./')
  for lockfile in "$ROOT/packages/runar-rb/Gemfile.lock" \
                  "$ROOT/integration/ruby/Gemfile.lock" \
                  "$ROOT/examples/ruby/Gemfile.lock" \
                  "$ROOT/examples/end2end-example/ruby/Gemfile.lock"; do
    if [ -f "$lockfile" ]; then
      sed_i -E "s/runar-lang \([^)]*\)/runar-lang ($new_rubygems)/g" "$lockfile"
      echo "  ✓ $(echo "$lockfile" | sed "s|$ROOT/||")"
    fi
  done

  # Compiler version strings (schema + per-language identifiers)
  # TS: ARTIFACT_VERSION and DEFAULT_COMPILER_VERSION
  sed_i "s/const ARTIFACT_VERSION = 'runar-v$OLD'/const ARTIFACT_VERSION = 'runar-v$NEW'/" \
    "$ROOT/packages/runar-compiler/src/artifact/assembler.ts"
  sed_i "s/const DEFAULT_COMPILER_VERSION = '$OLD'/const DEFAULT_COMPILER_VERSION = '$NEW'/" \
    "$ROOT/packages/runar-compiler/src/artifact/assembler.ts"
  echo "  ✓ TS compiler version strings"

  # TS assembler tests (hardcoded version expectations)
  sed_i "s/toBe('runar-v$OLD')/toBe('runar-v$NEW')/" \
    "$ROOT/packages/runar-compiler/src/__tests__/assembler.test.ts"
  sed_i "s/toBe('$OLD')/toBe('$NEW')/" \
    "$ROOT/packages/runar-compiler/src/__tests__/assembler.test.ts"
  echo "  ✓ TS assembler test version expectations"

  # Go
  sed_i "s/schemaVersion   = \"runar-v$OLD\"/schemaVersion   = \"runar-v$NEW\"/" \
    "$ROOT/compilers/go/compiler/compiler.go"
  sed_i "s/compilerVersion = \"$OLD-go\"/compilerVersion = \"$NEW-go\"/" \
    "$ROOT/compilers/go/compiler/compiler.go"
  echo "  ✓ Go compiler version strings"

  # Go compiler tests (hardcoded version expectations)
  sed_i "s/runar-v$OLD/runar-v$NEW/g" \
    "$ROOT/compilers/go/compiler/compiler_test.go"
  sed_i "s/runar-v$OLD/runar-v$NEW/g" \
    "$ROOT/compilers/go/compiler/integration_test.go"
  echo "  ✓ Go compiler test version expectations"

  # Rust compiler
  sed_i "s/SCHEMA_VERSION: &str = \"runar-v$OLD\"/SCHEMA_VERSION: \&str = \"runar-v$NEW\"/" \
    "$ROOT/compilers/rust/src/artifact.rs"
  sed_i "s/COMPILER_VERSION: &str = \"$OLD-rust\"/COMPILER_VERSION: \&str = \"$NEW-rust\"/" \
    "$ROOT/compilers/rust/src/artifact.rs"
  echo "  ✓ Rust compiler version strings"

  # Rust compiler tests (hardcoded version expectations)
  sed_i "s/runar-v$OLD/runar-v$NEW/g" \
    "$ROOT/compilers/rust/tests/compiler_tests.rs"
  echo "  ✓ Rust compiler test version expectations"

  # Zig
  sed_i "s/runar-v$OLD/runar-v$NEW/" "$ROOT/compilers/zig/src/codegen/emit.zig"
  sed_i "s/$OLD-zig/$NEW-zig/" "$ROOT/compilers/zig/src/codegen/emit.zig"
  echo "  ✓ Zig compiler version strings"

  # Ruby
  sed_i "s/SCHEMA_VERSION = \"runar-v$OLD\"/SCHEMA_VERSION = \"runar-v$NEW\"/" \
    "$ROOT/compilers/ruby/lib/runar_compiler/compiler.rb"
  sed_i "s/COMPILER_VERSION = \"$OLD-ruby\"/COMPILER_VERSION = \"$NEW-ruby\"/" \
    "$ROOT/compilers/ruby/lib/runar_compiler/compiler.rb"
  echo "  ✓ Ruby compiler version strings"

  # Python
  sed_i "s/SCHEMA_VERSION = \"runar-v$OLD\"/SCHEMA_VERSION = \"runar-v$NEW\"/" \
    "$ROOT/compilers/python/runar_compiler/compiler.py"
  sed_i "s/COMPILER_VERSION = \"$OLD-python\"/COMPILER_VERSION = \"$NEW-python\"/" \
    "$ROOT/compilers/python/runar_compiler/compiler.py"
  echo "  ✓ Python compiler version strings"

  # Python compiler tests (hardcoded version expectations)
  sed_i "s/runar-v$OLD/runar-v$NEW/g" \
    "$ROOT/compilers/python/tests/test_compiler.py"
  echo "  ✓ Python compiler test version expectations"

  # Java tier — Gradle modules + Version.java + READMEs + driver jars + fixture artifacts
  for f in \
    "$ROOT/compilers/java/build.gradle.kts" \
    "$ROOT/packages/runar-java/build.gradle.kts" \
    "$ROOT/examples/java/build.gradle.kts" \
    "$ROOT/examples/end2end-example/java/build.gradle.kts" \
    "$ROOT/integration/java/build.gradle.kts" \
    "$ROOT/conformance/anf-interpreter/drivers/java/build.gradle.kts" \
    "$ROOT/conformance/sdk-output/tools/java-driver/build.gradle.kts"; do
    if [ -f "$f" ]; then
      sed_i "s/version = \"$OLD\"/version = \"$NEW\"/g" "$f"
      sed_i "s/build\.runar:runar-java:$OLD/build.runar:runar-java:$NEW/g" "$f"
      sed_i "s/build\.runar:runar-java-compiler:$OLD/build.runar:runar-java-compiler:$NEW/g" "$f"
    fi
  done
  sed_i "s/VALUE = \"$OLD\"/VALUE = \"$NEW\"/" \
    "$ROOT/compilers/java/src/main/java/runar/compiler/Version.java"
  sed_i "s/build\.runar:runar-java:$OLD/build.runar:runar-java:$NEW/g" \
    "$ROOT/packages/runar-java/README.md"
  sed_i "s|<version>$OLD</version>|<version>$NEW</version>|g" \
    "$ROOT/packages/runar-java/README.md"
  echo "  ✓ Java tier (gradle modules, Version.java, README, driver jars)"

  # SDK-output conformance fixture inputs
  local sdk_inputs
  sdk_inputs="$(find "$ROOT/conformance/sdk-output/tests" -name 'input.json')"
  if [ -n "$sdk_inputs" ]; then
    while IFS= read -r f; do
      sed_i \
        -e "s/\"version\": \"runar-v$OLD\"/\"version\": \"runar-v$NEW\"/" \
        -e "s/\"compilerVersion\": \"$OLD\"/\"compilerVersion\": \"$NEW\"/" "$f"
    done <<< "$sdk_inputs"
  fi
  echo "  ✓ SDK-output conformance fixtures"

  # SDK-output runner (driver jar reference) and Java SDK fixture artifact
  sed_i "s/java-sdk-driver-$OLD-all\.jar/java-sdk-driver-$NEW-all.jar/" \
    "$ROOT/conformance/sdk-output/runner/sdk-runner.ts"
  sed_i \
    -e "s/\"version\": \"runar-v$OLD\"/\"version\": \"runar-v$NEW\"/" \
    -e "s/\"compilerVersion\": \"$OLD\"/\"compilerVersion\": \"$NEW\"/" \
    "$ROOT/packages/runar-java/src/test/resources/artifacts/stateful-counter.runar.json"
  echo "  ✓ SDK-output runner + Java fixture artifact"

  # Ordinals test version expectations (TS / Python / Ruby)
  sed_i "s/compilerVersion: '$OLD'/compilerVersion: '$NEW'/g" \
    "$ROOT/packages/runar-sdk/src/__tests__/ordinals-contract.test.ts"
  sed_i "s/compiler_version='$OLD'/compiler_version='$NEW'/g" \
    "$ROOT/packages/runar-py/tests/test_ordinals.py"
  sed_i "s/'compilerVersion'\([[:space:]]*\)=> '$OLD'/'compilerVersion'\1=> '$NEW'/g" \
    "$ROOT/packages/runar-rb/spec/sdk/ordinals_spec.rb"
  echo "  ✓ Ordinals test version expectations (TS / Python / Ruby)"

  # READMEs that pin a specific tag URL (Zig SDK)
  sed_i "s/runar-zig-v$OLD\.tar\.gz/runar-zig-v$NEW.tar.gz/g" \
    "$ROOT/packages/runar-zig/README.md"
  sed_i "s/SDK is at \*\*v$OLD\*\*/SDK is at **v$NEW**/" \
    "$ROOT/packages/runar-zig/README.md"
  echo "  ✓ Zig README tag URL"

  # Go / Zig SDK pin-test fixtures (hand-written artifact JSON)
  sed_i \
    -e "s/\"runar-v$OLD\"/\"runar-v$NEW\"/" \
    -e "s/\"$OLD-go\"/\"$NEW-go\"/" \
    "$ROOT/packages/runar-go/sdk_unsound_primitives_test.go"
  sed_i \
    -e "s/\"version\": \"runar-v$OLD\"/\"version\": \"runar-v$NEW\"/" \
    -e "s/\"compilerVersion\": \"$OLD\"/\"compilerVersion\": \"$NEW\"/" \
    "$ROOT/packages/runar-go/sdk_codepart_length_pin_test.go"
  sed_i \
    -e "s/\\\\\"version\\\\\":\\\\\"runar-v$OLD\\\\\"/\\\\\"version\\\\\":\\\\\"runar-v$NEW\\\\\"/g" \
    -e "s/\\\\\"compilerVersion\\\\\":\\\\\"$OLD\\\\\"/\\\\\"compilerVersion\\\\\":\\\\\"$NEW\\\\\"/g" \
    "$ROOT/packages/runar-zig/src/sdk_contract.zig"
  echo "  ✓ Go / Zig SDK pin-test fixtures"

  # The six artifacts here are copies or synthetic, so no generator owns them.
  sed_i \
    -e "s/\"version\": \"runar-v$OLD\"/\"version\": \"runar-v$NEW\"/" \
    -e "s/\"compilerVersion\": \"$OLD\"/\"compilerVersion\": \"$NEW\"/" \
    "$ROOT/conformance/sdk-matches-artifact/slot-values.json"

  # F-0086: these fixtures carry the version of the compiler that made them, and
  # CI compares them with a fresh compile. Rebuild the compilers at the new
  # version (regenerate.mjs builds the Go one itself), regenerate, then check
  # that only the version moved and re-pin the provenance entries.
  (cd "$ROOT" && pnpm --filter runar-compiler run build)
  (cd "$ROOT/compilers/zig" && zig build -Doptimize=ReleaseSafe)
  (cd "$ROOT/compilers/java" && ./gradlew jar)
  (cd "$ROOT/conformance/sdk-vertical" && npx tsx generate.ts)
  local gen
  for gen in "$ROOT"/conformance/sdk-call/generate*.ts; do
    (cd "$ROOT/conformance" && npx tsx "sdk-call/${gen##*/}")
  done
  (cd "$ROOT" && npx tsx packages/runar-sdk/scripts/generate-wots-plus-wallet-template.ts)
  (cd "$ROOT" && node conformance/frozen-fixture-sources/regenerate.mjs)
  node "$ROOT/scripts/bump-provenance.mjs" "$OLD" "$NEW"
  echo "  ✓ version-carrying fixtures and their provenance entries"

  # The tree must pass its own check before it is committed and tagged. A
  # separate process, so that the check keeps its own `set -e`.
  bash "$ROOT/scripts/bump-version.sh" --check
  echo ""

  trap - EXIT

  # Commit and tag
  echo "Committing and tagging..."
  # Only the rewrites: the tree was clean of tracked changes on entry (above).
  git -C "$ROOT" add -u
  git -C "$ROOT" commit -m "chore: bump all compiler and package versions to $NEW"
  git -C "$ROOT" tag "v$NEW"
  echo "  ✓ committed and tagged v$NEW"
  echo ""
  echo "Finish the release with:  ./scripts/release.sh $NEW"
}

# --- Entry point ---

case "${1:-}" in
  --sync-locks)
    sync_locks
    ;;
  --check)
    check_versions
    ;;
  --help|-h|"")
    echo "Usage:"
    echo "  $0 <new-version>    Bump all package versions and regenerate locks"
    echo "  $0 --sync-locks     Regenerate all Cargo.lock files (no version change)"
    echo "  $0 --check          Verify all versions are consistent"
    ;;
  -*)
    echo "Unknown flag: $1"
    echo "Run $0 --help for usage."
    exit 1
    ;;
  *)
    bump_version "$1"
    ;;
esac
