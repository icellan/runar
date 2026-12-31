#!/usr/bin/env bash
set -euo pipefail

# Usage: ./scripts/publish-all.sh [--dry-run | --preflight] [--skip rust|python|ruby]...
# Publishes all packages in the correct dependency order.
# Assumes versions are already bumped, committed, tagged, and pushed.
#
# --- Fail closed on a missing publish tool (F-0119) --------------------------
# Every tool a registry upload needs (cargo; twine and `python3 -m build`;
# gem) is checked BEFORE anything is built or published, and a missing one is
# fatal, naming every missing tool at once. It used to print "Warning: ...
# skipping" and publish npm anyway, so a machine without one toolchain shipped
# a release with whole language tiers silently absent (and a missing
# `python3 -m build` was not checked at all: it died after npm and crates.io
# were already published). To publish without a tier anyway, say so:
# `--skip rust`, `--skip python`, `--skip ruby` (repeatable). A skipped tier is
# announced in the pre-flight and again at the end.
#
# --- --preflight (F-0298) ----------------------------------------------------
# Runs only the publish-tool and npm-login checks, for real, and exits. It
# needs no release tag, asks for no OTP, and builds and uploads nothing.
# scripts/release.sh runs it before it bumps, tags or pushes: otherwise a
# missing twine is discovered only once the release tags are public. crates.io,
# PyPI and RubyGems credentials are NOT checked.
#
# --- Re-runs and duplicates (F-0299) -----------------------------------------
# A re-run skips what is already published, but a "duplicate version" message
# only ever excuses the one artifact it is about, never a batch: twine and cargo
# are called once per file / crate, and any failure of the npm batch is fatal.
#
# --- npm dist-tag for prereleases (F-0119) -----------------------------------
# A version with a prerelease part (1.0.0-rc.1) is published with
# `--tag <identifier>` (the leading letters of the first prerelease
# identifier: rc, beta, alpha, ...; `next` when there are none, e.g. 1.0.0-1),
# so it never becomes the `latest` that a plain `npm install` resolves. Build
# metadata (+...) is ignored. A stable version passes no --tag.
#
# --- --dry-run is a PLAN PRINTER --------------------------------------------
# It prints every command prefixed `[dry-run] ` and executes none of them —
# same contract as scripts/release.sh. It deliberately does NOT shell out to
# `npm publish --dry-run` / `cargo publish --dry-run` any more: those reach the
# registry (and `cargo publish --dry-run` does a full verification build), so
# the one mode meant to be safe to run and to test was neither offline nor
# fast. The trade-off is that --dry-run no longer proves the tarballs pack;
# `pnpm -r pack` / `cargo package` do that on their own when you want it.
#
# --- Tier coverage -----------------------------------------------------------
# Seven tiers ship, and README.md advertises an install command for each. Only
# four of them have an automated publish path here, so the other three are
# reported explicitly at the end rather than being silently absent — an
# omission nobody can see is how `gem install runar-lang` came to be documented
# for a gem that was never pushed.
#
#   npm       TypeScript packages         pnpm -r publish
#   crates.io Rust crates                 cargo publish (dependency order)
#   PyPI      Python packages             twine upload
#   RubyGems  packages/runar-rb           gem push
#   git tags  Go modules                  pushed by scripts/release.sh
#   (none)    Zig package                 no registry; used from a checkout of the tag
#   (none)    Java packages               no maven-publish configuration yet
#                                         (docs/java-tier-plan.md, open Q2)

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRY_RUN=""
PREFLIGHT=""
SKIP_RUST=0
SKIP_PYTHON=0
SKIP_RUBY=0
usage() {
  echo "Usage: $0 [--dry-run | --preflight] [--skip rust|python|ruby]..." >&2
  exit 1
}
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --preflight) PREFLIGHT=1 ;;
    --skip)
      [ $# -ge 2 ] || usage
      case "$2" in
        rust) SKIP_RUST=1 ;;
        python) SKIP_PYTHON=1 ;;
        ruby) SKIP_RUBY=1 ;;
        *) echo "Error: --skip takes rust, python or ruby (got '$2')." >&2; usage ;;
      esac
      shift ;;
    *) usage ;;
  esac
  shift
done
if [ -n "$DRY_RUN" ] && [ -n "$PREFLIGHT" ]; then
  echo "Error: --dry-run and --preflight are mutually exclusive." >&2
  usage
fi
if [ -n "$DRY_RUN" ]; then
  echo "=== DRY RUN — no command below is executed ==="
  echo ""
fi

# Every registry-touching command goes through run_in (or the per-tier helpers
# below). In --dry-run they are printed and not executed.
# Confirmation lines. In --dry-run nothing happened, so do not claim it did.
ok() {
  if [ -n "$DRY_RUN" ]; then
    echo "  (dry run: $*  — not performed)"
  else
    echo "  ✓ $*"
  fi
}

run_in() {
  local dir="$1"; shift
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] (cd $dir && $*)"
  else
    ( cd "$dir" && "$@" )
  fi
}

VERSION=$(grep '"version"' "$ROOT/package.json" | head -1 | sed 's/.*"version": "\([^"]*\)".*/\1/')
# A pre-flight runs before the bump, so the checkout still has the old version.
RELEASE_LABEL="v$VERSION"
if [ -n "$PREFLIGHT" ]; then
  RELEASE_LABEL="this release"
  echo "Publisher pre-flight only: nothing is built or published"
else
  echo "Publishing v$VERSION"
fi

# npm dist-tag: see the header. Strip build metadata, then look for a
# prerelease part.
NPM_DIST_TAG=""
version_core="${VERSION%%+*}"
case "$version_core" in
  *-*)
    pre_ident="${version_core#*-}"
    pre_ident="${pre_ident%%.*}"
    NPM_DIST_TAG="next"
    if [[ "$pre_ident" =~ ^([A-Za-z]+) ]] && [ "${BASH_REMATCH[1]}" != "latest" ]; then
      NPM_DIST_TAG="${BASH_REMATCH[1]}"
    fi
    echo "  prerelease: npm dist-tag '$NPM_DIST_TAG' (not latest)"
    ;;
esac
echo ""

# --- Release checkout (F-0088) ---
# Everything below builds from this checkout and uploads the result as
# v$VERSION, so the checkout must BE v$VERSION: HEAD at the commit the tag
# names, with no uncommitted change to a tracked file. Untracked files are
# tolerated: the release gates leave scratch output behind (e.g.
# conformance/sdk-vertical/.tmp/) and the builds below write ignored outputs.
echo "=== Release checkout ==="
if [ -n "$PREFLIGHT" ]; then
  echo "  (not checked: the release is not tagged yet)"
elif [ -n "$DRY_RUN" ]; then
  echo "[dry-run] require HEAD == v$VERSION^{commit} and no tracked changes  # abort otherwise"
else
  if ! tag_commit=$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/v$VERSION^{commit}"); then
    echo "Error: tag v$VERSION does not exist; publish only a tagged release." >&2
    exit 1
  fi
  head_commit=$(git -C "$ROOT" rev-parse HEAD)
  if [ "$head_commit" != "$tag_commit" ]; then
    echo "Error: HEAD ($head_commit) is not the commit tagged v$VERSION ($tag_commit)." >&2
    echo "  Check out v$VERSION before publishing it." >&2
    exit 1
  fi
  dirty=$(git -C "$ROOT" status --porcelain --untracked-files=no)
  if [ -n "$dirty" ]; then
    echo "Error: the v$VERSION checkout has uncommitted changes to tracked files:" >&2
    echo "$dirty" >&2
    exit 1
  fi
  echo "  ✓ HEAD is v$VERSION ($tag_commit), no tracked changes"
fi
echo ""

# --- Pre-flight checks ---
# Everything here runs before the OTP prompt, the build and any upload. In
# --dry-run the checks only report; a missing tool must not stop you from
# inspecting the plan. In a real publish a missing tool for any tier that was
# not explicitly --skip'ed is fatal (F-0119): no tier is ever dropped silently.
echo "=== Pre-flight checks ==="

[ "$SKIP_RUST" = "1" ]   && echo "  ! Rust crates SKIPPED by --skip rust: crates.io will not get $RELEASE_LABEL"
[ "$SKIP_PYTHON" = "1" ] && echo "  ! Python packages SKIPPED by --skip python: PyPI will not get $RELEASE_LABEL"
[ "$SKIP_RUBY" = "1" ]   && echo "  ! Ruby gem SKIPPED by --skip ruby: RubyGems will not get $RELEASE_LABEL"

MISSING=""
missing() { MISSING="$MISSING
    - $1"; }
command -v npm >/dev/null 2>&1 || missing "npm (npm)"
command -v pnpm >/dev/null 2>&1 || missing "pnpm (npm)"
if [ "$SKIP_RUST" = "0" ]; then
  command -v cargo >/dev/null 2>&1 || missing "cargo (crates.io; --skip rust)"
fi
if [ "$SKIP_PYTHON" = "0" ]; then
  if ! command -v python3 >/dev/null 2>&1; then
    missing "python3 (PyPI; --skip python)"
  else
    if ! command -v twine >/dev/null 2>&1 && ! python3 -m twine --version >/dev/null 2>&1; then
      missing "twine (PyPI; pip3 install twine; --skip python)"
    fi
    python3 -m build --version >/dev/null 2>&1 || missing "python3 -m build (PyPI; pip3 install build; --skip python)"
  fi
fi
if [ "$SKIP_RUBY" = "0" ]; then
  command -v gem >/dev/null 2>&1 || missing "gem (RubyGems; --skip ruby)"
fi

if [ -n "$DRY_RUN" ]; then
  echo "  (dry run: credential and toolchain checks reported, not enforced)"
  [ -z "$MISSING" ] || echo "  ! missing publish tools:$MISSING"
else
  if [ -n "$MISSING" ]; then
    echo "Error: missing publish tools; nothing has been built or published:$MISSING" >&2
    echo "  Install them, or drop a tier consciously with --skip rust|python|ruby." >&2
    exit 1
  fi
  if ! npm whoami &>/dev/null; then
    echo "Error: not logged in to npm. Run: npm adduser"
    exit 1
  fi
  echo "  ✓ npm authenticated"
  [ "$SKIP_RUST" = "0" ]   && echo "  ✓ cargo available"
  [ "$SKIP_PYTHON" = "0" ] && echo "  ✓ twine and python3 -m build available"
  [ "$SKIP_RUBY" = "0" ]   && echo "  ✓ gem available"
fi

if [ -n "$PREFLIGHT" ]; then
  echo "  ✓ publisher pre-flight passed"
  exit 0
fi

# --- Prompt for npm OTP ---
NPM_OTP=""
if [ -z "$DRY_RUN" ]; then
  read -rp "Enter npm OTP code: " NPM_OTP
  if [ -z "$NPM_OTP" ]; then
    echo "Error: OTP is required for publishing"
    exit 1
  fi
fi

echo ""

# --- Build all ---
echo "=== Building all packages ==="
run_in "$ROOT" pnpm run build
ok "TypeScript packages built"

if [ "$SKIP_RUST" = "0" ]; then
  run_in "$ROOT/compilers/rust" cargo build --release
  ok "Rust compiler built"
fi

echo ""

# --- Publish npm packages ---
echo "=== Publishing npm packages ==="
# An array, not a string: an empty "$OTP_FLAG" would pass a bogus empty
# argument, and an unquoted $OTP_FLAG is a word-splitting bug waiting for an
# OTP with a shell metacharacter in it.
npm_publish_args=(-r publish --access public --no-git-checks)
if [ -n "$NPM_DIST_TAG" ]; then
  npm_publish_args+=(--tag "$NPM_DIST_TAG")
fi
if [ -n "$NPM_OTP" ]; then
  npm_publish_args+=(--otp "$NPM_OTP")
fi

if [ -n "$DRY_RUN" ]; then
  echo "[dry-run] (cd $ROOT && pnpm ${npm_publish_args[*]})"
else
  cd "$ROOT"
  # pnpm skips every package whose version the registry already has, so a re-run
  # of a finished batch exits 0. It stops at the first package that fails, so a
  # failure, a "previously published" one included, leaves the rest unpublished.
  if output=$(pnpm "${npm_publish_args[@]}" 2>&1); then
    echo "$output"
  else
    echo "$output" >&2
    echo "Error: the npm batch did not complete; some packages may be unpublished." >&2
    echo "  Re-run this script: packages already on the registry are skipped." >&2
    exit 1
  fi
fi
ok "npm packages published"
echo ""

# --- Publish Rust crates (order matters: deps first) ---
# Tolerate "already exists" so re-runs don't abort before later stages.
cargo_publish() {
  local dir="$1"
  local output
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] (cd $dir && cargo publish)"
    return 0
  fi
  cd "$dir"
  if output=$(cargo publish 2>&1); then
    return 0
  elif echo "$output" | grep -q "already exists"; then
    echo "  (already published, skipping)"
    return 0
  else
    echo "$output" >&2
    return 1
  fi
}

wait_for_index() {
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] sleep 30  # wait for the crates.io index"
  else
    echo "  Waiting for crates.io index..."
    sleep 30
  fi
}

if [ "$SKIP_RUST" = "0" ]; then
  echo "=== Publishing Rust crates ==="

  echo "  1/3 runar-compiler-rust (compilers/rust)"
  cargo_publish "$ROOT/compilers/rust"
  wait_for_index

  echo "  2/3 runar-lang-macros (packages/runar-rs-macros)"
  cargo_publish "$ROOT/packages/runar-rs-macros"
  wait_for_index

  echo "  3/3 runar-lang (packages/runar-rs)"
  cargo_publish "$ROOT/packages/runar-rs"

  ok "Rust crates published"
  echo ""
fi

# --- Publish Python packages ---
if [ "$SKIP_PYTHON" = "0" ]; then
  echo "=== Publishing Python packages ==="

  TWINE_CMD="twine"
  if ! command -v twine &>/dev/null; then
    TWINE_CMD="python3 -m twine"
  fi

  for pkg in "$ROOT/packages/runar-py" "$ROOT/compilers/python"; do
    name=$(basename "$pkg")
    echo "  Publishing $name..."
    if [ -n "$DRY_RUN" ]; then
      echo "[dry-run] (cd $pkg && rm -rf dist/ && python3 -m build && $TWINE_CMD upload dist/<file>)  # one upload per file"
      continue
    fi
    cd "$pkg"
    rm -rf dist/
    python3 -m build
    for dist_file in dist/*; do
      if output=$($TWINE_CMD upload "$dist_file" 2>&1); then
        echo "$output"
      elif echo "$output" | grep -q "already exists"; then
        echo "  ($dist_file already published, skipping)"
      else
        # `return 1` used to live here. In a script body — not a function —
        # bash answers "return: can only `return' from a function or sourced
        # script" and exits 1 anyway, so the operator saw a shell diagnostic
        # instead of the twine error. Say what we mean.
        echo "$output" >&2
        exit 1
      fi
    done
  done

  ok "Python packages published"
  echo ""
fi

# --- Publish the Ruby gem ---
# README.md documents `gem install runar-lang`, and scripts/bump-version.sh
# bumps packages/runar-rb/runar.gemspec on every release — but nothing here
# ever pushed it. The gem file name is whatever RubyGems normalises the
# gemspec version to (1.0.0-rc.1 becomes 1.0.0.pre.rc.1), so take the artifact
# `gem build` actually produced rather than guessing it from $VERSION.
gem_publish() {
  local dir="$1" gemfile
  if [ -n "$DRY_RUN" ]; then
    echo "[dry-run] (cd $dir && rm -f ./*.gem && gem build runar.gemspec && gem push <built>.gem)"
    return 0
  fi
  cd "$dir"
  rm -f ./*.gem
  gem build runar.gemspec
  gemfile=$(find . -maxdepth 1 -name '*.gem' | head -1)
  if [ -z "$gemfile" ]; then
    echo "Error: gem build produced no .gem in $dir" >&2
    return 1
  fi
  local output
  if output=$(gem push "$gemfile" 2>&1); then
    echo "$output"
  elif echo "$output" | grep -qi "has already been pushed\|already exists"; then
    echo "  (already published, skipping)"
  else
    echo "$output" >&2
    return 1
  fi
}

if [ "$SKIP_RUBY" = "0" ]; then
  echo "=== Publishing Ruby gem ==="
  echo "  runar-lang (packages/runar-rb)"
  gem_publish "$ROOT/packages/runar-rb"
  ok "Ruby gem published"
  echo ""
fi

# --- Tiers published by git tag, or not published at all ---------------------
# Printed unconditionally, in both modes. Three of the seven tiers have no
# package upload; that is a fact about the release, not a reason to omit them.
echo "=== Go modules (git tags) ==="
echo "  Go modules are published via git tags, pushed by scripts/release.sh:"
echo "    compilers/go/v$VERSION"
echo "    packages/runar-go/v$VERSION"
echo "  Not verified: that \`go get\` resolves them. See packages/runar-go/README.md"
echo "  for the supported build path."
echo ""

echo "=== Zig package (git tags) — no package upload ==="
echo "  Zig has no central package registry and the repository root is not a Zig"
echo "  package, so no archive URL can be fetched. packages/runar-zig is used as"
echo "  a path dependency on a checkout of the v$VERSION tag."
echo ""

echo "=== Java packages — NOT PUBLISHED ==="
echo "  packages/runar-java and compilers/java have their version bumped to"
echo "  v$VERSION by scripts/bump-version.sh, but neither build.gradle.kts"
echo "  applies maven-publish, so there is no artifact to push. README.md"
echo "  advertises \`implementation(\"build.runar:runar-java\")\`, which will"
echo "  not resolve until a publishing target is chosen — see"
echo "  docs/java-tier-plan.md, open question 2 (Maven Central vs GitHub"
echo "  Packages). This line exists so the gap is visible at release time."
echo ""

if [ "$SKIP_RUST$SKIP_PYTHON$SKIP_RUBY" != "000" ]; then
  echo "=== SKIPPED by operator (--skip) ==="
  [ "$SKIP_RUST" = "1" ]   && echo "  Rust crates SKIPPED: crates.io does not have v$VERSION"
  [ "$SKIP_PYTHON" = "1" ] && echo "  Python packages SKIPPED: PyPI does not have v$VERSION"
  [ "$SKIP_RUBY" = "1" ]   && echo "  Ruby gem SKIPPED: RubyGems does not have v$VERSION"
  echo ""
fi

echo "=== All done ==="
