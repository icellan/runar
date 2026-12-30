#!/usr/bin/env bash
# Mirror of the `runar-verification` CI job (Lean 4). Builds runar-verification/
# and runs the goldenLoad / roundtrip / pipelineConformance / pipelineGolden
# gates against the checked-in conformance fixtures. The exact count is not
# hardcoded here: it is pinned inside the gate itself (`expectedFixtureTotal`
# in runar-verification/tests/PipelineGolden.lean, compile-time-checked against
# `trackedFixtures.length`), so it cannot drift out of sync with reality.
#
# Local devs without elan on PATH can set RUNAR_LEAN_STRICT=0 (default) to
# print a notice and skip; set RUNAR_LEAN_STRICT=1 to mirror CI's hard-fail
# behaviour. RUNAR_LEAN_INSTALL=1 installs elan first if there is none, as CI
# does. Keep this script and the runar-verification CI job in sync —
# steps added in CI must be reflected here so `pnpm test:ci` does not drift.
set -e
cd "$(dirname "$0")/.."

# Same as ci.yml's "Install elan" step. CI starts without elan; a dev machine is
# only changed when asked (RUNAR_LEAN_INSTALL=1), and never when elan is there.
if [ "${RUNAR_LEAN_INSTALL:-0}" = "1" ] && ! command -v lake >/dev/null 2>&1; then
  if ! command -v elan >/dev/null 2>&1 && [ ! -x "$HOME/.elan/bin/elan" ]; then
    # The installer appends to $GITHUB_PATH, which only a CI runner sets.
    GITHUB_PATH="${GITHUB_PATH:-/dev/null}" bash .github/scripts/install-elan.sh
  fi
  export PATH="$HOME/.elan/bin:$PATH"
fi

if ! command -v lake >/dev/null 2>&1; then
  if [ "${RUNAR_LEAN_STRICT:-0}" = "1" ]; then
    echo "::error::lean-verify: lake (elan) not on PATH; required when RUNAR_LEAN_STRICT=1" >&2
    exit 1
  fi
  echo "lean-verify: skipping (lake not on PATH; install elan to enable)" >&2
  exit 0
fi

cd runar-verification
# Same as ci.yml's runar-verification "Build" step: runar-verification's own
# lean-verify.sh builds every tracked module in one `lake build`.
./scripts/lean-verify.sh
lake build pipelineGolden goldenLoad roundtrip pipelineConformance wotsPlusKat cryptoSpecKat foldParity runarVerify controlFlowVerify frontendVerify vmOracle
./scripts/check-tcb-drift.sh

GOLDENLOAD_OUT="$(mktemp -t goldenload.XXXXXX)"
trap 'rm -f "$GOLDENLOAD_OUT"' EXIT
lake env ./.lake/build/bin/goldenLoad > "$GOLDENLOAD_OUT"
cat "$GOLDENLOAD_OUT"

# DOC-003 drift guard (mirrors the CI step of the same name): README.md's
# "Conformance fixtures discovered" count is hand-written and goes stale when
# fixtures are added; fail if it disagrees with goldenLoad's runtime count.
found=$(grep -oE 'found [0-9]+ expected-ir.json files' "$GOLDENLOAD_OUT" | grep -oE '[0-9]+' | head -n1)
if [ -z "$found" ]; then
  echo "lean-verify: FAIL: could not parse 'found N' from goldenLoad output" >&2
  exit 1
fi
readme=$(grep -E 'Conformance fixtures discovered' README.md | grep -oE '[0-9]+/[0-9]+' | head -n1 | cut -d/ -f1)
if [ "$found" != "$readme" ]; then
  echo "lean-verify: FAIL: README 'Conformance fixtures discovered' ($readme) != goldenLoad runtime count ($found)." >&2
  echo "       Update runar-verification/README.md status table to $found/$found." >&2
  exit 1
fi

lake env ./.lake/build/bin/roundtrip
./scripts/run-pipeline-conformance.sh
lake env ./.lake/build/bin/pipelineGolden
lake env ./.lake/build/bin/wotsPlusKat
lake env ./.lake/build/bin/cryptoSpecKat
lake env ./.lake/build/bin/foldParity
lake env ./.lake/build/bin/runarVerify --self-test
lake env ./.lake/build/bin/controlFlowVerify
lake env ./.lake/build/bin/frontendVerify
lake env ./.lake/build/bin/vmOracle --self-test
# Wave 87: Cross-tier bridges (mirrors `runar-verification-cross-tier` in ci.yml)
./scripts/verify-control-flow-suite.sh
./scripts/verify-vm-differential.sh
./scripts/verify-go-frontend-ast.sh
(cd .. && RUNAR_REQUIRE_LEAN_VERIFY=1 pnpm --filter runar-sdk exec vitest run src/__tests__/lean-certificate.test.ts)
