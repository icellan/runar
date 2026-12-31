#!/usr/bin/env bash
# Wave 91: Live Multi-SDK `buildLeanDeployedVerifySpec` → Lean `runarVerify --verify-deployed` Bridge
# Runs real SDK tests across TypeScript, Go, Rust, Python, Ruby, Java (and Zig when Zig 0.16 is on PATH)
# with `RUNAR_VERIFY_BIN` pointing at the compiled Lean `runarVerify` binary, verifying both:
#   1. Nested 2D FixedArray state derivation + constructor/codesep/codePartLen patching + tamper rejection
#   2. Full IR + universal `parametric-ctor` certification on real `conformance/tests/basic-p2pkh`
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${VERIF_DIR}/.." && pwd)"
BIN="${RUNAR_VERIFY_BIN:-${VERIF_DIR}/.lake/build/bin/runarVerify}"

if [[ ! -x "${BIN}" ]]; then
  echo "Building runarVerify..."
  (cd "${VERIF_DIR}" && lake build runarVerify)
fi

export RUNAR_VERIFY_BIN="${BIN}"
export RUNAR_REQUIRE_LEAN_VERIFY=1

echo "=== [1/7] TypeScript SDK (runar-sdk) live --verify-deployed ==="
(cd "${ROOT_DIR}" && pnpm --filter runar-sdk exec vitest run src/__tests__/lean-certificate.test.ts)

echo "=== [2/7] Go SDK (runar-go) live --verify-deployed ==="
(cd "${ROOT_DIR}/packages/runar-go" && GOCACHE="${GOCACHE:-/tmp/runar-gocache}" go test -v -run "TestBuildLeanDeployedVerifySpecWave89" .)

echo "=== [3/7] Rust SDK (runar-rs) live --verify-deployed ==="
(cd "${ROOT_DIR}/packages/runar-rs" && cargo test --lib test_build_lean_deployed_verify_spec_fixed_array -- --nocapture)

echo "=== [4/7] Python SDK (runar-py) live --verify-deployed ==="
(
  cd "${ROOT_DIR}/packages/runar-py"
  if command -v pytest >/dev/null 2>&1; then
    PYTHONPATH=. pytest tests/test_lean_certificate.py -v
  else
    PYTHONPATH=. python3 -m pytest tests/test_lean_certificate.py -v
  fi
)

echo "=== [5/7] Ruby SDK (runar-rb) live --verify-deployed ==="
(
  cd "${ROOT_DIR}/packages/runar-rb"
  if command -v bundle >/dev/null 2>&1 && bundle exec rspec --version >/dev/null 2>&1; then
    bundle exec rspec spec/lean_certificate_spec.rb
  else
    RSPEC_BIN="$(command -v rspec || echo /opt/homebrew/lib/ruby/gems/4.0.0/bin/rspec)"
    "${RSPEC_BIN}" spec/lean_certificate_spec.rb
  fi
)

echo "=== [6/7] Java SDK (runar-java) live --verify-deployed ==="
(cd "${ROOT_DIR}/packages/runar-java" && ./gradlew test --tests runar.lang.sdk.LeanCertificateVerifierTest --no-daemon)

TESTED_SDKS=6
if command -v zig >/dev/null 2>&1 && zig version 2>/dev/null | grep -q '^0\.16\.'; then
  echo "=== [7/7] Zig 0.16 SDK (runar-zig) live --verify-deployed ==="
  (cd "${ROOT_DIR}/packages/runar-zig" && zig build test)
  TESTED_SDKS=7
elif [[ "${RUNAR_REQUIRE_ZIG_SDK:-0}" == "1" ]]; then
  echo "FAIL: RUNAR_REQUIRE_ZIG_SDK=1 but Zig 0.16 is not on PATH (found: $(zig version 2>/dev/null || echo none))" >&2
  exit 1
else
  echo "=== [7/7] Zig 0.16 SDK (runar-zig): skipped locally (requires Zig 0.16; found: $(zig version 2>/dev/null || echo none)) ==="
fi

echo "PASS: Live SDK → Lean runarVerify --verify-deployed bridge succeeded across ${TESTED_SDKS}/7 tested SDKs."
