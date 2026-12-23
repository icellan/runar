#!/usr/bin/env bash
# Wave 73B: Go Compiler Multi-Language Pass 1–3 AST → Lean 4 Verified Pass 4–6 Bridge Runner
# Runs the real Go compiler frontend (ParseSource + Validate + TypeCheck + ExpandFixedArrays +
# InjectContinuationBinding) across all 9 surface languages (.runar.go, .runar.rs, .runar.ts,
# .runar.py, .runar.sol, .runar.move, .runar.rb, .runar.zig, .runar.java) on the conformance
# corpus and verifies exact byte-for-byte parity + zero-axiom certification via Lean `frontendVerify`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${VERIF_DIR}/.." && pwd)"
GO_DIR="${ROOT_DIR}/compilers/go"

cd "${VERIF_DIR}"
if [[ ! -x .lake/build/bin/frontendVerify ]]; then
  echo "Building frontendVerify..."
  lake build frontendVerify
fi

export GOCACHE="${GOCACHE:-/tmp/runar-gocache}"
cd "${GO_DIR}"
exec go run ./cmd/pass3-ast-bridge \
  --conformance-dir "${ROOT_DIR}/conformance/tests" \
  --frontend-verify "${VERIF_DIR}/.lake/build/bin/frontendVerify" \
  "$@"
