#!/usr/bin/env bash
# Wave 14: End-to-End Real TS Pass-3 AST -> Lean Verified Pass 4-6 Bridge Runner
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${VERIF_DIR}/.." && pwd)"

cd "${VERIF_DIR}"
if [[ ! -x .lake/build/bin/frontendVerify ]]; then
  echo "Building frontendVerify..."
  lake build frontendVerify
fi

cd "${ROOT_DIR}"
exec npx --no-install tsx "${VERIF_DIR}/scripts/frontend-ast-bridge.cts" "$@"
