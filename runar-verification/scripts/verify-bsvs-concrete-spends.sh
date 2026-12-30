#!/usr/bin/env bash
# Tier 1 Part 2: Cross-check all compiled Rúnar concrete spend transactions against bsv-script-lean (`bsvs`)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${VERIF_DIR}/.." && pwd)"

if [[ ! -x "${VERIF_DIR}/.lake/build/bin/runarVerify" ]]; then
  echo "Building runarVerify..."
  (cd "${VERIF_DIR}" && lake build runarVerify)
fi

cd "${ROOT_DIR}"
npx tsx "${SCRIPT_DIR}/verify-bsvs-concrete-spends.cts"
