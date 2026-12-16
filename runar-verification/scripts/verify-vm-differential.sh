#!/usr/bin/env bash
set -euo pipefail

# Adversarial Stack/Eval.lean vs. real @bsv/sdk Spend differential test (Wave 13).
# Builds `vmOracle` if needed and runs 75+ adversarial Bitcoin Script vectors
# through both Lean's Stack/Eval.lean VM and @bsv/sdk's Spend consensus engine.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIF_DIR/.." && pwd)"

if [[ ! -x "$VERIF_DIR/.lake/build/bin/vmOracle" ]]; then
  (cd "$VERIF_DIR" && lake build vmOracle)
fi

cd "$REPO_ROOT"
exec npx tsx "$SCRIPT_DIR/vm-differential-bsv.cts" "$@"
