#!/usr/bin/env bash
set -euo pipefail

# Control-Flow & Private-Function Verification Suite (Wave 8).
# Builds `runarVerify` if needed and compiles + certifies 14 complex
# control-flow / multi-level private-helper `.runar.ts` contracts (plus
# 1 negative anti-regression guard for Bug B) in BOTH fold-OFF and fold-ON.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIF_DIR/.." && pwd)"

if [[ ! -x "$VERIF_DIR/.lake/build/bin/runarVerify" ]]; then
  (cd "$VERIF_DIR" && lake build runarVerify)
fi

cd "$REPO_ROOT"
exec npx tsx "$SCRIPT_DIR/control-flow-suite.cts" "$@"
