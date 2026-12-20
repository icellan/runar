#!/usr/bin/env bash
set -euo pipefail

# Wave 17: Randomized Pass-3 AST -> Pass-6 Script differential & zero-axiom
# certification fuzzer. Builds `frontendVerify` if needed and runs
# `conformance/fuzzer/lean-ast-fuzz.ts`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIF_DIR/.." && pwd)"

if [[ ! -x "$VERIF_DIR/.lake/build/bin/frontendVerify" ]]; then
  (cd "$VERIF_DIR" && lake build frontendVerify)
fi

cd "$REPO_ROOT"
exec pnpm exec tsx conformance/fuzzer/lean-ast-fuzz.ts "$@"
