#!/usr/bin/env bash
set -euo pipefail

# Fuzzer-backed Model <-> Compiler differential & certification check.
# Builds `runarVerify` if needed and runs `conformance/fuzzer/lean-verify-differential.ts`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIF_DIR/.." && pwd)"

if [[ ! -x "$VERIF_DIR/.lake/build/bin/runarVerify" ]]; then
  (cd "$VERIF_DIR" && lake build runarVerify)
fi

cd "$REPO_ROOT/conformance"
exec npx tsx fuzzer/lean-verify-differential.ts "$@"
