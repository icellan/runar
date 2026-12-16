#!/usr/bin/env bash
set -euo pipefail

# On-demand Lean 4 translation validation for any `.runar.ts` contract.
# Compiles the contract with the production TypeScript compiler (Fold-ON by
# default, or Fold-OFF with `--disable-constant-folding`) and certifies the
# emitted Bitcoin Script bytes via Lean 4's zero-axiom `runarVerify` binary.
#
# Usage:
#   ./scripts/verify-with-lean.sh path/to/Contract.runar.ts [--disable-constant-folding] [--hex]

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <contract.runar.ts> [runar compile flags...]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIF_DIR/.." && pwd)"

if [[ ! -x "$VERIF_DIR/.lake/build/bin/runarVerify" ]]; then
  (cd "$VERIF_DIR" && lake build runarVerify)
fi

TMP_OUT="$(mktemp -d "${TMPDIR:-/tmp}/runar-verify-lean.XXXXXX")"
trap 'rm -rf "$TMP_OUT"' EXIT

export RUNAR_VERIFY_BIN="$VERIF_DIR/.lake/build/bin/runarVerify"
exec npx tsx "$REPO_ROOT/packages/runar-cli/src/bin.ts" compile "$@" --verify-lean -o "$TMP_OUT"
