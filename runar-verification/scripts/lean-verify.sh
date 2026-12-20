#!/usr/bin/env bash
# lean-verify.sh — build every tracked Lean module in runar-verification.
#
# `lake build` on the default target only checks the import closure rooted at
# `RunarVerification.lean`. This script also builds standalone test modules
# under `tests/` and any future tracked Lean file that is not imported by the
# root module, so stale proof sketches cannot silently survive.
#
# NOTE: this script BUILDS the modules only — it does not RUN
# `lake exe pipelineConformance`, which overflows the C stack at the macOS
# default `ulimit -s` (8 MB) on the multi-MB crypto fixtures. Run that
# binary via `scripts/run-pipeline-conformance.sh`, which raises the
# main-thread stack limit (`ulimit -s unlimited` / 65520 KiB) first.
#
# Run from anywhere.

set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
root_dir="$(cd "$script_dir/.." && pwd)"
pkg_name="$(basename "$root_dir")"

cd "$root_dir"

lean_files=()

if repo_root="$(git -C "$root_dir" rev-parse --show-toplevel 2>/dev/null)"; then
  while IFS= read -r path; do
    path="${path#"$pkg_name"/}"
    if [ "$path" = "lakefile.lean" ]; then
      continue
    fi
    lean_files+=("$path")
  done < <(git -C "$repo_root" ls-files "$pkg_name/*.lean" "$pkg_name/**/*.lean")
else
  while IFS= read -r path; do
    path="${path#./}"
    if [ "$path" = "lakefile.lean" ]; then
      continue
    fi
    lean_files+=("$path")
  done < <(find . -path './.lake' -prune -o -name '*.lean' -type f -print | sort)
fi

if [ "${#lean_files[@]}" -eq 0 ]; then
  echo "lean-verify.sh: no Lean modules found" >&2
  exit 1
fi

modules=()
for path in "${lean_files[@]}"; do
  module="${path%.lean}"
  module="${module//\//.}"
  modules+=("$module")
done

echo "==> lean-verify.sh: building ${#modules[@]} tracked Lean modules"
build_log="$(mktemp "${TMPDIR:-/tmp}/runar-lean-verify.XXXXXX")"
trap 'rm -f "$build_log"' EXIT

if ! lake build "${modules[@]}" 2>&1 | tee "$build_log"; then
  exit 1
fi

# Wave 50 zero-warning CI ratchet: fail if Lean emits ANY warning in RunarVerification/ or tests/.
warn_lines="$(grep -E '^warning: (RunarVerification|tests)/' "$build_log" || true)"
if [ -n "$warn_lines" ]; then
  echo "" >&2
  echo "lean-verify.sh: FAIL — zero-warning ratchet violated:" >&2
  echo "$warn_lines" >&2
  exit 1
fi
echo "==> lean-verify.sh: 0 warnings across ${#modules[@]} modules"
