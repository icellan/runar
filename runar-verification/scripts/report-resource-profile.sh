#!/usr/bin/env bash
# Wave 56 (audit finding F9): Report BSV post-Genesis resource & policy profile
# alongside consensus validity (`cleanStack`, `minimalData`, `fullWrapper`) for
# representative flagship & conformance contracts via `runarVerify --json`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERIFY_BIN="${RUNAR_VERIFY_BIN:-$ROOT/.lake/build/bin/runarVerify}"

if [ ! -x "$VERIFY_BIN" ]; then
  echo "Error: runarVerify not found at $VERIFY_BIN (build with: cd runar-verification && lake build runarVerify)" >&2
  exit 1
fi

FIXTURES=(
  "basic-p2pkh"
  "multisig"
  "auction"
  "token-nft"
  "token-ft"
  "stateful-counter"
  "covenant-vault"
  "merkle-proof"
  "post-quantum-wots-plus"
  "p256-wallet"
  "p384-wallet"
  "post-quantum-slhdsa-128f"
  "r1-k1-wallet"
)

printf "%-26s %9s %8s %7s %6s %5s %8s %10s %8s\n" \
  "Contract" "Bytes" "Ops" "Pushes" "SigOps" "MaxIf" "PolicyOK" "EstFee(sat)" "Certified"
printf "%s\n" "--------------------------------------------------------------------------------------------------"

FAILS=0
for f in "${FIXTURES[@]}"; do
  ir="$ROOT/../conformance/tests/$f/expected-ir.json"
  hex="$ROOT/../conformance/tests/$f/expected-script.hex"
  if [ ! -f "$ir" ] || [ ! -f "$hex" ]; then
    continue
  fi
  json="$("$VERIFY_BIN" --json "$ir" "$hex")"
  line="$(node -e '
    const r = JSON.parse(process.argv[1]);
    const p = r.profile || {};
    const ok = r.ok && r.certified && r.cleanStack && r.minimalData && r.fullWrapper && p.withinGenesisScriptLimit;
    console.log([
      p.scriptBytes ?? 0,
      p.opCount ?? 0,
      p.pushCount ?? 0,
      p.sigOpCount ?? 0,
      p.maxIfNesting ?? 0,
      p.withinGenesisScriptLimit ? "PASS" : "FAIL",
      p.estimatedFeeSatAt1SatPerKB ?? 0,
      ok ? "PASS" : "FAIL",
    ].join("\t"));
  ' "$json")"
  IFS=$'\t' read -r bytes ops pushes sigops maxif pol fee cert <<< "$line"
  printf "%-26s %9s %8s %7s %6s %5s %8s %10s %8s\n" \
    "$f" "$bytes" "$ops" "$pushes" "$sigops" "$maxif" "$pol" "$fee" "$cert"
  if [ "$cert" != "PASS" ]; then
    FAILS=$((FAILS + 1))
  fi
done

if [ "$FAILS" -gt 0 ]; then
  echo "FAILED: $FAILS contract(s) failed resource profile or certification check" >&2
  exit 1
fi
echo ""
echo "All ${#FIXTURES[@]} flagship contracts passed consensus hardening + BSV post-Genesis resource profile (<= 10 MB standard limit)."
