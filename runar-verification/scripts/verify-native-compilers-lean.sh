#!/usr/bin/env bash
# Wave 92: Live Multi-Compiler `--verify-lean` End-to-End Bridge (All 7 Production Compilers)
# Compiles real native-surface conformance contracts through TypeScript, Go, Rust, Python, Ruby,
# Java (and Zig when Zig 0.16 is available) with `--verify-lean` against the built Lean 4
# `runarVerify` binary, verifying:
#   1. Exact byte-for-byte match against checked-in `conformance/tests/<fixture>/expected-script.hex`
#   2. Valid zero-axiom Lean proof certificate (`compilerAxioms=0`, `nativeDecideInTCB=false`, `scriptSha256`)
#   3. Universal certification (`deployment` is `"direct"` or `"parametric-ctor"`, zero `"canonical-ctor"`)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIF_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${VERIF_DIR}/.." && pwd)"
BIN="${RUNAR_VERIFY_BIN:-${VERIF_DIR}/.lake/build/bin/runarVerify}"

if [[ ! -x "${BIN}" ]]; then
  echo "Building runarVerify..."
  (cd "${VERIF_DIR}" && lake build runarVerify)
fi

export RUNAR_VERIFY_BIN="${BIN}"
TMP_DIR="$(mktemp -d -t runar-native-lean.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

FIXTURES=(
  "basic-p2pkh:P2PKH"
  "stateful-counter:Counter"
  "stateful:Stateful"
  "multisig:MultiSig2of3"
  "if-else:IfElse"
  "if-without-else:IfWithoutElse"
  "bounded-loop:BoundedLoop"
  "arithmetic:Arithmetic"
  "boolean-logic:BooleanLogic"
  "sha256-compress:Sha256CompressTest"
)

check_artifact() {
  local tier="$1"
  local fixture="$2"
  local art_path="$3"
  local exp_hex_path="${ROOT_DIR}/conformance/tests/${fixture}/expected-script.hex"
  node -e '
    const fs = require("fs");
    const crypto = require("crypto");
    const [tier, fixture, artPath, expHexPath] = process.argv.slice(1);
    const art = JSON.parse(fs.readFileSync(artPath, "utf8"));
    const expHex = fs.readFileSync(expHexPath, "utf8").trim().toLowerCase();
    const gotHex = (art.script || "").trim().toLowerCase();
    if (gotHex !== expHex) {
      console.error(`FAIL [${tier}/${fixture}]: script hex mismatch (got ${gotHex.length/2}B vs expected ${expHex.length/2}B)`);
      process.exit(1);
    }
    const cert = art.leanCertificate;
    if (!cert) {
      console.error(`FAIL [${tier}/${fixture}]: missing leanCertificate`);
      process.exit(1);
    }
    const wantSha = crypto.createHash("sha256").update(Buffer.from(gotHex, "hex")).digest("hex");
    if (cert.compilerAxioms !== 0 || cert.nativeDecideInTCB !== false) {
      console.error(`FAIL [${tier}/${fixture}]: invalid TCB in leanCertificate: ${JSON.stringify(cert)}`);
      process.exit(1);
    }
    if (cert.scriptSha256 && cert.scriptSha256.toLowerCase() !== wantSha) {
      console.error(`FAIL [${tier}/${fixture}]: scriptSha256 mismatch`);
      process.exit(1);
    }
    if (cert.deployment !== "direct" && cert.deployment !== "parametric-ctor") {
      console.error(`FAIL [${tier}/${fixture}]: expected universal direct/parametric-ctor, got ${cert.deployment}`);
      process.exit(1);
    }
    console.log(`  OK [${tier}/${fixture}] ${gotHex.length/2}B deployment=${cert.deployment} theorem=${cert.theorem}`);
  ' "${tier}" "${fixture}" "${art_path}" "${exp_hex_path}"
}

resolve_source() {
  local fixture="$1"
  local ext="$2"
  node -e '
    const fs = require("fs");
    const path = require("path");
    const [rootDir, fixture, ext] = process.argv.slice(1);
    const fDir = path.join(rootDir, "conformance", "tests", fixture);
    const srcJson = path.join(fDir, "source.json");
    if (fs.existsSync(srcJson)) {
      const m = JSON.parse(fs.readFileSync(srcJson, "utf8")).sources || {};
      if (m[ext]) {
        const p = path.resolve(fDir, m[ext]);
        if (fs.existsSync(p)) { process.stdout.write(p); process.exit(0); }
      }
    }
    const entries = fs.readdirSync(fDir).filter(x => x.endsWith(ext));
    if (entries.length > 0) {
      process.stdout.write(path.join(fDir, entries[0]));
      process.exit(0);
    }
    console.error(`Missing ${ext} source for fixture ${fixture}`);
    process.exit(1);
  ' "${ROOT_DIR}" "${fixture}" "${ext}"
}

PASSED=0

echo "=== [1/6] Go compiler (--verify-lean on .runar.go) ==="
GO_BIN="${TMP_DIR}/runar-go"
(cd "${ROOT_DIR}/compilers/go" && GOCACHE="${GOCACHE:-/tmp/runar-gocache}" go build -o "${GO_BIN}" .)
for entry in "${FIXTURES[@]}"; do
  f="${entry%%:*}"; c="${entry##*:}"
  src="$(resolve_source "${f}" ".runar.go")"
  out="${TMP_DIR}/go-${f}.json"
  "${GO_BIN}" --source "${src}" --output "${out}" --disable-constant-folding --verify-lean
  check_artifact "go" "${f}" "${out}"
  PASSED=$((PASSED + 1))
done

echo "=== [2/6] Rust compiler (--verify-lean on .runar.rs) ==="
(cd "${ROOT_DIR}/compilers/rust" && cargo build --quiet)
RS_BIN="${ROOT_DIR}/compilers/rust/target/debug/runar-compiler-rust"
for entry in "${FIXTURES[@]}"; do
  f="${entry%%:*}"; c="${entry##*:}"
  src="$(resolve_source "${f}" ".runar.rs")"
  out="${TMP_DIR}/rs-${f}.json"
  "${RS_BIN}" --source "${src}" --output "${out}" --disable-constant-folding --verify-lean
  check_artifact "rust" "${f}" "${out}"
  PASSED=$((PASSED + 1))
done

echo "=== [3/6] Python compiler (--verify-lean on .runar.py) ==="
for entry in "${FIXTURES[@]}"; do
  f="${entry%%:*}"; c="${entry##*:}"
  src="$(resolve_source "${f}" ".runar.py")"
  out="${TMP_DIR}/py-${f}.json"
  (cd "${ROOT_DIR}/compilers/python" && PYTHONPATH=. python3 -m runar_compiler --source "${src}" --output "${out}" --disable-constant-folding --verify-lean)
  check_artifact "python" "${f}" "${out}"
  PASSED=$((PASSED + 1))
done

echo "=== [4/6] Ruby compiler (--verify-lean on .runar.rb) ==="
for entry in "${FIXTURES[@]}"; do
  f="${entry%%:*}"; c="${entry##*:}"
  src="$(resolve_source "${f}" ".runar.rb")"
  out="${TMP_DIR}/rb-${f}.json"
  ruby -I"${ROOT_DIR}/compilers/ruby/lib" "${ROOT_DIR}/compilers/ruby/bin/runar-compiler-ruby" --source "${src}" --output "${out}" --disable-constant-folding --verify-lean
  check_artifact "ruby" "${f}" "${out}"
  PASSED=$((PASSED + 1))
done

echo "=== [5/6] Java compiler (--verify-lean on .runar.java) ==="
(cd "${ROOT_DIR}/compilers/java" && ./gradlew -q installDist --no-daemon)
JAVA_BIN="${ROOT_DIR}/compilers/java/build/install/runar-java/bin/runar-java"
for entry in "${FIXTURES[@]}"; do
  f="${entry%%:*}"; c="${entry##*:}"
  src="$(resolve_source "${f}" ".runar.java")"
  out="${TMP_DIR}/java-${f}.json"
  "${JAVA_BIN}" --source "${src}" --emit-artifact "${out}" --disable-constant-folding --verify-lean >/dev/null
  check_artifact "java" "${f}" "${out}"
  PASSED=$((PASSED + 1))
done

echo "=== [6/6] TypeScript CLI (--verify-lean on .runar.ts) ==="
for entry in "${FIXTURES[@]}"; do
  f="${entry%%:*}"; c="${entry##*:}"
  src="$(resolve_source "${f}" ".runar.ts")"
  out_dir="${TMP_DIR}/ts-${f}"
  mkdir -p "${out_dir}"
  (cd "${ROOT_DIR}" && node packages/runar-cli/dist/bin.js compile "${src}" --output "${out_dir}" --disable-constant-folding --verify-lean >/dev/null)
  art_file="$(ls "${out_dir}"/*.json | head -n 1)"
  check_artifact "ts" "${f}" "${art_file}"
  PASSED=$((PASSED + 1))
done

# [7/7] Zig 0.16 compiler (mandatory when RUNAR_REQUIRE_ZIG_COMPILER=1)
if command -v zig >/dev/null 2>&1 && zig version 2>/dev/null | grep -q '^0\.16\.'; then
  echo "=== [7/7] Zig compiler (--verify-lean on .runar.zig) ==="
  (cd "${ROOT_DIR}/compilers/zig" && zig build)
  ZIG_BIN="${ROOT_DIR}/compilers/zig/zig-out/bin/runar-zig"
  for entry in "${FIXTURES[@]}"; do
    f="${entry%%:*}"; c="${entry##*:}"
    src="$(resolve_source "${f}" ".runar.zig")"
    out="${TMP_DIR}/zig-${f}.json"
    "${ZIG_BIN}" --source "${src}" --disable-constant-folding --verify-lean > "${out}"
    check_artifact "zig" "${f}" "${out}"
    PASSED=$((PASSED + 1))
  done
elif [[ "${RUNAR_REQUIRE_ZIG_COMPILER:-0}" == "1" ]]; then
  echo "FAIL: RUNAR_REQUIRE_ZIG_COMPILER=1 but Zig 0.16 is not on PATH (found: $(zig version 2>/dev/null || echo none))" >&2
  exit 1
fi

# Wave 109 (Audit F1) negative honesty check: unbound parametric dispatch/stateful templates
# (`escrow`, `auction`) MUST withhold `fullWrapper=false` and `cleanStack=false` while reporting
# `templateCertified=true` (never overclaiming wrapper/clean-stack coverage!).
echo "=== [F1 Honesty Check] Unbound parametric templates withhold unsupported wrapper/cleanStack claims ==="
for tpl in escrow auction bitwise-ops; do
  set +e
  raw_json="$("${BIN}" --json "${ROOT_DIR}/conformance/tests/${tpl}/expected-ir.json" "${ROOT_DIR}/conformance/tests/${tpl}/expected-script.hex" 2>/dev/null | tail -n 1)"
  rc=$?
  set -e
  node -e '
    const [tpl, rc, raw] = process.argv.slice(1);
    const r = JSON.parse(raw);
    if (Number(rc) === 0 || r.ok !== false || r.fullWrapper !== false || r.cleanStack !== false || r.templateCertified !== true) {
      console.error(`FAIL [F1 honesty/${tpl}]: expected ok=false, fullWrapper=false, cleanStack=false, templateCertified=true; got rc=${rc} ${raw}`);
      process.exit(1);
    }
    console.log(`  OK [F1 honesty/${tpl}] ok=false fullWrapper=false cleanStack=false templateCertified=true`);
  ' "${tpl}" "${rc}" "${raw_json}"
done

echo "PASS: Native compilers → Lean runarVerify bridge certified ${PASSED}/${PASSED} contracts byte-exact with universal direct/parametric-ctor certificates."
