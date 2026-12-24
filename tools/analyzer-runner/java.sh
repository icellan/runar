#!/usr/bin/env bash
# Java-tier analyzer wrapper for the conformance driver.
#
# Reads a hex file path from argv[1] and writes the analyzer report JSON
# (per spec/script-analyzer-format.md §3) to stdout.
#
# Strategy: run the repo's own Gradle wrapper (`./gradlew installDist`) on
# every invocation. Gradle's up-to-date check makes the no-change case cheap,
# and it rebuilds when the Java sources moved. Reusing a cached launcher
# unconditionally would run a stale analyzer, which can fake cross-tier
# agreement or divergence. The launcher then just exec's java with the
# assembled classpath, producing byte-clean stdout.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
JAVA_PKG="$REPO_ROOT/packages/runar-java"
DIST_DIR="$JAVA_PKG/build/install/runar-analyzer"
LAUNCHER="$DIST_DIR/bin/runar-analyzer"

# --console=plain keeps gradle's progress UI off stderr. Build output goes to
# stderr so stdout stays the analyzer report; a failed build aborts (set -e)
# rather than falling through to a stale launcher.
(
    cd "$JAVA_PKG"
    ./gradlew --quiet --console=plain installDist >&2
)

exec "$LAUNCHER" "$@"
