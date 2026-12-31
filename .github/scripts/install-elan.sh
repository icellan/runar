#!/usr/bin/env bash
# Installs elan (the Lean toolchain manager) for a CI job.
#
# elan-init.sh is fetched from the commit of the elan v4.5.0 tag and its sha256
# is checked before it runs (F-0294). To move the pin, take the commit of the new
# tag, read the script at that commit, and update both values.
#
# The script itself downloads the elan binary from elan's latest release, and
# that download is not verified here.
set -euo pipefail

commit=36ddaff586712bd1b667caf5ee2a55137eb5a89a # v4.5.0
sha256=a620ff1641616222c8d37c54845492004bb84d6877cdbc944dd65c1aa685bf53

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
curl -fsSL -o "$dir/elan-init.sh" "https://raw.githubusercontent.com/leanprover/elan/$commit/elan-init.sh"
echo "$sha256  $dir/elan-init.sh" | sha256sum -c -
bash "$dir/elan-init.sh" -y --default-toolchain none
echo "$HOME/.elan/bin" >> "$GITHUB_PATH"
