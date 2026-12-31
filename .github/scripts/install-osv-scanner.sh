#!/usr/bin/env bash
# Installs osv-scanner for a CI job, after a sha256 check (F-0294).
#
# The hash is the osv-scanner_linux_amd64 line of the release's
# osv-scanner_SHA256SUMS. Update it together with the version.
set -euo pipefail

version=v2.3.8
sha256=bc98e15319ed0d515e3f9235287ba53cdc5535d576d24fd573978ecfe9ab92dc

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
curl -fsSL -o "$dir/osv-scanner" "https://github.com/google/osv-scanner/releases/download/$version/osv-scanner_linux_amd64"
echo "$sha256  $dir/osv-scanner" | sha256sum -c -
sudo install -m 0755 "$dir/osv-scanner" /usr/local/bin/osv-scanner
osv-scanner --version
