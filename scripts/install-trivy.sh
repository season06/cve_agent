#!/bin/sh
# Install the pinned Trivy into .tools/. The hash is pinned here because Trivy releases were hijacked in
# March 2026 (GHSA-69fq-xp46-6x23). To upgrade, read the project's advisories first, then change both lines.
set -eu
VERSION=0.77.0
SHA256=83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5   # macOS-ARM64

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/trivy.tar.gz" \
  "https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_macOS-ARM64.tar.gz"
echo "$SHA256  $tmp/trivy.tar.gz" | shasum -a 256 -c -
mkdir "$tmp/out"
tar -xzf "$tmp/trivy.tar.gz" -C "$tmp/out" trivy
mkdir -p "$root/.tools"
mv "$tmp/out/trivy" "$root/.tools/trivy"
"$root/.tools/trivy" --version
