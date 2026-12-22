#!/usr/bin/env bash
# Build and package the macOS release: dist/ipplane-<version>-macos-<arch>.tar.gz (+ SHA256SUMS).
# Usage: bash scripts/package.sh [version]        WITH_GUI=1 adds ipplane-gui; WITH_INSTALLER=1 also builds IppLane.app + .dmg (unsigned, unverified on real Macs)
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-0.1.4}"
ARCH="$(uname -m)"   # arm64 on Apple silicon
NAME="ipplane-${VERSION}-macos-${ARCH}"
DIR="dist/${NAME}"

cargo build --release -p ipplane-control-plane --bins

rm -rf "$DIR"
mkdir -p "$DIR/docs"
cp target/release/ipplane target/release/ipplane-diag "$DIR/"
cp policy.toml presets.toml "$DIR/"
cp assets/accounts.production.yaml "$DIR/docs/accounts.yaml"
cp docs/accounts.yaml "$DIR/docs/accounts.sample.yaml"
mkdir -p "$DIR/presets" && cp presets/*.yaml "$DIR/presets/"
cp assets/geo/dbip-country-lite.mmdb assets/geo/ATTRIBUTION.txt "$DIR/"
cp docs/RUNBOOK.md docs/RUNBOOK-macos.md docs/wfp-safety.md docs/USER_GUIDE.md docs/proxy-pool.example.yaml "$DIR/docs/"
echo "$VERSION" > "$DIR/VERSION"

if [ "${WITH_INSTALLER:-0}" = "1" ]; then
  (cd app && npm ci && npm run tauri -- build --config src-tauri/tauri.installer.macos.conf.json)
  cp app/src-tauri/target/release/ipplane-app "$DIR/ipplane-gui"
  mkdir -p dist
  cp app/src-tauri/target/release/bundle/dmg/*.dmg "dist/IppLane-${VERSION}-macos-${ARCH}.dmg" 2>/dev/null || echo "note: no .dmg produced"
  cp -R app/src-tauri/target/release/bundle/macos/*.app "dist/" 2>/dev/null || true
  cp scripts/macos/IppLane-Admin.command "$DIR/" && chmod +x "$DIR/IppLane-Admin.command"
elif [ "${WITH_GUI:-0}" = "1" ]; then
  (cd app && npm ci && npm run tauri -- build --no-bundle)
  cp app/src-tauri/target/release/ipplane-app "$DIR/ipplane-gui"
fi

# Self-test the packaged binary on a clean config (IP-literal proxies, nothing touches the network).
TMP="$(mktemp -d)"
mkdir -p "$TMP/docs"
cp "$DIR/policy.toml" "$DIR/presets.toml" "$TMP/"
cat > "$TMP/docs/accounts.yaml" <<'YAML'
accounts:
  - {id: t_us_01, region: Us, locked_region: false, asn: 1, proxy_url: "socks5://203.0.113.1:1080"}
  - {id: acc_uk_01, region: Uk, locked_region: true, asn: 5089, proxy_url: "socks5://203.0.113.2:1080"}
YAML
"$DIR/ipplane" validate --root "$TMP"
rm -rf "$TMP"

(cd "$DIR" && find . -type f ! -name SHA256SUMS.txt | sed 's|^\./||' | sort | xargs shasum -a 256 > SHA256SUMS.txt)
tar -C dist -czf "dist/${NAME}.tar.gz" "$NAME"
echo "packaged: dist/${NAME}.tar.gz"
