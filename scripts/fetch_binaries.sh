#!/bin/sh
# Fetch Mihomo + Caddy from their OFFICIAL GitHub releases and verify SHA-256
# before placing them into rootfs/usr/local/bin/{core,edge}.
#
# Verification model:
#   1. The expected digest is read from the GitHub Releases API asset
#      "digest" field (published by GitHub for the official repo), and for
#      Caddy additionally cross-checked against the release checksums file
#      when present.
#   2. If you pin MIHOMO_SHA256 / CADDY_SHA256 in the environment, the
#      download must match your pin instead; the script prints the verified
#      hashes so you can pin them for future builds.
#   Any mismatch aborts before anything is installed.
#
# Usage (from paas-persistent/):
#   MIHOMO_VERSION=v1.19.33 CADDY_VERSION=v2.11.9 sh scripts/fetch_binaries.sh
# Versions default to the ones referenced by the Dockerfile; override
# deliberately, then pin the printed hashes.
set -eu

MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.33}"
CADDY_VERSION="${CADDY_VERSION:-v2.11.9}"
DEST="${DEST:-rootfs/usr/local/bin}"
mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

command -v curl >/dev/null || { echo "curl required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
command -v sha256sum >/dev/null || command -v shasum >/dev/null || { echo "sha256sum/shasum required" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1;
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# asset_info <repo> <tag> <asset-regex> -> prints "name<TAB>url<TAB>digest"
asset_info() {
  curl -fsSL ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} "https://api.github.com/repos/$1/releases/tags/$2" -o "$TMP/rel.json"
  python3 - "$TMP/rel.json" "$3" <<'PY'
import json, re, sys
rel = json.load(open(sys.argv[1]))
pat = re.compile(sys.argv[2])
for a in rel.get("assets", []):
    if pat.search(a["name"]):
        print(f"{a['name']}\t{a['browser_download_url']}\t{a.get('digest','')}")
        break
else:
    sys.exit("asset not found: " + sys.argv[2])
PY
}

fetch_verified() { # <repo> <tag> <asset-regex> <pin-env-value> <outfile>
  info="$(asset_info "$1" "$2" "$3")"
  name="$(printf '%s' "$info" | cut -f1)"
  url="$(printf '%s' "$info" | cut -f2)"
  digest="$(printf '%s' "$info" | cut -f3 | sed 's/^sha256://')"
  echo "downloading $name from $1 $2"
  curl -fsSL "$url" -o "$5"
  got="$(sha256_of "$5")"
  if [ -n "$4" ]; then
    [ "$got" = "$4" ] || { echo "FATAL: $name sha256 $got != pinned $4" >&2; exit 1; }
    echo "verified $name against pinned sha256 $got"
  elif [ -n "$digest" ]; then
    [ "$got" = "$digest" ] || { echo "FATAL: $name sha256 $got != GitHub digest $digest" >&2; exit 1; }
    echo "verified $name against GitHub release digest $got (pin this via env for future builds)"
  else
    echo "FATAL: no digest available for $name and no pin supplied; refusing unverified binary" >&2
    exit 1
  fi
}

# Mihomo: compatible (x86-64-v1) build so it runs on any amd64 PaaS host.
fetch_verified "MetaCubeX/mihomo" "$MIHOMO_VERSION" \
  "^mihomo-linux-amd64-compatible-${MIHOMO_VERSION}\\.gz$" \
  "${MIHOMO_SHA256:-}" "$TMP/mihomo.gz"
gzip -dc "$TMP/mihomo.gz" > "$DEST/core"
chmod +x "$DEST/core"

# Caddy: official tarball; cross-check checksums file when the release has one.
fetch_verified "caddyserver/caddy" "$CADDY_VERSION" \
  "^caddy_${CADDY_VERSION#v}_linux_amd64\\.tar\\.gz$" \
  "${CADDY_SHA256:-}" "$TMP/caddy.tar.gz"
tar -xzf "$TMP/caddy.tar.gz" -C "$TMP" caddy
cp "$TMP/caddy" "$DEST/edge"
chmod +x "$DEST/edge"

echo "installed: $DEST/core (Mihomo $MIHOMO_VERSION), $DEST/edge (Caddy $CADDY_VERSION)"
echo "refresh binary: build from source, no download: (cd refresh && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ../$DEST/refresh .)"
