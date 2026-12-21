#!/bin/sh
# Starts the three neutral-named components:
#   core    = Mihomo (userspace OpenVPN outbound, VLESS+WS listeners)
#   edge    = Caddy (path router + subscription feed + cover page)
#   refresh = periodic pool refresher with hot-reload
#
# Secrets are injected at container start from environment variables so the
# image itself contains NO credentials and can be pushed to a public registry:
#   UUID         VLESS user UUID (random, generated at deploy time)
#   FEED_TOKEN   subscription path token, >=32 random bytes (hex)
#   CORE_SECRET  Mihomo external-controller secret, >=32 random bytes (hex);
#                the refresh process reads the same env var.
#   DOMAIN       public HTTPS hostname assigned by the platform
#                (used only to generate the subscription feed file)
# Fail closed: refuse to start if any placeholder remains after injection.
set -eu

if [ -n "${UUID:-}" ]; then
  sed -i "s/<YOUR_UUID>/$UUID/g" /etc/app/core.yaml
fi
if [ -n "${CORE_SECRET:-}" ]; then
  sed -i "s/<YOUR_CORE_SECRET>/$CORE_SECRET/g" /etc/app/core.yaml
fi
if [ -n "${FEED_TOKEN:-}" ]; then
  sed -i "s/<YOUR_FEED_TOKEN>/$FEED_TOKEN/g" /etc/app/edge.conf
fi
if grep -q '<YOUR_' /etc/app/core.yaml /etc/app/edge.conf 2>/dev/null; then
  echo "FATAL: placeholder credentials remain; set UUID, FEED_TOKEN and CORE_SECRET env vars" >&2
  exit 1
fi

mkdir -p /tmp/lists /etc/app/feed
for f in /etc/app/seeds/*.yaml; do
  b=$(basename "$f")
  [ -f "/tmp/lists/$b" ] || cp "$f" "/tmp/lists/$b"
done

# Generate the combined subscription (Base64 vless list) from env, matching
# scripts/make_feed.py output format. Skipped if DOMAIN/UUID unset.
if [ -n "${DOMAIN:-}" ] && [ -n "${UUID:-}" ]; then
  : > /tmp/links.txt
  for cc in JP KR US CA VN TH MX AR AE EC HU UA RU; do
    lc=$(printf '%s' "$cc" | tr 'A-Z' 'a-z')
    printf 'vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%%2Fch%%2F%s#%s-Home\n' \
      "$UUID" "$DOMAIN" "$DOMAIN" "$DOMAIN" "$lc" "$cc" >> /tmp/links.txt
  done
  base64 /tmp/links.txt | tr -d '\n' > /etc/app/feed/list.txt
  rm -f /tmp/links.txt
fi

# Wake-from-sleep: refresh soon after start (FIRST_REFRESH_DELAY env,
# deploy sets it low e.g. 30) so tunnels/health checks re-establish quickly.
# No keep-alive traffic is generated here.
GOMEMLIMIT=280MiB /usr/local/bin/core -d /tmp -f /etc/app/core.yaml &
GOMEMLIMIT=48MiB /usr/local/bin/refresh &
exec env GOMEMLIMIT=64MiB /usr/local/bin/edge run --config /etc/app/edge.conf --adapter caddyfile
