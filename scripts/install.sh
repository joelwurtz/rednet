#!/usr/bin/env sh
# Installs rednet on a Linux server or NAS without a desktop:
#   curl -fsSL https://raw.githubusercontent.com/joelwurtz/rednet/main/scripts/install.sh | sudo sh
# Downloads the latest release (or uses binaries given with --from DIR),
# creates a `rednet` system user and a systemd service.
set -eu

REPO="joelwurtz/rednet"
FROM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 1 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }

case "$(uname -m)" in
  x86_64) TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

if [ -z "$FROM" ]; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  URL="https://github.com/$REPO/releases/latest/download/rednet-$TARGET.tar.gz"
  echo "downloading $URL"
  curl -fsSL "$URL" | tar -xz -C "$TMP"
  FROM="$TMP"
fi

install -m 0755 "$FROM/rednetd" /usr/local/bin/rednetd
install -m 0755 "$FROM/rednet" /usr/local/bin/rednet

id rednet >/dev/null 2>&1 || useradd --system --home-dir /var/lib/rednet --shell /usr/sbin/nologin rednet

UNIT_URL="https://raw.githubusercontent.com/$REPO/main/packaging/linux/rednetd.service"
if [ -f "$(dirname "$0")/../packaging/linux/rednetd.service" ]; then
  install -m 0644 "$(dirname "$0")/../packaging/linux/rednetd.service" /etc/systemd/system/rednetd.service
else
  curl -fsSL "$UNIT_URL" -o /etc/systemd/system/rednetd.service
fi
systemctl daemon-reload
systemctl enable --now rednetd

cat <<MSG
rednet is running. Next steps (as the rednet user):
  sudo -u rednet REDNET_DIR=/var/lib/rednet rednet join 'rednet:…' --user <name> --device <name>
  sudo -u rednet REDNET_DIR=/var/lib/rednet rednet serve --domain <home> --capacity 2T
MSG
