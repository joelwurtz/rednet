#!/bin/sh
# Writes the relay configuration from the environment, then starts it.
#   RELAY_HOSTNAME  public name of the server (DNS pointing to it)
#   RELAY_CONTACT   e-mail given to Let's Encrypt
#   RELAY_TOKEN     secret shared with the registry: only nodes that know it
#                   may relay (rednet relays https://<hostname>/?token=<token>)
#   RELAY_DEV=1     local test over plain HTTP on port 3340, no certificate
set -eu
: "${RELAY_TOKEN:?set RELAY_TOKEN to a long random secret (e.g. openssl rand -hex 32)}"
export IROH_RELAY_ACCESS_TOKEN="$RELAY_TOKEN"
CONFIG=/tmp/iroh-relay.toml
if [ "${RELAY_DEV:-0}" = 1 ]; then
  cat > "$CONFIG" <<TOML
enable_metrics = false
access.shared_token = ["set-from-environment"]
TOML
  exec iroh-relay --dev --config-path "$CONFIG"
fi
: "${RELAY_HOSTNAME:?set RELAY_HOSTNAME to the server's public name}"
: "${RELAY_CONTACT:?set RELAY_CONTACT to an e-mail address for Let's Encrypt}"
cat > "$CONFIG" <<TOML
enable_metrics = false
enable_quic_addr_discovery = true
http_bind_addr = "[::]:80"
access.shared_token = ["set-from-environment"]

[tls]
cert_mode = "LetsEncrypt"
hostname = "$RELAY_HOSTNAME"
contact = "$RELAY_CONTACT"
cert_dir = "/certs"
TOML
exec iroh-relay --config-path "$CONFIG"
