#!/bin/sh
# Gives /data to PUID:PGID (NAS shares are often owned by another user),
# then runs the daemon as that user.
set -eu
if [ "$(id -u)" = 0 ]; then
  if [ "$(stat -c %u:%g /data)" != "$PUID:$PGID" ]; then
    chown -R "$PUID:$PGID" /data
  fi
  exec su-exec "$PUID:$PGID" rednetd "$@"
fi
exec rednetd "$@"
