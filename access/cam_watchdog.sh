#!/usr/bin/env bash
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while [ ! -f "$HERE/exploit/keepalive.py" ] || [ ! -f "$HERE/firmware/bb_arm" ]; do
  sleep 10
done

exec /usr/bin/python3 "$HERE/exploit/keepalive.py"
