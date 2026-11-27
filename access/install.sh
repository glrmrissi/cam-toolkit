#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$HOME/.local/bin"
SVC_DIR="$HOME/.config/systemd/user"
SVC="$SVC_DIR/cam-keepalive.service"
CFG_DIR="$HOME/.config/cam"
CREDS="$CFG_DIR/creds.env"

if [[ "${1:-}" == "--uninstall" ]]; then
  systemctl --user disable --now cam-keepalive.service cam-alarmd.service 2>/dev/null || true
  rm -f "$SVC" "$SVC_DIR/cam-alarmd.service" "$BIN_DIR/cam"
  systemctl --user daemon-reload
  echo "[-] uninstalled (project files untouched in $ROOT)"
  exit 0
fi

mkdir -p "$BIN_DIR" "$SVC_DIR" "$CFG_DIR"

if [[ ! -f "$CREDS" ]]; then
  cp "$ROOT/creds.example.env" "$CREDS"
  chmod 600 "$CREDS"
  echo "[!] created $CREDS from template - EDIT IT with your camera credentials first"
else
  chmod 600 "$CREDS"
fi

ln -sf "$ROOT/access/cam" "$BIN_DIR/cam"
sed "s|__ROOT__|$ROOT|g" "$ROOT/access/cam-keepalive.service" > "$SVC"
sed "s|__ROOT__|$ROOT|g" "$ROOT/access/cam-alarmd.service" > "$SVC_DIR/cam-alarmd.service"
systemctl --user daemon-reload
systemctl --user enable --now cam-keepalive.service

if [[ "${1:-}" == "--with-alarmd" ]]; then
  systemctl --user enable --now cam-alarmd.service
  echo "[+] cam-alarmd active (writes clips to $ROOT/rec)"
else
  echo "[i] alarmd NOT enabled - run:  $0 --with-alarmd   (or: cam alarm)"
fi

echo "[+] cam -> $BIN_DIR/cam"
echo "[+] cam-keepalive service active (systemctl --user status cam-keepalive)"
echo
echo "To start at boot without a graphical login:  sudo loginctl enable-linger $USER"
echo "Quick test:  cam status"
