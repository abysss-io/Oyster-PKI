#!/usr/bin/env bash
# Installs the Oyster desktop bundle for the current user (no root needed).
#   ./install.sh             install or upgrade into ~/.local
#   ./install.sh --uninstall remove it again (your workspaces are never touched)
set -euo pipefail

APP_ID="io.abysss.Oyster"
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}"
OPT="$HOME/.local/opt/Oyster"
BIN="$HOME/.local/bin"
DESKTOP="$PREFIX/applications/$APP_ID.desktop"
ICONS="$PREFIX/icons/hicolor"

uninstall() {
  rm -rf "$OPT" "$DESKTOP" "$BIN/oyster-gui"
  find "$ICONS" -name "$APP_ID.png" -delete 2>/dev/null || true
  command -v update-desktop-database >/dev/null && update-desktop-database "$PREFIX/applications" || true
  echo "Oyster removed. Workspaces in ${XDG_DATA_HOME:-~/.local/share}/oyster are untouched."
}

install_app() {
  rm -rf "$OPT"
  mkdir -p "$OPT" "$BIN" "$(dirname "$DESKTOP")"
  cp -a "$HERE/Oyster/." "$OPT/"
  ln -sf "$OPT/Oyster" "$BIN/oyster-gui"
  for png in "$HERE"/icons/oyster-*.png; do
    size="$(basename "$png" .png)"; size="${size#oyster-}"
    mkdir -p "$ICONS/${size}x${size}/apps"
    cp "$png" "$ICONS/${size}x${size}/apps/$APP_ID.png"
  done
  sed "s|@EXEC@|$OPT/Oyster|" "$HERE/$APP_ID.desktop" > "$DESKTOP"
  command -v update-desktop-database >/dev/null && update-desktop-database "$PREFIX/applications" || true
  command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q "$ICONS" || true
  echo "Installed. Start Oyster from your application menu or run: oyster-gui"
}

if [ "${1:-}" = "--uninstall" ]; then uninstall; else install_app; fi
