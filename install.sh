#!/usr/bin/env bash
# Installs (or updates) adguard-tt-export and runs it once.
#
#   curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash
#
# Options (after `bash -s --`):  --no-run    install only
#                                -- <args>   pass the rest to adguard-tt-export
set -euo pipefail

REPO="Leadaxe/adguard-tt-export"
NAME="adguard-tt-export"
BIN_DIR="${ADGUARD_TT_BIN_DIR:-$HOME/.local/bin}"
OUT="${ADGUARD_TT_OUT:-$HOME/Desktop/adguard-servers.json}"

run=1
extra=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-run) run=0 ;;
    --) shift; extra=("$@"); break ;;
    *) extra+=("$1") ;;
  esac
  shift
done

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux)  os=linux ;;
  *) echo "Unsupported system: $(uname -s). Download a binary from https://github.com/$REPO/releases" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch=arm64 ;;
  x86_64|amd64)  arch=amd64 ;;
  *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1 ;;
esac

asset="${NAME}_${os}_${arch}"
url="https://github.com/$REPO/releases/latest/download/$asset"
mkdir -p "$BIN_DIR"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

echo "Downloading $asset…"
curl -fL --progress-bar -o "$tmp" "$url"
chmod +x "$tmp"
mv -f "$tmp" "$BIN_DIR/$NAME"
trap - EXIT
if [ "$os" = darwin ]; then
  xattr -d com.apple.quarantine "$BIN_DIR/$NAME" 2>/dev/null || true
fi
echo "Installed $BIN_DIR/$NAME ($("$BIN_DIR/$NAME" version))"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    rc="$HOME/.zshrc"
    [ "${SHELL##*/}" = bash ] && rc="$HOME/.bash_profile"
    line="export PATH=\"$BIN_DIR:\$PATH\""
    if ! grep -qsF "$line" "$rc"; then
      printf '\n# adguard-tt-export\n%s\n' "$line" >> "$rc"
      echo "Added $BIN_DIR to PATH in $rc (open a new terminal to use the short name)."
    fi
    ;;
esac

[ "$run" = 1 ] || exit 0

echo
mkdir -p "$(dirname "$OUT")"
# stdin is the script itself under `curl | bash`; the tool does not read it.
"$BIN_DIR/$NAME" -o "$OUT" ${extra[@]+"${extra[@]}"} </dev/null
if [ "$os" = darwin ] && command -v pbcopy >/dev/null; then
  pbcopy < "$OUT"
  echo "Copied to the clipboard: paste it into L×Box or another sing-box-lx client."
fi
echo "Run the same command again in about a week, when the password expires."
