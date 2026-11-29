#!/usr/bin/env bash
# Install the least-privilege, root-owned, argumentless incremental Zeek reader
# at /usr/local/sbin/da005-read-zeek-conn and grant da005 read-only NOPASSWD
# execution without relaxing /opt/zeek/logs permissions or adding da005 to zeek.
set -euo pipefail

if (( EUID != 0 )); then
    echo "Run as root on the Ubuntu guest sensor." >&2
    exit 64
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SRC="${1:-$SCRIPT_DIR/read_current_conn.py}"
DEST=/usr/local/sbin/da005-read-zeek-conn
SUDOERS=/etc/sudoers.d/da005-zeek-read

[[ -f "$SRC" && ! -L "$SRC" ]] || { echo "Missing reader source" >&2; exit 66; }

install -o root -g root -m 0755 -- "$SRC" "$DEST"
tmp=$(mktemp /run/da005-sudoers-read.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
printf 'da005 ALL=(root) NOPASSWD: /usr/local/sbin/da005-read-zeek-conn ""\n' > "$tmp"
visudo -cf "$tmp" >/dev/null
install -o root -g root -m 0440 -- "$tmp" "$SUDOERS"
visudo -cf "$SUDOERS" >/dev/null
echo "Installed least-privilege Zeek incremental reader cleanly."
