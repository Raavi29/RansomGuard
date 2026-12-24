#!/usr/bin/env bash
# Run ONCE inside the attacker VM (as root) while it still has internet:
#   sudo lab/provision-attacker.sh
# Plain words: the attacker VM only needs Python and the SMB client library to
# run the remote-encryption emulator (profiles N1-N3) against the victim's share.
# The emulator refuses public IPs and any server not on its allow-list.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
VENV=${VENV:-/opt/ransomguard-venv}
apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv
python3 -m venv "$VENV"
"$VENV/bin/pip" install -q -r "$repo/requirements-v1.txt"
echo "done"
