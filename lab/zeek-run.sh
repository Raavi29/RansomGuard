#!/usr/bin/env bash
# On the LAB HOST: run Zeek on the private lab bridge for one run.
#   sudo lab/zeek-run.sh <run-folder> [interface]     (Ctrl-C or kill to stop)
# Plain words: Zeek is a well-known network monitor. It gives a second,
# independent view of the SMB traffic (smb_files.log: which file was opened,
# written, renamed or deleted). The network witness seals these logs next to
# its own packet capture, and ransomguard.network.zeek cross-checks the two.
# Pass the same folder to the witness as zeek_log_dir.
set -euo pipefail
out=${1:?usage: zeek-run.sh <run-folder> [interface]}
iface=${2:-virbr-rg}
ZEEK=$(command -v zeek || echo /opt/zeek/bin/zeek)
[ -x "$ZEEK" ] || { echo "zeek not found (see lab/README.md, section Zeek)"; exit 2; }
mkdir -p "$out"
cd "$out"
"$ZEEK" --version > zeek-version.txt
# -C: do not drop packets with bad checksums (offloading on virtual NICs makes many)
exec "$ZEEK" -C -i "$iface" local
