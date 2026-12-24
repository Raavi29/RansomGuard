#!/usr/bin/env bash
# Run ONCE inside the victim VM (as root) while it still has internet, from the repo folder:
#   sudo lab/provision-victim.sh
#
# Plain words: installs the tools the agent needs, turns the second disk
# (/dev/vdb) into the Btrfs data volume at /mnt/rgdata, makes the cgroup
# setting that gives fast freezes permanent, builds the C emulator and makes a
# Python venv. It refuses to format a disk that already has a filesystem.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
DATA_DISK=${DATA_DISK:-/dev/vdb}
VENV=${VENV:-/opt/ransomguard-venv}

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q bpftrace btrfs-progs python3-venv python3-dev samba tcpdump \
  build-essential libssl-dev liburing-dev gzip zip bzip2 xz-utils gnupg git sqlite3 ffmpeg

# Btrfs data volume (per-run subvolumes and snapshots live here)
mkdir -p /mnt/rgdata
if ! mountpoint -q /mnt/rgdata; then
  [ -b "$DATA_DISK" ] || { echo "no data disk $DATA_DISK (vm.sh create victim adds one)"; exit 1; }
  if blkid "$DATA_DISK" >/dev/null 2>&1; then
    [ "$(blkid -o value -s TYPE "$DATA_DISK")" = btrfs ] || { echo "$DATA_DISK already has a non-Btrfs filesystem: refusing"; exit 1; }
  else
    mkfs.btrfs -q -L rgdata "$DATA_DISK"
  fi
  uuid=$(blkid -o value -s UUID "$DATA_DISK")
  grep -q "$uuid" /etc/fstab || echo "UUID=$uuid /mnt/rgdata btrfs defaults,noatime 0 0" >> /etc/fstab
  mount /mnt/rgdata
fi

# Fast first freeze: remount cgroup2 with favordynmods at every boot
cat > /etc/systemd/system/rg-cgroup-favordynmods.service <<'UNIT'
[Unit]
Description=RansomGuard: remount cgroup2 with favordynmods (fast cgroup moves)
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'mount -o remount,favordynmods "$(awk '\''$3 == "cgroup2" {print $2; exit}'\'' /proc/mounts)"'
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now rg-cgroup-favordynmods.service

# The share for remote-encryption runs is started per run by the harness (private smbd);
# the system smbd must not hold port 445.
systemctl disable --now smbd nmbd 2>/dev/null || true

make -C "$repo/ransomguard/emulator/c"
python3 -m venv "$VENV"
"$VENV/bin/pip" install -q -r "$repo/requirements-v1.txt"
echo "done. Check with: sudo $VENV/bin/python -c 'import ransomguard' && sudo $repo/lab/vm-check.sh"
