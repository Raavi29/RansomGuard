#!/usr/bin/env bash
# Run INSIDE the victim VM (as root) after provisioning: does this kernel
# have every feature the agent relies on? Read-only, prints PASS/WARN/FAIL.
#
# Plain words: the agent watches file activity with eBPF (bpftrace), stops a
# suspect with the cgroup v2 freezer, kills it with cgroup.kill, and takes
# Btrfs snapshots. If any of these is missing the study cannot run on it.
set -u
fails=0; warns=0
pass() { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; warns=$((warns + 1)); }
fail() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 2; }

kver=$(uname -r); kmaj=${kver%%.*}; kmin=${kver#*.}; kmin=${kmin%%.*}
if [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -ge 14 ]; }; then pass "kernel $kver (cgroup.kill needs 5.14+)"
else fail "kernel $kver is older than 5.14 (no cgroup.kill)"; fi

[ -e /sys/kernel/btf/vmlinux ] && pass "BTF present (/sys/kernel/btf/vmlinux)" || warn "no BTF: bpftrace kfunc/fentry probes unavailable, tracepoints still work"
command -v bpftrace >/dev/null && pass "bpftrace $(bpftrace --version 2>/dev/null | head -1)" || fail "bpftrace missing (apt install bpftrace)"
if ! mountpoint -q /sys/kernel/tracing; then mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true; fi
[ -d /sys/kernel/tracing/events/syscalls ] && pass "syscall tracepoints available" || fail "no syscall tracepoints under /sys/kernel/tracing/events/syscalls"

cg=$(awk '$3 == "cgroup2" {print $2; exit}' /proc/mounts)
if [ -n "$cg" ]; then
  pass "cgroup v2 mounted at $cg"
  d=$(mktemp -d "$cg/rgcheck.XXXX")
  [ -e "$d/cgroup.freeze" ] && pass "cgroup v2 freezer (cgroup.freeze)" || fail "no cgroup.freeze in a new cgroup"
  [ -e "$d/cgroup.kill" ] && pass "cgroup.kill" || fail "no cgroup.kill in a new cgroup"
  rmdir "$d"
  if grep " $cg cgroup2 " /proc/mounts | grep -q favordynmods; then pass "cgroup2 mounted with favordynmods (fast first freeze)"
  else warn "cgroup2 without favordynmods: first move into a cgroup can take ~14 ms. Fix: mount -o remount,favordynmods $cg"; fi
else fail "cgroup v2 not mounted"; fi

if mountpoint -q /mnt/rgdata && [ "$(stat -f -c %T /mnt/rgdata)" = btrfs ]; then pass "/mnt/rgdata is Btrfs"
else fail "/mnt/rgdata is not a mounted Btrfs volume (run lab/provision-victim.sh)"; fi
command -v btrfs >/dev/null && pass "btrfs-progs" || fail "btrfs-progs missing"

v=$(sysctl -n kernel.io_uring_disabled 2>/dev/null || echo unknown)
case "$v" in
  0) pass "io_uring enabled (needed for profile P10)";;
  unknown) pass "io_uring sysctl not present (older kernel, io_uring on)";;
  *) warn "kernel.io_uring_disabled=$v: profile P10 (io_uring writes) cannot run";;
esac
id rgvictim >/dev/null 2>&1 && pass "user rgvictim exists" || warn "user rgvictim missing (the harness creates it on first run)"
python3 -c 'import cryptography, sklearn, smbclient' 2>/dev/null && pass "python packages" || warn "python packages missing: activate the venv from provision-victim.sh"

echo
echo "summary: $fails FAIL, $warns WARN"
[ "$fails" -eq 0 ]
