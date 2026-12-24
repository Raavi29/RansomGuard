#!/usr/bin/env bash
# Step 1 on the LAB HOST (your laptop or PC, not a VM): can it run the lab?
#
# Plain words: the study needs two small virtual machines (victim file server
# and attacker) on a private virtual network, plus room for snapshots. This
# script only READS the machine and prints PASS / WARN / FAIL for each need.
# It changes nothing.
set -u
fails=0; warns=0
pass() { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; warns=$((warns + 1)); }
fail() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }

[ "$(uname -s)" = Linux ] && pass "Linux host ($(uname -r))" || fail "host is not Linux (the lab scripts use KVM/libvirt)"

if grep -qE '\b(vmx|svm)\b' /proc/cpuinfo 2>/dev/null; then pass "CPU has hardware virtualisation (vmx/svm)"
else fail "no vmx/svm flag: turn on Intel VT-x / AMD-V in the BIOS"; fi

if [ -e /dev/kvm ]; then
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then pass "/dev/kvm usable by $(id -un)"
  else warn "/dev/kvm exists but $(id -un) cannot use it: sudo usermod -aG kvm,libvirt $(id -un), then log in again"; fi
else fail "/dev/kvm missing: install qemu-kvm and load kvm_intel or kvm_amd"; fi

cpus=$(nproc)
[ "$cpus" -ge 4 ] && pass "$cpus CPU threads (need 4: 2 victim + 1 attacker + host)" || warn "$cpus CPU threads: runs will be slow and timing numbers noisy"

mem_gb=$(awk '/MemTotal/ {printf "%d", $2/1048576}' /proc/meminfo)
if [ "$mem_gb" -ge 12 ]; then pass "${mem_gb} GiB RAM"
elif [ "$mem_gb" -ge 8 ]; then warn "${mem_gb} GiB RAM: enough for victim + attacker, NOT for Wazuh all-in-one (8 GiB alone)"
else fail "${mem_gb} GiB RAM: need at least 8"; fi

free_gb=$(df -BG --output=avail "${RG_LAB_DIR:-$HOME}" | tail -1 | tr -dc 0-9)
[ "${free_gb:-0}" -ge 60 ] && pass "${free_gb} GiB free in ${RG_LAB_DIR:-$HOME}" || warn "${free_gb} GiB free in ${RG_LAB_DIR:-$HOME}: want 60+ (images, snapshots, pcaps)"

for t in virsh virt-install qemu-img cloud-localds tcpdump python3; do
  if command -v "$t" >/dev/null 2>&1; then pass "tool: $t"
  else warn "tool missing: $t (sudo apt install qemu-kvm libvirt-daemon-system virtinst qemu-utils cloud-image-utils tcpdump python3-venv)"; fi
done
command -v zeek >/dev/null 2>&1 || [ -x /opt/zeek/bin/zeek ] && pass "tool: zeek" || warn "zeek not installed (optional second network view, see lab/README.md)"
command -v nft >/dev/null 2>&1 && pass "tool: nft" || warn "nft missing (needed only for network containment)"

if command -v virsh >/dev/null 2>&1 && virsh -c qemu:///system list >/dev/null 2>&1; then pass "libvirt system connection works"
else warn "cannot talk to libvirt (qemu:///system): is libvirtd running and are you in the libvirt group?"; fi

echo
echo "summary: $fails FAIL, $warns WARN"
[ "$fails" -eq 0 ]
