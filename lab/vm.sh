#!/usr/bin/env bash
# Build and reset the two lab VMs on the LAB HOST (libvirt/KVM).
#
#   lab/vm.sh base                 download the Ubuntu 24.04 cloud image once
#   lab/vm.sh create victim|attacker   make the VM on libvirt's NAT network (internet, for apt only)
#   lab/vm.sh freeze victim|attacker   shut it down and keep its disk as the clean base
#   lab/vm.sh isolate victim|attacker  move it to the private rg-lab network (no internet)
#   lab/vm.sh reset victim|attacker    throw away all changes: fresh overlay on the clean base
#   lab/vm.sh ip victim|attacker       print its address
#
# Plain words: every run must start from the same clean machine. Instead of
# libvirt's internal snapshots (they do not work with UEFI firmware), each VM
# runs on a thin "overlay" disk on top of a read-only clean base. Reset = delete
# the overlay and make a new empty one. The clean base is never written.
#
# Settings (environment): RG_LAB_DIR (default ~/rg-lab), SSH_PUBKEY (default
# ~/.ssh/id_ed25519.pub), OS_VARIANT (default ubuntu24.04), VICTIM_RAM_MB (4096),
# ATTACKER_RAM_MB (2048). Victim gets a second 20 GB disk for the Btrfs data volume.
set -euo pipefail
LAB=${RG_LAB_DIR:-$HOME/rg-lab}
IMG_URL=${IMG_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}
OSV=${OS_VARIANT:-ubuntu24.04}
CONN=qemu:///system
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$LAB"

name_of() { case "${1:-}" in victim|attacker) echo "rg-$1";; *) echo "say victim or attacker" >&2; exit 2;; esac; }
virsh_() { virsh -c "$CONN" "$@"; }

cmd_base() {
  local img="$LAB/noble-cloudimg.img" want got
  if [ ! -s "$img" ]; then curl -fL --retry 3 -o "$img.part" "$IMG_URL"; mv -f "$img.part" "$img"; fi
  curl -fsL "${IMG_URL%/*}/SHA256SUMS" -o "$LAB/SHA256SUMS"
  want=$(awk -v f="$(basename "$IMG_URL")" '{n = $2; sub(/^\*/, "", n)} n == f {print $1}' "$LAB/SHA256SUMS")
  got=$(sha256sum "$img" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "image hash mismatch (want $want, got $got): delete $img and retry"; exit 1; }
  echo "base image OK ($got)"
}

cmd_create() {
  local role=$1 vm; vm=$(name_of "$role")
  local key=${SSH_PUBKEY:-$HOME/.ssh/id_ed25519.pub}
  [ -s "$key" ] || { echo "no SSH public key at $key (ssh-keygen -t ed25519)"; exit 2; }
  [ -s "$LAB/noble-cloudimg.img" ] || { echo "run: lab/vm.sh base"; exit 2; }
  local disk="$LAB/$vm-build.qcow2"
  qemu-img create -f qcow2 -F qcow2 -b "$LAB/noble-cloudimg.img" "$disk" 30G
  cat > "$LAB/$vm-user-data" <<UD
#cloud-config
hostname: $vm
users:
  - name: lab
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$key")"]
ssh_pwauth: false
package_update: true
packages: [python3-venv, git, tcpdump]
UD
  cloud-localds "$LAB/$vm-seed.iso" "$LAB/$vm-user-data"
  local ram=${ATTACKER_RAM_MB:-2048} cpus=1 extra=()
  if [ "$role" = victim ]; then
    ram=${VICTIM_RAM_MB:-4096}; cpus=2
    qemu-img create -f qcow2 "$LAB/$vm-data-build.qcow2" 20G
    extra=(--disk "path=$LAB/$vm-data-build.qcow2,format=qcow2,bus=virtio")
  fi
  virt-install --connect "$CONN" --name "$vm" --memory "$ram" --vcpus "$cpus" --os-variant "$OSV" --import \
    --disk "path=$disk,format=qcow2,bus=virtio" "${extra[@]}" --disk "path=$LAB/$vm-seed.iso,device=cdrom" \
    --network network=default,model=virtio --graphics none --noautoconsole
  echo "$vm is booting on the NAT network. Next: copy the repo in and run lab/provision-victim.sh (victim) or"
  echo "lab/provision-attacker.sh (attacker) inside it, then: lab/vm.sh freeze $role"
}

cmd_freeze() {
  local vm; vm=$(name_of "$1")
  virsh_ shutdown "$vm" || true
  for _ in $(seq 60); do [ "$(virsh_ domstate "$vm")" = "shut off" ] && break; sleep 2; done
  [ "$(virsh_ domstate "$vm")" = "shut off" ] || { echo "$vm did not shut down"; exit 1; }
  # flatten the build disk into a standalone clean base and make it read-only
  for d in "" "-data"; do
    [ -e "$LAB/$vm$d-build.qcow2" ] || continue
    qemu-img convert -O qcow2 "$LAB/$vm$d-build.qcow2" "$LAB/$vm$d-clean.qcow2"
    chmod a-w "$LAB/$vm$d-clean.qcow2"
    sha256sum "$LAB/$vm$d-clean.qcow2" > "$LAB/$vm$d-clean.qcow2.sha256"
  done
  cmd_reset "$1" --no-start
  echo "clean base saved; hashes in $LAB/*.sha256 (record them in the run manifest)"
}

cmd_isolate() {
  local vm; vm=$(name_of "$1")
  virsh_ net-info rg-lab >/dev/null 2>&1 || { virsh_ net-define "$here/rg-lab-net.xml"; virsh_ net-autostart rg-lab; }
  [ "$(virsh_ net-info rg-lab | awk '/Active/ {print $2}')" = yes ] || virsh_ net-start rg-lab
  local mac; mac=$(virsh_ domiflist "$vm" | awk 'NR>2 && $3 != "" {print $5; exit}')
  [ -n "$mac" ] && virsh_ detach-interface "$vm" network --mac "$mac" --config || true
  virsh_ attach-interface "$vm" network rg-lab --model virtio --config
  echo "$vm now uses only rg-lab (no internet). Bridge: virbr-rg"
}

cmd_reset() {
  local vm; vm=$(name_of "$1")
  [ "$(virsh_ domstate "$vm")" = "shut off" ] || virsh_ destroy "$vm"
  for d in "" "-data"; do
    [ -e "$LAB/$vm$d-clean.qcow2" ] || continue
    sha256sum -c --quiet "$LAB/$vm$d-clean.qcow2.sha256" || { echo "clean base $vm$d changed! stop and rebuild"; exit 1; }
    rm -f "$LAB/$vm$d-run.qcow2"
    qemu-img create -q -f qcow2 -F qcow2 -b "$LAB/$vm$d-clean.qcow2" "$LAB/$vm$d-run.qcow2"
    local target=vda; [ "$d" = -data ] && target=vdb
    virsh_ detach-disk "$vm" "$target" --config >/dev/null
    virsh_ attach-disk "$vm" "$LAB/$vm$d-run.qcow2" "$target" --driver qemu --subdriver qcow2 --targetbus virtio --config >/dev/null
  done
  [ "${2:-}" = --no-start ] || virsh_ start "$vm"
}

cmd_ip() {
  local vm; vm=$(name_of "$1")
  virsh_ domifaddr "$vm" --source lease 2>/dev/null | awk '/ipv4/ {sub("/.*", "", $4); print $4; exit}'
}

case "${1:-}" in
  base) cmd_base;;
  create|freeze|isolate|reset|ip) c=$1; shift; "cmd_$c" "$@";;
  *) sed -n '2,20p' "$0"; exit 2;;
esac
