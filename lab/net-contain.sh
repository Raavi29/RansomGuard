#!/usr/bin/env bash
# On the LAB HOST: block (or unblock) one lab client's SMB traffic on the bridge.
#   sudo lab/net-contain.sh block   10.77.0.20
#   sudo lab/net-contain.sh unblock 10.77.0.20
#   sudo lab/net-contain.sh show
# Plain words: when the network witness confirms remote encryption from a
# client, the host can cut that client off from the file server. Everything
# lives in its own nftables table (inet rg_contain), so "flush" never touches
# your other firewall rules. Lab addresses only: refuses anything outside 10.77.0.0/24.
set -euo pipefail
T=rg_contain
ensure() {
  nft list table inet $T >/dev/null 2>&1 && return
  nft -f - <<NFT
table inet $T {
  set blocked {
    type ipv4_addr
  }
  chain block_forward {
    type filter hook forward priority -10; policy accept;
    ip saddr @blocked tcp dport { 139, 445 } drop
  }
  chain block_input {
    type filter hook input priority -10; policy accept;
    ip saddr @blocked tcp dport { 139, 445 } drop
  }
}
NFT
}
lab_ip() { [[ $1 =~ ^10\.77\.0\.([0-9]{1,3})$ ]] && [ "${BASH_REMATCH[1]}" -le 255 ] || { echo "not a lab address: $1"; exit 2; }; }
case "${1:-}" in
  block)   lab_ip "${2:-}"; ensure; nft add element inet $T blocked "{ $2 }"; echo "blocked $2";;
  unblock) lab_ip "${2:-}"; nft delete element inet $T blocked "{ $2 }" 2>/dev/null || true; echo "unblocked $2";;
  show)    nft list table inet $T 2>/dev/null || echo "no containment table";;
  flush)   nft delete table inet $T 2>/dev/null || true; echo "containment removed";;
  *) sed -n '2,10p' "$0"; exit 2;;
esac
