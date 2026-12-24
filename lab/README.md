# Lab setup (real VMs)

The container pilot runs every part on one machine. The study itself runs on
two small virtual machines on a private network, with the evidence store on
the host. These scripts set that up.

**Status (23 Dec 2026):** `vm-check.sh` and `net-contain.sh` were run and pass in
the cloud container. `host-check.sh` runs there but correctly fails (no KVM).
`vm.sh`, `provision-*.sh` and `zeek-run.sh` passed shellcheck but have **not**
been run on a real KVM host yet. Expect small fixes the first time.

## The picture

```
 LAB HOST (your laptop/PC)                         private network rg-lab (10.77.0.0/24, no internet)
 ┌─────────────────────────────────┐              ┌──────────────────────────┐   SMB    ┌──────────────────────┐
 │ host store + sink (evidence)     │◄── HTTP ─────│ rg-victim 10.77.0.10     │◄─────────│ rg-attacker 10.77.0.20 │
 │ network witness (tcpdump) + Zeek │   chain,     │ agent: eBPF sensor,      │          │ remote-encryption     │
 │ verifier, AI layer, dashboard    │   packages   │ detector, freezer, Btrfs │          │ emulator N1-N3 only   │
 │ nftables containment             │              │ file share (smbd)        │          └──────────────────────┘
 └───────────────┬─────────────────┘              └──────────────────────────┘
                 └── listens on bridge virbr-rg (sees all SMB traffic between the VMs)
```

## Order of steps

1. **Check the host.** `lab/host-check.sh`. Fix every FAIL. You need KVM, 8+ GiB RAM
   (12+ if Wazuh runs at the same time), about 60 GB free.
   Ubuntu host packages: `sudo apt install qemu-kvm libvirt-daemon-system virtinst qemu-utils cloud-image-utils tcpdump nftables python3-venv`,
   then `sudo usermod -aG kvm,libvirt $USER` and log in again.
2. **Base image.** `lab/vm.sh base` downloads the Ubuntu 24.04 cloud image and checks its SHA-256.
3. **Victim VM.** `lab/vm.sh create victim`, wait a minute, `lab/vm.sh ip victim`, copy the repo in
   (`scp -r` or `git clone`), then inside: `sudo lab/provision-victim.sh` and `sudo lab/vm-check.sh`
   (all PASS). Then on the host: `lab/vm.sh freeze victim`.
4. **Attacker VM.** Same with `attacker` and `provision-attacker.sh`.
5. **Cut the internet.** `lab/vm.sh isolate victim` and `lab/vm.sh isolate attacker`. From now on
   the VMs can reach only each other and the host bridge.
6. **Before every run.** `lab/vm.sh reset victim` (and attacker). This throws away the previous run's
   disk changes and checks the clean base's hash, so every run starts identical.
7. **Network view.** `sudo lab/zeek-run.sh <run-folder>` during remote runs; give the same folder to the
   network witness as `zeek_log_dir`.
8. **Containment (optional).** `sudo lab/net-contain.sh block 10.77.0.20` cuts the attacker's SMB
   traffic; `flush` removes everything.

## Zeek

Zeek is optional (the witness has its own SMB parser) but gives an independent second view.
Install it from the official binary packages linked on the Zeek documentation's install page
(docs.zeek.org, "Installing Zeek"); the packages put it in `/opt/zeek`. The parser in
`ransomguard/network/zeek.py` uses the `smb_files.log` field names from the Zeek 8.0 docs.

## Not built yet

* **Two-machine driver.** Today `ransomguard.harness.lab` runs host store, agent and workload in one
  machine. The lab needs a small host-side driver: create the run keys on the host, start the agent in
  the victim over SSH with the keys on stdin (never on the VM disk), point it at the host sink
  (`http://10.77.0.1:8765`), run the workload, collect. Build it once the VMs exist, because it can
  only be tested there.
* **Wazuh.** The baseline configs are in `ransomguard/wazuh/conf/`. Install Wazuh on the host with the
  official all-in-one quickstart, enrol the victim's agent, then copy in the syscheck and rule files.
