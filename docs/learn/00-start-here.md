# 0. Start here

RansomGuard is like a CCTV camera for a Linux file server that also locks the
door and seals the tape. When a program starts wrecking files the way
ransomware does, RansomGuard:

1. notices it (watching every file write through the kernel),
2. freezes the program on the spot,
3. seals what it saw into an evidence package that nobody can quietly edit later,
4. ships that package to a separate machine that signs a receipt,
5. kills the program, puts the damaged files back from a snapshot, and checks that every file is back.

The research claim is about step 3 and 4: **forensic evidence built at the moment of
detection, sealed before anyone (including the attacker) can touch it, and checkable by a
separate verifier.** Detection and AI are measured too, but they are not the headline.

## The folders

| Folder | What it is | Guide |
|---|---|---|
| `src/` | v0 prototype from Oct 2026. Same design, with its run-time faults fixed; the original is at commit `ccd3f8b` (Step 0). | the v0 walkthrough doc |
| `ransomguard/sensor/` | eBPF sensor: sees opens, writes, renames, deletes, mmap, io_uring | 1 |
| `ransomguard/detect/` | rule detector (primary), canaries, entropy-only and ML detectors (shadow) | 1 |
| `ransomguard/respond/` | freezer, snapshots, collector, package + seal, responder, restore, agent | 2 |
| `ransomguard/chain/` | the hash chain and the shipper that streams it to the host | 3 |
| `ransomguard/host/` | host store, receipts, custody log, watchdog, independent verifier, tamper suite | 3 |
| `ransomguard/network/` | network witness: SMB parser, per-client detector, its own sealed package | 4 |
| `ransomguard/ai/`, `ransomguard/wazuh/` | AI layer after the seal; Wazuh comparison baseline | 5 |
| `ransomguard/emulator/`, `benign/` | synthetic attacker profiles P1-P12, N1-N3; benign workloads | 6 |
| `ransomguard/harness/` | runs one experiment or a whole plan, computes the metrics | 6 |
| `dashboard/` | read-only evidence viewer (Express + React) | 5 |
| `lab/` | scripts for the real two-VM lab | `lab/README.md` |

Every Python file starts with a **"Plain words"** paragraph. Read that first, then the code.

## Try it in 5 minutes (any Ubuntu machine, as root because of cgroups)

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-v1.txt
sudo .venv/bin/python -m ransomguard.harness.demo --store /tmp/rg-demo      # one sealed incident
python -m ransomguard.host.verifier --store /tmp/rg-demo/host --run <run> --pkg <pkg>   # PASS
cd dashboard && npm install && npm run build && RG_STORE=/tmp/rg-demo/host npm start  # http://127.0.0.1:8780
```

Then break it on purpose: change one letter in `packages/<pkg>/decision.json` and verify again.
It must say FAIL and tell you which check broke. That is the whole idea in one test.

## Reading order

Guides 1 to 6 in order. Each ends with **check yourself** questions. If you can answer them
without looking, you understand that part well enough to defend it in a viva or a review.
