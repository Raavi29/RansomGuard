# RansomGuard

Forensic evidence for ransomware incidents on Linux, built **at the moment of detection**:
a program that starts wrecking files is frozen, what was seen is sealed into a hash-chained
package that a separate host signs, and only then is the program killed and every file restored
and checked. A second, independent witness on the network catches remote (SMB) encryption and
seals its own evidence, linked to the host's.

> Research prototype. All attacks are **synthetic** (a guarded emulator that encrypts only a
> generated corpus). No real malware is used or included. Numbers in `results/` from the cloud
> container are a smoke-scale pilot, not study results.

## What is in v1 (`ransomguard/`)

| Part | Folder | In one line |
|---|---|---|
| Sensor | `sensor/` | eBPF (bpftrace) tracepoints: write paths incl. mmap and io_uring, per process family |
| Detection | `detect/` | rules on damage to existing files (primary), canaries, entropy-only and ML as shadows |
| Response | `respond/` | freeze (cgroup v2) → re-check → Btrfs snapshot → collect → seal → receipt → kill → restore → verify |
| Evidence | `chain/`, `host/` | forward-secure hash chain, host store, Ed25519 receipts, custody log, independent verifier, 13-case tamper suite |
| Network witness | `network/` | own SMB2/3 parser, same rules per client IP, own sealed package, joint seal with the host |
| AI (after the seal only) | `ai/` | verifier gate, code-built facts table, cited report + fact checker, advisory triage, read-only MCP server |
| Baseline | `wazuh/` | Wazuh syscheck (realtime / whodata) configs and alert parser |
| Experiments | `emulator/`, `benign/`, `harness/` | profiles P1-P12, N1-N3 (Python + C), benign workloads, plan runner, bootstrap metrics |
| Viewer | `dashboard/` | read-only Express + React evidence viewer |
| Lab | `lab/` | host/VM checks, VM build and reset, provisioning, Zeek, containment |

Start with **[docs/learn/00-start-here.md](docs/learn/00-start-here.md)** (plain-language guides,
one per part) and **[docs/STATUS.md](docs/STATUS.md)** (what works, what was measured, what is left).

```bash
pip install -r requirements-v1.txt
sudo python -m pytest tests/v1 -q                                  # needs root: eBPF, cgroups, Btrfs
sudo python -m ransomguard.harness.demo --store /tmp/rg-demo       # one sealed incident, no lab needed
```

---

# v0 prototype (October 2026)

The original prototype lives in `src/` and is the starting point of the walkthrough. Its design and
rules are unchanged, but the faults that stopped it running end to end are fixed. The code before
those fixes is at commit [`ccd3f8b`](https://github.com/Raavi29/RansomGuard/tree/ccd3f8b/src).
Its description follows.

## RansomGuard v0 - Behavioral Ransomware Detection & Forensics

RansomGuard is a Linux-focused behavioral detection and forensic evidence project. It monitors filesystem activity, identifies suspicious patterns, and captures verifiable evidence for later analysis.

## Architecture

### 1. Behavioral Detection Engine
The system monitors a designated sandbox for bursts of activity.
- **Rolling Window**: Tracks events over a sliding window (default 60s).
- **States**: `NORMAL` $\rightarrow$ `SUSPICIOUS` $\rightarrow$ `CONFIRMED`.
- **Rules**: Triggers based on modification counts, rename bursts, or mass file impact.

### 2. Forensic Evidence Collection
When an incident is confirmed, RansomGuard automatically generates an evidence package in `data/evidence/{incident_id}/`.
- **Artifacts**: Includes a summary, filtered event timeline, affected file copies, and an integrity manifest.
- **Integrity**: Uses SHA-256 hashes to ensure that collected evidence has not been tampered with.

## Setup

1. **Prerequisites**: Python 3.10+
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Running the System

### Start Monitoring
To start the monitor, detector, and evidence collector:
```bash
python src/monitor.py
```
- Raw events: `logs/events.jsonl`
- Incidents: `logs/incidents.jsonl`
- Evidence: `data/evidence/`

### Start the Dashboard
To launch the local monitoring dashboard:
```bash
python src/dashboard.py
```
Once running, access the dashboard at: `http://127.0.0.1:5000`

### Run the Simulator
To test the detector and forensic collection:
```bash
# Initialize the sandbox with dummy files. Do this before starting the monitor:
# 100 new files at once are enough to raise an alert.
python src/simulator.py --setup

# With the monitor running in another terminal, simulate a "Confirmed" ransomware pattern
python src/simulator.py --pattern confirmed
```

### Run the Evaluator
Runs four harmless scenarios (two quiet, two attack-like) through the whole pipeline and writes
`reports/evaluation_summary.md`:
```bash
python src/evaluator.py
```
Four scenarios check that the parts work together. They say nothing about detection accuracy.

### Verify Evidence Integrity
You can verify an evidence package using the `IntegrityVerifier` in `src/evidence.py`.
Example usage in Python:
```python
from src.evidence import IntegrityVerifier
verifier = IntegrityVerifier()
results = verifier.verify("data/evidence/<incident_id>")
print(results)
```

## Testing

Run the v0 tests using pytest (`tests/v1` has its own requirements, see above):
```bash
pytest tests --ignore=tests/v1
```
The suite includes tests for filesystem monitoring, behavioral rules, forensic integrity, and the monitoring dashboard.

## Limitations
- **Process Identification**: The system identifies *what* is happening but not *which* process is responsible.
- **Static Thresholds**: Rules use fixed thresholds which may need tuning for different environments.
- **No Containment**: The system is purely passive and does not block activity.
