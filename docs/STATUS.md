# RansomGuard v1: status (24 Dec 2026)

## In one paragraph

Every part of the design is built and runs end to end on one Linux machine: eBPF sensor, rule
detector with canaries, graduated freeze, Btrfs snapshots, sealed evidence with host receipts and
custody log, independent verifier and tamper suite, per-file restore with a recovery check, the
network witness for remote (SMB) encryption, the AI layer behind the verifier gate, the Wazuh
baseline files, the read-only dashboard and the experiment harness. It has **not** yet run in the
real two-VM lab, so there are no study numbers yet, only a smoke-scale pilot in a cloud container.

## Tests (cloud container, real kernel features: eBPF, cgroup v2, Btrfs)

| Suite | Result |
|---|---|
| `tests/v1` (chain, sink, verifier, tamper, emulators, detectors, responder, end-to-end, network witness, AI) | 97 passed, 1 skipped (a read-only check that cannot fail as root) |
| `dashboard/test` (API on a real sealed incident) | 8 passed |
| Write-path coverage (`ransomguard.sensor.coverage`), Btrfs and ext4 | eBPF sees 12 of 12 write paths with the right process; fanotify 10, inotify 11 (with no process) |

## Container pilot (`results/container-pilot/`)

101 runs from `plans/container-pilot.json`: 12 attack profiles x Python and C emulators, with and
without canaries, 11 benign workloads, a watch-only group and a no-agent group for overhead.
Runs 1-75 used commit `22eeca4`; the machine restarted and runs 76-101 resumed on `09ec89d`, which
only adds docs and the ML script (no code the runs use changed).

| Measure (respond mode) | Result, 95% bootstrap interval |
|---|---|
| Attacks caught | 47/47, 100% |
| Evidence packages that pass the separate verifier | 100% |
| Response order correct (seal before kill) | 100% |
| Full recovery (every original back, byte for byte) | 100% |
| False alarm rate | 9% [0%, 23%]: both `gpg_many` runs (see weak spots) |
| Files touched before the final freeze, median | 4 |
| Detection latency, median | 0.56 s (0.02 s when a canary is hit) |
| Freeze to seal / seal to receipt / freeze to kill, median | 46 ms / 9 ms / 72 ms |

Watch mode (detect only, 12 attacks): rules caught 12/12, entropy-only 11/12 (missed P8, the
base64 profile, as designed). The ML shadow detector had no model during the pilot; trained
afterwards on P1-P3 + 5 benign workloads and tested on the unseen profiles
(`results/container-pilot/ml/eval.md`), the random forest separated all 64 held-out scorecards
(44 attack, 20 benign, no false alarm); the isolation forest flagged almost nothing and is not useful
as configured. These use end-of-run scorecards, so they say nothing yet about how early ML fires.

**What the pilot is not:** a container is not the lab VM, thresholds are untuned starting values,
there are 1-3 runs per cell, and overhead numbers are noise at this scale (some jobs ran faster
with the agent). None of these numbers go into a paper as results.

## Bugs the pilot found (all fixed, each with a test)

* **Sensor kept a stale file name** when a program closed a file right after mapping it and reused
  the same descriptor number (the C emulator's P9): 88 files were reported as one and the attack was
  missed. The same race made one P3 run (4 workers) lose 3 files at restore. Fixed in
  `sensor/ebpf.py`; the new e2e test fails without the fix. After the fix: P9/C caught, P3 fully
  recovered. The single-file coverage suite could not see this, which is a lesson for the paper's
  method section.
* Earlier (Dec 17): restore used the wrong root folder; CSV canary touched by a benign editor;
  Samba folder opens looked like writes and the restorer moved whole folders; the emulator's guard
  refusing a run was counted as a miss (now "invalid" and left out).

## Weak spots to report honestly

* **User encryption on purpose** (`gpg_many`: many new `.gpg` files next to the originals) raises a
  CONFIRMED alarm with the starting thresholds. It is the F2 case in the plan; tuning or a "new files
  beside unchanged originals" rule must be decided on training data, before the test runs.
* **SMB3 encryption** blinds the network witness (the host agent still detects). This is a limit of
  any network view and must be stated.
* One pilot run reported lost sensor events. The detector treats a flood as suspicious, but the
  lab must check the queue size under real load.
* P12 (root attacker) is not in the pilot plan; it needs the lab, because a root attacker inside a
  container is not the same threat.

## Not built yet

* The **two-machine lab driver** (host runs the store and witness, the agent runs in the victim VM
  over SSH). Today everything runs on one machine. See `lab/README.md`.
* Real Wazuh runs (configs and parser exist; field names need checking on a real install).
* Threshold tuning and the **pre-registration** file (the plan runner already refuses to start if its
  hash changed).
* The paper itself.

## Next steps

See `docs/TODO-after-exams.md`.
