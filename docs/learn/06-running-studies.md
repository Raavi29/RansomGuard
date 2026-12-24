# 6. Running experiments and reading the numbers

## The attackers are synthetic

`ransomguard/emulator/` encrypts **only a generated corpus of fake documents**, inside allowed
folders, never as root, with a hard file cap, and only if a marker file with exact text is present.
It keeps the keys (escrow) so every run can be undone. It is a test instrument, not malware.

| Profile | Behaviour | Split |
|---|---|---|
| P1 | fast in place: read, AES-GCM encrypt, overwrite | train |
| P2 | write an encrypted copy, delete the original | train |
| P3 | four worker processes split the file list | train |
| P4 | rename to a new extension, then encrypt | test |
| P5 / P5h | partial: every other 4 KiB block / keep the 512-byte header | test |
| P6 | slow: one file every few seconds | test |
| P7 | one short-lived process per file | test |
| P8 | base64 of the ciphertext (low entropy) | test |
| P9 | encrypt through a shared writable mmap + msync | test |
| P10 | encrypt through io_uring | test |
| P11 | evasive: calls itself "backup", floods junk events, tries to delete the local log | test |
| P12 | root attacker: kills the monitor, deletes snapshots, changes the clock | separate |
| N1-N3 | remote over SMB: in place / copy+delete / rename then encrypt | network |

There is a Python and a separate C implementation (`emulator/c/`), so results are not an artefact
of one program. Benign workloads (`ransomguard/benign/`): tar+gzip, in-place gzip, zip, many gpg
files, encrypted backup, git, package install, media encode, SQLite bulk, document editor, idle.

## One run, a whole plan

* `ransomguard.harness.lab.run_one`: fresh Btrfs subvolume, start host store + agent, run the
  workload as user `rgvictim` in its own cgroup, collect, verify, measure. Modes: `respond`,
  `watch` (detect only, no action, to see how much damage would happen) and `none` (no agent, to
  measure slowdown).
* `ransomguard.harness.matrix --plan plans/<plan>.json --out <folder>`: runs every entry, writes
  one JSON per run, a manifest (code version, kernel, tool versions, plan hash) and `summary.md`.
  If the plan names a pre-registration file, the run refuses to start when its hash changed.
  A run where the emulator's own guard refused to start is marked **invalid** and left out, never
  counted as a miss.

## The metrics (`ransomguard/harness/metrics.py`)

* **attacks caught** (detection rate) and **detection latency**;
* **files touched before the freeze** (how much damage got through);
* **false alarm rate** on benign workloads;
* **freeze → seal**, **seal → receipt**, **freeze → contain** times ("response time" = detection to seal);
* **evidence verified** (share of packages that PASS) and **order ok**;
* **full recovery** (every original back, byte for byte);
* **slowdown %** of benign workloads with the agent vs without.

Numbers with `[low, high]` are 95% **bootstrap** intervals: resample the runs 2000 times and see
how much the result moves. With few runs the interval is wide, and that is the honest answer.

## Pilot vs study

`plans/container-pilot.json` runs in the cloud container. It proves every part works end to end.
It is **not** the study: the container is not the lab VM, thresholds are untuned placeholders, and
there are only 1-2 runs per cell. The study needs the lab (see `lab/README.md`), tuned thresholds
frozen in a pre-registration file, and enough runs per cell for tight intervals.

## Check yourself

1. Why is a guard refusal "invalid" and not a "miss"?
2. What does watch mode measure that respond mode cannot?
3. Why are P1-P3 the only training profiles?
4. A result says 0.9 [0.6, 1.0]. What do you tell a reviewer?
