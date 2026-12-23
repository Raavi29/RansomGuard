# 1. Watching: sensor and detectors

## The sensor (`ransomguard/sensor/`)

The kernel already reports every system call. **eBPF** lets us attach a tiny, safe program to
those reports. We use `bpftrace` with **tracepoints**, which are stable hooks: the syscall ones
(`openat`/`openat2`, `write`/`pwrite64`/`writev`, `rename*`, `unlink*`, `truncate`, `mmap`,
`msync`, `copy_file_range`, `splice`, and also `kill` and `clock_settime`, because an attacker may try
to kill the monitor or change the clock) plus the `io_uring` tracepoints for requests that never go
through a normal syscall.

Why not `inotify` (what v0 and Wazuh use)? inotify misses changes made through `mmap`, and its
queue can overflow under load, silently dropping events. Profiles P9 (mmap) and P10 (io_uring)
exist to prove the sensor sees those paths.

Each event is tagged with a **process family**: a program plus all children it starts. Ransomware
often splits work across helpers (P3 uses 4 workers, P7 one process per file), so scoring single
processes would miss it.

Real lesson from building it: Samba (`smbd`) opens *folders* with flags that look like "open for
writing". The sensor now reads the real flags from `/proc/<pid>/fdinfo` and drops directory opens,
otherwise the restorer once tried to quarantine whole folders.

## The rule detector (`ransomguard/detect/rules.py`), the primary one

It does **not** count writes (backups and installs write a lot). It scores **damage to files that
existed before the family started** ("originals"):

* **damaged**: an original lost its format (a PDF that no longer starts with `%PDF`), became an
  encoded blob, or jumped to random-looking content.
* **replaced**: an original was deleted after the family wrote new random-looking files beside it
  (copy-then-delete), or was renamed to a new extension. Replacements by known containers
  (gzip, zip, xz, 7z, zstd, PGP) count only a quarter, because backups do that.
* **spread**: many folders and file types.
* **canary**: a decoy `.docx`/`.pdf` was touched: instant alarm. (CSV canaries were dropped:
  the benign document editor touched one.)
* **lost events**: if the sensor had to drop events, that flood itself is suspicious.

Two windows: short (10 s, fast attacks) and long (600 s, slow attacks like P6).
States: `NORMAL → SUSPICIOUS → CONFIRMED`. The starting thresholds (3/8 short, 6/15 long) are
placeholders. They must be tuned on training profiles P1-P3 plus the benign suite, frozen in a
pre-registration file, and only then tested on P4-P12. Tuning on test data would make the numbers
meaningless.

Every state change becomes a **decision record** (all scores and thresholds) written into the
hash chain, so later you can show exactly why the alarm fired.

## Shadow detectors

* **entropy-only**: the classic "lots of random-looking writes" rule. Kept to show why it is weak
  (P8 writes base64, which has low entropy; P5 encrypts only some blocks).
* **ML** (`detect/ml.py`): random forest + isolation forest on per-family features. The model file
  is hash-checked before loading. Training and test sets are split by *profile*, never by run, so the
  model is tested on attack styles it never saw.

Shadow detectors only write `shadow_decision` records. They never freeze anything. This lets the
paper compare them on the same runs without changing what happened.

## Check yourself

1. Why does the detector look at originals instead of write volume? Name two benign workloads that
   would fool a write-volume rule.
2. What does P8 do, and which detector does it defeat?
3. Why must thresholds be frozen before testing on P4-P12?
4. What is a process family, and which profile shows why we need it?
