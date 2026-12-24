# Pre-registration: ICDF2C short paper (24 December 2026)

Written and committed after threshold tuning and before any test run. The plan runner stops if this
file changes.

**Question.** What evidence about a file-encrypting process is lost if collection starts later than the
moment of detection, and can the evidence be collected, sealed and receipted before the process is
killed without losing files?

**Detector thresholds** (from `results/icdf2c/tuning.json`, chosen on P1-P3 and six benign jobs only):
suspicious/confirmed short window 5.0/11.0, long window 6.0/15.0.
Everything else is the default in `detect/rules.py`.

**Test-only material.** Profiles P4, P5, P5h, P6 to P11 and the benign jobs zip, package_install, media_encode,
sqlite_bulk, xz_inplace, sed_inplace, bulk_rename, photo_reencode, copy_folder and idle. P1-P3 and the six tuning
jobs run again with new seeds and are reported apart. The gpg_many false alarm of the December pilot was
a sensor fault (a write blamed on the wrong file); it was fixed before tuning.

**Main study** (`plans/icdf2c-main.json`): 12 profiles x 2 emulators x 5 seeds without canaries, 16 benign jobs x
5 seeds with canaries, 12 profiles x 2 emulators x 2 seeds with canaries. One run at a time.
Measures: attacks caught, benign runs with a CONFIRMED alarm, files encrypted before the final freeze,
freeze to seal, seal to receipt, freeze to kill, verifier verdict, response order, files recovered.

**Timing study** (`plans/icdf2c-timing.json`): the same profiles and emulators x 5 seeds x 3 arms.
freeze: RansomGuard's order. live: collect on the alarm while the process runs, and again after 0.25 to 12 s.
kill: kill on the alarm, then collect. Items scored against the emulator's ground truth: command line,
program hash, open files and memory map, process memory, raw file key in that memory. Three runs side by
side, so this study makes no claim about speed.

**Exclusions.** Runs where the emulator's own guard refuses to start. Runs that crash are repeated once and
reported. No other run is dropped.

**Statistics.** Proportions with Wilson 95% intervals, medians with interquartile range. No hypothesis test.
