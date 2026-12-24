# Pre-registration: ICDF2C short paper (24 December 2026)

Written and committed after threshold tuning and before any test run. The plan runner stops if this
file changes.

**Question.** What evidence about a file-encrypting process is lost if collection starts later than the
moment of detection, and can the evidence be collected, sealed and receipted before the process is
killed without losing files?

**Detector thresholds** (from `results/icdf2c/tuning.json`, chosen on P1-P3 and six benign jobs only):
suspicious/confirmed short window 14.0/36.0, long window 14.0/35.0.
Everything else is the default in `detect/rules.py`. A family thawed after the deep check is on
probation with a bar of 4.0, which is below the new SUSPICIOUS level, so its next damaged file confirms it.

**Second version.** A first version of this file was frozen the same day at 5.0/11.0 and 6.0/15.0. The main study
had finished 11 to 12 runs (all P1 to P3, training profiles) when a sensor fault was found: deletes and
renames relative to a folder descriptor could be dropped, which hid work done by gzip, git and rm. The study was
stopped, the sensor fixed (commits 661efa3 and ec17e05), and the same threshold rule applied to the same 24
training jobs. `gzip -r` rose from 2.75 to 9.0 points and that alone moved the thresholds. The stopped runs are not used.

**Third version.** The restarted study was stopped after 13 runs, again all P1 to P3. (1) In a P3 run the deep check
of the frozen family found 28 of 28 files damaged and still released it, because 28 is under the CONFIRMED level
of 36; it then encrypted the other 52 files. The responder now confirms when the deep check itself proves at least
4 damaged files (the existing probation bar, no new parameter). The detector and thresholds are unchanged.
(2) In a P2 run the sensor lost 45,055 events and 10 of 30 attacked files were not restored, while an unrelated search of the whole
disk (`find /`) ran beside it. The machine is kept quiet during the study; the weakness is reported in the paper.
These 13 runs are kept apart and not used in any table.

**Test-only material.** Profiles P4, P5, P5h, P6 to P11 and the benign jobs zip, package_install, media_encode,
sqlite_bulk, xz_inplace, sed_inplace, bulk_rename, photo_reencode, copy_folder and idle. P1-P3 and the six tuning
jobs run again with new seeds and are reported apart. The gpg_many false alarm of the December pilot was
a sensor fault (a write blamed on the wrong file); it was fixed before tuning.

**Main study** (`plans/icdf2c-main.json`): 12 profiles x 2 emulators x 5 seeds without canaries, 16 benign jobs x
5 seeds with canaries, 12 profiles x 2 emulators x 2 seeds with canaries. One run at a time.
Measures: attacks caught, benign runs with a CONFIRMED alarm, files encrypted before the final freeze,
freeze to seal, seal to receipt, freeze to kill, verifier verdict, response order, files recovered.

**Timing study** (`plans/icdf2c-timing.json`): the same profiles and emulators x 5 seeds x 3 arms.
freeze: RansomGuard's order. live: collect on the first alarm while the process runs, and again after 0.25 to 12 s.
kill: kill on the first alarm, then collect. All arms react to the same first alarm (SUSPICIOUS). Items scored against the emulator's ground truth: command line,
program hash, open files and memory map, process memory, raw file key in that memory. Three runs side by
side, so this study makes no claim about speed.

**Exclusions.** Runs where the emulator's own guard refuses to start. Runs that crash are repeated once and
reported. No other run is dropped.

**Statistics.** Proportions with Wilson 95% intervals, medians with interquartile range. No hypothesis test.
