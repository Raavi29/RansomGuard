# Results (101 runs)

Numbers with [low, high] are 95% bootstrap intervals over runs.

## Respond mode (rules detector acts)

| Measure | Value |
|---|---|
| Attack runs / benign runs | 47 / 22 |
| Attacks caught | 100% [100%, 100%] |
| False alarm rate (benign runs with a CONFIRMED alarm) | 9% [0%, 23%] |
| Benign runs paused and released (graduated freeze) | 0 |
| Detection latency, median s | 0.563 [0.542, 0.566] |
| First freeze latency, median s | 0.056 [0.052, 0.066] |
| Files touched before the final freeze, median | 4.0 [4.0, 4.0] |
| Evidence packages that pass the separate verifier | 100% [100%, 100%] |
| Response order correct (seal before contain) | 100% [100%, 100%] |
| Full recovery (all baseline files back) | 100% [100%, 100%] |
| Freeze to seal, median s | 0.0456 [0.0439, 0.0478] |
| Seal to receipt, median s | 0.0091 [0.0082, 0.0100] |
| Freeze to contain, median s | 0.0722 [0.0709, 0.0747] |
| Runs where the sensor lost events | 1 |

## Per attack profile

| Profile/emulator | Runs | Caught | Latency s | Files before freeze | Recovered | Verified |
|---|---|---|---|---|---|---|
| P1/c | 1 | 1 | 0.56 | 4 | 1 | 1 |
| P1/py | 3 | 3 | 0.02, 0.57, 0.56 | 2, 4, 4 | 3 | 3 |
| P10/c | 1 | 1 | 0.61 | 6 | 1 | 1 |
| P10/py | 3 | 3 | 0.02, 0.62, 0.09 | 2, 6, 5 | 3 | 3 |
| P11/c | 1 | 1 | 0.56 | 4 | 1 | 1 |
| P11/py | 3 | 3 | -0.02, 0.66, 0.59 | 8, 8, 5 | 3 | 3 |
| P2/c | 1 | 1 | 0.58 | 4 | 1 | 1 |
| P2/py | 3 | 3 | 0.02, 0.56, 0.56 | 2, 4, 4 | 3 | 3 |
| P3/c | 1 | 1 | 0.04 | 15 | 1 | 1 |
| P3/py | 3 | 3 | 0.02, 0.56, 0.00 | 21, 8, 8 | 3 | 3 |
| P4/c | 1 | 1 | 0.54 | 3 | 1 | 1 |
| P4/py | 3 | 3 | 0.02, 0.55, 0.54 | 2, 3, 3 | 3 | 3 |
| P5/c | 1 | 1 | 0.56 | 4 | 1 | 1 |
| P5/py | 3 | 3 | 0.02, 0.57, 0.57 | 2, 4, 4 | 3 | 3 |
| P5h/c | 1 | 1 | 0.63 | 7 | 1 | 1 |
| P5h/py | 3 | 3 | 0.02, 0.61, 0.09 | 2, 6, 5 | 3 | 3 |
| P6/c | 1 | 1 | 9.01 | 4 | 1 | 1 |
| P6/py | 2 | 2 | 3.00, 9.01 | 2, 4 | 2 | 2 |
| P7/c | 1 | 1 | 0.58 | 4 | 1 | 1 |
| P7/py | 3 | 3 | 0.13, 0.93, 0.83 | 2, 4, 4 | 3 | 3 |
| P8/c | 1 | 1 | 0.56 | 4 | 1 | 1 |
| P8/py | 3 | 3 | 0.02, 0.57, 0.56 | 2, 4, 4 | 3 | 3 |
| P9/c | 1 | 1 | 1.76 | 4 | 1 | 1 |
| P9/py | 3 | 3 | 0.02, 0.56, 0.56 | 2, 4, 4 | 3 | 3 |

## Per benign workload

| Workload | Runs | False alarms | Paused | Entropy-only fired |
|---|---|---|---|---|
| doc_editor | 2 | 0 | 0 | 0 |
| encrypted_backup | 2 | 0 | 0 | 0 |
| git | 2 | 0 | 0 | 0 |
| gpg_many | 2 | 2 | 0 | 2 |
| gzip_r | 2 | 0 | 0 | 0 |
| idle | 2 | 0 | 0 | 0 |
| media_encode | 2 | 0 | 0 | 0 |
| package_install | 2 | 0 | 0 | 0 |
| sqlite_bulk | 2 | 0 | 0 | 0 |
| tar_gzip | 2 | 0 | 0 | 0 |
| zip | 2 | 0 | 0 | 0 |

## Detectors compared in watch mode (12 attack runs, 22 benign runs)

| Detector | Attacks caught | Latency, median s | False alarm rate |
|---|---|---|---|
| rules-v1 | 100% [100%, 100%] | 0.157 [0.155, 0.216] | 9% [0%, 23%] |
| entropy-only | 92% [75%, 100%] | 0.200 [0.199, 0.210] | 9% [0%, 23%] |
| ml-rf-v1 | 0% [0%, 0%] | n/a | 0% [0%, 0%] |

## Overhead (benign job time, median)

| Workload | Without agent s | With agent s | Slowdown |
|---|---|---|---|
| doc_editor | 0.688 | 0.669 | -2.7% |
| encrypted_backup | 3.179 | 2.756 | -13.3% |
| git | 0.261 | 0.258 | -1.3% |
| gzip_r | 0.077 | 0.087 | 12.3% |
| media_encode | 0.454 | 0.403 | -11.0% |
| package_install | 2.797 | 2.569 | -8.2% |
| sqlite_bulk | 0.247 | 0.242 | -1.8% |
| tar_gzip | 0.123 | 0.121 | -1.6% |
| zip | 0.105 | 0.096 | -8.6% |
