# ML shadow detector: held-out profiles

Samples: 89 family scorecards. Train: 25 (P1, P2, P3, git, gzip_r, sqlite_bulk, tar_gzip, zip). Test: 64 (P10, P11, P4, P5, P5h, P6, P7, P8, P9, doc_editor, encrypted_backup, gpg_many, idle, media_encode, package_install).

Labels come from the emulator's ground truth. Each sample is a family's LAST scorecard in its run (after the freeze in respond mode), so this tests whether the features separate attack from benign families, not how early the model would fire. Counts are scorecards, not runs. Pilot scale only: not a study result.

| model | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|
| random forest | 44 | 0 | 0 | 20 | 1.00 | 1.00 |
| isolation forest (benign-only) | 0 | 2 | 44 | 18 | 0.00 | 0.00 |

Model SHA-256: `04a8db5fa2d549278a543c5bec0ce8206ca8e4ea6a9766bd2e05216b6daa0f2a`
