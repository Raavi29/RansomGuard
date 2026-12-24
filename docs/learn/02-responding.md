# 2. Responding: from alarm to verified recovery

The responder (`ransomguard/respond/responder.py`) always does the steps in this order. The order
is the point: **evidence is sealed before anything is destroyed, and before any AI runs.**

| Step | What happens | Why here |
|---|---|---|
| 1. freeze | the whole family is moved into its own cgroup and frozen (`cgroup.freeze`) | stops damage in about a millisecond, without killing (killing loses memory and open files) |
| 2. deep re-check | only if the alarm was SUSPICIOUS: compare the touched files with the last snapshot while frozen | avoids killing a backup tool on a weak signal |
| 3. incident snapshot | Btrfs read-only snapshot of the data volume | freezes the disk state as found |
| 4. collect | process facts (exe hash, command line, parent, open files, sockets), touched-file hashes, the ransom note | what an investigator needs |
| 5. seal | manifest of every file's SHA-256, written into the hash chain as a `seal` entry | from now on any change is detectable |
| 6. ship + receipt | package goes to the host; the host signs a receipt (Ed25519) | a copy the VM can no longer change |
| 7. contain | `cgroup.kill` kills every process of the family at once | no child escapes |
| 8. supplement | extra files collected after the seal go in a separate folder | never mixed with sealed evidence |
| 9. restore | each damaged file is put back from the last clean snapshot; leftovers are quarantined, never deleted | recovery |
| 10. verify recovery | every original is hashed again and compared with the baseline | proves recovery instead of hoping |

If the host does not answer within 8 s, the responder writes `receipt_timeout` and contains
anyway: safety first, and the missing receipt is itself recorded.

## Graduated mode (SUSPICIOUS first)

On SUSPICIOUS the family is frozen and the responder waits up to 0.5 s for more evidence. If the
deep re-check does not confirm, the family is thawed but stays on **probation**: the next decision
can only be CONFIRMED, at a lower bar (4 instead of 8). This is how a backup tool survives a false
alarm without giving a real attacker a free pass.

## Measured lessons (cloud container, not the study)

* The first move of a process into a new cgroup took about 14 ms because of a kernel
  synchronisation step. Mounting cgroup v2 with `favordynmods` cut it to about 0.2 ms. The lab
  provisioning script now sets this at boot, and every run records the mount options.
* Restore once used the wrong root folder and reported 0/60 recovered. The recovery check caught
  it, which is exactly why step 10 exists.

## Check yourself

1. Why freeze before kill? What would be lost if we killed first?
2. Why does the seal come before contain and restore?
3. What happens if the host never sends a receipt?
4. What stops the restorer from deleting a file the user still needs?
