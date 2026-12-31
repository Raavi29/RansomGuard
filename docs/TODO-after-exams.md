# Your RansomGuard to-do list (after 24 Dec)

Short steps, in order. Nothing here is urgent; there is no deadline. Tick them off as you go.

## A. Understand what was built (about a week, an hour a day)

- [ ] **Step 0:** do the v0 walkthrough (the six-session doc). For the original code, faults included,
      use `git checkout ccd3f8b -- src`; `src/` on main has those faults fixed.
- [ ] Read `docs/learn/00-start-here.md`, then guides 1 to 6. Answer every "check yourself"
      question in your own words before moving on. Ask Claude about any answer you are not sure of.
- [ ] Run the demo on any Ubuntu machine (or an Ubuntu VM):
      `sudo python -m ransomguard.harness.demo --store /tmp/rg-demo`, verify the package, open the
      dashboard, then break one file and watch the verifier say FAIL.
- [ ] Read `docs/STATUS.md` and the pilot tables in `results/container-pilot/`. Be able to say in two
      sentences what the pilot does and does not show.

## B. Decide the lab machine (needed before any real measurement)

Your laptop runs Windows. The lab scripts need a **Linux host with KVM**. Pick one:

1. **Ubuntu 24.04 on real hardware** (dual boot, or a spare PC). Best timing numbers. Recommended.
2. **An Ubuntu VM on Windows** (VMware, VirtualBox or Hyper-V) with nested virtualisation turned on,
   running the two lab VMs inside it. Works, but latency numbers are less trustworthy; say so in the paper.

Then run `lab/host-check.sh` on that Linux host and send Claude the output. Need: KVM, 8+ GiB RAM
(12+ for Wazuh at the same time), about 60 GB free.

## C. Build the lab (with Claude, one sitting)

- [ ] Follow `lab/README.md` steps 1 to 6 (base image, victim, attacker, isolate).
- [ ] `sudo lab/vm-check.sh` inside the victim: every line PASS.
- [ ] Ask Claude to build the **two-machine driver** (host drives the VM over SSH; listed under
      "Not built yet" in `lab/README.md`). It can only be tested once your VMs exist.
- [ ] Install Wazuh (official all-in-one quickstart) and apply `ransomguard/wazuh/conf/`.

## D. Before the real study

- [ ] Tune the detector thresholds on **P1-P3 + benign only**, then write them and the plan into a
      pre-registration file and commit its hash. After that, no more tuning.
- [ ] Decide runs per cell (enough for tight bootstrap intervals; Claude can estimate from the pilot spread).
- [ ] Search once more for prior work that seals **host + network evidence together** at detection
      time (still UNKNOWN). Confirm the Singh et al. ICDF2C 2018 framework text via your mentor.

## E. People

- [ ] Show Prof. Merry KP the explainer and `docs/STATUS.md`; ask about review / co-authorship.
- [ ] Point out to the mentor that the network witness is a core part (their Dec 5 review left it out).

## F. GitHub

- [ ] Review the pull request from `claude/project-thread-84r3mg` into `main` and merge when happy.
