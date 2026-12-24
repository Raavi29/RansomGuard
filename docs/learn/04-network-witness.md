# 4. The network witness

Most real ransomware today encrypts **over the network**: an unmanaged laptop mounts the file
share and encrypts the files remotely (Microsoft's 2024 Digital Defense Report: more than 90% of
attacks that reached the ransom stage used unmanaged devices for initial access or remote
encryption). On the file server this looks like `smbd` writing files, so the guilty machine is not
even running on the server.

The network witness sits on the **host**, on the lab bridge, and watches the SMB traffic between the
VMs. It is a second, independent witness with its own key and its own sealed package.

## How it works (`ransomguard/network/`)

1. `tcpdump` keeps a ring buffer of the raw packets (for the evidence) and a live stream (for detection).
2. `smb2.py` is our own SMB2/3 parser: it rebuilds TCP streams, splits NetBIOS frames, handles
   compound requests, and turns them into the same events the host sensor makes (open, write,
   rename, delete) with the **client IP** as the "family".
3. `detector.py` reuses the **same rule detector** as the host. Same rules, different eyes.
4. `witness.py` writes its own hash chain (key `<run>-net`), and on alarm seals the pcap, the
   parsed events, its decisions and Zeek's logs into a package.
5. A signed **joint seal** record in the host custody log links the network seal to the VM seal of
   the same incident. The verifier's `verify_net_package` checks both and that they point at each other.

## What we measured in the container (not the study)

* N1 (remote, in place), watch mode: the network witness raised the alarm first at 0.40 s
  (8 files touched); the host agent at 0.84 s (16 files).
* N1, respond mode: host caught it at 0.69 s (5 files), both packages PASS and are linked, 40/40
  files recovered, the attacker's SMB session was dropped.
* **SMB3 encryption on**: the network witness is blind (it sees ~870 KB of encrypted messages and
  nothing else); the host agent still detects. This is why the design needs *both* witnesses and why
  the paper must report it honestly.
* Benign SMB editing (`smb_edit`): no alarm.

## Zeek

Zeek's `smb_files.log` is an independent third view. `zeek.py` parses it and `cross_check`
compares it with our parser's events. Disagreements are reported, not hidden.

## Check yourself

1. Why can't the host agent alone name the attacking machine? (Hint: who does the writing on the server?)
2. What does the network witness see when SMB3 encryption is on? What does that mean for the claim?
3. Why does the witness have its own key instead of using the VM's?
4. What does the joint seal prove that two separate seals do not?
