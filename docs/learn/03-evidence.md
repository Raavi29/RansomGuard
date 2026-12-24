# 3. Evidence: the chain, the host, the verifier

## The hash chain (`ransomguard/chain/chain.py`)

Every record (events, decisions, freeze, seal, ...) is one line of JSON. Each line holds the
hash of the line before it (`prev`). Change, delete or reorder any line and every later `prev`
stops matching. The first line links to a **genesis hash** made from the run id and a random nonce,
so a chain from another run cannot be swapped in.

Each line also carries a **MAC** (HMAC-SHA256) made with a key that **ratchets**: after every line
the key is replaced by a hash of itself and the old key is erased. An attacker who steals the key
at minute 10 can forge lines *after* minute 10, but cannot rewrite anything *before* it
(forward security). The starting key reaches the VM agent on stdin at run start and is never
written to the VM's disk.

## The host (`ransomguard/host/`)

The agent streams the chain to the host every 0.1 s (the shipper keeps a spool if the link is
down). The host:

* checks every line as it arrives and refuses forged or rewritten ones (`rejected.jsonl`);
* stores packages **write-once** and signs a **receipt** with its own Ed25519 key;
* keeps a **custody log**: every action on evidence, who, when, with hashes, each record signed and
  linked to the one before;
* runs a **watchdog**: if the VM goes silent (killed agent, cut cable) it raises an alarm.

## The verifier (`ransomguard/host/verifier.py`)

A separate program that imports **nothing** from the VM side. Given the store, a run and a package
it checks: the chain links and MACs, the manifest hashes, that the seal is in the chain, the host
receipt signature, the custody log, and that the response steps happened in the right order. It
prints PASS or FAIL with findings.

## The tamper suite (`ransomguard/host/tamper.py`)

We attack our own evidence on purpose, on copies: edit an entry, delete one, reorder, truncate,
roll back, replay another run's chain, swap a file, swap a file *and* fix the manifest, forge new
lines with a stolen key, crafted file names, forged receipt, edited seal, extra file. 13 cases.
The verifier must catch all of them. The share caught is the "tamper evidence" metric, and the same
edits can be applied to Wazuh's stored alerts for comparison.

## Check yourself

1. Someone deletes line 40 of 100. Which check fails, and why?
2. The attacker steals the chain key at line 60. What can and can't they forge?
3. Why is the verifier not allowed to import code from the VM side?
4. Why is the receipt signed by the host and not by the VM?
