# TraceLock technical report

## Architecture and evidence flow

    Three simulated sources
            │ JSON over local HTTP
            ▼
    FastAPI → Pydantic validation → UTC normalization → recursive privacy filter
                                                            │
            ┌──────────── SQLite BEGIN IMMEDIATE ────────────┘
            ▼
    Source counters + clock rules → canonical event → SHA-256 link
                                                            │
                                              SQLite events + commit
                                                            │
                            batch boundary → check chain → Ed25519 signer
                                                            │
                                           external signed JSON archive
                                                            │
    Read-only verifier ← trusted public key + archive + SQLite snapshot
            │
            └── dashboard, investigation export and isolated copy simulations

The FastAPI process serves the HTML and JavaScript dashboard as well as the collector. SQLite schema and indexes are in schema.sql. Each events row holds the collector sequence, canonical event body, previous digest and current digest. The highest sequence is the committed head. The receipts table tracks expected checkpoint files for missing-file diagnostics. Receipts are mutable and cannot replace an external archive.

Identifiers use up to 96 ASCII letters, digits, dots, underscores or hyphens. Source counters start at one or higher. Actor and action are required labels of up to 160 characters. Severity is debug, info, warning, error or critical. Attributes hold structured JSON. The server normalizes UTC timestamps, assigns observed_timestamp, and stores rule counts and warnings inside the hashed body. A sanitized excerpt from the example request follows.

    {"attributes":{"authorization":"[REDACTED]"},"redactions":{"field":1}}

Private key blocks, bearer tokens, selected API key formats, credential assignments and sensitive field names are filtered before storage. Input failures return a generic error. Avoid putting secrets in identifiers, URLs or free text. Regex rules can miss unfamiliar formats, split secrets and encoded values. Counts refer to rule matches. Newlines and control characters in stored strings become spaces. The timeline displays escaped text.

## Verification contract

Format 1 uses Python JSON with sorted keys, compact separators, literal Unicode, UTF-8 and no nonfinite numbers. The first parent is 32 zero bytes. Each digest is SHA-256 of the raw parent digest followed by canonical JSON containing event, seq, stream_id, format_version, hash_algorithm and signature_algorithm. Digests and signatures are lowercase hex. Each Ed25519 signature covers the canonical checkpoint without the signature property. The signed fields are the four format fields, last_sequence, last_hash and checkpoint_time.

One lock serializes application writes and checks. The collector checks its remembered head inside the transaction, inserts an entire validated batch, commits, then signs at most once for that batch if an interval was crossed. A manual demo seal covers the last partial batch. The verifier checks signatures and sequence continuity, recomputes hashes from genesis and compares every retained anchor at its exact sequence. It reports the first failure. Deletion of a complete unsigned suffix may leave a valid shorter log. A valid signature alone says nothing about events beyond its position.

## Trust and operations

- Assume the local collector, configured clock, signing process and public key distribution are trusted. The same host holds all files by default. For real separation, retain copies on independently controlled storage, pin the public key and compare against the newest expected checkpoint. A local writer can remove receipts and checkpoint files together. The system cannot exclude rollback of all trust material.
- The prototype creates a raw private key in signer with POSIX mode 0600. On Windows secure the directory with account ACLs. Protect offline backups. If the private key is lost, existing signatures remain verifiable with the public key. Start a fresh ledger and key pair for rotation, archive the old public key and checkpoints, document the cutoff and independently record both key fingerprints. If compromised, treat later signatures as suspect. Do not regenerate keys over the original ledger.
- A gap refers to a jump after an observed counter in the same source and epoch. A restarted source needs a new epoch. Duplicate IDs are global. Clock drift and stale activity are investigative leads. The first event from a source cannot establish what happened before collection. The source identity is self-reported.
- The system provides no upstream truth guarantee, encryption at rest, access control, distributed locking or crash-proof coordination across database and filesystem. A crash after commit can leave an unsigned tail. The dashboard reads the whole ledger every five seconds and checkpoint creation rechecks the full chain. This design targets small labs. Damaged database files or arbitrary malformed storage may require offline recovery. Retain originals before investigation.

## Controlled evaluation

Linux x86-64 cloud VM, AMD EPYC 9V45 host CPU, Python 3.12.14, SQLite 3.53.1 and cryptography 50.0.0. Performance depends on the VM and storage. See results.json for exact output. Seed 42 defines event choices. Wall times and keys vary. Labels and expected first failures are stored separately in manifest.json. The workload uses 100-event batches and 20 checkpoints per 10,000 events. Times cover the in-process ledger, including redaction, monitoring, SQLite commit and periodic signing. HTTP, UI and model construction are excluded.

| Trial | Events/s | Median batch ms | p95 batch ms | Full verification ms | Clean alerts |
|---|---:|---:|---:|---:|---:|
| 1 | 7,924.1 | 4.99 | 62.75 | 72.02 | 0 |
| 2 | 8,068.2 | 4.73 | 55.94 | 72.68 | 0 |
| 3 | 7,598.3 | 5.18 | 58.64 | 71.48 | 0 |

All 12 injected changes were detected at the expected position. Each run modified and separately deleted #5000, inserted an invalid #10001 and removed checkpoint-covered #10000. Three of three covered truncations were flagged. All 100 synthetic secret examples across five formats were masked in the filter test. No redactions or consistency alerts occurred on the three clean runs of the same 10,000-event corpus. These results measure a fixed set of cases. They cannot predict accuracy on novel inputs. The unsigned deletion test deliberately demonstrates the coverage limit.

## Viva notes and team worksheet

**Why sign checkpoints?** A database writer might rewrite a chain. An independently retained signature binds a specific historical hash to the signing key.

**Why two sequences?** Collector order determines integrity. Source order reveals gaps and replay within a restart epoch.

**Why redact first?** The evidence commitment should cover the safe representation that investigators can retrieve. The collector cannot later recover removed values.

**Can the dashboard prove an incident occurred?** It can show what the collector retained and which parts agree with trusted signatures. Source claims still require corroboration.

No student contributions were supplied. Record actual names, changes and review evidence before submission. Suggested review areas follow.

| Reviewer | Area to review | Evidence to record |
|---|---|---|
| Unassigned | Collector and simulated sources | API test and sample request |
| Unassigned | Ledger and key lifecycle | Offline verification and rollback demo |
| Unassigned | Privacy and monitoring | Pattern cases and warning interpretation |
| Unassigned | Dashboard and evaluation | Screenshots, reproduction and timing comparison |
