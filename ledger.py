import json
import os
import sqlite3
import threading
from hashlib import sha256
from pathlib import Path
from time import perf_counter

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from model import canonical, monitor, now, sanitize, stamp

GENESIS = '00' * 32
FORMAT = dict(format_version=1, stream_id="tracelock-local", hash_algorithm="SHA-256",
              signature_algorithm="Ed25519")


def link(previous, seq, body):
    return sha256(bytes.fromhex(previous) + canonical(dict(**FORMAT, seq=seq, event=body))).hexdigest()


class Ledger:
    def __init__(self, root, interval=100, anchors=None, readonly=False):
        root = Path(root)
        self.anchors = Path(anchors or root / 'anchors')
        self.key = root / "signer" / "private.key"
        self.public = self.anchors / "public.key"
        self.path = root / 'data' / 'events.sqlite'
        self.interval = max(1, interval)
        self.lock = threading.RLock()
        if not readonly and not self.path.exists():
            if self.key.exists() or self.public.exists() or any(self.anchors.glob("*.json")):
                raise RuntimeError("Missing database. Restore evidence before starting.")
            for directory in (self.anchors, self.path.parent, self.key.parent):
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            key = Ed25519PrivateKey.generate()
            with open(os.open(self.key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
                f.write(key.private_bytes_raw())
            self.public.write_bytes(key.public_key().public_bytes_raw())
            with sqlite3.connect(self.path) as db:
                db.executescript(Path(__file__).with_name('schema.sql').read_text())
        if readonly:
            self.db = sqlite3.connect(self.path.resolve().as_uri()+"?mode=ro", uri=True)
            self.blocked = True
            self.head = self.tip()
            return
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        # Migrate early demo databases without checkpoint receipts.
        with self.db as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='receipts'").fetchone():
                db.execute("CREATE TABLE receipts (seq INTEGER PRIMARY KEY)")
                db.executemany("INSERT INTO receipts VALUES (?)",
                               [(c["last_sequence"],) for c in self.checkpoints() if c["valid"]])
        self.head = self.tip()
        self.blocked = self.verify()["failure"] is not None

    def tip(self):
        return self.db.execute("SELECT seq,digest FROM events ORDER BY seq DESC LIMIT 1").fetchone() or (0, GENESIS)

    def checkpoints(self):
        results = []
        for file in sorted(self.anchors.glob('*.json')):
            try:
                item = json.loads(file.read_bytes())
                sig = item.pop("signature")
                Ed25519PublicKey.from_public_bytes(self.public.read_bytes()).verify(bytes.fromhex(sig), canonical(item))
                n = item["last_sequence"]
                if file.name != f"{n:020}.json" or any(item[k] != v for k,v in FORMAT.items()):
                    raise ValueError()
                results.append(dict(**item, signature=sig, valid=True))
            except (RecursionError, InvalidSignature, ValueError, KeyError, AttributeError, TypeError, OSError):
                results.append(dict(valid=False, file=file.name))
        return results

    def verify(self, db=None):
        with self.lock:
            start = perf_counter()
            db = db or self.db
            checks = self.checkpoints()
            anchors = {c["last_sequence"]: c["last_hash"] for c in checks if c["valid"]}
            last = max(anchors, default=0)
            failure = None
            if len(anchors) != len(checks):
                failure = dict(reason="Invalid checkpoint signature or format", seq=None)
            elif not self.public.exists() or any(n not in anchors for n, in db.execute("SELECT seq FROM receipts")):
                failure = dict(reason="Missing trust material", seq=None)
            prev, count = GENESIS, 0
            for seq, raw, parent, digest in db.execute("SELECT * FROM events ORDER BY seq"):
                count += 1
                if failure:
                    continue
                try:
                    expected = link(prev, seq, json.loads(raw))
                    if seq != count:
                        failure = dict(reason="Missing or displaced record", seq=count)
                    elif parent != prev or expected != digest:
                        failure = dict(reason="Hash chain mismatch", seq=seq, expected=expected, stored=digest)
                    elif seq in anchors and expected != anchors[seq]:
                        failure = dict(reason="Checkpoint mismatch", seq=seq)
                    prev = expected
                except (ValueError, TypeError, RecursionError):
                    failure = dict(reason="Unreadable record", seq=seq)
            if not failure and count < last:
                failure = dict(reason="Checkpoint rollback or truncation", seq=count+1)
            status = ("Integrity failure" if failure else "Empty" if not count else
                      "Unverified tail" if count > last else "Verified")
            return dict(status=status, failure=failure, count=count, anchored=last,
                        checks=checks, verified_at=stamp(now()), ms=round((perf_counter()-start)*1000, 2))

    def seal(self):
        with self.lock:
            n, digest = self.head
            if not n:
                return
            if self.blocked or self.tip() != self.head or self.verify()["failure"]:
                raise RuntimeError("Evidence requires review")
            file = self.anchors / f"{n:020}.json"
            if file.exists():
                return
            payload = dict(**FORMAT, last_sequence=n, last_hash=digest, checkpoint_time=stamp(now()))
            key = Ed25519PrivateKey.from_private_bytes(self.key.read_bytes())
            if key.public_key().public_bytes_raw() != self.public.read_bytes():
                raise RuntimeError("Signing key mismatch")
            payload["signature"] = key.sign(canonical(payload)).hex()
            tmp = file.with_suffix(".pending")
            with tmp.open("wb") as f:
                f.write(canonical(payload))
                f.flush()
                os.fsync(f.fileno())
            tmp.replace(file)
            with self.db as db:
                db.execute("INSERT INTO receipts VALUES (?)", (n,))

    def append(self, events, *, demo_clock=None):
        bodies = [sanitize(e, demo_clock(e) if demo_clock else now()) for e in events]
        with self.lock:
            with self.db as db:
                db.execute("BEGIN IMMEDIATE")
                if self.blocked or self.tip() != self.head:
                    raise RuntimeError("Unexpected head")
                n, prev = self.head
                for body in bodies:
                    monitor(db, body)
                    n += 1
                    digest = link(prev, n, body)
                    db.execute("INSERT INTO events VALUES (?,?,?,?)", (n, canonical(body).decode(), prev, digest))
                    prev = digest
            boundary = n // self.interval > self.head[0] // self.interval
            self.head = n, prev
            if boundary:
                try:
                    self.seal()
                except (OSError, ValueError, RuntimeError, sqlite3.Error):
                    self.blocked = True
            return dict(accepted=len(events), last_sequence=n, checkpoint_error=self.blocked)

    def rows(self):
        with self.lock:
            result = []
            for n, raw, prev, digest in self.db.execute("SELECT * FROM events ORDER BY seq DESC"):
                try:
                    body = json.loads(raw)
                    if not isinstance(body, dict) or not {"timestamp","observed_timestamp","source_id","warnings","redactions"} <= body.keys():
                        continue
                    result.append(dict(body, seq=n, previous=prev, digest=digest))
                except (ValueError, TypeError, RecursionError):
                    continue
            return result

    def simulate(self, mode):
        with self.lock:
            copy = sqlite3.connect(":memory:")
            self.db.backup(copy)
            try:
                n = self.head[0]
                target = max(1, n//2)
                if mode == "edit":
                    copy.execute("UPDATE events SET body=json_set(body,'$.action','simulated_edit') WHERE seq=?", (target,))
                elif mode == "delete":
                    copy.execute("DELETE FROM events WHERE seq=?", (target,))
                elif mode == "insert":
                    copy.execute("INSERT INTO events SELECT seq+1,body,previous,digest FROM events WHERE seq=?", (n,))
                elif mode == "truncate":
                    target = max(1, self.verify()['anchored'])
                    copy.execute("DELETE FROM events WHERE seq>=?", (target,))
                else:
                    raise ValueError()
                return self.verify(copy)
            finally:
                copy.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Verify a ledger without access to its signing key")
    parser.add_argument("root", type=Path)
    parser.add_argument("--anchors", type=Path)
    args = parser.parse_args()
    audit = Ledger(args.root, anchors=args.anchors, readonly=True)
    result = audit.verify()
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if result["failure"] else 0 if result["status"]=="Verified" else 2)
