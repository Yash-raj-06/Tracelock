import unittest
import tempfile
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from fastapi.testclient import TestClient
from app import create
from ledger import Ledger, link, GENESIS
from generator import corpus
from model import canonical, Event, now, stamp


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Ledger(self.tmp.name, interval=3)
        self.addCleanup(self.log.db.close)
        self.events = list(corpus(8))
        self.api = TestClient(create(self.log))

    def test_canonical(self):
        self.assertEqual(canonical({"b":2,"a":"é"}),'{"a":"é","b":2}'.encode())
        self.assertEqual(link(GENESIS,1,{"b":2,"a":1}),link(GENESIS,1,{"a":1,"b":2}))

    def test_redaction(self):
        payload = self.events[0].model_dump(mode="json")
        payload["attributes"] = {"nested":[{"Password":"SyntheticPass"}],"text":"Bearer FakeBearer\nnext",
                                 "x-api-key":"FakeKey","reason":"invalid_password"}
        with self.assertNoLogs(level="WARNING"):
            self.assertEqual(self.api.post("/api/v1/events",json=payload).status_code,201)
        row = self.api.get("/api/v1/events?q=invalid_password").json()[0]
        self.assertEqual(sum(row["redactions"].values()),3)
        self.assertNotIn("\n",row["attributes"]["text"])
        for path in self.log.path.parent.glob("*"):
            for value in [b"SyntheticPass", b"FakeBearer", b"FakeKey"]:
                self.assertNotIn(value,path.read_bytes())

    def test_invalid_batch(self):
        good = self.events[0].model_dump(mode="json")
        with self.assertLogs() as logs:
            res = self.api.post("/api/v1/events",json=[good,dict(good,observed_timestamp="FakeSecret")])
        self.assertEqual(res.status_code,422)
        self.assertNotIn('FakeSecret',res.text+str(logs.output))
        self.assertEqual(self.log.rows(),[])

    def test_atomic_writes(self):
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda e:self.log.append([e]),self.events))
        self.log.seal()
        self.assertEqual(self.log.verify()["status"],"Verified")
        self.assertEqual(self.log.head[0],8)

    def test_tamper(self):
        self.log.append(self.events)
        for mode,pos in [('edit',4),('insert',9),('delete',4),('truncate',8)]:
            self.assertEqual(self.log.simulate(mode)['failure']['seq'],pos)
        self.assertEqual(self.log.verify()['status'],'Verified')

    def test_missing_checkpoint(self):
        self.log.append(self.events)
        next(self.log.anchors.glob("*.json")).unlink()
        self.assertTrue(self.log.verify()["failure"])

    def test_invalid_signature(self):
        self.log.append(self.events)
        file = next(self.log.anchors.glob("*.json"))
        data = json.loads(file.read_bytes())
        data["last_hash"] = GENESIS
        file.write_bytes(canonical(data))
        self.assertFalse(self.log.checkpoints()[0]["valid"])
        self.assertTrue(self.log.verify()["failure"])

    def test_public_only(self):
        self.log.append(self.events)
        self.log.key.unlink()
        reader = Ledger(self.tmp.name,readonly=True)
        self.addCleanup(reader.db.close)
        self.assertEqual(reader.verify()["status"],"Verified")

    def test_unsigned_tail(self):
        self.log.append(self.events[:3])
        self.log.append(self.events[3:4])
        self.assertEqual(self.log.verify()["status"],"Unverified tail")
        self.log.db.execute("DELETE FROM events WHERE seq=4")
        self.assertEqual(self.log.verify()["status"],"Verified")

    def test_consistency(self):
        e = self.events[0]
        late = e.model_copy(update=dict(source_sequence=4, timestamp=now()-timedelta(hours=2)))
        restart = e.model_copy(update=dict(event_id="new",source_epoch="other"))
        self.log.append([e,late,late,restart])
        rows = self.log.rows()
        self.assertFalse(rows[0]["warnings"])
        self.assertIn("Duplicate sequence",rows[1]["warnings"])
        self.assertEqual(set(rows[2]["warnings"]),{"Duplicate ID","Clock drift","Sequence gap 2–3"})
        self.assertFalse(self.log.verify()["failure"])

    def test_stale(self):
        self.log.append(self.events[:1],demo_clock=lambda e:now()-timedelta(days=1))
        self.assertTrue(self.api.get("/api/v1/health").json()["sources"][0]["stale"])

    def test_normalize(self):
        obj = self.events[0].model_dump(mode='json')
        item = Event(**dict(obj,severity=" INFO ",timestamp="2026-01-01T10:00:00+03:00"))
        self.log.append([item])
        self.assertEqual(self.log.rows()[0]['timestamp'],"2026-01-01T07:00:00.000000Z")
