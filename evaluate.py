"""Reproducible local engine evaluation. No production paths are opened."""
import json
import platform
import sqlite3
import statistics
import tempfile
from pathlib import Path
from time import perf_counter

import cryptography
from generator import corpus
from ledger import Ledger
from model import sanitize, now, canonical, DRIFT, SILENCE

MANIFEST = dict(seed=42, clean=10000, interval=500, batch=100, trials=3,
                secret_cases=["password field","nested key","bearer","private key","inline API key"],
                tamper={"edit":5000,"delete":5000,"insert":10001,"truncate":10000},
                drift_seconds=DRIFT, silence_seconds=SILENCE)


def evaluate():
    m = MANIFEST
    samples = list(corpus(m['clean'], m['seed']))
    runs = []
    for trial in range(m['trials']):
        with tempfile.TemporaryDirectory() as root:
            store = Ledger(root,m['interval'])
            latencies = []
            for i in range(0,len(samples),m['batch']):
                start = perf_counter()
                store.append(samples[i:i+m['batch']])
                latencies.append(1000*(perf_counter()-start))
            report = store.verify()
            assert report['status']=='Verified'
            rows = store.rows()
            faults = {mode:store.simulate(mode)['failure'] for mode in m['tamper']}
            runs.append(dict(verify_ms=report['ms'], checkpoints=len(report['checks']),
                             events_per_second=round(1000*len(rows)/sum(latencies),1),
                             median_batch_ms=round(statistics.median(latencies),2),
                             p95_batch_ms=round(sorted(latencies)[94],2),
                             false_alerts=sum(bool(r["warnings"] or r["redactions"]) for r in rows),
                             faults={k:v and v['seq'] for k,v in faults.items()}))
            store.db.close()
    hits = 0
    for i in range(100):
        marker = f"SyntheticValue{i:04}"
        attr = [{"password":marker},{"items":[{"api_key":marker}]},{"note":"Bearer "+marker},
                {"note":f"-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----"},
                {"note":"api-key="+marker}][i%5]
        clean = sanitize(samples[i].model_copy(update=dict(attributes=attr)),now())
        hits += bool(clean["redactions"] and marker.encode() not in canonical(clean))
    return dict(platform=platform.platform(),cpu=platform.processor() or platform.machine(),
                python=platform.python_version(),sqlite=sqlite3.sqlite_version,crypto=cryptography.__version__,
                runs=runs,secret_hits=hits,secret_total=100,
                tamper_hits=sum(r["faults"][k]==n for r in runs for k,n in m['tamper'].items()),
                tamper_total=len(runs)*len(m['tamper']))


if __name__=="__main__":
    Path("manifest.json").write_text(json.dumps(MANIFEST,indent=2))
    result = json.dumps(evaluate(),indent=2)
    Path("results.json").write_text(result)
    print(result)
