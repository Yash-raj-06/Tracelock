# TraceLock in a minute

TraceLock is a cybersecurity project that helps investigators check whether stored security logs have changed. It masks common credentials before saving events, links each record to the previous one with SHA-256, and signs checkpoints with Ed25519. The dashboard separates evidence of tampering from warnings about missing sequence numbers, duplicates or clock drift.

The easiest way to see it work is to run `python start.py` with Python 3.12, open http://127.0.0.1:3000 and click **Verify chain**. Then choose **Tamper lab → Modify event**. TraceLock locates the first broken link in a temporary copy, leaving the original 1,240-event demo intact.

In three controlled runs, the verifier detected all 12 seeded changes and checked 10,000 records in about 72 ms per run. The privacy filter masked 100 out of 100 synthetic examples across five formats. The prototype cannot prove that a source told the truth or detect every deletion after the latest trusted checkpoint.

See [setup](README.md), [technical report](REPORT.md), [measurements](results.json) and [presentation](presentation.html). Download the project to view the slides locally with their screenshots.
