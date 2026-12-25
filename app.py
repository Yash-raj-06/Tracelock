import logging
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import AwareDatetime, Field

from generator import seed_demo
from ledger import Ledger
from model import Event, SILENCE, now, stamp

HERE = Path(__file__).parent


def health(store, rows):
    sources = {}
    for row in rows:
        sources.setdefault(row["source_id"], row["observed_timestamp"])
    return dict(writable=not store.blocked, sources=[
        dict(source=s, last_seen=t, stale=(now()-datetime.fromisoformat(t)).total_seconds()>SILENCE)
        for s,t in sorted(sources.items())
    ])


def create(store, demo=False):
    app = FastAPI(title="TraceLock", version="1.0")

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        logging.warning("Rejected malformed collector request")
        return JSONResponse({"detail":"Invalid input. See /docs for the schema."}, 422)

    @app.middleware("http")
    async def local(request: Request, call_next):
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin and origin.split("://")[-1] != request.headers["host"]:
                return JSONResponse({"detail":"Cross-origin request denied"}, 403)
            if request.url.path.endswith("/events"):
                if request.headers.get("content-type","").split(";")[0] != "application/json":
                    return JSONResponse({"detail":"Send JSON"},415)
                length = request.headers.get("content-length","")
                if not length.isdigit() or len(length)>8 or int(length)>1048576:
                    return JSONResponse({"detail":"Maximum 1 MiB with Content-Length"},413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.get("/")
    def dashboard():
        return FileResponse(HERE/"index.html")

    @app.post("/api/v1/events", status_code=201)
    def ingest(payload: Event | Annotated[list[Event], Field(min_length=1,max_length=100)]):
        try:
            return store.append(payload if isinstance(payload,list) else [payload])
        except (ValueError, RecursionError):
            raise HTTPException(422,"Invalid event structure") from None
        except (RuntimeError, sqlite3.Error):
            raise HTTPException(503,"Collector unavailable. Review evidence.") from None

    @app.get("/api/v1/events")
    def events(source: str="", severity: str="", q: str="", start: AwareDatetime | None=None,
               end: AwareDatetime | None=None, offset: int=Query(0,ge=0), limit: int=Query(100,ge=1,le=1000)):
        return [r for r in store.rows() if (not source or r["source_id"]==source)
                and (not severity or r["severity"]==severity)
                and (not start or r["observed_timestamp"]>=stamp(start))
                and (not end or r["observed_timestamp"]<=stamp(end))
                and q.lower() in str(r).lower()][offset:offset+limit]

    @app.post("/api/v1/verify")
    def verify():
        return store.verify()

    @app.get("/api/v1/checkpoints")
    def checkpoints():
        return store.checkpoints()

    @app.get("/api/v1/health")
    def status():
        return health(store, store.rows())

    @app.get("/api/v1/snapshot")
    def snapshot():
        with store.lock:
            report = store.verify()
            rows = store.rows()
            return dict(report=report, rows=rows, health=health(store,rows), demo=demo)

    @app.post("/api/v1/simulate/{mode}")
    def simulate(mode: Literal["edit","delete","truncate","insert"]):
        if not store.head[0]:
            raise HTTPException(409, "Empty ledger")
        return store.simulate(mode)

    return app


if __name__ == "__main__":
    import argparse
    import uvicorn
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo",action="store_true")
    parser.add_argument("--port",type=int,default=3000)
    args = parser.parse_args()
    root = Path(os.getenv("TL_HOME", HERE/".local")) / ("demo" if args.demo else "live")
    anchors = os.getenv("TL_ANCHORS")
    ledger = Ledger(root, int(os.getenv("TL_INTERVAL","100")),
                    Path(anchors)/root.name if anchors else None)
    if args.demo and not ledger.head[0] and not ledger.blocked:
        seed_demo(ledger)
    uvicorn.run(create(ledger,args.demo), host="127.0.0.1", port=args.port, access_log=False)
