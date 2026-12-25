import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, StringConstraints, field_validator

UTC = timezone.utc
DRIFT = int(os.getenv("TL_DRIFT", "60"))
SILENCE = int(os.getenv("TL_SILENCE", "3600"))
Identifier = Annotated[str, StringConstraints(pattern=r'^[a-zA-Z0-9_.-]{1,96}$')]
Label = Annotated[str, StringConstraints(min_length=1, max_length=160)]


def now():
    return datetime.now(UTC)


def stamp(t):
    return t.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, allow_inf_nan=False)
    source_id: Identifier
    event_id: Identifier
    source_epoch: Identifier
    source_sequence: int = Field(strict=True, ge=1, le=2**63-1)
    timestamp: AwareDatetime
    actor: Label
    action: Label
    severity: str
    attributes: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def iso(cls, v):
        if not isinstance(v, str) or "T" not in v:
            raise ValueError("ISO time required")
        stamp(datetime.fromisoformat(v))
        return v

    @field_validator("severity")
    @classmethod
    def level(cls, v):
        v = v.lower()
        if v not in ("info", "warning", "error", "critical", "debug"):
            raise ValueError("Unknown severity")
        return v


MARK = "[REDACTED]"
names = r"password|passwd|pwd|authorization|api[-_ ]?key|(?:access[-_ ]?|refresh[-_ ]?)?token|secret|private[-_ ]?key"
extra = [re.escape(x.strip()) for x in os.getenv("TL_FIELDS", "").split(",") if x.strip()]
sensitive = re.compile(r"(?:^|[-_ ])(?:" + "|".join([names]+extra) + ")$", re.I)
rules = {
    "private_key": re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)", re.S),
    "bearer": re.compile(r"\bbearer\s+[^\s,;]+", re.I),
    "assignment": re.compile(r"""(?i)\b(?:%s)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^,;\n]+)""" % names),
    "api_key": re.compile(r"\b(?:sk[-_]|AKIA|AIza)[\w-]{12,}"),
}


def sanitize(event, received):
    counts = Counter()

    def clean(v):
        if isinstance(v, dict):
            out = {}
            for k, value in v.items():
                key = clean(k)
                if key in out:
                    raise ValueError("Ambiguous keys")
                if sensitive.search(k.strip()):
                    counts["field"] += 1
                    out[key] = MARK
                else:
                    out[key] = clean(value)
            return out
        if isinstance(v, list):
            return [clean(i) for i in v]
        if isinstance(v, str):
            for name, rule in rules.items():
                v, n = rule.subn(MARK, v)
                if n:
                    counts[name] += n
            return re.sub(r"[\x00-\x1f\x7f]", " ", v)
        return v

    body = clean(event.model_dump(exclude={"timestamp"}))
    body.update(timestamp=stamp(event.timestamp), observed_timestamp=stamp(received),
                redactions=dict(counts), warnings=[])
    canonical(body)
    return body


def monitor(db, body):
    flags = body["warnings"]
    if db.execute("SELECT 1 FROM events WHERE json_extract(body,'$.event_id')=? LIMIT 1",
                  (body["event_id"],)).fetchone():
        flags.append("Duplicate ID")
    query = """FROM events WHERE json_extract(body,'$.source_id')=?
               AND json_extract(body,'$.source_epoch')=?"""
    args = (body["source_id"], body["source_epoch"])
    counter = "json_extract(body,'$.source_sequence')"
    highest = db.execute(f"SELECT MAX({counter}) " + query, args).fetchone()[0]
    n = body["source_sequence"]
    if highest is not None:
        if n > highest + 1:
            flags.append(f"Sequence gap {highest+1}–{n-1}")
        elif n <= highest:
            duplicate = db.execute("SELECT 1 " + query + f" AND {counter}=? LIMIT 1", (*args, n)).fetchone()
            flags.append("Duplicate sequence" if duplicate else "Out of order")
    delta = datetime.fromisoformat(body["timestamp"]) - datetime.fromisoformat(body["observed_timestamp"])
    if abs(delta.total_seconds()) > DRIFT:
        flags.append("Clock drift")
