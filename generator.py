from datetime import timedelta
from random import Random
from model import Event, stamp, now

ACTIONS = {
    "auth-service": ["login_success", "login_failed", "session_created", "logout", "mfa_verified"],
    "admin-console": ["role_updated", "policy_changed", "user_created", "access_granted"],
    "database": ["query_executed", "record_updated", "backup_started", "table_read"],
}


def corpus(size, seed=42, demo=False):
    rng = Random(seed)
    counts = dict.fromkeys(ACTIONS, 0)
    end = now()
    offsets = sorted((rng.random()**1.45 * 86400 for _ in range(size)), reverse=True)
    for i in range(1, size+1):
        source = rng.choices(list(ACTIONS), weights=[5,2,3])[0]
        counts[source] += 1
        action = rng.choice(ACTIONS[source])
        attrs = {"ip": f"192.0.2.{rng.randint(1,254)}", "resource": rng.choice(["accounts","sessions","reports","permissions"])}
        time = end
        if demo:
            time -= timedelta(seconds=offsets[i-1] if i < size else 1)
            if i % 23 == 0 or i == size-1:
                attrs["authorization"] = "Bearer synthetic-example"
            if i % 151 == 0:
                counts[source] += 1
            if i % 197 == 0 or i == size-2:
                time -= timedelta(minutes=8)
        yield Event(event_id=f"EVT-{seed}-{i:06}", source_id=source, source_epoch=f"boot-{seed}",
                    source_sequence=counts[source], timestamp=stamp(time), action=action,
                    actor=rng.choice(["alex.chen","maya.singh","noah.kim","sara.jones","li.wei","svc_backup"]),
                    severity="warning" if action=="login_failed" else "error" if i%37==0 else "info",
                    attributes=attrs)


def seed_demo(ledger, size=1240):
    items = list(corpus(size, demo=True))

    def clock(e):
        i = int(e.event_id.split("-")[-1])
        return e.timestamp + timedelta(seconds=480 if i%197==0 or i==size-2 else 0, milliseconds=312)

    for i in range(0,size,100):
        ledger.append(items[i:i+100], demo_clock=clock)
    ledger.seal()


if __name__ == "__main__":
    import argparse
    import httpx
    import time
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=30)
    parser.add_argument("--delay", type=float, default=1)
    parser.add_argument("--url", default="http://127.0.0.1:3000")
    args = parser.parse_args()
    with httpx.Client(base_url=args.url) as client:
        for event in corpus(args.count, int(time.time())):
            payload = event.model_dump(mode="json")
            payload["timestamp"] = stamp(now())
            print(client.post("/api/v1/events", json=payload).raise_for_status().json())
            time.sleep(args.delay)
