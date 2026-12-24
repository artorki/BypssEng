"""Local path summaries and trends. No addresses, account names or URLs are stored."""

import hashlib
import json
import os
import statistics
import time
from collections import defaultdict

import psutil

from bypsseng.diagnosis.evidence import interval


def network_key():
    # A configured local label distinguishes providers using the same adapter.
    label = os.getenv("BYPSSENG_NETWORK")
    if not label:
        try:
            label = "|".join(
                sorted(name for name, v in psutil.net_if_stats().items() if v.isup)
            )
        except (OSError, RuntimeError):
            label = "default"
    return hashlib.sha256(label.encode()).hexdigest()[:16]


async def initialize(conn):
    await conn.executescript("""
        CREATE TABLE IF NOT EXISTS measurements(
            ts REAL NOT NULL, network TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS measurement_lookup ON measurements(network,kind,ts);
        CREATE TABLE IF NOT EXISTS plan_observations(
            ts REAL NOT NULL, network TEXT, context TEXT, plan TEXT, family TEXT,
            verified INTEGER, duration REAL, utility REAL, event TEXT);
        CREATE INDEX IF NOT EXISTS plan_lookup ON plan_observations(network,ts);
    """)
    for table in ("measurements", "plan_observations"):
        await conn.execute(
            f"DELETE FROM {table} WHERE ts<?", (time.time() - 90 * 86400,)
        )


async def save(conn, network, kind, payload, now=None):
    await conn.execute(
        "INSERT INTO measurements VALUES(?,?,?,?)",
        (
            time.time() if now is None else now,
            network,
            kind,
            json.dumps(payload, allow_nan=False),
        ),
    )
    await conn.commit()


async def recent(conn, network, kind, now, days=30):
    async with conn.execute(
        "SELECT ts,payload FROM measurements WHERE network=? AND kind=? AND ts>=? AND ts<? ORDER BY ts DESC LIMIT 20000",
        (network, kind, now - days * 86400, now),
    ) as cursor:
        return [(ts, json.loads(value)) for ts, value in await cursor.fetchall()]


def quantile(values, q):
    if not values:
        return None
    values = sorted(values)
    x = (len(values) - 1) * q
    lo = int(x)
    return round(
        values[lo] + (values[min(lo + 1, len(values) - 1)] - values[lo]) * (x - lo), 3
    )


def summarize(rows):
    checked = [r for t, r in rows if r.get("ok") is not None]
    passed = sum(bool(r["ok"]) for r in checked)
    out = {
        "observations": len(rows),
        "checked": len(checked),
        "successes": passed,
        "success_interval": interval(passed, len(checked)),
        "availability": round(passed / len(checked), 4) if checked else None,
        "disconnects": sum(bool(r.get("disconnect")) for _, r in rows),
    }
    for key, q in (
        ("latency", 0.95),
        ("throughput", 0.1),
        ("recovery_seconds", 0.95),
        ("impact", 0.5),
    ):
        values = [r[key] for t, r in rows if r.get(key) is not None]
        out[key] = {
            "count": len(values),
            "median": quantile(values, 0.5),
            "p" + str(round(100 * q)): quantile(values, q),
        }
    return out


def compare(rows, current, now):
    output = {}
    for key in ("latency", "throughput", "impact"):
        prior = [(t, v[key]) for t, v in rows if v.get(key) is not None]
        seasonal = [
            v for t, v in prior if min((now - t) % 86400, (t - now) % 86400) < 5400
        ]
        baseline = seasonal if len(seasonal) >= 10 else [v for t, v in prior]
        if len(baseline) < 6 or current.get(key) is None:
            continue
        median = statistics.median(baseline)
        mad = statistics.median(abs(x - median) for x in baseline)
        scale = max(1.4826 * mad, abs(median) * 0.05, 1)
        change = (current[key] - median) / scale * (-1 if key == "throughput" else 1)
        output[key] = dict(
            baseline=median,
            n=len(baseline),
            same_time_of_day=len(seasonal) >= 10,
            deterioration=round(change, 2),
            anomaly=change >= 3,
        )
    return output


async def baseline(conn, network, states, impact):
    now = time.time()
    current = dict(
        latency=states.get("latency"),
        throughput=states.get("throughput"),
        impact=impact,
        ok=states["layers"]["direct"]["condition"] == "direct_ok"
        if states.get("direct")
        else None,
        mechanisms=[r["mechanism"] for r in states["analysis"]["findings"]],
    )
    rows = await recent(conn, network, "direct", now)
    trends = compare(rows, current, now)
    await save(conn, network, "direct", current, now)
    return trends


async def report(conn):
    now = time.time()
    result = {}
    async with conn.execute("SELECT DISTINCT network,kind FROM measurements") as cursor:
        keys = await cursor.fetchall()
    for network, kind in keys:
        rows = await recent(conn, network, kind, now, 90)
        days = defaultdict(list)
        hours = defaultdict(list)
        conditions = defaultdict(int)
        for ts, row in rows:
            days[time.strftime("%Y-%m-%d", time.gmtime(ts))].append((ts, row))
            hours[time.gmtime(ts).tm_hour].append((ts, row))
            for name in row.get("mechanisms", []):
                conditions[name] += 1
        result.setdefault(network, {})[kind] = dict(
            summary=summarize(rows),
            days_utc={k: summarize(v) for k, v in days.items()},
            hours_utc={k: summarize(v) for k, v in hours.items()},
            observed_conditions=dict(conditions),
        )
    return result
