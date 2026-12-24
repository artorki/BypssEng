"""Generate bounded compatible trials and learn from quality and failures."""

import itertools
import math
import time
from collections import defaultdict
from dataclasses import dataclass, field

from bypsseng.config.models import CONFIG
from bypsseng.core.utils import get_proto_prefix
from bypsseng.decision.scorer import endpoint_key

POOLABLE = {"vless", "vmess", "trojan", "ss", "shadowtls"}


@dataclass
class Plan:
    creds: dict
    source: str
    pool: list | None = None
    mode: str = "single"
    score: float = 0
    reasons: list = field(default_factory=list)

    def __post_init__(self):
        self.profile = self.creds.get("_profile", "default")
        self.family = self.mode + "/" + self.creds["protocol"] + "/" + self.profile
        self.key = (
            endpoint_key(self.creds)
            if not self.pool
            else endpoint_key(
                dict(self.creds, members=[endpoint_key(c) for c in self.pool])
            )
        )
        self.host = (
            self.creds.get(get_proto_prefix(self.creds["protocol"]) + "_server_ip")
            or self.key
        )


def features(states):
    data = states.get("analysis", {})
    factors = defaultdict(float)
    for row in data.get("findings", []):
        p = row.get("probability")
        weight = row["support"] if p is None else p
        name = row["mechanism"]
        factors[name] = max(factors[name], weight * row["impact"] / 100)
    for k, v in data.get("trends", {}).items():
        if v["anomaly"]:
            factors[k + "_shift"] = min(1, v["deterioration"] / 6)
    return dict(factors)


def utility(ok, quality, elapsed):
    if not ok:
        return 0.0
    speed = quality.get("throughput") or CONFIG.thresholds.speed_kbps_slow
    latency = quality.get("latency") or 0
    return (
        0.5
        + 0.15 * min(1, speed / (4 * CONFIG.thresholds.speed_kbps_slow))
        + 0.15 / (1 + latency / 500)
        + 0.1 * quality.get("coverage", 1)
        + 0.1 / (1 + elapsed / 10)
    )


async def remember(
    conn, network, context, key, family, ok, duration, quality, event="trial", now=None
):
    await conn.execute(
        "INSERT INTO plan_observations VALUES(?,?,?,?,?,?,?,?,?)",
        (
            time.time() if now is None else now,
            network,
            context,
            key,
            family,
            int(ok),
            duration,
            utility(ok, quality, duration),
            event,
        ),
    )
    await conn.commit()


async def history(conn, network, now):
    async with conn.execute(
        "SELECT ts,context,plan,family,verified,duration,utility,event FROM plan_observations "
        "WHERE network=? AND ts>=? AND ts<=? ORDER BY ts DESC LIMIT 5000",
        (network, now - 30 * 86400, now),
    ) as cursor:
        return await cursor.fetchall()


class Policy:
    def __init__(self, rows, context, signals, now):
        self.item = defaultdict(lambda: [0.0, 0.0, 0.0])
        self.family = defaultdict(lambda: [0.0, 0.0, 0.0])
        self.recent = {}
        self.signals = signals
        self.total = 0
        # Sequential change evidence under a reliable (90%) vs degraded (35%)
        # success model. Forget pre-change samples, never infer a cause from this.
        self.breaks = {}
        counts = defaultdict(lambda: [0, 0, 0.0, 0])
        for ts, other, key, family, ok, seconds, value, event in sorted(
            rows, key=lambda r: r[0]
        ):
            if (
                other != context
                or ts > now
                or ts < now - 30 * 86400
                or event == "monitor"
            ):
                continue
            wins, total, llr, onset = counts[key]
            if total >= 5 and (wins / total >= 0.7 or llr > 0):
                if llr == 0:
                    onset = ts
                llr = max(0, llr + math.log(0.35 / 0.9 if ok else 0.65 / 0.1))
                if llr >= math.log(100):
                    self.breaks[key] = onset
                    wins, total, llr = 0, 0, 0.0
            counts[key] = [wins + int(ok), total + 1, llr, onset]
        for ts, other, key, family, ok, seconds, value, event in rows:
            age = max(0, now - ts)
            if age > 30 * 86400 or ts > now:
                continue
            # Context changes and distribution shifts shorten the effective history.
            half_life = 12 if any(k.endswith("_shift") for k in signals) else 72
            weight = 2 ** (-age / (3600 * half_life)) * (
                1 if other == context else 0.15
            )
            if ts < self.breaks.get(key, 0):
                weight *= 0.015
            if event == "monitor":
                weight *= 0.15
            if event == "disconnect":
                weight *= 1.5
            for stats in (self.item[key], self.family[family]):
                stats[0] += weight
                stats[1] += weight * value
                stats[2] += weight * ok
            self.total += weight
            if event != "monitor" and (
                key not in self.recent or age < self.recent[key][0]
            ):
                self.recent[key] = (age, ok)

    def score(self, plan):
        n, reward, wins = self.item.get(plan.key, (0, 0, 0))
        fn, fr, _ = self.family.get(plan.family, (0, 0, 0))
        # Shrink toward sibling plans only, without counting the current plan twice.
        sibling = (1 + fr - reward) / (2 + fn - n)
        prior = 0.5 + 0.25 * (sibling - 0.5)
        expected = (2 * prior + reward) / (2 + n)
        explore = 0.045 * math.sqrt(math.log1p(self.total) / (1 + n))
        profile = 0.0
        tls = self.signals.get("selective_tls_failure", 0)
        slowdown = max(
            (
                self.signals.get(k, 0)
                for k in (
                    "international_capacity_gap",
                    "throughput_shift",
                    "shared_slowdown",
                )
            ),
            default=0,
        )
        if plan.profile == "compatibility":
            profile = 0.11 * tls - 0.04 * slowdown
        if plan.profile == "native":
            profile = 0.025 * (1 - tls)
        if plan.mode == "balance":
            profile += 0.09 * max(slowdown, self.signals.get("transfer_impairment", 0))
        if plan.mode == "chain":
            profile += (
                0.07 * self.signals.get("selective_transport_loss", 0) - 0.05 * slowdown
            )
        age, ok = self.recent.get(plan.key, (0, True))
        penalty = 0 if ok else 0.24 * math.exp(-age / 120)
        preference = {"personal": 0.08, "public": 0, "fallback": -0.04}[plan.source]
        plan.score = round(
            expected + explore + preference + profile / (1 + n) - penalty, 6
        )
        plan.reasons = [
            f"discounted trials={n:.2f}",
            f"verified weight={wins:.2f}",
            f"expected utility={expected:.3f}",
            f"exploration={explore:.3f}",
            f"recent failure cost={penalty:.3f}",
            plan.family,
        ]
        if plan.key in self.breaks:
            plan.reasons.append("Recent verified failure shift")
        return plan


def plans(candidates, policy, mode):
    singles = []
    for creds, src in candidates:
        proto = creds["protocol"]
        variants = [creds]
        if (
            proto in ("trojan", "cloudflare_worker")
            or proto == "vless"
            and creds.get("vless_security") in ("tls", "reality")
            or proto == "vmess"
            and creds.get("vmess_tls") == "tls"
        ):
            variants = [
                dict(creds, _profile=profile) for profile in ("native", "compatibility")
            ]
        singles.extend(policy.score(Plan(v, src)) for v in variants)
    singles.sort(key=lambda p: p.score, reverse=True)
    # Bound the combinatorial search, avoid shared hosts and never mix trust groups.
    distinct = {}
    for item in singles:
        if item.source == "personal" and item.creds["protocol"] in POOLABLE:
            distinct.setdefault(item.host, item)
            if len(distinct) == 6:
                break
    combined = []
    if mode in ("auto", "balance", "chain"):
        pairs = (
            itertools.permutations(distinct.values(), 2)
            if mode == "chain"
            else itertools.combinations(distinct.values(), 2)
        )
        for a, b in pairs:
            if mode != "chain":
                combined.append(
                    policy.score(
                        Plan(
                            dict(a.creds, _chain=False),
                            "personal",
                            [a.creds, b.creds],
                            "balance",
                        )
                    )
                )
            if mode in ("auto", "chain"):
                for x, y in [(a, b), (b, a)] if mode == "auto" else [(a, b)]:
                    # Keep the outer and inner stream settings separate.
                    combined.append(
                        policy.score(
                            Plan(
                                dict(x.creds, _chain=True),
                                "personal",
                                [x.creds, y.creds],
                                "chain",
                            )
                        )
                    )
    # Explicit mode gets one trial before the individual fallbacks. Automatic mode
    # competes on the same utility scale as a single endpoint.
    combined.sort(key=lambda p: p.score, reverse=True)
    pinned = (
        combined[:1]
        if mode in ("balance", "chain")
        and combined
        and combined[0].key not in policy.recent
        else []
    )
    choices = singles + combined[len(pinned) : 8]
    choices.sort(key=lambda p: p.score, reverse=True)
    choices = choices[:128]
    # Interleave near-tied hosts to avoid exhausting the deadline on one outage.
    used = {p.host for p in pinned}
    for p in pinned:
        yield p
    while choices:
        index = next(
            (
                i
                for i, p in enumerate(choices[:32])
                if p.host not in used and p.score >= choices[0].score - 0.06
            ),
            0,
        )
        selected = choices.pop(index)
        used.add(selected.host)
        yield selected
