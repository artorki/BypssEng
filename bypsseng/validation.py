"""Reproducible paired policy evaluation and bounded loopback proxy benchmarks."""

import argparse
import asyncio
import json
import random
import statistics
import time
from pathlib import Path

from bypsseng.core.utils import atomic_write_json
from bypsseng.decision import planner
from bypsseng.diagnosis.quality import measure
from bypsseng.telemetry.timeline import quantile, summarize

POLICIES = ("adaptive", "static", "last_success", "empirical")


def simulate(seed, scenario, steps):
    # Draw every endpoint's outcome before making a selection. Each learner
    # subsequently sees only its own selected outcome. Never train on the oracle.
    rng = random.Random(seed)
    config = [
        (
            dict(
                protocol="vless", vless_security="tls", vless_server_ip="node.invalid"
            ),
            "personal",
        ),
        (dict(protocol="tuic", tuic_server_ip="alt.invalid"), "personal"),
        (dict(protocol="ss", ss_server_ip="third.invalid"), "personal"),
    ]
    initial = list(planner.plans(config, planner.Policy([], "", {}, 0), "off"))
    keys = [p.key for p in initial]
    ranking = list(keys)
    rng.shuffle(ranking)
    observed = []
    stats = {key: [0, 0] for key in keys}
    last = initial[0].key
    results = {name: [] for name in POLICIES}
    for step in range(steps):
        regime = {
            "stationary": 0,
            "shift": int(step >= steps // 2),
            "alternating": (step // 6) % 2,
            "indistinguishable": 0,
        }[scenario]
        label = str(regime) if scenario == "alternating" else "unknown"
        now = step * 600
        outcomes = {}
        for i, key in enumerate(ranking):
            probability = (
                0.65
                if scenario == "indistinguishable"
                else 0.9
                if i == regime
                else 0.35
            )
            ok = rng.random() < probability
            seconds = rng.uniform(0.5, 4) if ok else rng.uniform(4, 12)
            quality = dict(
                coverage=1,
                throughput=rng.uniform(600, 5000),
                latency=rng.uniform(50, 600),
            )
            outcomes[key] = (ok, seconds, planner.utility(ok, quality, seconds))
        policy = planner.Policy(observed, label, {}, now)
        adaptive = next(planner.plans(config, policy, "off"))
        choices = dict(
            adaptive=adaptive.key,
            static=initial[0].key,
            last_success=last,
            empirical=max(stats, key=lambda k: (1 + stats[k][0]) / (2 + stats[k][1])),
        )
        best = max(v[2] for v in outcomes.values())
        for method, key in choices.items():
            ok, duration, reward = outcomes[key]
            results[method].append((ok, reward, best - reward, duration))
            if method == "adaptive":
                observed.insert(
                    0, (now, label, key, adaptive.family, ok, duration, reward, "trial")
                )
            if method == "empirical":
                stats[key][0] += ok
                stats[key][1] += 1
            if method == "last_success" and not ok:
                last = keys[(keys.index(last) + 1) % len(keys)]
    return results


def compare(seeds=40, steps=72, offset=1000):
    output = {
        "type": "simulated_first_choice",
        "seeds": seeds,
        "seed_offset": offset,
        "rounds_per_seed": steps,
        "scenarios": {},
    }
    rng = random.Random(1977)
    for scenario in ("stationary", "shift", "alternating", "indistinguishable"):
        runs = [simulate(i + offset, scenario, steps) for i in range(seeds)]
        scores = {}
        for name in POLICIES:
            samples = [row for run in runs for row in run[name]]
            scores[name] = {
                key: round(statistics.mean(row[i] for row in samples), 4)
                for i, key in enumerate(
                    ("verified_fraction", "utility", "regret", "elapsed_seconds")
                )
            }
        for name in POLICIES[1:]:
            differences = [
                statistics.mean(a[1] - b[1] for a, b in zip(run["adaptive"], run[name]))
                for run in runs
            ]
            # Resample entire independent runs to retain serial correlation.
            bootstrap = [
                sum(rng.choices(differences, k=seeds)) / seeds for _ in range(1000)
            ]
            scores[name]["adaptive_minus_baseline_utility_95"] = [
                quantile(bootstrap, 0.025),
                quantile(bootstrap, 0.975),
            ]
        if scenario == "shift":
            for name in POLICIES:
                scores[name]["post_change_verified_fraction"] = round(
                    statistics.mean(
                        row[0] for run in runs for row in run[name][steps // 2 :]
                    ),
                    4,
                )
        output["scenarios"][scenario] = scores
    return output


async def benchmark(port, rounds, spacing):
    if not 1 <= port <= 65535 or not 1 <= rounds <= 60 or not 0 <= spacing <= 300:
        raise ValueError("Invalid port, sample count or spacing")
    results = []
    outage = None
    for i in range(rounds):
        started = time.monotonic()
        row = await measure(port)
        row["elapsed"] = round(time.monotonic() - started, 3)
        if not row["ok"] and outage is None:
            row["disconnect"] = bool(results)
            outage = started
        elif row["ok"] and outage is not None:
            row["recovery_seconds"] = round(time.monotonic() - outage, 3)
            outage = None
        results.append((time.time(), row))
        if i + 1 < rounds:
            await asyncio.sleep(spacing)
    return {"type": "loopback_proxy", "summary": summarize(results), "samples": results}


def replay(path):
    """Reclassify stored observations without contacting any service."""
    from bypsseng.diagnosis.evidence import analyze, recommend
    from bypsseng.engine.orchestrator import verdict

    with open(path, encoding="utf-8-sig") as f:
        snapshot = json.load(f)
    states = snapshot["network_states"]
    states["analysis"] = analyze(states)
    return dict(
        type="offline_replay",
        observed_at=snapshot.get("timestamp"),
        recommendation=recommend(states),
        assessment=verdict(states),
        findings=states["analysis"]["findings"],
        comparisons=states["analysis"]["comparisons"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--proxy-port",
        type=int,
        help="Opt in to testing an existing loopback HTTP proxy with real public targets",
    )
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--spacing", type=float, default=5)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--replay", type=Path, help="Re-evaluate the saved observations offline"
    )
    args = parser.parse_args()
    if args.replay and args.proxy_port is not None:
        parser.error("Choose either an offline replay or a loopback benchmark")
    result = (
        replay(args.replay)
        if args.replay
        else (
            compare()
            if args.proxy_port is None
            else asyncio.run(benchmark(args.proxy_port, args.rounds, args.spacing))
        )
    )
    if args.output:
        atomic_write_json(args.output, result)
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
