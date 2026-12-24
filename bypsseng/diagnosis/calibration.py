"""Calibrate supported hypotheses on independent, time-ordered labels."""

import json
import math
import statistics
from itertools import groupby
from pathlib import Path

from bypsseng.core.utils import atomic_write_json
from bypsseng.diagnosis.evidence import interval


def fit(rows):
    # Pool adjacent violating blocks, merging ties first.
    blocks = []
    for score, group in groupby(sorted(rows), key=lambda pair: pair[0]):
        ys = [label for _, label in group]
        blocks.append([score, sum(ys), len(ys)])
        while len(blocks) > 1:
            _, a, n = blocks[-2]
            upper, b, m = blocks[-1]
            if a * m < b * n:
                break
            blocks[-2:] = [[upper, a + b, n + m]]
    return blocks


def predict(blocks, x):
    if not blocks:
        raise ValueError("Empty calibration model")
    for ceiling, wins, count in blocks:
        if x <= ceiling:
            break
    return wins / count, count, interval(wins, count)


def evaluate(records):
    grouped = {}
    for r in records:
        name = r["mechanism"]
        score = float(r["support"])
        outcome = r["confirmed"]
        ts = float(r["timestamp"])
        case = r["case_id"]
        if not (
            isinstance(case, str)
            and case
            and isinstance(name, str)
            and name
            and type(outcome) is bool
            and 0 <= score <= 1
            and math.isfinite(ts)
        ):
            raise ValueError("Invalid calibration record")
        events = grouped.setdefault(name, {})
        if case in events:
            raise ValueError("Duplicate independent case for " + name)
        events[case] = (ts, score, int(outcome))
    results = {}
    for name, events in grouped.items():
        rows = sorted(events.values())
        cut = len(rows) * 3 // 4
        if len(rows) < 80:
            results[name] = dict(
                accepted=False,
                reason="fewer than 80 independent labels",
                cases=len(rows),
            )
            continue
        boundary = rows[cut][0]
        train = [(s, y) for t, s, y in rows if t < boundary]
        test = [(s, y) for t, s, y in rows if t >= boundary]
        if len(train) < 50 or any(
            min(sum(y for _, y in split), sum(1 - y for _, y in split)) < 5
            for split in (train, test)
        ):
            results[name] = dict(
                accepted=False, reason="insufficient time or class coverage"
            )
            continue
        blocks = fit(train)
        base = statistics.mean(y for _, y in train)
        estimates = [(predict(blocks, x)[0], y) for x, y in test]
        brier = statistics.mean((p - y) ** 2 for p, y in estimates)
        baseline = statistics.mean((base - y) ** 2 for p, y in estimates)
        bins = {}
        for p, y in estimates:
            bins.setdefault(min(9, int(p * 10)), []).append(p - y)
        ece = sum(abs(sum(v)) for v in bins.values()) / len(test)
        results[name] = dict(
            accepted=brier < baseline and ece <= 0.15,
            trained=len(train),
            held_out=len(test),
            brier=brier,
            baseline_brier=baseline,
            ece=ece,
            blocks=blocks,
            domain=[min(x for x, _ in train), max(x for x, _ in train)],
        )
    return results


def train_file(source, destination):
    with open(source, encoding="utf-8-sig") as f:
        models = evaluate(json.loads(line) for line in f if line.strip())
    if not models:
        raise ValueError("Calibration file is empty")
    atomic_write_json(destination, {"version": 1, "models": models})
    return {
        name: {k: v for k, v in info.items() if k != "blocks"}
        for name, info in models.items()
    }


def calibrate(analysis, path):
    if not Path(path).is_file():
        return "no_labels"
    try:
        artifact = json.loads(Path(path).read_text(encoding="utf8"))
        if artifact["version"] != 1:
            return "invalid_model"
        pending = []
        for item in analysis["findings"]:
            model = artifact["models"].get(item["mechanism"], {})
            if not model.get("accepted"):
                continue
            x = item["support"]
            lo, hi = model["domain"]
            if lo <= x <= hi:
                p, n, bounds = predict(model["blocks"], x)
                if n >= 10 and 0 <= p <= 1:
                    pending.append(
                        (
                            item,
                            dict(
                                probability=round(p, 4),
                                calibration_cases=n,
                                calibration_interval=bounds,
                                holdout_brier=model["brier"],
                            ),
                        )
                    )
        for item, fields in pending:
            item.update(fields)
        return "applied" if pending else "no_supported_estimate"
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        ArithmeticError,
        AttributeError,
        UnboundLocalError,
    ):
        return "invalid_model"
