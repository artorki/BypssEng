import json
from unittest.mock import AsyncMock

import pytest

from bypsseng.core.utils import parse_config_link
from bypsseng.decision import planner
from bypsseng.diagnosis import bandwidth, calibration, evidence, tls
from bypsseng.domain.models import DiagnosisResult
from bypsseng.engine.orchestrator import record
from bypsseng.strategies.registry import get_strategy
from bypsseng.telemetry import timeline
from bypsseng.telemetry.storage import TelemetryDB
from bypsseng.validation import benchmark, simulate


def case(stage=None, system_only=False):
    rows = {}
    for host in tls.HOSTS:
        for i in range(3):
            for path in ("system", "alternate"):
                fail = bool(
                    stage
                    and host == "youtube"
                    and (not system_only or path == "system")
                )
                rows[host + str(i) + path] = dict(
                    service=host,
                    route=path,
                    round=i,
                    stage=stage if fail else "http",
                    ok=not fail,
                    status="reset" if fail else "ok",
                )

    def layer(name, samples):
        return record(DiagnosisResult(name, 0.8, [], "none", samples))

    direct = {name: dict(ok=True) for name in tls.HOSTS}
    return dict(
        direct=direct,
        dpi="https_ok",
        speed="speed_ok",
        ip={"external": True},
        layers={
            "direct": layer("direct_ok", direct),
            "dns": layer("dns_ok", {}),
            "dpi": layer("https_partial", rows),
            "speed": record(bandwidth.summarize([3000] * 3, [2000] * 3)),
        },
    )


@pytest.mark.parametrize(
    "stage,name",
    [
        ("tcp", "selective_transport_loss"),
        ("tls", "selective_tls_failure"),
        ("http", "selective_http_failure"),
    ],
)
def test_correlated_stages(stage, name):
    state = case(stage)
    state["layers"]["dns"]["condition"] = "udp_dns_unreachable"
    profile = evidence.analyze(state)
    assert {f["mechanism"] for f in profile["findings"]} == {
        "udp_dns_unreachable",
        name,
    }
    item = profile["findings"][-1]
    assert item["target"] == "youtube" and item["impact"] == 100
    assert item["probability"] is None and item["coincident"] == ["udp_dns_unreachable"]
    assert profile["cause"] == "undetermined"


def test_matched_resolver_does_not_double_count():
    analysis = evidence.analyze(case("tcp", True))
    assert [r["mechanism"] for r in analysis["findings"]] == [
        "resolver_path_difference"
    ]
    rows = case("tls", True)
    for row in rows["layers"]["dpi"]["samples"].values():
        row["same_address"] = True
    assert "resolver_path_difference" not in str(evidence.analyze(rows))


def test_general_outage_suppresses_downstream_claims():
    s = case("tls")
    s["ip"] = {"external": False, "internal": False}
    for name in ("direct", "dpi"):
        s["layers"][name]["successes"] = 0
    s["analysis"] = evidence.analyze(s)
    assert [x["mechanism"] for x in s["analysis"]["findings"]] == ["general_outage"]
    assert evidence.recommend(s) == "offline"


def test_field_failure_pattern():
    s = case()
    s["direct"]["cloudflare"] = {"ok": False}
    s["layers"]["direct"]["condition"] = "partial_access"
    s["layers"]["speed"] = record(
        bandwidth.summarize([0] * 9, [1273] * 3 + [0] * 3 + [1950] * 3)
    )
    s["speed"] = "speed_unstable"
    s["analysis"] = evidence.analyze(s)
    assert s["analysis"]["findings"][0]["mechanism"] == "single_download_target_loss"
    assert evidence.recommend(s) == "direct_with_gaps"


def labels():
    return [
        dict(
            timestamp=i,
            support=(i % 2) * 0.8 + 0.1,
            case_id=str(i),
            mechanism="tls",
            confirmed=bool(i % 2),
        )
        for i in range(120)
    ]


def test_calibration_independent_holdout(tmp_path):
    path = tmp_path / "model.json"
    source = tmp_path / "labels"
    source.write_text("\n".join(map(json.dumps, labels())))
    report = calibration.train_file(source, path)["tls"]
    assert report["accepted"] and report["held_out"] == 30 and report["brier"] == 0
    analysis = {
        "findings": [
            dict(mechanism="tls", support=0.9),
            dict(mechanism="tls", support=1.0),
        ]
    }
    assert calibration.calibrate(analysis, path) == "applied"
    assert analysis["findings"][0]["probability"] == 1
    assert "probability" not in analysis["findings"][1]
    assert not calibration.evaluate(labels()[:20])["tls"]["accepted"]
    changed = labels()
    for row in changed[90:]:
        row["confirmed"] = not row["confirmed"]
    assert not calibration.evaluate(changed)["tls"]["accepted"]
    with pytest.raises(ValueError):
        calibration.evaluate(labels() + labels())


def test_pool_adjacent_violators():
    assert calibration.fit([(0.1, 1), (0.1, 0), (0.3, 0), (0.5, 1)]) == [
        [0.3, 1, 3],
        [0.5, 1, 1],
    ]
    assert evidence.interval(0, 0) is None
    assert evidence.interval(0, 3) == [0, 0.5615]


async def test_history_isolation_and_reopen(tmp_path):
    path = tmp_path / "stats.db"
    db = TelemetryDB(str(path))
    await db.init()
    import time

    now = time.time()
    try:
        for i in range(12):
            await timeline.save(
                db.conn,
                "A",
                "direct",
                dict(ok=True, latency=100 + i % 2),
                now - (i + 1) * 86400,
            )
        await timeline.save(
            db.conn, "B", "direct", dict(ok=False, latency=900), now - 50
        )
        rows = await timeline.recent(db.conn, "A", "direct", now)
        assert len(rows) == 12
        shift = timeline.compare(rows, {"latency": 450}, now)["latency"]
        assert shift["same_time_of_day"] and shift["anomaly"]
        await planner.remember(
            db.conn, "A", "context", "plan", "vless", False, 4, {}, now=now - 5
        )
        assert await planner.history(db.conn, "B", now) == []
        assert await planner.history(db.conn, "A", now - 10) == []
    finally:
        await db.close()
    await db.init()
    try:
        report = await timeline.report(db.conn)
        assert report["A"]["direct"]["summary"]["availability"] == 1
        assert report["B"]["direct"]["summary"]["availability"] == 0
        assert len(await planner.history(db.conn, "A", now)) == 1
    finally:
        await db.close()


def test_shift_memory_and_replay():
    rows = [
        (t, "same", "endpoint", "family", t < 10, 1, float(t < 10), "trial")
        for t in range(13)
    ]
    recent = planner.Policy(rows, "same", {}, 13)
    assert recent.breaks["endpoint"] == 10
    assert recent.item["endpoint"][0] < 4
    assert "endpoint" not in planner.Policy(rows[:11], "same", {}, 13).breaks
    assert not planner.Policy(rows, "different", {}, 13).breaks
    assert simulate(15, "shift", 20) == simulate(15, "shift", 20)


async def test_adaptation_preserves_peer(tmp_path):
    creds = parse_config_link(
        "vless://example@host.invalid:443?security=tls&sni=host.invalid"
    )
    candidates = [(creds, "personal")]
    outputs = []
    for signals in ({}, {"selective_tls_failure": 1}):
        policy = planner.Policy([], "state", signals, 100)
        selected = next(planner.plans(candidates, policy, "off"))
        strategy = get_strategy(
            selected.creds, None, "https_partial", 10800, 10801, str(tmp_path), {}
        )
        name, _ = await strategy.prepare()
        outputs.append(json.loads((tmp_path / name).read_text())["outbounds"][0])
    a, b = [row["streamSettings"] for row in outputs]
    assert (
        a["tlsSettings"] == b["tlsSettings"] and a["security"] == b["security"] == "tls"
    )
    assert (
        "dialerProxy" not in a["sockopt"]
        and b["sockopt"]["dialerProxy"] == "fragment-out"
    )
    assert outputs[0]["settings"] == outputs[1]["settings"]


async def test_repeated_measurement(monkeypatch):
    import bypsseng.validation as v

    mock = AsyncMock(
        side_effect=[
            dict(ok=ok, throughput=2000 if ok else None, latency=45)
            for ok in [True, False, False, True]
        ]
    )
    monkeypatch.setattr(v, "measure", mock)
    report = await benchmark(3000, 4, 0)
    assert report["summary"]["disconnects"] == 1
    assert report["summary"]["recovery_seconds"]["count"] == 1
    assert report["summary"]["availability"] == 0.5
    with pytest.raises(ValueError):
        await benchmark(0, 1, 0)


async def test_http_download_errors_preserved(monkeypatch):
    from aiohttp import web
    from aiohttp.test_utils import TestServer

    app = web.Application()

    async def transfer(request):
        if request.path == "/missing":
            raise web.HTTPNotFound()
        return web.Response(body=b"z" * 70000)

    app.router.add_get("/{name}", transfer)
    async with TestServer(app) as server:
        monkeypatch.setattr(bandwidth.CONFIG.thresholds, "speed_test_samples", 1)
        monkeypatch.setattr(
            bandwidth.CONFIG.targets,
            "national_speed_urls",
            [str(server.make_url("/ok"))],
        )
        monkeypatch.setattr(
            bandwidth.CONFIG.targets,
            "international_speed_urls",
            [str(server.make_url("/missing"))],
        )
        result = await bandwidth.test_throttling()
        assert result.samples["domestic:0"]["status"] == "ok"
        assert result.samples["international:0"]["status"] == "http_404"
