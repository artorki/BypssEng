import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import BypssEng as app
import bypsseng.api_server as api
from bypsseng.decision.scorer import context_key, endpoint_key, score_strategy
from bypsseng.diagnosis import quality
from bypsseng.infrastructure.runtime_session import RuntimeSession
from bypsseng.strategies.registry import get_strategy
from bypsseng.telemetry.statistics import AdaptiveStatistics
from bypsseng.telemetry.storage import TelemetryDB

LINK = "vless://alice@example.invalid:443?security=tls"
SECOND = "vless://bob@second.invalid:8443?security=tls"


@pytest.fixture
async def db():
    storage = TelemetryDB(":memory:")
    await storage.init()
    try:
        yield storage
    finally:
        await storage.close()


async def test_context_history(db, monkeypatch):
    states = {
        "dns": "dns_system_broken",
        "dpi": "https_ok",
        "udp": "udp_unknown",
        "speed": "speed_ok",
    }
    cfg = {
        "personal_configs": [LINK, SECOND],
        "subscription_urls": [],
        "collected_configs": [],
    }
    monkeypatch.setattr(app, "BINARY_PATHS", {"xray": "mock"})
    monkeypatch.setattr(app, "load_unified_config", lambda: cfg)
    run = AsyncMock(side_effect=[False, True, True])
    monkeypatch.setattr(app, "execute_bypass_and_connect", run)
    stats = AdaptiveStatistics(db)
    for i in range(2):
        ok, reason = await app.bypass_executor_wrapper(
            states, None, RuntimeSession(), None, db, stats
        )
        assert ok
    assert [c.args[0]["raw_link"] for c in run.await_args_list] == [
        LINK,
        SECOND,
        SECOND,
    ]
    count = await db.outcome_counts(context_key(states))
    first, second = [endpoint_key(app.parse_config_link(v)) for v in (LINK, SECOND)]
    assert count == {first: (0, 1), second: (2, 2)}
    assert "alice" not in str(count)
    assert (
        await score_strategy("vless", states, identity=first, counts=count)
    ).score < 0.45
    assert (
        await score_strategy("vless", states, identity=second, counts=count)
    ).score > 0.45
    assert await db.outcome_counts(context_key(dict(states, dns="dns_ok"))) == {}


async def test_pool_personal_only(db, monkeypatch, tmp_path):
    cfg = dict(
        personal_configs=[LINK, SECOND],
        collected_configs=[LINK.replace("alice", "public")],
        subscription_urls=[],
        allow_public_feeds=True,
        multi_config="balance",
    )
    monkeypatch.setattr(app, "BINARY_PATHS", {"xray": "mock"})
    monkeypatch.setattr(app, "load_unified_config", lambda: cfg)
    run = AsyncMock(return_value=True)
    monkeypatch.setattr(app, "execute_bypass_and_connect", run)
    await app.bypass_executor_wrapper(
        {}, None, RuntimeSession(), None, db, AdaptiveStatistics(db)
    )
    c, states, _, _, pool = run.await_args.args
    assert [v["raw_link"] for v in pool] == [LINK, SECOND]
    strategy = get_strategy(
        c, pool, "https_ok", 10000, 10001, str(tmp_path), app.BINARY_PATHS
    )
    name, _ = await strategy.prepare()
    config = json.loads((tmp_path / name).read_text())
    assert config["routing"]["balancers"][0]["selector"] == ["proxy_0", "proxy_1"]


async def test_dashboard(db, monkeypatch, tmp_path):
    monkeypatch.setattr(app, "REPORT_FILE", str(tmp_path / "report"))
    cfg = dict(
        subscription_urls=["https://example.invalid/private"],
        personal_configs=[LINK],
        collected_configs=[SECOND],
    )
    monkeypatch.setattr(app, "load_unified_config", lambda: cfg)
    manual = AsyncMock(return_value=True)
    monkeypatch.setattr(app, "manual_connect", manual)
    await db.insert_log("WARN", "Failed https://example.invalid/private token=private")
    await db.insert_network_event({"foo": "bar"})
    headers = {"Authorization": "Bearer " + api.DASHBOARD_TOKEN}
    async with TestClient(TestServer(await api.create_app(db))) as client:
        assert (await client.get("/api/configs")).status == 401
        response = await client.get("/api/configs", headers=headers)
        text = await response.text()
        assert (
            "alice" not in text
            and "private" not in text
            and "second.invalid" not in text
        )
        item = json.loads(text)["personal_configs"][0]
        assert "id" in item and "link" not in item
        response = await client.post(
            "/api/configs/connect", headers=headers, json={"id": item["id"]}
        )
        assert response.status == 200
        manual.assert_awaited_once_with(LINK)
        response = await client.get("/api/diagnostics/export", headers=headers)
        assert response.status == 200 and "private" not in await response.text()
        assert len((await response.json())["recent_logs"]) == 1
        assert (
            len(await (await client.get("/api/history", headers=headers)).json()) == 1
        )
        assert (await client.get("/")).status == 200


async def test_loopback_quality(monkeypatch):
    calls = []

    async def handle(request):
        calls.append(request.raw_path)
        if request.path == "/bytes":
            return web.Response(body=b"x" * 131072)
        return web.Response(status=200 if request.path == "/denied" else 204)

    proxy = web.Application()
    proxy.router.add_get("/{tail:.*}", handle)
    async with TestServer(proxy) as server:
        monkeypatch.setattr(
            quality,
            "TARGETS",
            {
                "a": "http://first.invalid/ok",
                "b": "http://second.invalid/ok",
                "c": "http://third.invalid/denied",
            },
        )
        monkeypatch.setattr(
            quality.CONFIG.targets,
            "international_speed_urls",
            ["http://first.invalid/bytes"] * 2,
        )
        result = await quality.measure(server.port)
        assert result["ok"] and result["throughput"] > 0
        assert result["targets_ms"]["c"] is None and result["coverage"] == 2 / 3
        assert result["sampled_bytes"] == 262144 and len(calls) == 5
        assert all(c.startswith("http://") for c in calls)
        assert not (await quality.measure(server.port, required=["c"]))["ok"]
        monkeypatch.setattr(quality.CONFIG.thresholds, "speed_kbps_slow", 10**12)
        assert not (await quality.measure(server.port))["ok"]


async def test_diagnostic_entry(monkeypatch, tmp_path):
    import bypsseng.engine.orchestrator as o

    path = tmp_path / "network_report.json"
    monkeypatch.setattr(app, "REPORT_FILE", str(path))

    def forbidden(*args, **kwargs):
        raise AssertionError("Diagnostic side effect")

    for name in (
        "application",
        "fetch_fresh_configs",
        "preflight",
        "execute_bypass_and_connect",
    ):
        monkeypatch.setattr(app, name, forbidden)
    for name in (
        "test_dpi_layer",
        "test_ip_layer",
        "test_dns_layer",
        "test_udp_status",
        "test_throttling",
        "check_direct_health",
        "check_captive_portal",
    ):
        monkeypatch.setattr(o, name, AsyncMock(side_effect=TimeoutError()))
    await app.diagnose_once()
    report = json.loads(path.read_text())
    assert report["verdict"]["severity_score"] is None
    assert len(report["verdict"]["unknown"]) == 7
    assert list(tmp_path.iterdir()) == [path]


async def test_shutdown_even_on_cancel(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(app, "DB_PATH", str(tmp_path / "telemetry.db"))
    monkeypatch.setattr(app, "preflight", AsyncMock())
    monkeypatch.setattr(
        app,
        "load_unified_config",
        lambda: dict(personal_configs=[], subscription_urls=[]),
    )
    manager = AsyncMock()
    monkeypatch.setattr(app, "SystemNetworkManager", lambda path: manager)
    with pytest.raises(asyncio.CancelledError):
        async with app.application() as engine:
            raise asyncio.CancelledError()
    manager.restore_system_state.assert_awaited_once()
    manager.restore_system_proxy.assert_awaited_once()
    assert engine.telemetry_db.conn is None and app._engine is None


@pytest.mark.parametrize("transport", ["httpupgrade", "xhttp", "ws", "grpc", "tcp"])
async def test_vless_transports(transport, tmp_path):
    link = LINK + "&type=" + transport + "&path=%2Ftest&mode=auto&alpn=h2&fp=chrome"
    creds = app.parse_config_link(link)
    strategy = get_strategy(creds, None, "https_ok", 10000, 10001, str(tmp_path), {})
    name, _ = await strategy.prepare()
    config = json.loads((tmp_path / name).read_text())
    stream = config["outbounds"][0]["streamSettings"]
    assert stream["network"] == transport
    assert stream["tlsSettings"]["alpn"] == ["h2"]
    if transport in ("httpupgrade", "xhttp"):
        assert stream[transport + "Settings"]["path"] == "/test"


async def test_personal_chain_and_quality(db, tmp_path):
    endpoints = [app.parse_config_link(link) for link in (LINK, SECOND)]
    strategy = get_strategy(
        dict(endpoints[0], _chain=True),
        endpoints,
        "https_ok",
        10000,
        10001,
        str(tmp_path),
        {},
    )
    name, _ = await strategy.prepare()
    config = json.loads((tmp_path / name).read_text())
    first, second = config["outbounds"][:2]
    assert first["tag"] == "proxy"
    assert first["streamSettings"]["sockopt"]["dialerProxy"] == second["tag"] == "outer"
    key = endpoint_key(endpoints[0])
    ctx = context_key({})
    await db.record_quality(
        key,
        ctx,
        {"latency": 50, "throughput": 5000, "coverage": 1, "uptime_seconds": 3600},
    )
    measured = (await db.recent_quality(ctx))[key]
    assert measured["uptime"] == 3600
    assert (await score_strategy("vless", {}, quality=measured)).score > (
        await score_strategy("vless", {})
    ).score


async def test_trial_real_child_and_loopback(tmp_path, monkeypatch):
    """Run an isolated HTTP responder as a disposable stand-in for a proxy core."""
    import sys
    from bypsseng.runtime import transaction as tx
    from bypsseng.strategies.base import Strategy

    helper = tmp_path / "fixture.py"
    helper.write_text(
        """import sys
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith('/bytes'):
            self.send_response(200)
            self.send_header('Content-Type','application/octet-stream')
            self.send_header('Content-Length','131072')
            self.end_headers()
            self.wfile.write(b'x'*131072)
        else:
            self.send_response(204)
            self.end_headers()
ThreadingHTTPServer(('127.0.0.1',int(sys.argv[1])),Handler).serve_forever()
""",
        encoding="utf8",
    )

    class Local(Strategy):
        async def prepare(self):
            return "local", "unknown"

        def processes(self):
            return [[sys.executable, "-I", str(helper), str(self.local_http_port)]]

    monkeypatch.setattr(tx, "get_strategy", Local)
    monkeypatch.setattr(tx.pm, "active_procs", [])
    monkeypatch.setattr(
        quality,
        "TARGETS",
        {"a": "http://first.invalid/ok", "b": "http://second.invalid/ok"},
    )
    monkeypatch.setattr(
        quality.CONFIG.targets,
        "international_speed_urls",
        ["http://first.invalid/bytes"] * 2,
    )
    manager = AsyncMock()
    manager.set_system_proxy.return_value = True
    session = RuntimeSession()

    async def trial():
        return await asyncio.wait_for(
            tx.connect(
                {"protocol": "local"},
                {},
                session,
                manager,
                str(tmp_path),
                {"unknown": sys.executable},
            ),
            12,
        )

    try:
        assert await trial()
        prior = tx.pm.active_procs[0]
        if sys.platform == "win32":
            import win32api
            import win32con
            import win32job

            assert tx.pm.job_handle is not None
            handle = win32api.OpenProcess(
                win32con.PROCESS_QUERY_INFORMATION, False, prior.pid
            )
            try:
                assert win32job.IsProcessInJob(handle, tx.pm.job_handle)
            finally:
                handle.Close()
        original = session.local_http_port
        manager.set_system_proxy.return_value = False
        assert not await trial()
        assert prior.returncode is None and session.local_http_port == original
        assert await tx.pm.test_current_proxy_health(original)
        manager.set_system_proxy.return_value = True
        assert await trial()
        assert prior.returncode is not None and original != session.local_http_port
        assert session.quality["transfer_samples"] == 2
    finally:
        await tx.pm.cleanup_child_processes()
        if session.workspace:
            session.workspace.cleanup()
    assert not list(tmp_path.glob("trial-*"))


async def test_independent_optins(monkeypatch, tmp_path):
    from bypsseng.core import cnfg

    path = tmp_path / "cnfg.json"
    path.write_text(json.dumps({"allow_public_feeds": True}))
    monkeypatch.setattr(cnfg, "FREE_CONFIGS_URLS", ["https://feed.invalid"])
    fetch = AsyncMock(return_value=LINK)
    register = AsyncMock(return_value={"test": True})
    monkeypatch.setattr(cnfg, "fetch_from_url", fetch)
    monkeypatch.setattr(cnfg, "auto_register_warp", register)
    data = await cnfg.main(path=path)
    assert cnfg.entries(data, True) == [LINK] and cnfg.entries(data) == []
    register.assert_not_called()
    data.update(allow_public_feeds=False, allow_warp_registration=True)
    path.write_text(json.dumps(data))
    updated = await cnfg.main(path=path)
    register.assert_awaited_once()
    assert fetch.await_count == 1 and updated["warp"] == {"test": True}
    assert all(src != "public" for _, src in app.candidates(updated))


@pytest.mark.parametrize(
    "peer_ok,marker_ok", [(True, True), (False, True), (True, False)]
)
def test_udp_correlated_reply(monkeypatch, peer_ok, marker_ok):
    from bypsseng.diagnosis import transport
    from unittest.mock import MagicMock

    sock = MagicMock()
    sock.__enter__.return_value = sock
    ip = "192.0.2.5"

    def response(limit):
        packet = sock.sendto.call_args.args[0]
        assert len(packet) == 1200
        data = (
            bytes([128]) + bytes(4) + packet[14:23] + packet[5:14] + bytes([0, 0, 0, 1])
        )
        if not marker_ok:
            data = data[:5] + bytes(18) + data[23:]
        return data, (ip if peer_ok else "192.0.2.6", 443)

    sock.recvfrom.side_effect = response
    monkeypatch.setattr(transport.socket, "socket", lambda *a: sock)
    assert (transport._sync_test_udp_443_probe(ip) == "reachable") == (
        peer_ok and marker_ok
    )
