import asyncio
from unittest.mock import AsyncMock

import pytest
from aiohttp.test_utils import TestClient, TestServer

import BypssEng as app
from bypsseng import api_server as api
from bypsseng import field
from bypsseng.diagnosis import endpoint, evidence
from bypsseng.engine import orchestrator as o


@pytest.mark.parametrize("code", [101, 301, 403, 404, 409, 500])
async def test_http_control_no_secrets_or_redirects(code):
    seen = []

    async def handle(reader, writer):
        try:
            seen.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(
                f"HTTP/1.1 {code} Result\r\nLocation: http://localhost/\r\n\r\n".encode()
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        c = dict(
            protocol="vmess",
            vmess_server_ip="127.0.0.1",
            vmess_port=port,
            vmess_type="ws",
            vmess_host="host.invalid",
            vmess_path="/test",
            vmess_uuid="private-id",
        )
        control = await endpoint.transport(c)
    assert control["http"] == code
    assert len(seen) == 1 and b"private-id" not in seen[0]
    assert "host.invalid" not in str(control)
    assert field.failure_stage({"reason": "coverage", "coverage": 0}, control) == (
        "no_verified_https" if code == 101 else f"websocket_http_{code}"
    )


async def test_skipped_no_wire(monkeypatch):
    dial = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", dial)
    c = app.parse_config_link("vless://local@host.invalid:443?security=none")
    assert (await endpoint.transport(c))["status"] == "skipped"
    dial.assert_not_awaited()


async def test_dashboard_verifies_by_id(monkeypatch):
    link = "vless://private@host.invalid:443?security=tls&type=ws"
    monkeypatch.setattr(
        app,
        "load_unified_config",
        lambda: {"personal_configs": [link], "subscription_urls": []},
    )
    monkeypatch.setattr(app, "BINARY_PATHS", {"xray": "pinned"})
    check = AsyncMock(
        return_value=dict(
            passed=False, status="websocket_http_403", quality={"latency": None}
        )
    )
    monkeypatch.setattr(field, "check", check)
    headers = {"Authorization": "Bearer " + api.DASHBOARD_TOKEN}
    async with TestClient(TestServer(await api.create_app(None))) as client:

        async def post(data):
            return await client.post("/api/configs/test", headers=headers, json=data)

        assert (await post({"id": "missing"})).status == 400
        assert (
            await post({"link": "vless://private@host.invalid:443?security=none"})
        ).status == 422
        check.assert_not_awaited()
        response = await post({"id": api.config_id(link)})
        assert response.status == 200
        result = await response.json()
        assert not result["passed"] and result["status"] == "websocket_http_403"
        assert "host.invalid" not in str(result) and "private" not in str(result)
        assert check.await_args.args[1]["raw_link"] == link


def test_resolver_only_failure():
    services = ("google", "youtube", "cloudflare")
    rows = {
        f"{k}{i}": {"service": k, "ok": True, "route": "system"}
        for k in services
        for i in range(3)
    }
    states = dict(
        direct={k: {"ok": True} for k in services},
        speed="speed_ok",
        dpi="https_partial",
        layers={"dpi": {"samples": rows}},
        analysis={"findings": [{"mechanism": "udp_dns_unreachable"}]},
    )
    assert evidence.recommend(states) == "direct_with_gaps"
    rows["google0"]["ok"] = False
    assert evidence.recommend(states) == "trial"


async def test_low_cost_recheck_stops_on_change(monkeypatch):
    healthy = {"coverage": 1, "ok": True}
    probe = AsyncMock(side_effect=[healthy, {"coverage": 0, "ok": False}])
    monkeypatch.setattr(o, "direct_control", probe)
    engine = o.Orchestrator(".", None, None)
    monkeypatch.setattr(
        engine.manual_ready, "wait", AsyncMock(side_effect=TimeoutError)
    )
    await asyncio.wait_for(engine.wait_for_recheck("direct"), 1)
    assert probe.await_count == 2
    assert engine.states["direct_recheck"] == healthy


async def test_pair_rejects_duplicate_host_and_unverified_candidate():
    entries = {
        i: dict(protocol="ss", ss_server_ip=host, ss_port=443 + i)
        for i, host in enumerate(("one.test", "ONE.TEST.", "two.test"))
    }
    rows = [
        dict(index=i, passed=i != 2, quality=dict(throughput=800 + i)) for i in entries
    ]
    result = await field.exercise_pair(entries, rows, "native")
    assert not result["verified"] and result["reason"] == "need_two_verified_hosts"
    rows[2]["passed"] = True
    assert field.select_pair(rows, entries) == [2, 1]
