import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

import bypsseng.engine.orchestrator as o
from bypsseng.diagnosis import bandwidth, tls, transport
from bypsseng.domain.models import DecisionExplanation
from bypsseng.domain.models import DiagnosisResult as Result
from bypsseng.infrastructure.runtime_session import RuntimeSession


@pytest.fixture
def engine(monkeypatch):
    for name, value in {
        "check_captive_portal": False,
        "check_direct_health": (
            True,
            {k: {"status": "ok"} for k in ("google", "youtube", "cloudflare")},
        ),
        "test_ip_layer": {"internal": True, "external": True, "tcp_latency": 11},
        "test_dns_layer": Result("dns_ok", 0.95, ["control_ok"], "none"),
        "test_udp_status": Result("udp_unknown", 0, ["timeout"], "unknown"),
        "test_dpi_layer": Result("https_ok", 0.9, [], "none"),
        "test_throttling": bandwidth.summarize([4000] * 3, [2000] * 3),
    }.items():
        monkeypatch.setattr(o, name, AsyncMock(return_value=value))
    session = RuntimeSession()
    return o.Orchestrator(
        ".",
        AsyncMock(),
        AsyncMock(),
        session,
        AsyncMock(),
        Mock(),
        AsyncMock(),
        AsyncMock(),
        True,
    )


async def test_diagnose_healthy(engine):
    states = await engine.run()
    assert (
        len(states["layers"]) == 7
        and states["throughput"] == 2000
        and states["latency"] == 11
    )
    assert o.verdict(states)["unknown"] == ["udp"]
    assert o.verdict(states)["severity_score"] == 0
    engine.report_callback.assert_called_once()
    engine.bypass_executor.assert_not_awaited()
    engine.fetch_config_callback.assert_not_awaited()
    assert not engine.net_manager.mock_calls
    o.test_dns_layer.assert_awaited_once()


async def test_partial_combined(engine):
    o.check_direct_health.return_value[1]["youtube"]["status"] = "blocked"
    o.test_dns_layer.return_value = Result(
        "dns_system_broken", 0.75, ["failed"], "medium"
    )
    o.test_throttling.return_value = bandwidth.summarize([2000] * 3, [0, 0, 0])
    states = await engine.run()
    assert {"dns_system_broken", "partial_access", "intl_unreachable"} <= set(
        engine.names
    )
    assert "speed_failed" not in engine.names
    assert states["layers"]["dns"]["confidence"] == 0.75
    assert o.verdict(states)["severity_score"] == 100
    assert states["layers"]["direct"]["errors"] == ["youtube"]


async def test_deadline(engine, monkeypatch):
    monkeypatch.setattr(o.CONFIG.intervals, "global_test_timeout", 0.01)
    monkeypatch.setattr(o, "test_dns_layer", lambda: asyncio.sleep(10))
    states = await asyncio.wait_for(engine.run(), 1)
    assert states["dns"] == "dns_unknown"
    assert states["layers"]["dns"]["evidence"] == ["deadline"]
    assert states["speed"] == "speed_ok"


@pytest.mark.parametrize("ok", [True, False])
async def test_verify_latest_port(engine, monkeypatch, ok):
    engine.sm.state = o.S.VERIFYING
    engine.runtime_session.local_http_port = 12001
    check = AsyncMock(return_value=ok)
    monkeypatch.setattr(o.pm, "test_current_proxy_health", check)
    await engine.verify()
    check.assert_awaited_once_with(12001)
    assert engine.sm.state == (o.S.ACTIVE if ok else o.S.DEGRADED)


async def test_monitoring_hysteresis(engine, monkeypatch):
    monkeypatch.setattr(o.pm, "active_procs", [Mock(returncode=None)])
    monkeypatch.setattr(
        o,
        "measure",
        AsyncMock(side_effect=[{"ok": v} for v in (False, True, False, False)]),
    )
    monkeypatch.setattr(engine.manual_ready, "wait", AsyncMock())
    engine.sm.state = o.S.MONITORING
    for _ in range(3):
        await engine.monitor()
        assert engine.sm.state == o.S.MONITORING
    await engine.monitor()
    assert engine.sm.state == o.S.DEGRADED
    assert engine.runtime_session.disconnects == 1


@pytest.mark.parametrize("success", [True, False])
async def test_select_and_connect(engine, success):
    await engine.run()
    engine.diagnose_only = False
    engine.runtime_session.quality = {"ok": success}
    engine.runtime_session.active = "vless" if success else None
    engine.bypass_executor.return_value = (
        success,
        DecisionExplanation("vless", {}, ["example"], 0.7),
    )
    await engine.select_and_connect()
    assert engine.sm.state == (o.S.ACTIVE if success else o.S.DEGRADED)
    event = engine.telemetry_db.insert_decision_telemetry.await_args.kwargs
    assert event["result"] == ("success" if success else "failed")


async def test_ambiguous_timeouts(monkeypatch):
    monkeypatch.setattr(tls, "get_resolver", Mock(return_value=AsyncMock()))
    monkeypatch.setattr(
        tls,
        "observe",
        AsyncMock(
            side_effect=lambda *args: dict(ok=False, status="timeout", stage="tcp")
        ),
    )
    result = await tls.test_dpi_layer()
    assert result.condition == "dpi_unknown" and result.confidence == 0
    assert all(x["status"] == "timeout" for x in result.samples.values())


async def test_dns_silence_not_global_udp_block(monkeypatch):
    monkeypatch.setattr(transport, "_sync_test_udp_443_probe", lambda ip: "unknown")
    assert (await transport.test_udp_status()).condition == "udp_unknown"


def test_loss_and_congestion():
    assert bandwidth.summarize([5000] * 3, [0, 0, 5000]).condition == "speed_unstable"
    assert bandwidth.summarize([100] * 3, [100] * 3).condition == "speed_slow"
    assert bandwidth.summarize([0] * 3, [0] * 3).severity == "unknown"
