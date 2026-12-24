import asyncio
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

import BypssEng as app
from bypsseng.engine.orchestrator import Orchestrator, S, pm
from bypsseng.field import RuntimeSession, eligible
from bypsseng.install_xray import install

UUID = "123e4567-e89b-42d3-a456-426614174000"
BASE = f"vless://{UUID}@host.invalid:443?"


def examples():
    tls = app.parse_config_link(
        BASE + "security=tls&type=ws&path=%2Fapi%252Fraw&host=edge.invalid"
    )
    reality = app.parse_config_link(
        BASE
        + "security=reality&type=tcp&fp=firefox&pbk="
        + "A" * 42
        + "E&sid=ab&sni=host.invalid"
    )
    ss = dict(
        protocol="ss",
        ss_method="chacha20-ietf-poly1305",
        ss_server_ip="ss.invalid",
        ss_port=8443,
        ss_password="fixture",
    )
    vm = dict(
        protocol="vmess",
        vmess_server_ip="vm.invalid",
        vmess_port=443,
        vmess_uuid=UUID,
        vmess_type="ws",
        vmess_tls="tls",
        vmess_host="vm.invalid",
        vmess_sni="vm.invalid",
        vmess_security="auto",
        vmess_path="/",
    )
    trojan = app.parse_config_link(
        "trojan://fixture@trojan.invalid:443?sni=trojan.invalid"
    )
    return [tls, reality, ss, vm, trojan]


async def render(c, root, paths=None, pool=None):
    strategy = app.get_strategy(
        c, pool, "https_ok", 19090, 19091, str(root), paths or {}
    )
    name, _ = await strategy.prepare()
    return root / name if name else None


@pytest.mark.parametrize(
    "c", examples(), ids=["ws", "reality", "ss", "vmess", "trojan"]
)
async def test_flat_outbound(c, tmp_path):
    path = await render(dict(c, _profile="native"), tmp_path)
    out = json.loads(path.read_text())["outbounds"][0]
    settings = out["settings"]
    assert (
        "mux" not in out
        and not {"servers", "vnext", "users", "alterId"} & settings.keys()
    )
    assert settings["address"].endswith(".invalid")
    stream = out["streamSettings"]
    assert "dialerProxy" not in stream["sockopt"]
    if c.get("vless_type") == "ws":
        assert stream["wsSettings"] == dict(host="edge.invalid", path="/api%2Fraw")
    if c.get("vless_security") == "reality":
        assert stream["realitySettings"]["fingerprint"] == "firefox"
        assert settings["flow"] == ""
        assert stream["realitySettings"]["password"] == c["vless_public_key"]


async def test_plain_vless_not_started(tmp_path):
    c = app.parse_config_link(BASE + "security=none&type=ws")
    assert not eligible(c)
    assert await render(c, tmp_path) is None
    assert await render(examples()[0], tmp_path, pool=[examples()[0], c]) is None
    assert not list(tmp_path.iterdir())


async def test_release_cli(tmp_path, monkeypatch):
    if not (Path(app.BIN_DIR) / "xray.exe").exists():
        pytest.skip("Pinned Windows Xray is optional on CI")
    monkeypatch.setattr(app, "BINARY_PATHS", {})
    await app.preflight({})
    assert {"xray", "geoip", "geosite"} <= app.BINARY_PATHS.keys()
    pool = examples()[:2]
    for c, members in [(c, None) for c in examples()] + [
        (pool[0], pool),
        (dict(pool[0], _chain=True), pool),
    ]:
        path = await render(c, tmp_path, app.BINARY_PATHS, members)
        proc = await asyncio.create_subprocess_exec(
            app.BINARY_PATHS["xray"],
            "run",
            "-test",
            "-c",
            str(path),
            cwd=tmp_path,
            stdout=-1,
            stderr=-2,
        )
        output, _ = await asyncio.wait_for(proc.communicate(), 10)
        assert proc.returncode == 0, output.decode(errors="replace")[-600:]


async def test_dead_child_one_fast_retry(tmp_path, monkeypatch):
    session = RuntimeSession()
    session.quality = {"throughput": 1200, "latency": 100, "speed_checked_at": 1}
    monkeypatch.setattr(pm, "active_procs", [Mock(returncode=1)])
    engine = Orchestrator(tmp_path, None, None, session)
    engine.sm.state = S.MONITORING
    await engine.monitor()
    assert engine.sm.state == S.DEGRADED and session.disconnects == 1
    assert (
        session.quality["reason"] == "child_exit"
        and "throughput" not in session.quality
    )
    assert engine.resume_after_outage() and engine.sm.state == S.DIAGNOSIS_READY
    assert not engine.resume_after_outage()


def test_bad_archive_keeps_existing_files(tmp_path):
    archive = tmp_path / "broken.zip"
    archive.write_bytes(b"invalid")
    destination = tmp_path / "bin"
    destination.mkdir()
    sentinel = destination / "xray.exe"
    sentinel.write_bytes(b"original")
    with pytest.raises(ValueError, match="digest"):
        install(archive, destination)
    assert sentinel.read_bytes() == b"original"


async def test_direct_control_status(monkeypatch):
    from unittest.mock import AsyncMock

    from bypsseng.diagnosis import health

    monkeypatch.setattr(
        health,
        "direct_control",
        AsyncMock(
            return_value={
                "targets_ms": {"google": 22, "youtube": None, "cloudflare": None},
                "target_errors": {
                    "youtube": "HTTP 451",
                    "cloudflare": "ClientConnectorDNSError",
                },
                "coverage": 1 / 3,
            }
        ),
    )
    healthy, targets = await health.check_direct_health()
    assert not healthy and targets["google"]["status"] == "ok"
    assert targets["youtube"]["status"] == "blocked"
    assert targets["cloudflare"]["status"] == "error"
