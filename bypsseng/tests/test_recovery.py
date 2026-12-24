import asyncio
import json
import sys
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest

from bypsseng.core import cnfg
from bypsseng.engine.supply_chain import SupplyChainManager
from bypsseng.infrastructure import system_network as net
from bypsseng.infrastructure.runtime_session import RuntimeSession
from bypsseng.runtime import transaction as tr


@pytest.fixture
def win(monkeypatch, tmp_path):
    manager = net.SystemNetworkManager(str(tmp_path / "state.json"))
    manager.system = "windows"
    values = {"ProxyServer": ("prior:42", 1), "ProxyEnable": (1, 4)}
    registry = MagicMock(REG_SZ=1, REG_DWORD=4)

    def query(key, name):
        if name not in values:
            raise FileNotFoundError()
        return values[name]

    registry.QueryValueEx.side_effect = query
    registry.SetValueEx.side_effect = lambda key, name, unused, kind, v: values.update(
        {name: (v, kind)}
    )
    registry.DeleteValue.side_effect = lambda key, name: values.pop(name, None)
    monkeypatch.setitem(sys.modules, "winreg", registry)
    monkeypatch.setattr(net, "ctypes", MagicMock())
    return manager, values


async def test_crash_restore(win):
    manager, values = win
    original = values.copy()
    assert await manager.set_system_proxy(True, 10081)
    assert await manager.set_system_proxy(True, 10082)
    restart = net.SystemNetworkManager(manager.state_file)
    restart.system = "windows"
    await restart.restore_system_state()
    assert values == original
    assert not restart.load_state().get("proxy_backed_up")
    assert await restart.restore_system_proxy()


async def test_external_edit(win):
    manager, values = win
    assert await manager.set_system_proxy(True, 10081)
    values["ProxyServer"] = ("edited:8080", 1)
    assert await manager.restore_system_proxy()
    assert values["ProxyServer"][0] == "edited:8080"


async def test_disk_failure_before_write(win, monkeypatch):
    manager, values = win
    prior = values.copy()
    monkeypatch.setattr(manager, "save_state", Mock(side_effect=OSError()))
    assert not await manager.set_system_proxy(True, 10081)
    assert values == prior


async def test_cancel_during_change(win, monkeypatch):
    manager, values = win
    before = values.copy()
    apply = manager._apply

    async def interrupted(target):
        await apply(target)
        if target["ProxyServer"][0] != "prior:42":
            raise asyncio.CancelledError()

    monkeypatch.setattr(manager, "_apply", interrupted)
    with pytest.raises(asyncio.CancelledError):
        await manager.set_system_proxy(True, 10081)
    assert values == before and manager.load_state() == {}


@pytest.mark.parametrize("platform", ["linux", "darwin"])
async def test_checked_proxy_commands(tmp_path, platform, monkeypatch):
    m = net.SystemNetworkManager(str(tmp_path / "state"))
    m.system = platform
    monkeypatch.setattr(m, "get_default_interface", AsyncMock(return_value="Ethernet"))
    settings = {"web": ["Yes", "old", "123"], "secureweb": ["No", "previous", "456"]}
    g = {}

    async def command(*args):
        if platform == "darwin":
            option = args[1]
            key = "secureweb" if "secure" in option else "web"
            if option.startswith("-get"):
                return "Enabled: %s\nServer: %s\nPort: %s" % tuple(settings[key])
            if option.endswith("state"):
                settings[key][0] = "No"
            else:
                settings[key] = ["Yes", *args[-2:]]
        else:
            key = args[2:4]
            if args[1] == "get":
                return g.setdefault(
                    key,
                    "'none'"
                    if args[3] == "mode"
                    else "0"
                    if args[3] == "port"
                    else "''",
                )
            g[key] = args[4]

    monkeypatch.setattr(m, "_command", command)
    original = await m._snapshot()
    assert await m.set_system_proxy(True, 12345)
    assert await m.restore_system_proxy()
    assert await m._snapshot() == original


@pytest.mark.parametrize("result", ["rejected", "failed", "cancel", "success"])
async def test_transaction_keeps_previous_until_verified(tmp_path, monkeypatch, result):
    session = RuntimeSession()
    session.local_http_port = 1234
    old = Mock(returncode=None, wait=AsyncMock())
    child = Mock(returncode=None, wait=AsyncMock())
    monkeypatch.setattr(tr.pm, "active_procs", [old])
    monkeypatch.setattr(tr.pm, "_assign_to_job", Mock())
    manager = AsyncMock()
    manager.set_system_proxy.return_value = True
    strategy = Mock(prepare=AsyncMock(return_value=("trial", "xray")))
    strategy.dependencies.return_value = ["xray"]
    strategy.processes.return_value = [["mock-xray"]]
    monkeypatch.setattr(
        tr,
        "get_strategy",
        Mock(return_value=None if result == "rejected" else strategy),
    )
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", AsyncMock(return_value=child)
    )
    writer = Mock(wait_closed=AsyncMock())
    monkeypatch.setattr(
        asyncio, "open_connection", AsyncMock(return_value=(None, writer))
    )

    async def proof(port, **kwargs):
        assert port != 1234 and tr.pm.active_procs == [old]
        assert not old.terminate.called and not manager.set_system_proxy.called
        if result == "cancel":
            raise asyncio.CancelledError()
        return {"ok": result == "success"}

    monkeypatch.setattr(tr, "measure", proof)
    job = tr.connect(
        {"protocol": "vless"},
        {},
        session,
        manager,
        str(tmp_path),
        {"xray": "mock-xray"},
    )
    if result == "cancel":
        with pytest.raises(asyncio.CancelledError):
            await job
    else:
        assert await job == (result == "success")
    if result == "success":
        manager.set_system_proxy.assert_awaited_once_with(True, session.local_http_port)
        old.terminate.assert_called_once()
        assert tr.pm.active_procs == [child]
        session.workspace.cleanup()
    else:
        assert session.local_http_port == 1234 and tr.pm.active_procs == [old]
        old.terminate.assert_not_called()
        manager.set_system_proxy.assert_not_called()
        assert child.terminate.called == (result != "rejected")
    assert not list(tmp_path.iterdir())


async def test_import_and_failed_refresh(tmp_path, monkeypatch):
    source = tmp_path / "legacy.json"
    output = tmp_path / "new.json"
    urls = ["https://a.invalid", "https://b.invalid"]
    link = "hy2://example@example.invalid:443"
    initial = dict(
        configs=[link],
        collected_configs=["existing"],
        subscription_urls=urls,
        dnstt={"domain": "example"},
        subscription_cache={cnfg.source_id(urls[1]): ["cached"]},
    )
    source.write_text(json.dumps(initial))
    download = AsyncMock(side_effect=["tuic://user:pw@example.invalid:443", None])
    registration = AsyncMock()
    monkeypatch.setattr(cnfg, "fetch_from_url", download)
    monkeypatch.setattr(cnfg, "auto_register_warp", registration)
    data = await cnfg.main(path=output, legacy=source)
    assert "cached" in cnfg.entries(data) and link in cnfg.entries(data)
    assert (
        data["collected_configs"] == ["existing"] and data["dnstt"] == initial["dnstt"]
    )
    assert data["refresh_failures"] == 1 and len(cnfg.entries(data)) == 3
    assert download.await_count == 2
    registration.assert_not_called()
    assert json.loads(source.read_text()) == initial
    assert await cnfg.filter_alive_configs([link]) == [link]
    download.side_effect = [None, None]
    second = await cnfg.main(path=output)
    assert second["refresh_failures"] == 2 and cnfg.entries(second) == cnfg.entries(
        data
    )


async def test_bad_config_untouched(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{")
    with pytest.raises(ValueError):
        await cnfg.main(path=path)
    assert path.read_text() == "{"


async def test_binary_verification(tmp_path):
    import hashlib

    manager = SupplyChainManager(str(tmp_path))
    binary = tmp_path / "test.exe"
    binary.write_bytes(b"test")
    binary.chmod(0o700)
    paths = {"xray": str(binary)}
    pin = hashlib.sha256(binary.read_bytes()).hexdigest()
    assert await manager.preflight(paths, {}) == {}
    assert await manager.preflight(paths, {"xray": pin}) == paths
    binary.write_bytes(b"changed")
    assert await manager.preflight(paths, {"xray": pin}) == {}
