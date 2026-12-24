"""Offline release check. No user configuration, tunnels or system changes."""

import asyncio
import tempfile
from pathlib import Path

import aiohttp
from aiohttp import web

import BypssEng as app
from bypsseng import api_server as api
from bypsseng.telemetry.storage import TelemetryDB


async def check_installation():
    await app.preflight({})
    if not {"xray", "geoip", "geosite"} <= app.BINARY_PATHS.keys():
        raise RuntimeError("Pinned Xray files unavailable")
    with tempfile.TemporaryDirectory() as temp:
        c = app.parse_config_link(
            "vless://123e4567-e89b-42d3-a456-426614174000@host.invalid:443?security=tls&type=ws"
        )
        strategy = app.get_strategy(
            c, None, "https_ok", 18450, 18451, temp, app.BINARY_PATHS
        )
        name, _ = await strategy.prepare()
        proc = await asyncio.create_subprocess_exec(
            app.BINARY_PATHS["xray"],
            "run",
            "-test",
            "-c",
            str(Path(temp) / name),
            cwd=temp,
            stdout=-3,
            stderr=-3,
        )
        try:
            if await asyncio.wait_for(proc.wait(), 15):
                raise RuntimeError("Xray rejected the offline configuration")
        finally:
            await app.pm.dispose([proc])
    db = TelemetryDB(":memory:")
    await db.init()
    runner = web.AppRunner(await api.create_app(db), access_log=None)
    try:
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        url = f"http://127.0.0.1:{runner.addresses[0][1]}"
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=5), trust_env=False
        ) as session:
            async with session.get(url) as r:
                if r.status != 200 or "config-list" not in await r.text():
                    raise RuntimeError("Dashboard asset missing")
            async with session.get(url + "/api/history") as r:
                if r.status != 401:
                    raise RuntimeError("Dashboard authorization failed")
            async with session.get(
                url + "/api/history",
                headers={"Authorization": "Bearer " + api.DASHBOARD_TOKEN},
            ) as r:
                if r.status != 200 or await r.json() != []:
                    raise RuntimeError("Local telemetry check failed")
    finally:
        await runner.cleanup()
        await db.close()
    print("PASS - Xray, routing data, configuration, dashboard and SQLite")
