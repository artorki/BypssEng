"""Live direct-egress control using two disposable loopback Shadowsocks relays."""

import argparse
import asyncio
import json
import secrets
import tempfile
import time
from pathlib import Path

from bypsseng.config.models import CONFIG
from bypsseng.engine.orchestrator import Orchestrator, S, TelemetryDB
from bypsseng.field import LoopbackOnly, RuntimeSession, app, cleanup


async def relay(root, children, target=None, host="127.0.0.1"):
    if host not in ("127.0.0.1", "127.0.0.2"):
        raise ValueError("Loopback fixture only")
    ports = RuntimeSession()
    port = ports.register_auxiliary_port("relay")
    settings = dict(method="chacha20-ietf-poly1305", password=secrets.token_hex(24))
    cfg = dict(
        inbounds=[
            dict(listen=host, port=port, protocol="shadowsocks", settings=settings)
        ],
        outbounds=[
            dict(
                protocol="freedom",
                settings={
                    "redirect": target,
                    "firewall": [
                        {
                            "action": "allow",
                            "ip": ["127.0.0.1/32"],
                            "port": int(target.split(":")[-1]),
                            "network": "tcp",
                        },
                        {"action": "block", "delay": 0},
                    ],
                }
                if target
                else {},
            )
        ],
    )
    path = Path(root) / f"{port}.json"
    path.write_text(json.dumps(cfg))
    ports.release_reserved_ports()
    proc = await asyncio.create_subprocess_exec(
        app.BINARY_PATHS["xray"], "run", "-c", str(path), cwd=root, stdout=-3, stderr=-3
    )
    children.append(proc)
    app.pm._assign_to_job(proc)
    await asyncio.sleep(0.5)
    if proc.returncode is not None:
        raise RuntimeError("Disposable relay failed to start")
    return dict(
        protocol="ss",
        ss_method=settings["method"],
        ss_password=settings["password"],
        ss_server_ip=host,
        ss_port=port,
    )


async def control(output, target=None, fault_type="client"):
    await app.preflight({})
    db = TelemetryDB(":memory:")
    await db.init()
    children = []
    session, manager = RuntimeSession(), LoopbackOnly()
    events = []

    def record(event):
        row = dict(
            event=event,
            time=time.time(),
            generation=session.generation,
            status=engine.sm.state.value,
            quality=session.quality.copy()
            if session.generation
            else session.trial_quality,
        )
        events.append(row)
        print(
            event,
            row["status"],
            row["quality"].get("reason"),
            row["quality"].get("throughput"),
            row["quality"].get("target_errors"),
            flush=True,
        )

    async def execute(states, summary):
        return await app.bypass_executor_wrapper(
            states, summary, session, manager, db, None, candidate_set=pool
        )

    engine = Orchestrator(app.APP_DIR, execute, db, session, manager)
    engine.states = {"layers": {}, "network": engine.network}
    engine.sm.state = S.DIAGNOSIS_READY
    CONFIG.intervals.test_loop = 1 if target else 6
    with tempfile.TemporaryDirectory(dir=app.DATA_DIR) as root:
        try:
            pool = [(await relay(root, children, target), "personal") for _ in range(2)]
            await engine.select_and_connect()
            record("initial")
            if engine.sm.state != S.ACTIVE:
                raise RuntimeError("No usable control")
            primary = session.history_key
            engine.sm.transition(S.MONITORING)
            for i in range(10):
                await engine.monitor()
                record("primary")
                if engine.sm.state != S.MONITORING:
                    raise RuntimeError("Control degraded before injection")

            async def drop():
                await asyncio.sleep(0.4 if target else 3)
                record("fault")
                if fault_type == "relay":
                    i = next(
                        i
                        for i, (c, _) in enumerate(pool)
                        if app.endpoint_key(c) == primary[0]
                    )
                    await app.pm.dispose([children[i]])
                else:
                    await app.pm.dispose([app.pm.active_procs[0]])

            fault = asyncio.create_task(drop())
            await engine.monitor()
            await fault
            for _ in range(CONFIG.thresholds.monitor_failures):
                if engine.sm.state == S.MONITORING:
                    await engine.monitor()
            record("detected")
            if engine.sm.state != S.DEGRADED or not engine.resume_after_outage():
                raise RuntimeError("Outage undetected")
            await engine.select_and_connect()
            record("recovery")
            if (
                engine.sm.state != S.ACTIVE
                or session.history_key == primary
                or session.generation != 2
            ):
                raise RuntimeError("Distinct backup was not verified")
            engine.sm.transition(S.MONITORING)
            for i in range(10):
                await engine.monitor()
                record("backup")
                if engine.sm.state != S.MONITORING:
                    raise RuntimeError("Backup degraded")
            record("complete")
        finally:
            await cleanup(app.pm, session)
            await app.pm.dispose(children)
            await db.close()
            with output.open("x", encoding="utf8") as out:
                json.dump(events, out, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new report path")
    asyncio.run(control(args.output))
