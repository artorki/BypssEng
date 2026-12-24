"""Explicit live checks on encrypted personal entries only, with no OS proxy edits."""

import argparse
import asyncio
import json
import time
from pathlib import Path

import BypssEng as app
from bypsseng.diagnosis.endpoint import endpoint, transport
from bypsseng.diagnosis.quality import direct_control, measure
from bypsseng.engine.orchestrator import Orchestrator, S
from bypsseng.infrastructure.runtime_session import RuntimeSession
from bypsseng.runtime.process import ProcessManager
from bypsseng.runtime.transaction import connect
from bypsseng.telemetry import timeline


class LoopbackOnly:
    port = None

    async def set_system_proxy(self, enable, port):
        self.port = port if enable else None
        return bool(self.port)


def eligible(c):
    protocol = c.get("protocol")
    if protocol == "cloudflare_worker":
        worker = c.get("worker_data")
        return isinstance(worker, dict) and bool(
            worker.get("host") and worker.get("id")
        )
    if protocol == "vless":
        return c.get("vless_security") in ("tls", "reality")
    if protocol == "vmess":
        return c.get("vmess_security") in ("auto", "aes-128-gcm", "chacha20-poly1305")
    return protocol == "ss" and c.get("ss_method") in (
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
    )


async def cleanup(owner, session):
    await owner.cleanup_child_processes()
    session.release_reserved_ports()
    if session.workspace:
        session.workspace.cleanup()


def failure_stage(quality, control):
    if quality.get("reason") != "coverage" or quality.get("coverage"):
        return quality.get("reason", "verification")
    stage = control.get("status")
    if stage == "upgrade_rejected":
        return f"websocket_http_{control['http']}"
    if stage in ("upgrade_101", "tcp_connected", "tls_connected"):
        return "no_verified_https"
    return stage or "coverage"


async def check(index, c, gate, profile, *, quiet=False):
    async with gate:
        owner, session = ProcessManager(), RuntimeSession()
        start = time.monotonic()
        try:
            ok = await connect(
                dict(c, _profile=profile),
                {},
                session,
                LoopbackOnly(),
                app.DATA_DIR,
                app.BINARY_PATHS,
                process_manager=owner,
            )
            row = dict(
                index=index,
                protocol=c["protocol"],
                profile=profile,
                status=session.trial_status,
                passed=ok,
                quality=session.trial_quality,
                seconds=round(time.monotonic() - start, 2),
            )
            if not ok and session.trial_status == "coverage":
                row["control"] = await transport(c)
                row["status"] = failure_stage(session.trial_quality, row["control"])
            if not quiet:
                print(
                    index,
                    row["status"],
                    row["quality"].get("latency"),
                    row["quality"].get("throughput"),
                    flush=True,
                )
            return row
        finally:
            await cleanup(owner, session)


def select_pair(rows, entries):
    # A second profile on the same host is not a distinct backup.
    selected = []
    hosts = set()
    for row in sorted(
        (r for r in rows if r["passed"]), key=lambda r: -r["quality"]["throughput"]
    ):
        c = entries[row["index"]]
        host = str(endpoint(c)[0]).lower().rstrip(".")
        if host not in hosts:
            hosts.add(host)
            selected.append(row["index"])
        if len(selected) == 2:
            break
    return selected


async def exercise_pair(entries, rows, profile, *, rounds=6, spacing=5):
    pair = select_pair(rows, entries)
    result = {"verified": False, "entries": pair, "samples": []}
    if len(pair) < 2:
        return dict(result, reason="need_two_verified_hosts")
    if app.pm.active_procs:
        return dict(result, reason="client_busy")
    session, manager = RuntimeSession(), LoopbackOnly()

    async def activate(states, diagnosis):
        return await app.execute_bypass_and_connect(
            dict(entries[current], _profile=profile), states, session, manager
        ), None

    engine = Orchestrator(app.APP_DIR, activate, None, session, manager)
    engine.states = {"layers": {}, "network": engine.network}
    engine.sm.state = S.DIAGNOSIS_READY
    try:
        for n, current in enumerate(pair):
            if n:
                if not app.pm.active_procs or any(
                    child.returncode is not None for child in app.pm.active_procs
                ):
                    return dict(result, reason="premature_exit")
                fault = time.monotonic()
                await app.pm.dispose(list(app.pm.active_procs))
                await engine.monitor()
                result["detection_seconds"] = round(time.monotonic() - fault, 3)
                if engine.sm.state != S.DEGRADED or not engine.resume_after_outage():
                    return dict(result, reason="reselection_failed")
            await engine.select_and_connect()
            if engine.sm.state != S.ACTIVE or session.generation != n + 1:
                return dict(result, reason=session.trial_status)
            if n:
                result["recovery_seconds"] = round(time.monotonic() - fault, 3)
            engine.sm.transition(S.MONITORING)
            result["samples"].append(
                dict(index=current, quality=session.quality.copy())
            )
            for _ in range(rounds):
                await asyncio.sleep(spacing)
                if timeline.network_key() != engine.network:
                    return dict(result, reason="network_changed")
                if not app.pm.active_procs or any(
                    child.returncode is not None for child in app.pm.active_procs
                ):
                    return dict(result, reason="unexpected_exit")
                q = await measure(manager.port, sample=False)
                result["samples"].append(dict(index=current, quality=q))
                if not q["ok"]:
                    return dict(result, reason=q["reason"])
        return dict(result, verified=True, reason="verified")
    finally:
        await cleanup(app.pm, session)


async def run(args):
    Path(app.DATA_DIR).mkdir(parents=True, exist_ok=True, mode=0o700)
    data = app.load_unified_config()
    await app.preflight(data)
    if "xray" not in app.BINARY_PATHS:
        raise SystemExit("Verified Xray required")
    entries = {
        i: app.parse_config_link(link)
        for i, link in enumerate(app.cnfg.entries(data, False), 1)
    }
    gate = asyncio.Semaphore(args.jobs)
    selected = args.only or list(entries)
    if not set(selected) <= entries.keys():
        raise SystemExit("Unknown personal entry")
    if args.worker and data.get("cloudflare_worker"):
        entries["worker"] = dict(
            protocol="cloudflare_worker", worker_data=data["cloudflare_worker"]
        )
        selected = [*selected, "worker"]
    begin = time.time()
    before = await direct_control()
    print("Direct coverage before", before["coverage"], flush=True)
    rows = await asyncio.gather(
        *(
            check(i, entries[i], gate, args.profile)
            for i in selected
            if eligible(entries[i])
        )
    )
    failover = (
        await exercise_pair(entries, rows, args.profile)
        if args.verify_failover
        else None
    )
    after = await direct_control()
    print("Direct coverage after", after["coverage"], flush=True)
    report = dict(
        failover=failover,
        direct_before=before,
        direct_after=after,
        start=begin,
        end=time.time(),
        jobs=args.jobs,
        skipped=[i for i in selected if not eligible(entries[i])],
        rows=rows,
    )
    with args.output.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2)
    if failover is not None:
        print("Failover", failover["reason"], flush=True)
        if not failover["verified"]:
            raise SystemExit(2)


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=1)
    parser.add_argument(
        "--profile", choices=("native", "compatibility"), default="native"
    )
    parser.add_argument(
        "--worker",
        action="store_true",
        help="Also test the configured encrypted Worker fallback",
    )
    parser.add_argument(
        "--verify-failover",
        action="store_true",
        help="Require two verified hosts, monitor both and simulate local client loss",
    )
    parser.add_argument("--only", type=int, nargs="+")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new report path")
    asyncio.run(run(args))


if __name__ == "__main__":
    cli()
