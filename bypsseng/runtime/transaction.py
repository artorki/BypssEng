"""Isolate each trial from the active session until that trial is verified."""

import asyncio
import logging
import tempfile
import time

from bypsseng.diagnosis.quality import measure
from bypsseng.infrastructure.runtime_session import RuntimeSession
from bypsseng.runtime.process import pm
from bypsseng.strategies.registry import get_strategy

logger = logging.getLogger("NetAnalyzer")


async def connect(
    creds,
    states,
    session,
    manager,
    directory,
    paths,
    pool=None,
    *,
    process_manager=None,
):
    owner = process_manager if process_manager is not None else pm
    async with owner.strategy_lock:
        session.trial_quality = {}
        session.trial_status = "configuration"
        trial = RuntimeSession()
        children = []
        committed = False
        workspace = tempfile.TemporaryDirectory(
            prefix="trial-", dir=directory, ignore_cleanup_errors=True
        )
        try:
            trial.setup_dynamic_ports()
            strategy = get_strategy(
                creds,
                pool,
                states.get("dpi", "dpi_unknown"),
                trial.local_socks_port,
                trial.local_http_port,
                workspace.name,
                paths,
            )
            if not strategy or any(
                not paths.get(name) for name in strategy.dependencies()
            ):
                return False
            if creds["protocol"] == "dnstt":
                strategy.local_dntt_port = trial.register_auxiliary_port("dnstt")
            config, _ = await strategy.prepare()
            if not config:
                return False
            strategy._config_file = config
            commands = strategy.processes()
            if not commands or any(
                not cmd or cmd[0] not in paths.values() for cmd in commands
            ):
                return False
            trial.release_binding_sockets()
            session.trial_status = "process_start"
            for cmd in commands:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=workspace.name,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                children.append(proc)
                owner._assign_to_job(proc)
            port = trial.local_http_port
            # Readiness is distinct from successful authentication and traffic.
            for _ in range(120 if creds["protocol"].startswith("tor") else 40):
                if any(p.returncode is not None for p in children):
                    return False
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", port), 0.5
                    )
                    writer.close()
                    await writer.wait_closed()
                    break
                except (OSError, asyncio.TimeoutError):
                    await asyncio.sleep(0.25)
            else:
                return False
            required = [
                k
                for k, v in states.get("direct", {}).items()
                if k in ("google", "youtube") and v.get("status") != "ok"
            ]
            required = sorted(
                set(required)
                | {
                    row["target"]
                    for row in states.get("analysis", {}).get("findings", [])
                    if row["target"] in ("google", "youtube", "cloudflare")
                    and row["support"] >= 0.6
                }
            )
            session.trial_status = "verification"
            quality = await measure(port, required=required)
            session.trial_quality = quality.copy()
            session.trial_status = (
                quality.get("reason", "verification")
                if not quality["ok"]
                else "child_exit"
            )
            if not quality["ok"] or any(p.returncode is not None for p in children):
                return False
            session.trial_status = "system_proxy"
            if not await manager.set_system_proxy(True, port):
                return False
            previous, old_workspace = owner.active_procs, session.workspace
            session.release_reserved_ports()
            session.local_http_port, session.local_socks_port = (
                port,
                trial.local_socks_port,
            )
            session.workspace, owner.active_procs = workspace, children
            session.active = creds["protocol"]
            session.generation += 1
            session.failures = 0
            if session.outage_since is not None:
                quality["recovery_seconds"] = round(
                    time.monotonic() - session.outage_since, 2
                )
                session.outage_since = None
            session.required = required
            session.started_at = time.monotonic()
            session.quality = dict(quality, disconnects=session.disconnects)
            committed = True
            session.trial_status = "verified"

            async def retire():
                await owner.dispose(previous)
                if old_workspace:
                    old_workspace.cleanup()

            cleanup = asyncio.create_task(retire())
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                await cleanup
                raise
            return True
        except Exception as exc:
            logger.warning("Connection trial error (%s)", type(exc).__name__)
            return committed
        finally:
            trial.release_reserved_ports()
            if not committed:
                await owner.dispose(children)
                workspace.cleanup()
