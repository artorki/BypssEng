"""CLI and shared application lifecycle."""

import argparse
import asyncio
import json
import logging
import os
import time
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

from bypsseng.config.models import CONFIG
from bypsseng.core import cnfg
from bypsseng.core.logger import log
from bypsseng.core.utils import (
    atomic_write_json,
    find_binary,
    get_proto_prefix,
    parse_config_link,
)
from bypsseng.decision import planner
from bypsseng.decision.scorer import context_key, endpoint_key
from bypsseng.diagnosis.calibration import train_file
from bypsseng.domain.models import DecisionExplanation
from bypsseng.engine.orchestrator import Orchestrator, verdict
from bypsseng.engine.supply_chain import SupplyChainManager
from bypsseng.infrastructure.runtime_session import RuntimeSession
from bypsseng.infrastructure.system_network import SystemNetworkManager
from bypsseng.runtime.process import pm
from bypsseng.runtime.transaction import connect
from bypsseng.strategies.registry import get_strategy
from bypsseng.telemetry import timeline
from bypsseng.telemetry.statistics import AdaptiveStatistics
from bypsseng.telemetry.storage import TelemetryDB

APP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bypsseng")
source = Path(APP_DIR).parent
default_dir = (
    Path(APP_DIR) / "Data"
    if (source / "pyproject.toml").exists()
    else Path.home() / ".bypsseng"
)
DATA_DIR = os.path.abspath(os.getenv("BYPSSENG_DATA", default_dir))
BIN_DIR = os.path.abspath(os.getenv("BYPSSENG_BIN", os.path.join(APP_DIR, "bin")))
STATE_FILE = os.path.join(DATA_DIR, "state.json")
UNIFIED_CONFIG_FILE = os.path.join(DATA_DIR, "cnfg.json")
LEGACY = str(source / "cnfg.json") if (source / "pyproject.toml").exists() else None
REPORT_FILE = os.path.join(DATA_DIR, "network_report.json")
DB_PATH = os.path.join(DATA_DIR, "telemetry.db")
BINARY_PATHS = {}
_fetch_lock = asyncio.Lock()
_selection = asyncio.Lock()
_engine = None
config_fetch_result_callback = None
logger = logging.getLogger("NetAnalyzer")


def load_unified_config():
    return cnfg.load_config(UNIFIED_CONFIG_FILE, LEGACY)


def generate_network_report(
    states, applied_bypass="none", diagnosis=None, selected_method=None
):
    report = dict(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
        network_states=states,
        applied_bypass=applied_bypass,
        verdict=dict(
            verdict(states), diagnosis=diagnosis or [], selected_method=selected_method
        ),
    )
    atomic_write_json(REPORT_FILE, report)
    return report


async def fetch_fresh_configs(wait=True, urls=None):
    async with _fetch_lock:
        try:
            data = await cnfg.main(
                override_urls=urls, path=UNIFIED_CONFIG_FILE, legacy=LEGACY
            )
            ok = not data["refresh_failures"]
            count = len(cnfg.entries(data)) + len(cnfg.entries(data, True))
        except Exception as exc:
            logger.warning("Refresh failed (%s)", type(exc).__name__)
            ok, count = False, 0
        if config_fetch_result_callback:
            await config_fetch_result_callback(count, ok)
        return ok


async def check_config_latency(parsed):
    # Only a TCP connect time, never a proxy availability verdict.
    if parsed["protocol"] in ("hysteria2", "tuic"):
        return None
    prefix = get_proto_prefix(parsed["protocol"])
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(
                parsed[prefix + "_server_ip"], parsed[prefix + "_port"]
            ),
            3,
        )
        writer.close()
        await writer.wait_closed()
        return round((time.monotonic() - start) * 1000, 2)
    except (OSError, asyncio.TimeoutError, KeyError):
        return None


async def preflight(data):
    names = {
        k: k
        for k in (
            "xray",
            "hysteria",
            "tor",
            "lyrebird",
            "tuic",
            "naive",
            "dnstt-client",
        )
    }
    names.update(snowflake="snowflake-client", psiphon="psiphon-tunnel-core")
    paths = {key: find_binary(name, BIN_DIR) for key, name in names.items()}
    verified = await SupplyChainManager(APP_DIR).preflight(
        paths, data.get("binary_sha256", {})
    )
    if verified.get("xray"):
        manager = SupplyChainManager(APP_DIR)
        for name in ("geosite", "geoip"):
            path = os.path.join(os.path.dirname(verified["xray"]), name + ".dat")
            digest = data.get("binary_sha256", {}).get(name) or next(
                (
                    asset.get("sha256")
                    for asset in manager.manifest.get("assets", [])
                    if asset.get("name") == name
                ),
                None,
            )
            if (
                digest
                and os.path.isfile(path)
                and await manager.verify_hash(path, digest)
            ):
                verified[name] = path
    BINARY_PATHS.clear()
    BINARY_PATHS.update(verified)
    if not verified:
        log(
            "No verified proxy binaries available. Check binary_sha256 and BYPSSENG_BIN.",
            "WARN",
        )


def candidates(data):
    seen = set()
    for public in (False, True):
        if public and data.get("allow_public_feeds") is not True:
            continue
        for link in cnfg.entries(data, public):
            creds = parse_config_link(link)
            if creds["protocol"] == "unsupported":
                continue
            if public and any(v for k, v in creds.items() if k.endswith("_insecure")):
                continue
            key = endpoint_key(creds)
            if key not in seen:
                seen.add(key)
                yield creds, "public" if public else "personal"
    for key, field in (("warp", "warp_data"), ("cloudflare_worker", "worker_data")):
        if data.get(key):
            yield {"protocol": key, field: data[key]}, "fallback"
    if data.get("dnstt"):
        yield (
            dict(
                protocol="dnstt",
                dnstt_domain=data["dnstt"].get("domain"),
                dnstt_pubkey=data["dnstt"].get("pubkey"),
            ),
            "fallback",
        )
    for name in ("tor_proxy", "tor_snowflake", "psiphon"):
        yield {"protocol": name}, "fallback"


async def execute_bypass_and_connect(
    creds, states, runtime_session, net_manager, pool=None
):
    return await connect(
        creds, states, runtime_session, net_manager, DATA_DIR, BINARY_PATHS, pool
    )


async def bypass_executor_wrapper(
    states,
    diagnosis_result,
    runtime_session,
    net_manager,
    db,
    adaptive_stats,
    *,
    candidate_set=None,
):
    async with _selection:
        if _engine and _engine.manual_ready.is_set():
            return True, DecisionExplanation(
                runtime_session.active, {}, ["Manual selection"], 0
            )
        data = load_unified_config() if candidate_set is None else {}
        if (
            candidate_set is None
            and not cnfg.entries(data)
            and not cnfg.entries(data, True)
            and (data["subscription_urls"] or data.get("allow_public_feeds") is True)
        ):
            try:
                await asyncio.wait_for(fetch_fresh_configs(), 20)
            except asyncio.TimeoutError:
                logger.warning("Refresh deadline reached. Keeping cached sources.")
            data = load_unified_config()
        if not BINARY_PATHS:
            states["selection_error"] = "No verified proxy binary"
            return False, None
        context = context_key(states)
        available = []
        for creds, source_type in (
            candidates(data) if candidate_set is None else candidate_set
        ):
            if creds.get("protocol") == "vless" and creds.get("vless_security") not in (
                "tls",
                "reality",
            ):
                continue
            strategy = get_strategy(creds, binary_paths=BINARY_PATHS)
            if not strategy or any(
                not BINARY_PATHS.get(k) for k in strategy.dependencies()
            ):
                continue
            if creds["protocol"] == "tor_snowflake" and not (
                BINARY_PATHS.get("snowflake") or BINARY_PATHS.get("lyrebird")
            ):
                continue
            available.append((creds, source_type))
        network = states.get("network", "default")
        now = time.time()
        signals = planner.features(states)
        observations = await planner.history(db.conn, network, now)
        policy = planner.Policy(observations, context, signals, now)
        alternatives = {}
        attempts = states["trials"] = []
        for plan in planner.plans(available, policy, data.get("multi_config", "off")):
            proto = plan.creds["protocol"]
            log(f"Attempting strategy: {proto} ({plan.score:.2f})", "INFO")
            start = time.monotonic()
            runtime_session.trial_status = "verification"
            version = runtime_session.generation
            try:
                success = await asyncio.wait_for(
                    execute_bypass_and_connect(
                        plan.creds, states, runtime_session, net_manager, plan.pool
                    ),
                    55 if proto.startswith("tor") else 40,
                )
            except asyncio.TimeoutError:
                success = runtime_session.generation != version
            duration = round(time.monotonic() - start, 3)
            attempts.append(
                dict(
                    plan=plan.family,
                    id=plan.key,
                    source=plan.source,
                    verified=success,
                    stage="verified" if success else runtime_session.trial_status,
                    duration=duration,
                    score=plan.score,
                    reasons=plan.reasons,
                )
            )
            if not success and runtime_session.trial_status == "system_proxy":
                return False, DecisionExplanation(
                    "system_proxy", alternatives, ["OS proxy transaction failed"]
                )
            if success:
                runtime_session.history_key = (plan.key, context)
                runtime_session.plan_family = plan.family
                await db.record_quality(plan.key, context, runtime_session.quality)
                await timeline.save(
                    db.conn,
                    network,
                    "proxy",
                    dict(runtime_session.quality, setup_seconds=duration),
                )
            await planner.remember(
                db.conn,
                network,
                context,
                plan.key,
                plan.family,
                success,
                duration,
                runtime_session.quality
                if success
                else getattr(runtime_session, "trial_quality", {}),
            )
            base_key = (
                endpoint_key({k: v for k, v in plan.creds.items() if k != "_profile"})
                if not plan.pool
                else plan.key
            )
            await db.record_strategy_outcome(base_key, context, success)
            if success:
                return True, DecisionExplanation(
                    proto, alternatives, plan.reasons, plan.score
                )
            alternatives[plan.key] = plan.score
        states["selection_error"] = (
            "All trials failed" if attempts else "No compatible verified components"
        )
        return False, None


async def manual_connect(link):
    if not _engine:
        return False
    creds = parse_config_link(link)
    if creds["protocol"] == "unsupported":
        return False
    async with _selection:
        session = _engine.runtime_session
        ctx = context_key(session.states)
        if creds["protocol"] in ("vless", "vmess", "ss", "cloudflare_worker"):
            creds = dict(creds, _profile="native")
        key = endpoint_key(creds)
        generation = session.generation
        try:
            ok = await asyncio.wait_for(
                execute_bypass_and_connect(
                    creds, session.states, session, _engine.net_manager
                ),
                CONFIG.intervals.connection_budget,
            )
        except asyncio.TimeoutError:
            ok = session.generation != generation
        await _engine.telemetry_db.record_strategy_outcome(key, ctx, ok)
        if ok:
            session.plan_family = None
            session.history_key = (key, ctx)
            await _engine.telemetry_db.record_quality(key, ctx, session.quality)
            _engine.states["quality"] = session.quality
            _engine.report("connected", session.active)
            _engine.manual_ready.set()
        return ok


@contextmanager
def single_instance():
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    with open(os.path.join(DATA_DIR, "engine.lock"), "a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


@asynccontextmanager
async def application():
    global _engine
    with single_instance():
        manager = SystemNetworkManager(STATE_FILE)
        await manager.restore_system_state()
        session = RuntimeSession()
        db = TelemetryDB(DB_PATH)
        background = None
        try:
            await db.init()
            await db.cleanup_old_logs()
            data = load_unified_config()
            await preflight(data)
            stats = AdaptiveStatistics(db)

            async def executor(states, diagnosis):
                return await bypass_executor_wrapper(
                    states, diagnosis, session, manager, db, stats
                )

            _engine = Orchestrator(
                APP_DIR,
                executor,
                db,
                session,
                manager,
                report_callback=generate_network_report,
            )
            _engine.calibration_path = os.path.join(DATA_DIR, "calibration.json")
            if (
                (cnfg.entries(data) or cnfg.entries(data, True))
                and (
                    data["subscription_urls"] or data.get("allow_public_feeds") is True
                )
            ) or (data.get("allow_warp_registration") is True and not data.get("warp")):
                background = asyncio.create_task(fetch_fresh_configs())
            yield _engine
        finally:
            _engine = None
            if background:
                background.cancel()
                await asyncio.gather(background, return_exceptions=True)
            try:
                if not await manager.restore_system_proxy():
                    log("Restore failed. Recovery journal retained.", "ERROR")
            finally:
                await pm.cleanup_child_processes()
                await pm.cleanup_bootstrap_procs()
                session.release_reserved_ports()
                if session.workspace:
                    session.workspace.cleanup()
                await db.close()


async def diagnose_once():
    engine = Orchestrator(
        APP_DIR, None, None, report_callback=generate_network_report, diagnose_only=True
    )
    engine.calibration_path = os.path.join(DATA_DIR, "calibration.json")
    await engine.run()
    print(REPORT_FILE)


async def main():
    async with application() as engine:
        await engine.run()


def cli(dashboard=None):
    parser = argparse.ArgumentParser(
        description="Network diagnostics and proxy manager"
    )
    parser.add_argument(
        "--diagnose-only",
        action="store_true",
        help="Run once and write network_report.json only",
    )
    parser.add_argument(
        "--research", action="store_true", help="Enable diagnostic logging"
    )
    parser.add_argument(
        "--calibrate",
        metavar="LABELS.jsonl",
        help="Fit and validate local calibration from independent labels",
    )
    parser.add_argument(
        "--trends",
        action="store_true",
        help="Print local trends from the existing database",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Check installation offline without editing system settings",
    )
    args = parser.parse_args()
    if sum((args.diagnose_only, bool(args.calibrate), args.trends, args.self_test)) > 1:
        parser.error("Choose one operation")
    if args.self_test:
        from bypsseng.selftest import check_installation

        asyncio.run(check_installation())
        return
    if args.calibrate:
        print(
            json.dumps(
                train_file(args.calibrate, os.path.join(DATA_DIR, "calibration.json")),
                indent=2,
            )
        )
        return
    if args.trends:

        async def trend_report():
            import aiosqlite

            async with aiosqlite.connect(
                Path(DB_PATH).as_uri() + "?mode=ro", uri=True
            ) as conn:
                print(json.dumps(await timeline.report(conn), indent=2))

        asyncio.run(trend_report())
        return
    if args.research:
        logging.getLogger("NetAnalyzer").setLevel(logging.DEBUG)
    try:
        asyncio.run(diagnose_once() if args.diagnose_only else (dashboard or main)())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    cli()
