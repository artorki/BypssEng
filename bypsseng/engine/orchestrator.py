import asyncio
import logging
import os
import statistics
import time
from dataclasses import asdict

from bypsseng.config.models import CONFIG
from bypsseng.decision import planner
from bypsseng.decision.policies import setup_decision_rules
from bypsseng.diagnosis.bandwidth import test_throttling
from bypsseng.diagnosis.calibration import calibrate
from bypsseng.diagnosis.connectivity import test_ip_layer
from bypsseng.diagnosis.dns import test_dns_layer
from bypsseng.diagnosis.evidence import analyze, recommend
from bypsseng.diagnosis.health import check_captive_portal, check_direct_health
from bypsseng.diagnosis.quality import direct_control, measure
from bypsseng.diagnosis.tls import test_dpi_layer
from bypsseng.diagnosis.transport import test_udp_status
from bypsseng.domain.models import DiagnosisResult
from bypsseng.engine.state_machine import EngineState as S
from bypsseng.engine.state_machine import StateMachine
from bypsseng.runtime.process import pm
from bypsseng.telemetry import timeline
from bypsseng.telemetry.storage import TelemetryDB

logger = logging.getLogger("NetAnalyzer")
IMPACT = {"none": 0, "low": 25, "medium": 50, "high": 75, "critical": 100}


def record(result):
    row = asdict(result)
    samples = result.samples
    errors = [k for k, v in samples.items() if not v.get("ok")]
    row.update(
        timestamp=time.time(),
        attempts=len(samples),
        successes=len(samples) - len(errors),
        errors=errors,
        impact=IMPACT.get(result.severity),
    )
    return row


def verdict(states):
    rows = states.get("layers", {}).values()
    observed = [r for r in rows if r["impact"] is not None]
    impact = max((r["impact"] for r in observed), default=None)
    analysis = states.get("analysis", {})
    impact = max(
        [r["impact"] for r in analysis.get("findings", [])]
        + ([impact] if impact is not None else []),
        default=None,
    )
    calibrated = [
        f["probability"]
        for f in analysis.get("findings", [])
        if f["probability"] is not None
    ]
    confidence = (
        min(calibrated, default=None)
        if len(calibrated) == len(analysis.get("findings", []))
        else None
    )
    return dict(
        severity_score=impact,
        confidence=confidence,
        unknown=[k for k, r in states.get("layers", {}).items() if r["impact"] is None],
    )


class Orchestrator:
    def __init__(
        self,
        app_dir,
        bypass_executor,
        telemetry_db,
        runtime_session=None,
        net_manager=None,
        report_callback=None,
        progress_callback=None,
        fetch_config_callback=None,
        diagnose_only=False,
    ):
        self.app_dir = app_dir
        self.bypass_executor, self.telemetry_db = bypass_executor, telemetry_db
        self.runtime_session, self.net_manager = runtime_session, net_manager
        self.report_callback, self.progress_callback = (
            report_callback,
            progress_callback,
        )
        self.fetch_config_callback, self.diagnose_only = (
            fetch_config_callback,
            diagnose_only,
        )
        self.sm, self.rule_engine = StateMachine(), setup_decision_rules()
        self.states = {}
        self.names = []
        self.round = 0
        self.recovery_generation = None
        self.network = timeline.network_key()
        self.calibration_path = os.path.join(app_dir, "calibration.json")
        self.manual_ready = asyncio.Event()

    @property
    def local_http_port(self):
        return self.runtime_session.local_http_port if self.runtime_session else None

    def report(self, status, selected):
        if self.report_callback:
            self.report_callback(self.states, status, self.names, selected)

    async def run(self):
        self.sm.transition(S.BASELINE)
        if self.diagnose_only:
            await self.diagnose()
            return self.states
        while True:
            try:
                if self.manual_ready.is_set():
                    self.manual_ready.clear()
                    self.sm.state = S.MONITORING
                state = self.sm.state
                if state in (S.BASELINE, S.RESELECTING):
                    await self.diagnose()
                elif state == S.DIAGNOSIS_READY:
                    await self.select_and_connect()
                elif state == S.VERIFYING:
                    await self.verify()
                elif state == S.ACTIVE:
                    self.sm.transition(S.MONITORING)
                elif state == S.MONITORING:
                    await self.monitor()
                elif state == S.DEGRADED:
                    if self.resume_after_outage():
                        continue
                    self.sm.transition(S.RESELECTING)
                    await asyncio.sleep(
                        CONFIG.intervals.test_loop
                        if self.states.get("selection_error")
                        else 5
                    )
                else:
                    raise RuntimeError("Invalid control state")
            except Exception as exc:
                logger.error("Engine error (%s)", type(exc).__name__)
                self.sm.state = S.DEGRADED

    async def diagnose(self):
        self.sm.transition(S.DIAGNOSING)
        self.network = timeline.network_key()
        if self.progress_callback:
            await self.progress_callback({"phase": "start", "status": "running"})
        states = {"layers": {}, "network": self.network}
        probes = {
            "portal": check_captive_portal,
            "ip": test_ip_layer,
            "direct": check_direct_health,
            "dns": test_dns_layer,
            "udp": test_udp_status,
            "dpi": test_dpi_layer,
            "speed": test_throttling,
        }

        async def collect(name, probe):
            value = await probe()
            if name == "ip":
                states["ip"] = value
                states["latency"] = value.get("tcp_latency")
                ok = value["external"]
                return DiagnosisResult(
                    "ip_reachable" if ok else "external_unreachable",
                    0.8,
                    [f"internal={value['internal']}", f"external={ok}"],
                    "none" if ok else "critical",
                    value.get("samples", {}),
                    str(value["internal"]),
                )
            if name == "direct":
                ok, targets = value
                states["direct"] = targets
                for item in targets.values():
                    item["ok"] = item.get("status") == "ok"
                passed = sum(t["ok"] for t in targets.values())
                complete = ok and passed == len(targets) == 3
                return DiagnosisResult(
                    "direct_ok"
                    if complete
                    else "partial_access"
                    if passed
                    else "direct_failed",
                    0.9,
                    [f"passed={passed}/{len(targets)}"],
                    "none" if complete else "medium" if passed else "high",
                    targets,
                    "cloudflare",
                )
            if name == "portal":
                states["captive"] = value is True
                if value is None:
                    return DiagnosisResult(
                        "portal_unknown",
                        0,
                        ["request_failed"],
                        "unknown",
                        {CONFIG.targets.captive_portal_url: {"ok": False}},
                    )
                return DiagnosisResult(
                    "possible_portal" if value else "portal_clear",
                    0.7,
                    [f"login_page={value}"],
                    "high" if value else "none",
                    {CONFIG.targets.captive_portal_url: {"ok": not value}},
                )
            return value

        tasks = {k: asyncio.create_task(collect(k, v)) for k, v in probes.items()}
        try:
            done, _ = await asyncio.wait(
                tasks.values(), timeout=CONFIG.intervals.global_test_timeout
            )
        finally:
            for task in tasks.values():
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)
        for i, (name, task) in enumerate(tasks.items(), 1):
            if task not in done or task.cancelled() or task.exception():
                error = (
                    "deadline"
                    if task not in done or task.cancelled()
                    else type(task.exception()).__name__
                )
                result = DiagnosisResult(
                    name + "_unknown",
                    0,
                    [error],
                    "unknown",
                    {name: {"ok": False, "error": error}},
                )
            else:
                result = task.result()
            states["layers"][name] = record(result)
            if name not in ("ip", "direct"):
                states[name] = result.condition
            if self.progress_callback:
                await self.progress_callback(
                    {
                        "phase": i,
                        "name": name,
                        "status": "done",
                        "data": result.condition,
                    }
                )
        rates = [
            v["kbps"]
            for k, v in states["layers"]["speed"]["samples"].items()
            if k.startswith("international:")
        ]
        states["throughput"] = statistics.median(rates) if rates else None
        analysis = states["analysis"] = analyze(states)
        analysis["calibration"] = calibrate(analysis, self.calibration_path)
        analysis["recommendation"] = recommend(states)
        if (
            not self.diagnose_only
            and isinstance(self.telemetry_db, TelemetryDB)
            and self.telemetry_db.conn
        ):
            analysis["trends"] = await timeline.baseline(
                self.telemetry_db.conn,
                self.network,
                states,
                verdict(states)["severity_score"],
            )
        self.states = states
        if self.runtime_session:
            self.runtime_session.states = states
        self.names = list(
            dict.fromkeys(
                [d.condition for d in self.rule_engine.evaluate(states)]
                + [f["mechanism"] for f in analysis["findings"]]
            )
        )
        if self.progress_callback:
            await self.progress_callback(
                {"phase": "final", "status": "done", "states": states}
            )
        self.sm.transition(S.DIAGNOSIS_READY)
        if self.diagnose_only:
            self.report("diagnosed", "diagnostic")
            return
        if (
            self.runtime_session
            and self.runtime_session.active
            and self.runtime_session.outage_since is None
        ):
            self.sm.transition(S.MONITORING)
            return
        action = analysis["recommendation"]
        if action != "trial":
            if self.runtime_session and self.runtime_session.active:
                async with pm.strategy_lock:
                    if self.runtime_session.outage_since is None:
                        self.sm.transition(S.MONITORING)
                        return
                    if not await self.net_manager.restore_system_proxy():
                        raise RuntimeError("Could not restore direct access")
                    await pm.cleanup_child_processes()
                    if self.runtime_session.workspace:
                        self.runtime_session.workspace.cleanup()
                        self.runtime_session.workspace = None
                    self.runtime_session.active = None
                    self.runtime_session.release_reserved_ports()
            self.report("direct" if action.startswith("direct") else "waiting", action)
            self.sm.transition(S.RESELECTING)
            await self.wait_for_recheck(action)

    async def wait_for_recheck(self, action):
        # Keep full diagnosis samples timestamped separately from lightweight observations.
        end = time.monotonic() + CONFIG.intervals.full_check_interval
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                return
            delay = (
                CONFIG.intervals.blackout_loop
                if action == "offline"
                else CONFIG.intervals.test_loop
            )
            try:
                await asyncio.wait_for(self.manual_ready.wait(), min(delay, remaining))
                return
            except TimeoutError:
                pass
            if (
                not action.startswith("direct")
                or self.network != timeline.network_key()
                or time.monotonic() >= end
            ):
                return
            current = await direct_control()
            if self.manual_ready.is_set() or self.network != timeline.network_key():
                return
            if not current["ok"] or current["coverage"] != 1:
                return
            self.states["direct_recheck"] = current
            self.report("direct", action)

    async def select_and_connect(self):
        if self.diagnose_only:
            return
        self.sm.transition(S.SELECTING)
        diagnoses = self.rule_engine.evaluate(self.states)
        info = verdict(self.states)
        summary = DiagnosisResult(
            " & ".join(d.condition for d in diagnoses) or "insufficient_data",
            info["confidence"] or 0.0,
            [e for d in diagnoses for e in d.evidence],
            next(
                (k for k, v in IMPACT.items() if v == info["severity_score"]), "unknown"
            ),
        )
        self.sm.transition(S.STARTING)
        generation = getattr(self.runtime_session, "generation", 0)
        try:
            success, explanation = await asyncio.wait_for(
                self.bypass_executor(self.states, summary),
                CONFIG.intervals.connection_budget,
            )
        except asyncio.TimeoutError:
            # A timeout during post-commit cleanup must not undo a verified switch.
            success = bool(
                self.runtime_session and self.runtime_session.generation != generation
            )
            explanation = None
        if success:
            self.sm.transition(S.VERIFYING)
            await self.verify()
            success = self.sm.state == S.ACTIVE
        else:
            self.sm.transition(S.DEGRADED)
        selected = (
            (explanation.selected if explanation else self.runtime_session.active)
            if success
            else "failed"
        )
        if success:
            self.states["quality"] = self.runtime_session.quality
        self.report("connected" if success else "failed", selected)
        if self.telemetry_db:
            await self.telemetry_db.insert_decision_telemetry(
                diagnosis=summary.condition,
                confidence=info["confidence"],
                selected_strategy=selected,
                score=explanation.score if explanation else 0,
                result="success" if success else "failed",
                explanation={
                    "alternatives": explanation.alternatives,
                    "reasons": explanation.evidence,
                }
                if explanation
                else {},
            )

    async def verify(self):
        # The candidate already completed the full transfer check before commit.
        quality = getattr(self.runtime_session, "quality", None)
        if (
            isinstance(quality, dict)
            and quality.get("ok")
            and self.runtime_session.active
        ):
            ok = True
        else:
            ok = await pm.test_current_proxy_health(self.local_http_port)
        self.sm.transition(S.ACTIVE if ok else S.DEGRADED)

    def resume_after_outage(self):
        # Try one immediate selection on the same network. A failed selection
        # goes back through diagnosis, never into a tight retry loop.
        generation, self.recovery_generation = self.recovery_generation, None
        session = self.runtime_session
        if (
            generation is None
            or session.generation != generation
            or session.outage_since is None
            or self.network != timeline.network_key()
        ):
            return False
        self.states.pop("selection_error", None)
        return self.sm.transition(S.DIAGNOSIS_READY)

    async def wait_for_health_check(self, delay):
        tasks = [asyncio.create_task(self.manual_ready.wait())]
        tasks.extend(
            asyncio.create_task(child.wait())
            for child in pm.active_procs
            if isinstance(child, asyncio.subprocess.Process)
        )
        try:
            await asyncio.wait(
                tasks, timeout=delay, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def monitor(self):
        session = self.runtime_session
        if self.network != timeline.network_key():
            self.sm.transition(S.RESELECTING)
            return
        generation = session.generation
        self.round += 1
        running = bool(pm.active_procs) and all(
            p.returncode is None for p in pm.active_procs
        )
        sample = (
            time.time() - session.quality.get("speed_checked_at", 0) >= 600
            or session.failures > 0
        )
        result = (
            await measure(
                self.local_http_port, sample=sample, required=session.required
            )
            if running
            else {
                "ok": False,
                "reason": "child_exit",
                "coverage": 0.0,
                "checked_at": time.time(),
            }
        )
        if generation != session.generation:
            return
        if not result["ok"]:
            for key in (
                "throughput",
                "latency",
                "rates_kbps",
                "sampled_bytes",
                "targets_ms",
                "target_errors",
                "transfer_samples",
                "speed_checked_at",
            ):
                session.quality.pop(key, None)
        session.quality.update(
            {
                k: v
                for k, v in result.items()
                if not result["ok"]
                or sample
                or k not in {"throughput", "sampled_bytes"}
            }
        )
        if session.started_at is not None:
            session.quality["uptime_seconds"] = round(
                time.monotonic() - session.started_at, 1
            )
        session.failures = 0 if result["ok"] else session.failures + 1
        if sample and result["ok"] and session.history_key and self.telemetry_db:
            await self.telemetry_db.record_quality(
                *session.history_key, session.quality
            )
        if not running or session.failures >= CONFIG.thresholds.monitor_failures:
            self.recovery_generation = generation
            session.disconnects += 1
            if self.telemetry_db and getattr(session, "history_key", None):
                await self.telemetry_db.record_strategy_outcome(
                    *session.history_key, False
                )
            session.quality["disconnects"] = session.disconnects
            session.outage_since = time.monotonic()
            self.sm.transition(S.DEGRADED)
        if self.telemetry_db and session.history_key:
            disconnect = self.sm.state == S.DEGRADED
            snapshot = {
                k: result.get(k) for k in ("ok", "latency", "throughput", "coverage")
            }
            snapshot.update(
                disconnect=disconnect, uptime=session.quality.get("uptime_seconds")
            )
            await timeline.save(self.telemetry_db.conn, self.network, "proxy", snapshot)
            if (sample and result["ok"] or disconnect) and getattr(
                session, "plan_family", None
            ):
                await planner.remember(
                    self.telemetry_db.conn,
                    self.network,
                    session.history_key[1],
                    session.history_key[0],
                    session.plan_family,
                    result["ok"],
                    0,
                    result,
                    "disconnect" if disconnect else "monitor",
                )
        self.states["quality"] = session.quality
        self.report("connected" if result["ok"] else "degraded", session.active)
        if self.sm.state == S.MONITORING and self.network != timeline.network_key():
            self.sm.transition(S.RESELECTING)
            return
        if self.sm.state == S.MONITORING:
            await self.wait_for_health_check(
                5 if session.failures else min(20, CONFIG.intervals.test_loop)
            )
