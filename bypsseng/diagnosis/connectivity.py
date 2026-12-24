import asyncio
import logging
import platform
import re
import time

from bypsseng.config.models import CONFIG
from bypsseng.core.logger import log
from bypsseng.domain.conditions import NetworkCondition

logger = logging.getLogger("NetAnalyzer")


async def test_icmp(ip: str) -> bool:

    system = platform.system().lower()
    cmd = (
        ["ping", "-n", "1", "-w", "2000", ip]
        if system == "windows"
        else ["ping", "-c", "1", "-W", "2", ip]
    )
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=3)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        return proc.returncode == 0
    except Exception as e:
        logger.debug(f"ICMP error: {e}")
        return False


async def get_icmp_latency(ip: str) -> float:

    system = platform.system().lower()
    cmd = (
        ["ping", "-n", "1", "-w", "2000", ip]
        if system == "windows"
        else ["ping", "-c", "1", "-W", "2", ip]
    )
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=3)
        if proc.returncode == 0:
            output = stdout.decode(errors="ignore")
            match = re.search(r"(?:time|زمان)\s*[=<]\s*(\d+\.?\d*)\s*ms", output)
            if match:
                return float(match.group(1))
        return None
    except Exception as e:
        logger.debug(f"ICMP latency error: {e}")
        return None


async def test_tcp_ping(ip: str, port: int = 443) -> tuple:

    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=CONFIG.intervals.tcp_timeout
        )
        latency = round((time.monotonic() - start) * 1000, 2)
        writer.close()
        await writer.wait_closed()
        return True, latency
    except Exception as e:
        logger.debug(f"TCP ping error to {ip}:{port}: {e}")
        return False, None


async def test_ip_layer() -> dict:

    log("Phase 1: Checking Network & Routing Layer...", "HEADER")
    state = {
        "internal": False,
        "external": False,
        "icmp": False,
        "tcp_ping": False,
        "ipv6": NetworkCondition.VPN_UNKNOWN.value,
        "tcp_latency": None,
    }

    tcp_ext_tasks_443 = [test_tcp_ping(ip, 443) for ip in CONFIG.targets.external_ips]
    tcp_ext_tasks_80 = [test_tcp_ping(ip, 80) for ip in CONFIG.targets.external_ips]
    tcp_ext_results = await asyncio.gather(*(tcp_ext_tasks_443 + tcp_ext_tasks_80))

    successes = [res[0] for res in tcp_ext_results]
    latencies = [res[1] for res in tcp_ext_results if res[1] is not None]
    state["tcp_ping"] = any(successes)
    if latencies:
        state["tcp_latency"] = min(latencies)

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(CONFIG.targets.ipv6_target, 443), timeout=2
        )
        writer.close()
        await writer.wait_closed()
        state["ipv6"] = "ok"
    except Exception as e:
        logger.debug(f"IPv6 error: {e}")
        state["ipv6"] = "dropped"

    icmp_ext_tasks = [test_icmp(ip) for ip in CONFIG.targets.external_ips]
    icmp_int_tasks = [test_icmp(ip) for ip in CONFIG.targets.internal_ips]
    icmp_ext, icmp_int = await asyncio.gather(
        asyncio.gather(*icmp_ext_tasks), asyncio.gather(*icmp_int_tasks)
    )

    has_icmp_ext = any(icmp_ext)
    has_icmp_int = any(icmp_int)
    state["icmp"] = has_icmp_ext or has_icmp_int

    state["external"] = state["tcp_ping"] or has_icmp_ext

    int_tcp_tasks = [test_tcp_ping(ip, 53) for ip in CONFIG.targets.internal_ips]
    int_tcp_results = await asyncio.gather(*int_tcp_tasks)
    state["internal"] = has_icmp_int or any([res[0] for res in int_tcp_results])

    state["samples"] = {
        f"{ip}:{port}": {"ok": ok, "latency": ms}
        for (ip, port), (ok, ms) in zip(
            [(ip, port) for port in (443, 80) for ip in CONFIG.targets.external_ips]
            + [(ip, 53) for ip in CONFIG.targets.internal_ips],
            tcp_ext_results + int_tcp_results,
        )
    }
    state["samples"].update(
        {
            f"icmp:{ip}": {"ok": ok}
            for ip, ok in zip(
                CONFIG.targets.external_ips + CONFIG.targets.internal_ips,
                icmp_ext + icmp_int,
            )
        }
    )
    state["samples"][CONFIG.targets.ipv6_target] = {"ok": state["ipv6"] == "ok"}
    return state
