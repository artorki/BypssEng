"""Verify actual HTTP proxy traffic and measure a bounded transfer."""

import asyncio
import math
import time

import aiohttp

from bypsseng.config.models import CONFIG

TARGETS = {
    "google": "https://www.google.com/generate_204",
    "youtube": "https://www.youtube.com/generate_204",
    "cloudflare": "https://cp.cloudflare.com/generate_204",
}


async def measure(port, sample=True, required=()):
    if not isinstance(port, int) or not 0 < port <= 65535:
        raise ValueError("A loopback proxy port is required")
    return await _measure(f"http://127.0.0.1:{port}", sample, required)


async def direct_control():
    return await _measure(None, False, ())


async def _measure(proxy, sample, required):
    timeout = aiohttp.ClientTimeout(total=CONFIG.intervals.http_timeout)
    # Direct health must use the same OS resolver as ordinary desktop traffic.
    # A proxy CONNECT passes the destination hostname to the proxy.
    connector = (
        aiohttp.TCPConnector(resolver=aiohttp.ThreadedResolver())
        if proxy is None
        else None
    )
    async with aiohttp.ClientSession(
        timeout=timeout, trust_env=False, connector=connector
    ) as session:
        errors = {}

        async def probe(name, url):
            start = time.perf_counter()
            try:
                async with session.get(
                    url, proxy=proxy, allow_redirects=False
                ) as response:
                    if response.status == 204:
                        return round(1000 * (time.perf_counter() - start), 2)
                    errors[name] = f"HTTP {response.status}"
            except asyncio.TimeoutError:
                errors[name] = "timeout"
            except aiohttp.ClientConnectorCertificateError:
                errors[name] = "certificate"
            except aiohttp.ClientHttpProxyError as exc:
                errors[name] = f"CONNECT {exc.status}"
            except aiohttp.ClientConnectorError as exc:
                errors[name] = type(exc).__name__ + "/" + type(exc.os_error).__name__
            except (aiohttp.ClientError, OSError) as exc:
                errors[name] = type(exc).__name__
            return None

        times = dict(
            zip(
                TARGETS,
                await asyncio.gather(*(probe(k, url) for k, url in TARGETS.items())),
            )
        )
        valid = sorted(v for v in times.values() if v is not None)
        ok = len(valid) >= 2 and all(times.get(name) is not None for name in required)
        result = dict(
            ok=ok,
            reason="coverage" if not ok else "verified",
            targets_ms=times,
            target_errors=errors,
            coverage=len(valid) / len(times),
            latency=valid[math.ceil(len(valid) * 0.95) - 1] if valid else None,
            throughput=None,
            checked_at=time.time(),
            sampled_bytes=0,
        )
        if ok and result["latency"] > CONFIG.thresholds.proxy_p95_ms:
            result["ok"] = False
            result["reason"] = "latency"
            return result
        if not ok or not sample:
            return result
        rates = []
        for url in CONFIG.targets.international_speed_urls:
            if len(rates) == 2:
                break
            start = time.perf_counter()
            received = 0
            try:
                budget = CONFIG.thresholds.speed_test_bytes
                async with session.get(
                    url,
                    proxy=proxy,
                    allow_redirects=False,
                    headers={
                        "Range": f"bytes=0-{budget - 1}",
                        "Accept-Encoding": "identity",
                    },
                ) as response:
                    if (
                        response.status not in (200, 206)
                        or "text/" in response.content_type
                    ):
                        continue
                    async for chunk in response.content.iter_chunked(32768):
                        received += min(len(chunk), budget - received)
                        if (
                            received >= CONFIG.thresholds.speed_test_bytes
                            or time.perf_counter() - start
                            >= CONFIG.thresholds.speed_test_max_duration
                        ):
                            break
                if received >= 65536:
                    rates.append(
                        received * 0.008 / max(time.perf_counter() - start, 0.001)
                    )
                    result["sampled_bytes"] += received
            except (aiohttp.ClientError, OSError, asyncio.TimeoutError):
                continue
        rate = round(min(rates), 1) if rates else None
        result.update(
            throughput=rate,
            speed_checked_at=time.time(),
            rates_kbps=[round(r, 1) for r in rates],
            reason="no_transfer"
            if not rate
            else "throughput"
            if rate < CONFIG.thresholds.speed_kbps_slow
            else "verified",
            transfer_samples=len(rates),
            ok=bool(
                rate
                and rate >= CONFIG.thresholds.speed_kbps_slow
                and result["latency"] <= CONFIG.thresholds.proxy_p95_ms
            ),
        )
        return result
