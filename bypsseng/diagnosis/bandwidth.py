import asyncio
import logging
import statistics
import time

import aiohttp

from bypsseng.config.models import CONFIG
from bypsseng.core.logger import log
from bypsseng.domain.models import DiagnosisResult

logger = logging.getLogger("NetAnalyzer")


async def test_throttling():
    log("Phase 5: Checking Bandwidth...", "HEADER")

    speed_test_sem = asyncio.Semaphore(3)
    resolver = aiohttp.ThreadedResolver()
    connector = aiohttp.TCPConnector(resolver=resolver, limit=5)

    async def download_test(url, session):
        async with speed_test_sem:
            try:
                start = time.perf_counter()
                downloaded = 0
                budget = CONFIG.thresholds.speed_test_bytes
                async with session.get(
                    url,
                    allow_redirects=False,
                    headers={
                        "Range": f"bytes=0-{budget - 1}",
                        "Accept-Encoding": "identity",
                    },
                ) as response:
                    if response.status not in (
                        200,
                        206,
                    ) or response.content_type.startswith("text/"):
                        return 0, "http_" + str(response.status)
                    async for chunk in response.content.iter_chunked(8192):
                        downloaded += min(len(chunk), budget - downloaded)
                        if (
                            downloaded >= CONFIG.thresholds.speed_test_bytes
                            or (time.perf_counter() - start)
                            >= CONFIG.thresholds.speed_test_max_duration
                        ):
                            break
                return (
                    (downloaded * 8 / 1000) / max(0.000001, time.perf_counter() - start)
                    if downloaded >= 65536
                    else 0
                ), "ok" if downloaded >= 65536 else "short_response"
            except Exception as e:
                logger.debug(f"Download test error on {url}: {e}")
                return 0, type(e).__name__

    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=CONFIG.intervals.http_timeout),
            connector=connector,
        ) as session:
            nat_speeds = await asyncio.gather(
                *[
                    download_test(nat_url, session)
                    for nat_url in CONFIG.targets.national_speed_urls
                    for _ in range(CONFIG.thresholds.speed_test_samples)
                ]
            )
            int_speeds = await asyncio.gather(
                *[
                    download_test(int_url, session)
                    for int_url in CONFIG.targets.international_speed_urls
                    for _ in range(CONFIG.thresholds.speed_test_samples)
                ]
            )

            result = summarize([r for r, _ in nat_speeds], [r for r, _ in int_speeds])
            for record, (_, status) in zip(
                result.samples.values(), nat_speeds + int_speeds
            ):
                record["status"] = status
            return result
    except Exception as exc:
        return DiagnosisResult("speed_failed", 0, [type(exc).__name__], "unknown")


def summarize(national, international):
    samples = {}
    for group, urls, rates in (
        ("domestic", CONFIG.targets.national_speed_urls, national),
        ("international", CONFIG.targets.international_speed_urls, international),
    ):
        for i, rate in enumerate(rates):
            url = urls[i // CONFIG.thresholds.speed_test_samples]
            samples[f"{group}:{i}"] = {
                "target": url,
                "ok": rate > 0,
                "kbps": round(rate, 2),
            }
    local = statistics.median(national) if national else 0
    remote = statistics.median(international) if international else 0
    failures = international.count(0)
    evidence = [
        f"domestic={local:.1f}",
        f"international={remote:.1f}",
        f"failed={failures}/{len(international)}",
    ]
    if not any(international):
        outcome = (
            ("intl_unreachable", 0.7, "critical")
            if local
            else ("speed_failed", 0, "unknown")
        )
    elif not remote:
        outcome = ("speed_unstable", 0.7, "high")
    elif remote < CONFIG.thresholds.speed_kbps_slow:
        severity = "high" if remote < CONFIG.thresholds.speed_kbps_severe else "medium"
        outcome = ("intl_slow" if local > 3 * remote else "speed_slow", 0.75, severity)
    elif failures:
        outcome = (
            "speed_unstable",
            0.65,
            "medium" if failures * 3 >= len(international) else "low",
        )
    else:
        outcome = ("speed_ok", 0.9, "none")
    return DiagnosisResult(
        outcome[0], outcome[1], evidence, outcome[2], samples, evidence[0]
    )
