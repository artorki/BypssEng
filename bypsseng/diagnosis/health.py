import logging

import aiohttp

from bypsseng.config.models import CONFIG
from bypsseng.diagnosis.quality import direct_control

logger = logging.getLogger("NetAnalyzer")


async def check_direct_health():
    # Compare like-for-like HTTPS targets. Independent alternate DNS evidence
    # belongs in the DNS and TLS probes, not in the system baseline.
    result = await direct_control()
    targets = {}
    for name, ms in result["targets_ms"].items():
        error = result["target_errors"].get(name)
        row = {"latency": ms, "status": "ok"}
        if error and error.startswith("HTTP "):
            row["code"] = int(error.split()[1])
            row["status"] = "blocked" if row["code"] in (403, 451) else "unknown"
        elif error or ms is None:
            row.update(status="error", msg=error or "unknown")
        targets[name] = row
    return result["coverage"] == 1, targets


async def check_captive_portal():
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=5),
            connector=aiohttp.TCPConnector(resolver=aiohttp.ThreadedResolver()),
        ) as session:
            async with session.get(CONFIG.targets.captive_portal_url) as resp:
                text = (
                    (await resp.content.read(8192))
                    .decode(errors="ignore")
                    .lower()
                    .strip()
                )
                if resp.status == 200 and text == "success":
                    return False
                if "login" in text or "password" in text:
                    return True
                return None
    except Exception:
        logger.debug("Portal probe unavailable")
        return None
