import logging

from bypsseng.domain.models import StrategyScore

logger = logging.getLogger("NetAnalyzer")


STRATEGY_CAPABILITIES = {
    "vless": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.5},
        "reliability": 0.7,
        "performance": 0.8,
    },
    "trojan": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.2},
        "reliability": 0.6,
        "performance": 0.7,
    },
    "shadowtls": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.8},
        "reliability": 0.8,
        "performance": 0.6,
    },
    "hysteria2": {
        "capabilities": {"udp": True, "tcp": False, "dpi_resistance": 0.8},
        "reliability": 0.8,
        "performance": 0.9,
    },
    "tuic": {
        "capabilities": {"udp": True, "tcp": False, "dpi_resistance": 0.7},
        "reliability": 0.7,
        "performance": 0.8,
    },
    "tor_proxy": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.9},
        "reliability": 0.8,
        "performance": 0.3,
    },
    "tor_snowflake": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 1.0},
        "reliability": 0.9,
        "performance": 0.4,
    },
    "warp": {
        "capabilities": {"udp": True, "tcp": False, "dpi_resistance": 0.5},
        "reliability": 0.9,
        "performance": 0.8,
    },
    "naive": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.8},
        "reliability": 0.7,
        "performance": 0.7,
    },
    "cloudflare_worker": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.9},
        "reliability": 0.9,
        "performance": 0.8,
    },
    "psiphon": {
        "capabilities": {"udp": False, "tcp": True, "dpi_resistance": 0.9},
        "reliability": 0.8,
        "performance": 0.6,
    },
    "dnstt": {
        "capabilities": {"udp": False, "tcp": False, "dpi_resistance": 1.0},
        "reliability": 0.6,
        "performance": 0.2,
    },
}


def calculate_health_score(metrics, weights=None):
    if weights is None:
        weights = {"w1": 0.25, "w2": 0.15, "w3": 0.20, "w4": 0.20, "w5": 0.20}
    availability = metrics.get("availability", 0)
    latency = metrics.get("latency", 1000)
    norm_latency = max(0.0, 1.0 - (latency / 1000.0))
    stability = metrics.get("stability", 0)
    throughput = metrics.get("throughput", 0)
    norm_throughput = min(1.0, throughput / 10000.0)
    failure_rate = metrics.get("failure_rate", 1)
    reliability = 1 - failure_rate
    return (
        weights["w1"] * availability
        + weights["w2"] * norm_latency
        + weights["w3"] * stability
        + weights["w4"] * norm_throughput
        + weights["w5"] * reliability
    )


def context_key(states):
    return (
        "|".join(
            str(states.get(k) or "unknown") for k in ("dns", "dpi", "speed", "udp")
        )
        + "|"
        + str(states.get("layers", {}).get("direct", {}).get("condition", "unknown"))
    )


def endpoint_key(creds):
    import hashlib
    import json

    identity = {k: v for k, v in creds.items() if k not in ("raw_link", "_source")}
    return (
        creds["protocol"]
        + "-"
        + hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24]
    )


async def score_strategy(
    strategy_name,
    states,
    telemetry_db=None,
    adaptive_stats=None,
    *,
    counts=None,
    identity=None,
    quality=None,
):
    caps = STRATEGY_CAPABILITIES.get(strategy_name, {}).get("capabilities", {})
    if states.get("udp") == "udp_dropped" and not caps.get("tcp", True):
        return StrategyScore(strategy_name, 0, ["UDP blocked, TCP unsupported"])
    key = identity or strategy_name
    context = context_key(states)
    if counts is not None:
        wins, total = counts.get(key, (0, 0))
        posterior = (wins + 1) / (total + 2)
        confidence = total / (total + 4)
        reasons = (
            [f"{wins}/{total} verified trials"] if total else ["No historical data"]
        )
    elif adaptive_stats:
        posterior = await adaptive_stats.get_strategy_posterior(key, context)
        confidence = await adaptive_stats.get_confidence(key, context)
        reasons = [
            "No historical data" if confidence <= 0.1 else "Historical observations"
        ]
    else:
        posterior, confidence, reasons = 0.5, 0, ["No historical data"]
    if posterior > 0.6:
        reasons.append(f"High historical success ({posterior:.0%})")
    score = 0.45 * (1 - confidence) + posterior * confidence
    if states.get("dpi") in ("dpi_aggressive", "dpi_rst", "selective_denial"):
        prior = caps.get("dpi_resistance", 0)
        score += 0.1 * (prior - 0.5)
        reasons.append(
            ("High" if prior > 0.5 else "Low") + " DPI resistance (unverified prior)"
        )
    if states.get("speed") in (
        "intl_slow",
        "speed_slow",
        "throttled_intl",
        "speed_unstable",
    ):
        score += 0.08 * (
            STRATEGY_CAPABILITIES.get(strategy_name, {}).get("performance", 0.5) - 0.5
        )
    if caps.get("udp") and states.get("udp") == "udp_unknown":
        score -= 0.03
    if quality:
        # Use endpoint measurements only. Direct throughput belongs to the baseline.
        score += 0.08 * (min(quality["throughput"] / 5000, 1) - 0.5)
        score += 0.06 * (0.5 - min(quality["latency"] / 1500, 1))
        score += 0.04 * (quality["coverage"] - 1) + 0.04 * min(
            quality["uptime"] / 3600, 1
        )
        reasons.append(
            f"Last verified {quality['throughput']:.0f} kbps, p95 {quality['latency']:.0f} ms"
        )
    return StrategyScore(strategy_name, max(0.01, min(0.99, score)), reasons)
