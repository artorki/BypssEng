"""Distinguish observed loss from hypotheses about its origin."""

import math
import statistics
from collections import Counter, defaultdict

from bypsseng.config.models import CONFIG


def interval(events, n):
    """95% Wilson interval for a proportion, descriptive for correlated probes."""
    if not n:
        return None
    z = 1.95996398454
    p = events / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / d
    return [round(max(0, mid - half), 4), round(min(1, mid + half), 4)]


def contrasts(rows):
    by_key = {(r["service"], r["round"], r["route"]): r for r in rows if "route" in r}
    pairs = defaultdict(list)
    for (name, i, route), row in by_key.items():
        if route != "system":
            continue
        other = by_key.get((name, i, "alternate"))
        if other:
            pairs[("resolver", name)].append((row, other))
        controls = [
            v
            for (service, j, path), v in by_key.items()
            if service != name and j == i and path == route
        ]
        if controls:
            # One comparison per round, even if two controls succeed.
            pairs[("service", name)].append(
                (row, {"ok": any(c["ok"] for c in controls)})
            )
    for (kind, name), entries in pairs.items():
        loss = [r for r, c in entries if not r["ok"] and c["ok"]]
        reverse = sum(r["ok"] and not c["ok"] for r, c in entries)
        n = len(entries)
        yield dict(
            axis=kind,
            target=name,
            pairs=n,
            fail_only=len(loss),
            reverse=reverse,
            both_failed=sum(not r["ok"] and not c["ok"] for r, c in entries),
            difference=round((len(loss) - reverse) / n, 4),
            loss_interval=interval(len(loss), n),
            same_address=sum(c.get("same_address", False) for _, c in entries),
            stages=dict(Counter(r["stage"] for r in loss)),
            errors=dict(Counter(r["status"] for r in loss)),
        )


def analyze(states):
    layers = states["layers"]
    for row in layers.values():
        n = row["attempts"]
        failures = n - row["successes"]
        row["failure_interval"] = interval(failures, n)
        row["observed_loss"] = round(failures / n, 4) if n else None
    samples = layers["dpi"]["samples"]
    pairs = list(contrasts(samples.values()))
    findings = []

    def add(name, impact, support, observations, alternatives, target=None):
        findings.append(
            dict(
                mechanism=name,
                target=target,
                impact=round(100 * min(1, max(0, impact))),
                support=round(min(1, max(0, support)), 4),
                observations=observations,
                alternatives=alternatives,
                probability=None,
            )
        )

    access = layers["direct"]
    ip = states.get("ip", {})
    outage = (
        ip.get("external") is False
        and access["successes"] == 0
        and layers["dpi"]["successes"] == 0
    )
    if states.get("captive"):
        add(
            "portal_interception",
            1,
            0.65,
            ["login_page"],
            ["intermediate gateway", "site response"],
        )
    elif outage:
        add(
            "external_path_loss" if ip.get("internal") else "general_outage",
            1,
            0.9 if access["attempts"] >= 2 else 0.5,
            ["no external transport or HTTP success"],
            ["local routing", "provider outage", "upstream restriction"],
        )
    else:
        dns = layers["dns"]
        d = dns["condition"]
        if d in (
            "dns_divergence",
            "dns_system_broken",
            "udp_dns_unreachable",
            "dns_unreachable",
        ):
            add(
                d,
                1 if d != "dns_divergence" else 0.5,
                0.8 if d != "dns_unreachable" else 0.5,
                dns["evidence"],
                ["resolver failure", "local DNS policy", "DNS interference"],
            )
        # Do not count upstream DNS losses again as downstream TLS failures.
        for pair in pairs:
            if pair["fail_only"] < 2 or pair["difference"] <= 0:
                continue
            stage, count = Counter(pair["stages"]).most_common(1)[0]
            if pair["axis"] == "resolver":
                if (
                    pair["same_address"] == pair["pairs"]
                    or stage == "dns"
                    and d == "dns_system_broken"
                ):
                    continue
                label = "resolver_path_difference"
                alternatives = [
                    "CDN mapping",
                    "bad DNS answer",
                    "resolver availability",
                ]
            else:
                if stage == "dns" or any(
                    q["target"] == pair["target"]
                    and q["axis"] == "resolver"
                    and q["fail_only"] >= 2
                    and q["same_address"] == 0
                    for q in pairs
                ):
                    continue
                label = {
                    "tcp": "selective_transport_loss",
                    "tls": "selective_tls_failure",
                    "http": "selective_http_failure",
                }.get(stage)
                if label is None:
                    continue
                if "certificate_error" in pair["errors"]:
                    label = "certificate_validation_failure"
                elif "denied" in pair["errors"]:
                    label = "http_denial"
                alternatives = [
                    "destination policy",
                    "routing or CDN fault",
                    "path interference",
                ]
            # Strength of replication is not a probability of deliberate filtering.
            support = (count - pair["reverse"]) / pair["pairs"]
            add(
                label,
                pair["difference"],
                support,
                [pair["stages"], pair["errors"]],
                alternatives,
                pair["target"],
            )
        speed = layers["speed"]["samples"]
        local = [
            r["kbps"]
            for k, r in speed.items()
            if k.startswith("domestic:") and r.get("ok")
        ]
        intl = [r["kbps"] for k, r in speed.items() if k.startswith("international:")]
        if intl:
            remote = statistics.median(intl)
            domestic = statistics.median(local) if local else None
            threshold = CONFIG.thresholds.speed_kbps_slow
            loss = intl.count(0) / len(intl)
            deficit = max(0, 1 - remote / threshold)
            ratio = remote / domestic if domestic else None
            targets = defaultdict(list)
            for key, row in speed.items():
                if key.startswith("international:"):
                    targets[row["target"]].append(row["ok"])
            isolated = [
                name for name, v in targets.items() if not any(v) and len(v) >= 2
            ]
            if (
                len(isolated) == 1
                and len(targets) >= 3
                and not deficit
                and all(all(v) for k, v in targets.items() if k not in isolated)
            ):
                add(
                    "single_download_target_loss",
                    loss,
                    0.9,
                    [{"failed_target": isolated[0], "other_targets": len(targets) - 1}],
                    ["retired resource", "server error", "selective reachability"],
                )
            elif loss or deficit:
                name = (
                    "international_capacity_gap"
                    if ratio is not None and ratio < 0.33
                    else "shared_slowdown"
                    if domestic and domestic < threshold and deficit
                    else "transfer_impairment"
                )
                add(
                    name,
                    max(loss, deficit),
                    min(len(intl) / 6, 1) * (0.9 if domestic else 0.5),
                    [
                        dict(
                            domestic_kbps=domestic,
                            international_kbps=remote,
                            loss=loss,
                            ratio=ratio,
                        )
                    ],
                    ["server load", "congestion", "rate limiting"],
                )
    for k in ("direct", "dpi"):
        row = layers[k]
        if row["impact"] is not None and row["attempts"]:
            row["impact"] = round(100 * row["observed_loss"])
    if "speed" in layers and layers["speed"]["impact"] is not None:
        relevant = [
            f["impact"]
            for f in findings
            if f["mechanism"]
            in (
                "single_download_target_loss",
                "international_capacity_gap",
                "shared_slowdown",
                "transfer_impairment",
            )
        ]
        if relevant:
            layers["speed"]["impact"] = max(relevant)
    if findings:
        for row in findings:
            row["coincident"] = [
                f["mechanism"]
                for f in findings
                if f is not row and f["mechanism"] != row["mechanism"]
            ]
    return {
        "findings": findings,
        "comparisons": pairs,
        "cause": "undetermined",
        "unresolved": [k for k, v in layers.items() if v["severity"] == "unknown"],
    }


def recommend(states):
    """Never switch on a single failed test resource or an unmeasured path."""
    labels = {item["mechanism"] for item in states["analysis"]["findings"]}
    if states.get("captive"):
        return "portal"
    if "general_outage" in labels:
        return "offline"
    direct = states.get("direct", {})
    services_ok = all(direct.get(k, {}).get("ok") for k in ("google", "youtube"))
    # An alternate DNS service can be unavailable while the network's
    # resolver and all actual HTTPS destinations work across repeated rounds.
    system = [
        r
        for r in states.get("layers", {}).get("dpi", {}).get("samples", {}).values()
        if r.get("route") == "system"
    ]
    if (
        labels
        <= {
            "udp_dns_unreachable",
            "dns_divergence",
            "single_download_target_loss",
            "dns_unreachable",
        }
        and all(
            direct.get(k, {}).get("ok") for k in ("google", "youtube", "cloudflare")
        )
        and all(
            sum(r.get("service") == k and bool(r.get("ok")) for r in system) >= 2
            for k in ("google", "youtube", "cloudflare")
        )
        and all(r.get("ok") for r in system)
        and states.get("speed") in ("speed_ok", "speed_unstable")
    ):
        return (
            "direct_with_gaps"
            if labels or states.get("dpi") != "https_ok"
            else "direct"
        )
    if (
        states.get("dpi") == "https_ok"
        and services_ok
        and labels <= {"single_download_target_loss"}
        and states.get("speed") in ("speed_ok", "speed_unstable", "speed_failed")
    ):
        return (
            "direct"
            if not labels and states["layers"]["direct"]["condition"] == "direct_ok"
            else "direct_with_gaps"
        )
    if not direct and not labels and states.get("dpi") == "dpi_unknown":
        return "insufficient_data"
    return "trial"
