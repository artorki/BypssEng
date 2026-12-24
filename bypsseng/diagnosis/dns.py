import asyncio
import ipaddress
import logging
import random
import re
import socket
import string
import time

from bypsseng.config.models import CONFIG
from bypsseng.core.logger import log
from bypsseng.domain.models import DiagnosisResult

logger = logging.getLogger("NetAnalyzer")


def extract_dns_ips(text):
    ips = []
    for line in text.splitlines():
        if (
            "DNS Servers" in line
            or "Statically Configured DNS" in line
            or "Dynamically Configured DNS" in line
        ):
            for token in re.findall(r"[^\s,;]+", line):
                try:
                    ipaddress.ip_address(token)
                    ips.append(token)
                except ValueError:
                    pass
    if not ips:
        for token in re.findall(r"[^\s,;]+", text):
            try:
                ipaddress.ip_address(token)
                ips.append(token)
            except ValueError:
                pass
    return ips


async def send_dns_query(ip, domain):
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    txid = random.randint(0, 65535)
    packet = (
        txid.to_bytes(2, "big")
        + (0x0100).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (0).to_bytes(6, "big")
    )
    qname = (
        b"".join(
            [len(part).to_bytes(1, "big") + part.encode() for part in domain.split(".")]
        )
        + b"\x00"
    )
    packet += qname + (1).to_bytes(2, "big") + (1).to_bytes(2, "big")

    start_time = time.time()
    try:
        await loop.sock_sendto(sock, packet, (ip, 53))
        data, peer = await asyncio.wait_for(
            loop.sock_recvfrom(sock, 1024), timeout=CONFIG.intervals.dns_timeout
        )
        latency = round((time.time() - start_time) * 1000, 2)
        if len(data) < 12 or peer != (ip, 53):
            return None
        flags = int.from_bytes(data[2:4], "big")
        if not (flags & 0x8000):
            return None
        rcode = flags & 0xF
        ancount = int.from_bytes(data[6:8], "big")
        resp_txid = int.from_bytes(data[:2], "big")
        return {
            "rcode": rcode,
            "ancount": ancount,
            "txid": resp_txid,
            "expected_txid": txid,
            "latency": latency,
        }
    except asyncio.TimeoutError:
        return None
    except Exception as e:
        logger.debug(f"DNS query error: {e}")
        return None
    finally:
        sock.close()


async def scan_fastest_dns():
    log("Scanning for fastest and cleanest DNS servers...", "SOL")
    candidates = CONFIG.targets.dns_candidates

    async def test_dns(ip):
        start = time.time()
        res = await send_dns_query(ip, "example.com")
        if res is None or res.get("rcode", 1) != 0 or res.get("ancount", 0) == 0:
            return None

        rand_res = await send_dns_query(
            ip, "".join(random.choices(string.ascii_lowercase, k=10)) + ".com"
        )
        if rand_res is not None and rand_res.get("ancount", 0) > 0:
            return None
        latency = round((time.time() - start) * 1000, 2)
        return (ip, latency)

    results = await asyncio.gather(
        *[test_dns(ip) for ip in candidates], return_exceptions=True
    )
    valid = [r for r in results if r and not isinstance(r, Exception)]
    valid.sort(key=lambda x: x[1])

    if valid:
        top_ips = [ip for ip, lat in valid[:3]]
        log(f"  -> Fastest DNS: {', '.join(top_ips)}", "PASS")
        return top_ips
    return ["1.1.1.1", "8.8.8.8"]


async def test_doh_resolution(domain="example.com"):
    import aiohttp

    log("  -> Testing DoH (DNS over HTTPS)...", "INFO")
    results = []
    for doh_url in CONFIG.targets.doh_endpoints:
        try:
            txid = random.randint(0, 65535)
            qname = (
                b"".join(
                    [
                        len(part).to_bytes(1, "big") + part.encode()
                        for part in domain.split(".")
                    ]
                )
                + b"\x00"
            )
            packet = (
                txid.to_bytes(2, "big")
                + (0x0100).to_bytes(2, "big")
                + (1).to_bytes(2, "big")
                + (0).to_bytes(6, "big")
            )
            packet += qname + (1).to_bytes(2, "big") + (1).to_bytes(2, "big")
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=5)
            ) as session:
                async with session.post(
                    doh_url,
                    data=packet,
                    headers={"Content-Type": "application/dns-message"},
                ) as resp:
                    if resp.status == 200:
                        data = await resp.read()
                        if len(data) >= 12:
                            flags = int.from_bytes(data[2:4], "big")
                            if not (flags & 0x8000):
                                results.append("unknown")
                                continue
                            resp_txid = int.from_bytes(data[:2], "big")
                            rcode = flags & 0xF
                            ancount = int.from_bytes(data[6:8], "big")
                            if resp_txid == txid and rcode == 0 and ancount > 0:
                                results.append("ok")
                            elif resp_txid == txid and rcode == 3:
                                results.append("nxdomain")
                            else:
                                results.append("unknown")
                        else:
                            results.append("unknown")
                    else:
                        results.append("dropped")
        except asyncio.TimeoutError:
            results.append("dropped")
        except Exception as e:
            logger.debug(f"DoH error: {e}")
            results.append("unknown")

    if not results:
        return "unknown"
    if "nxdomain" in results:
        return "unknown" if "ok" in results else "nxdomain"
    if "ok" in results:
        return "ok"
    if all(r == "dropped" for r in results):
        return "dropped"
    return "unknown"


async def resolve_via_doh(domain):
    import aiohttp

    doh_servers = [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "https://9.9.9.9/dns-query",
    ]
    for doh in doh_servers:
        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=5)
            ) as session:
                async with session.get(
                    f"{doh}?name={domain}&type=A",
                    headers={"accept": "application/dns-json"},
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for answer in data.get("Answer", []):
                            if answer.get("type") == 1:
                                return answer["data"]
        except Exception as e:
            logger.debug(f"DoH resolve error on {doh} for {domain}: {e}")
    return None


async def test_dns_layer():
    loop = asyncio.get_running_loop()
    name = "example.com"
    control = "".join(random.choices(string.ascii_lowercase, k=12)) + ".invalid"

    async def lookup(domain):
        try:
            return "ok" if await loop.getaddrinfo(domain, 443) else "empty"
        except socket.gaierror as exc:
            return "nxdomain" if exc.errno == socket.EAI_NONAME else "error"
        except OSError:
            return "error"

    system = await lookup(name)
    negative = await lookup(control)
    responses = await asyncio.gather(
        *(send_dns_query(ip, name) for ip in CONFIG.targets.external_ips)
    )
    doh = await test_doh_resolution()
    comparison = await test_doh_resolution(control) if negative == "ok" else "untested"
    samples = {
        "system": dict(target=name, status=system, ok=system == "ok"),
        "doh": dict(target=name, status=doh, ok=doh == "ok"),
        "negative": dict(target=control, status=negative, ok=negative == "nxdomain"),
    }
    for ip, r in zip(CONFIG.targets.external_ips, responses):
        valid = bool(
            r and r["txid"] == r["expected_txid"] and r["rcode"] == 0 and r["ancount"]
        )
        samples[ip] = dict(
            target=name,
            ok=valid,
            latency=r.get("latency") if r else None,
            status="ok" if valid else "invalid" if r else "no_response",
        )
    udp = any(samples[ip]["ok"] for ip in CONFIG.targets.external_ips)
    evidence = [
        f"system={system}",
        f"doh={doh}",
        f"negative={negative}",
        f"control={comparison}",
    ]

    def result(label, confidence, severity, *extra):
        return DiagnosisResult(
            label, confidence, evidence + list(extra), severity, samples, comparison
        )

    if negative == "ok" and comparison == "nxdomain":
        return result("dns_divergence", 0.85, "high", "unexpected_local_answer")
    if system != "ok" and (udp or doh == "ok"):
        return result("dns_system_broken", 0.8, "medium")
    if not any(responses) and doh == "ok":
        return result("udp_dns_unreachable", 0.75, "medium")
    if not any(responses) and doh == "dropped" and system != "ok":
        return result("dns_unreachable", 0.8, "high")
    if not udp or doh != "ok" or negative != "nxdomain":
        return result("dns_unknown", 0, "unknown", "conflicting_observations")
    return result("dns_ok", 0.9, "none")
