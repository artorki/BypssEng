"""Matched, verified HTTPS observations. No packet interception or altered SNI."""

import asyncio
import ipaddress
import socket
import ssl
import time
from contextlib import suppress

from bypsseng.core.network import get_resolver
from bypsseng.domain.models import DiagnosisResult

HOSTS = {
    "google": "www.google.com",
    "youtube": "www.youtube.com",
    "cloudflare": "cp.cloudflare.com",
}


async def observe(host, resolver, context, iteration):
    writer = None
    stage = "dns"
    sample = {"ok": False, "target": host, "ms": {}}
    start = time.perf_counter()

    def mark():
        sample["ms"][stage] = round(1000 * (time.perf_counter() - start), 2)

    try:
        async with asyncio.timeout(5):
            if resolver is None:
                answers = await asyncio.get_running_loop().getaddrinfo(
                    host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM
                )
                ips = [entry[4][0] for entry in answers]
            else:
                ips = [
                    r["host"]
                    for r in await resolver.resolve(host, 443, family=socket.AF_INET)
                ]
            ips = sorted(set(ips))
            if not ips:
                raise socket.gaierror()
            ip = ips[iteration % len(ips)]
            if not ipaddress.ip_address(ip).is_global:
                sample.update(stage=stage, status="non_public_answer")
                return sample
            # Compare address sets within this round only. Never persist resolved addresses.
            sample["_address"] = ip
            mark()
            stage = "tcp"
            reader, writer = await asyncio.open_connection(ip, 443, limit=8192)
            mark()
            stage = "tls"
            await writer.start_tls(
                context, server_hostname=host, ssl_handshake_timeout=3
            )
            mark()
            stage = "http"
            writer.write(
                f"GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
            )
            await writer.drain()
            status = (await reader.readline()).split()
            if (
                len(status) < 2
                or not status[0].startswith(b"HTTP/")
                or not status[1].isdigit()
            ):
                raise ValueError()
            code = int(status[1])
            mark()
            sample.update(
                ok=code == 204,
                code=code,
                status="ok"
                if code == 204
                else "denied"
                if code in (403, 451)
                else "unexpected_http",
            )
    except TimeoutError:
        sample["status"] = "timeout"
    except ssl.SSLCertVerificationError:
        sample["status"] = "certificate_error"
    except ssl.SSLError:
        sample["status"] = "handshake_error"
    except (ConnectionResetError, BrokenPipeError):
        sample["status"] = "reset"
    except ConnectionRefusedError:
        sample["status"] = "refused"
    except (OSError, ValueError, asyncio.IncompleteReadError) as exc:
        sample["status"] = type(exc).__name__
    finally:
        sample.update(
            stage=stage, latency=round(1000 * (time.perf_counter() - start), 2)
        )
        if writer:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), 0.3)
    return sample


async def test_dpi_layer():
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    samples = {}
    try:
        resolver = get_resolver(nameservers=["1.1.1.1", "8.8.8.8"])
    except (ImportError, RuntimeError, OSError):
        resolver = None
    try:
        for i in range(3):
            jobs = [
                (key, route, observe(host, r, context, i))
                for key, host in HOSTS.items()
                for route, r in (("system", None), ("alternate", resolver))
                if route == "system" or r is not None
            ]
            results = await asyncio.gather(
                *(job for _, _, job in jobs), return_exceptions=True
            )
            addresses = {}
            for (key, route, _), row in zip(jobs, results):
                if isinstance(row, BaseException):
                    row = {
                        "ok": False,
                        "stage": "unknown",
                        "status": type(row).__name__,
                    }
                address = row.pop("_address", None)
                if route == "system":
                    addresses[key] = address
                elif address and addresses.get(key):
                    row["same_address"] = address == addresses[key]
                row.update(service=key, route=route, round=i)
                samples[f"{key}:{route}:{i}"] = row
            if i < 2:
                await asyncio.sleep(0.15)
    finally:
        if resolver:
            await resolver.close()
    successes = sum(r["ok"] for r in samples.values())
    evidence = [f"verified={successes}/{len(samples)}"]
    if successes == len(samples):
        return DiagnosisResult("https_ok", 1, evidence, "none", samples, "paired_https")
    if not successes:
        return DiagnosisResult(
            "dpi_unknown", 0, evidence, "unknown", samples, "paired_https"
        )
    denied = any(row["status"] == "denied" for row in samples.values())
    return DiagnosisResult(
        "selective_denial" if denied else "https_partial",
        0,
        evidence,
        "high" if denied else "medium",
        samples,
        "paired_https",
    )
