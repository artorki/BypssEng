import asyncio
import logging
import socket

from bypsseng.config.models import CONFIG
from bypsseng.domain.models import DiagnosisResult

logger = logging.getLogger("NetAnalyzer")


async def test_udp_status():
    # A missing response on one port cannot establish global UDP blocking.
    checks = await asyncio.gather(
        *(
            asyncio.to_thread(_sync_test_udp_443_probe, ip)
            for ip in CONFIG.targets.external_ips
        )
    )
    samples = {
        ip + ":443": {"ok": r == "reachable", "status": r}
        for ip, r in zip(CONFIG.targets.external_ips, checks)
    }
    ok = "reachable" in checks
    return DiagnosisResult(
        "udp_443_reachable" if ok else "udp_unknown",
        0.8 if ok else 0,
        checks,
        "none" if ok else "unknown",
        samples,
    )


def _sync_test_udp_443_probe(target_ip):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        # RFC 9000 sections 6.3 and 17.2.1. A reserved QUIC version requests version negotiation. A matching
        # response only establishes two-way UDP reachability for that target.
        import secrets

        destination, source = secrets.token_bytes(8), secrets.token_bytes(8)
        packet = (b"\xc0\x0a\x0a\x0a\x0a\x08" + destination + b"\x08" + source).ljust(
            1200, b"\x00"
        )
        try:
            sock.sendto(packet, (target_ip, 443))
            data, peer = sock.recvfrom(2048)
            matched = (
                peer == (target_ip, 443)
                and len(data) >= 27
                and data[0] & 128
                and data[1:5] == bytes(4)
                and data[5:23] == b"\x08" + source + b"\x08" + destination
            )
            return "reachable" if matched else "unknown"
        except OSError:
            return "unknown"
