import asyncio
import socket
from unittest.mock import AsyncMock

import pytest

from bypsseng.diagnosis import dns

REPLY = {"txid": 1, "expected_txid": 1, "rcode": 0, "ancount": 1, "latency": 5}
NX = socket.gaierror(socket.EAI_NONAME, "absent")
ANSWER = [(2, 1, 6, "", ("192.0.2.1", 443))]


@pytest.mark.parametrize(
    "system,negative,reply,https,expected",
    [
        (ANSWER, NX, REPLY, ["ok"], "dns_ok"),
        (ANSWER, ANSWER, REPLY, ["ok", "nxdomain"], "dns_divergence"),
        (ANSWER, ANSWER, REPLY, ["ok", "unknown"], "dns_unknown"),
        (NX, NX, REPLY, ["ok"], "dns_system_broken"),
        (NX, NX, None, ["dropped"], "dns_unreachable"),
        (ANSWER, NX, None, ["ok"], "udp_dns_unreachable"),
        (ANSWER, NX, dict(REPLY, txid=3), ["unknown"], "dns_unknown"),
    ],
)
async def test_dns_observations(monkeypatch, system, negative, reply, https, expected):
    loop = asyncio.get_running_loop()
    lookup = AsyncMock(side_effect=[system, negative])
    monkeypatch.setattr(loop, "getaddrinfo", lookup)
    monkeypatch.setattr(dns, "send_dns_query", AsyncMock(return_value=reply))
    doh = AsyncMock(side_effect=https)
    monkeypatch.setattr(dns, "test_doh_resolution", doh)
    result = await dns.test_dns_layer()
    assert result.condition == expected
    assert result.samples["system"]["target"] == "example.com"
    if negative == ANSWER:
        assert lookup.await_args.args[0] == doh.await_args.args[0]
