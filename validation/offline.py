"""Isolated Xray failover with ephemeral TLS and no external destinations."""

import argparse
import asyncio
import datetime as dt
import os
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def issue(root):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=2))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost")]
                + [x509.DNSName(f"host{i}.fixture.test") for i in range(24)]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = root / "cert.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = root / "key.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem, private)
    context.set_alpn_protocols(["h2", "http/1.1"])
    # Trust is scoped to this disposable test process, before aiohttp imports.
    os.environ["SSL_CERT_FILE"] = str(pem)
    return context


async def run(context, output, mode, root):
    from aiohttp import web
    from aiohttp.test_utils import TestServer

    from bypsseng.diagnosis import quality
    from validation.control import control

    async def handle(request):
        if request.path.startswith("/bytes"):
            return web.Response(body=b"a" * 262144)
        return web.Response(status=204)

    application = web.Application()
    application.router.add_get("/{tail:.*}", handle)
    server = TestServer(application, host="127.0.0.1")
    await server.start_server(ssl=context)
    try:
        base = f"https://localhost:{server.port}"
        quality.CONFIG.intervals.http_timeout = 9 if mode == "protocols" else 3
        quality.TARGETS = {k: base + "/" + k for k in quality.TARGETS}
        quality.CONFIG.targets.international_speed_urls = [
            base + "/bytes1",
            base + "/bytes2",
        ]
        if mode == "pair":
            import json

            from bypsseng import field
            from validation.control import relay

            children = []
            await field.app.preflight({})
            try:
                entries = {
                    i: await relay(
                        root, children, f"127.0.0.1:{server.port}", f"127.0.0.{i}"
                    )
                    for i in (1, 2)
                }
                gate = asyncio.Semaphore(1)
                rows = [
                    await field.check(i, c, gate, "native") for i, c in entries.items()
                ]
                result = await field.exercise_pair(
                    entries, rows, "native", rounds=3, spacing=0.2
                )
                with output.open("x", encoding="utf8") as f:
                    json.dump(result, f, indent=2)
                if not result["verified"]:
                    raise RuntimeError(result["reason"])
            finally:
                await field.app.pm.dispose(children)
        elif mode == "protocols":
            from validation.protocols import verify

            addr = f"127.0.0.1:{server.port}"
            await verify(output, root, addr, addr)
        else:
            await control(output, f"127.0.0.1:{server.port}", mode)
    finally:
        await server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fault", choices=("client", "relay", "protocols", "pair"), required=True
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new path")
    with tempfile.TemporaryDirectory() as root:
        asyncio.run(run(issue(Path(root)), args.output, args.fault, Path(root)))
