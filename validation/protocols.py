"""Production Xray client against disposable servers restricted to one HTTPS fixture."""

import asyncio
import base64
import hashlib
import json
import ssl
import uuid
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from bypsseng.field import app, check
from bypsseng.strategies.adapters import xray


async def verify(output, root, target, tls_target):
    await app.preflight({})
    if not app.BINARY_PATHS.get("xray"):
        raise RuntimeError("Pinned Xray missing")
    cert = root / "cert.pem"
    key = root / "key.pem"
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    port_manager = app.RuntimeSession()
    cases = []
    inbounds = []
    for proto, network, tls in [
        ("vmess", "ws", False),
        ("vmess", "ws", True),
        ("vless", "ws", True),
        ("vless", "xhttp", True),
    ]:
        port = port_manager.register_auxiliary_port(str(len(cases)))
        uid = str(uuid.uuid4())
        settings = {"users": [{"id": uid}]}
        stream = {"network": network, network + "Settings": {"path": "/fixture"}}
        if tls:
            stream.update(
                security="tls",
                tlsSettings={
                    "certificates": [
                        {"certificateFile": str(cert), "keyFile": str(key)}
                    ]
                },
            )
        if proto == "vless":
            settings["decryption"] = "none"
            link = f"vless://{uid}@127.0.0.1:{port}?security=tls&sni=localhost&host=localhost&type={network}&path=%2Ffixture"
        else:
            obj = dict(
                id=uid,
                add="127.0.0.1",
                port=port,
                net="ws",
                tls="tls" if tls else "",
                sni="localhost",
                host="localhost",
                path="/fixture",
                scy="auto",
            )
            link = "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()
        inbounds.append(
            dict(
                listen="127.0.0.1",
                port=port,
                protocol=proto,
                settings=settings,
                streamSettings=stream,
            )
        )
        cases.append(
            (
                f"{proto}-{network}-{'tls' if tls else 'auto'}",
                app.parse_config_link(link),
            )
        )
    # This synthetic REALITY pair dials only the private HTTPS fixture.
    private = X25519PrivateKey.generate()

    def encode(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    pub = encode(private.public_key().public_bytes_raw())
    port = port_manager.register_auxiliary_port("reality")
    uid = str(uuid.uuid4())
    settings = dict(users=[dict(id=uid, flow="xtls-rprx-vision")], decryption="none")
    stream = dict(
        network="tcp",
        security="reality",
        realitySettings=dict(
            target=tls_target,
            serverNames=["localhost"],
            shortIds=["abcd"],
            privateKey=encode(private.private_bytes_raw()),
        ),
    )
    inbounds.append(
        dict(
            listen="127.0.0.1",
            port=port,
            protocol="vless",
            settings=settings,
            streamSettings=stream,
        )
    )
    link = f"vless://{uid}@127.0.0.1:{port}?security=reality&type=tcp&fp=chrome&pbk={pub}&sni=localhost&sid=abcd&flow=xtls-rprx-vision"
    cases.append(("vless-reality", app.parse_config_link(link)))
    cases.append(("wrong-user", dict(cases[0][1], vmess_uuid=str(uuid.uuid4()))))
    cases.append(
        (
            "worker",
            dict(
                protocol="cloudflare_worker",
                worker_data={
                    "host": "localhost",
                    "address": "127.0.0.1",
                    "port": cases[2][1]["vless_port"],
                    "path": "/fixture",
                    "id": cases[2][1]["vless_uuid"],
                },
            ),
        )
    )
    settings = {
        "redirect": target,
        "firewall": [
            dict(
                action="allow",
                network="tcp",
                ip=["127.0.0.1/32"],
                port=int(target.split(":")[-1]),
            ),
            dict(action="block", delay=0),
        ],
    }
    config = dict(
        inbounds=inbounds, outbounds=[dict(protocol="freedom", settings=settings)]
    )
    server = root / "server.json"
    server.write_text(json.dumps(config))
    port_manager.release_reserved_ports()
    proc = await asyncio.create_subprocess_exec(
        app.BINARY_PATHS["xray"],
        "run",
        "-c",
        str(server),
        cwd=root,
        stdout=-3,
        stderr=-3,
    )
    app.pm._assign_to_job(proc)
    write = xray.atomic_write_json

    def trust_fixture(path, cfg):
        for outbound in cfg["outbounds"]:
            tls = outbound.get("streamSettings", {}).get("tlsSettings")
            if tls is not None:
                assert tls["serverName"] == "localhost"
                tls["pinnedPeerCertSha256"] = pin
        write(path, cfg)

    rows = []
    try:
        await asyncio.sleep(1.0)
        if proc.returncode is not None:
            raise RuntimeError("Loopback server failed to start")
        with patch.object(xray, "atomic_write_json", trust_fixture):
            for name, creds in sorted(cases, key=lambda row: row[0] == "vless-reality"):
                row = await check(name, creds, asyncio.Semaphore(1), "native")
                rows.append(row)
        with output.open("x", encoding="utf8") as out:
            json.dump(rows, out, indent=2)
        if any(row["passed"] != (row["index"] != "wrong-user") for row in rows):
            raise RuntimeError("Protocol acceptance mismatch")
    finally:
        await app.pm.dispose([proc])
