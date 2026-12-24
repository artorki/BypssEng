"""Low-volume transport controls for the user's configured proxy destinations."""

import asyncio
import base64
import os
import socket
import ssl
import time
from urllib.parse import quote


def endpoint(c):
    proto = c["protocol"]
    if proto == "cloudflare_worker":
        w = c["worker_data"]
        return (
            w.get("address") or w["host"],
            int(w.get("port", 443)),
            "tls",
            w["host"],
            w["host"],
            w.get("path", "/ws"),
        )
    address = c[proto + "_server_ip"]
    port = c[proto + "_port"]
    security = c.get("vless_security", c.get("vmess_tls", ""))
    host = c.get(proto + "_host") or c.get(proto + "_sni") or address
    sni = c.get(proto + "_sni") or host
    path = c.get(proto + "_path", "/") if c.get(proto + "_type") == "ws" else None
    return address, port, security, sni, host, path


async def transport(c, timeout=7):
    """Probe only the configured destination. No redirects, UUIDs or payloads."""
    address, port, security, sni, host, path = endpoint(c)
    if c["protocol"] == "vless" and security not in ("tls", "reality"):
        return {"status": "skipped"}
    stage = "tcp"
    writer = None
    result = {}
    started = time.monotonic()
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(address, port, limit=16384)
            result["tcp_ms"] = round((time.monotonic() - started) * 1000, 1)
            if security == "tls":
                stage = "tls"
                ctx = ssl.create_default_context()
                if path is not None:
                    ctx.set_alpn_protocols(["http/1.1"])
                await writer.start_tls(ctx, server_hostname=sni)
                result["tls_ms"] = round((time.monotonic() - started) * 1000, 1)
            if path is None or security == "reality":
                return dict(result, status=stage + "_connected")
            stage = "upgrade"
            if any(ord(ch) < 33 or ord(ch) > 126 for ch in host) or any(
                ch in host for ch in "/@?#"
            ):
                return dict(result, status="invalid_host")
            target = quote(
                path if path.startswith("/") else "/" + path,
                safe="/?=&%:;,@+~!$'()*-_.",
            )
            key = base64.b64encode(os.urandom(16)).decode()
            request = (
                f"GET {target} HTTP/1.1\r\nHost: {host}\r\n"
                "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            writer.write(request.encode("ascii"))
            await writer.drain()
            line = (await reader.readline()).split()
            if not line:
                return dict(result, status="upgrade_eof")
            if (
                len(line) < 2
                or line[0] not in (b"HTTP/1.0", b"HTTP/1.1")
                or len(line[1]) != 3
                or not line[1].isdigit()
            ):
                return dict(result, status="invalid_response")
            code = int(line[1])
            return dict(
                result,
                status="upgrade_101" if code == 101 else "upgrade_rejected",
                http=code,
            )
    except socket.gaierror:
        reason = "dns"
    except ssl.SSLCertVerificationError as exc:
        result["verify_code"] = exc.verify_code
        reason = "certificate"
    except ssl.SSLError:
        reason = "tls_error"
    except TimeoutError:
        reason = stage + "_timeout"
    except ConnectionRefusedError:
        reason = stage + "_refused"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        reason = stage + "_closed"
    except (OSError, ValueError):
        reason = stage + "_error"
    finally:
        if writer:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 0.3)
            except (OSError, TimeoutError):
                pass
    return dict(result, status=reason)
