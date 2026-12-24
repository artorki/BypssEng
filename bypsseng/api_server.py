import asyncio
import json
import logging
import os
import secrets
import sys
import time
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

import BypssEng
from bypsseng import field
from bypsseng.core import cnfg
from bypsseng.core.utils import get_proto_prefix

logger = logging.getLogger("NetAnalyzer")

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX_HTML_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "core", "index.html"
)

PROBE = web.AppKey("probe_gate", asyncio.Lock)
DB = web.AppKey("database", object)
DASHBOARD_TOKEN = secrets.token_hex(16)


class WebSocketBroadcaster:
    def __init__(self):
        self.clients = set()

    def add_client(self, ws):
        self.clients.add(ws)

    def remove_client(self, ws):
        self.clients.discard(ws)

    async def broadcast(self, event_type, payload):
        dead_clients = set()
        for ws in tuple(self.clients):
            try:
                await ws.send_json({"type": event_type, "payload": payload})
            except Exception:
                dead_clients.add(ws)
        self.clients.difference_update(dead_clients)


broadcaster = WebSocketBroadcaster()


async def broadcast_config_fetch_result(count: int, success: bool = True):

    await broadcaster.broadcast(
        "config_fetch_result",
        {
            "ts": time.time(),
            "count": count,
            "success": success,
        },
    )


@web.middleware
async def auth_middleware(request, handler):
    if request.path.startswith("/api") or request.path == "/ws":
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token and request.path == "/ws":
            token = request.query.get("token", "")
        if not secrets.compare_digest(token.encode(), DASHBOARD_TOKEN.encode()):
            logger.warning(f"[SECURITY] Unauthorized API attempt from {request.remote}")
            return web.json_response({"error": "Unauthorized"}, status=401)
    response = await handler(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


async def websocket_handler(request):
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    broadcaster.add_client(ws)
    try:
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.ERROR:
                logger.error(f"WebSocket error: {ws.exception()}")
    finally:
        broadcaster.remove_client(ws)
    return ws


async def index_handler(request):
    if os.path.exists(INDEX_HTML_PATH):
        return web.FileResponse(INDEX_HTML_PATH)
    return web.Response(text=f"index.html not found at {INDEX_HTML_PATH}!", status=404)


async def get_status(request):
    state = {
        "active": getattr(
            getattr(BypssEng._engine, "runtime_session", None), "active", None
        )
    }
    report = {}
    if os.path.exists(BypssEng.REPORT_FILE):
        with open(BypssEng.REPORT_FILE, "r") as f:
            report = json.load(f)
    return web.json_response({"state": state, "report": report})


async def get_logs(request):
    logs = await request.app[DB].get_recent_logs(100)
    return web.json_response(logs)


def config_id(link):
    import hmac

    return hmac.digest(DASHBOARD_TOKEN.encode(), link.encode(), "sha256").hex()


async def get_configs(request):
    cfg = BypssEng.load_unified_config()

    def build(public):
        rows = []
        for link in cnfg.entries(cfg, public):
            parsed = BypssEng.parse_config_link(link)
            proto = parsed["protocol"]
            if proto == "unsupported":
                continue
            prefix = get_proto_prefix(proto)
            rows.append(
                dict(
                    protocol=proto,
                    can_test=field.eligible(parsed),
                    offline=proto == "vless" and not field.eligible(parsed),
                    host=parsed.get(prefix + "_server_ip"),
                    port=parsed.get(prefix + "_port"),
                    id=config_id(link),
                )
            )
        return rows

    return web.json_response(
        {
            "personal_configs": build(False),
            "collected_configs": build(True)
            if cfg.get("allow_public_feeds") is True
            else [],
            "warp": bool(cfg.get("warp")),
        }
    )


async def get_history(request):
    history = await request.app[DB].get_history(50)
    return web.json_response(history)


async def get_decision_history_api(request):
    history = await request.app[DB].get_decision_history(50)
    return web.json_response(history)


def resolve_link(data):
    if not isinstance(data, dict):
        return None
    if data.get("id"):
        cfg = BypssEng.load_unified_config()
        links = list(cnfg.entries(cfg))
        if cfg.get("allow_public_feeds") is True:
            links.extend(cnfg.entries(cfg, True))
        return next((v for v in links if config_id(v) == data["id"]), None)
    link = data.get("link")
    return link if isinstance(link, str) and link else None


async def test_config_api(request):
    link = resolve_link(await request.json())
    if not link:
        return web.json_response({"error": "Unknown configuration"}, status=400)
    parsed = BypssEng.parse_config_link(link)
    if parsed["protocol"] == "unsupported":
        return web.json_response({"error": "Invalid or unsupported config"}, status=400)
    if not field.eligible(parsed):
        if parsed["protocol"] == "vless":
            return web.json_response(
                {"error": "Unencrypted VLESS kept offline"}, status=422
            )
        latency = await BypssEng.check_config_latency(parsed)
        return web.json_response(
            {
                "parsed": {"protocol": parsed["protocol"]},
                "latency": latency,
                "status": "tcp_only",
                "passed": False,
            }
        )
    if not BypssEng.BINARY_PATHS.get("xray"):
        return web.json_response({"error": "Verified Xray is required"}, status=503)
    gate = request.app[PROBE]
    if gate.locked():
        return web.json_response({"error": "Test already running"}, status=409)
    result = await field.check(None, parsed, gate, "native", quiet=True)
    return web.json_response(
        dict(
            result,
            parsed={"protocol": parsed["protocol"]},
            latency=result["quality"].get("latency"),
        )
    )


async def manual_connect_api(request):
    link = resolve_link(await request.json())
    if not link:
        return web.json_response({"error": "Unknown configuration"}, status=400)
    if await BypssEng.manual_connect(link):
        return web.json_response({"status": "connected"})
    return web.json_response({"error": "Verification failed"}, status=422)


async def save_subscription(request):
    urls = (await request.json()).get("urls")
    if (
        not isinstance(urls, list)
        or not urls
        or not all(
            isinstance(url, str)
            and url.startswith("https://")
            and urlparse(url).hostname
            for url in urls
        )
    ):
        return web.json_response(
            {"error": "HTTPS subscription URLs required"}, status=400
        )
    ok = await BypssEng.fetch_fresh_configs(urls=urls)
    return web.json_response({"success": ok})


async def export_diagnostics(request):
    diag_data = {
        "system_info": {"os": os.name, "python_version": sys.version},
        "network_report": {},
        "recent_logs": [],
        "decision_history": [],
    }
    if os.path.exists(BypssEng.REPORT_FILE):
        with open(BypssEng.REPORT_FILE, "r") as f:
            diag_data["network_report"] = json.load(f)

    diag_data["recent_logs"] = await request.app[DB].get_recent_logs(500)
    diag_data["decision_history"] = await request.app[DB].get_decision_history(500)

    return web.json_response(diag_data)


async def create_app(database):
    app = web.Application(middlewares=[auth_middleware])
    app[DB] = database
    app[PROBE] = asyncio.Lock()
    app.add_routes(
        [
            web.get("/", index_handler),
            web.get("/ws", websocket_handler),
            web.get("/api/status", get_status),
            web.get("/api/logs", get_logs),
            web.get("/api/configs", get_configs),
            web.get("/api/history", get_history),
            web.get("/api/decision_history", get_decision_history_api),
            web.post("/api/configs/test", test_config_api),
            web.post("/api/configs/connect", manual_connect_api),
            web.post("/api/configs/subscription", save_subscription),
            web.get("/api/diagnostics/export", export_diagnostics),
        ]
    )
    return app
