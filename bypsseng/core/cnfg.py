import asyncio
import base64
import hashlib
import json
import logging
import os
import random
import socket
import ssl
import string
import time
import uuid

import aiohttp
from aiohttp.resolver import ThreadedResolver

from bypsseng.core.utils import atomic_write_json, parse_config_link

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    CRYPTOGRAPHY_AVAILABLE = True
except ImportError as e:
    CRYPTOGRAPHY_AVAILABLE = False
    logging.getLogger("ConfigFetcher").error(f"cryptography import failed: {e!r}")

logger = logging.getLogger("ConfigFetcher")

_PRIMARY_CONFIG_URLS = [
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/splitted/mixed",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/splitted/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/splitted/trojan",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/mixed",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/trojan",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2",
    "https://raw.githubusercontent.com/AzadNetCh/NetV2/main/qsub",
    "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/sub.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/splitted/mixed",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/merged",
]


def _github_mirror_urls(urls):

    prefix = "https://raw.githubusercontent.com/"
    mirrors = []
    for url in urls:
        if not url.startswith(prefix):
            continue
        parts = url[len(prefix) :].split("/", 3)
        if len(parts) != 4:
            continue
        owner, repo, branch, path = parts
        mirrors.append(f"https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
        mirrors.append(f"https://raw.githack.com/{owner}/{repo}/{branch}/{path}")
        mirrors.append(f"https://ghproxy.com/{url}")
    return mirrors


FREE_CONFIGS_URLS = _PRIMARY_CONFIG_URLS + _github_mirror_urls(_PRIMARY_CONFIG_URLS)

OUTPUT_FILE = "cnfg.json"

HARDCODED_DNS = {
    "raw.githubusercontent.com": [
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ],
    "cdn.jsdelivr.net": ["104.16.85.20", "104.16.86.20"],
    "api.cloudflareclient.com": [
        "162.159.192.1",
        "162.159.193.1",
        "188.114.96.1",
        "188.114.97.1",
        "104.16.0.1",
        "104.17.0.1",
    ],
}


class ForceIPResolver(ThreadedResolver):
    def __init__(self, target_ip=None, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.target_ip = target_ip

    async def resolve(self, host, port=0, family=0):
        if host in HARDCODED_DNS and self.target_ip:
            return [
                {
                    "hostname": host,
                    "host": self.target_ip,
                    "port": port,
                    "family": socket.AF_INET,
                    "proto": socket.IPPROTO_TCP,
                    "flags": socket.AI_NUMERICHOST,
                }
            ]
        return await super().resolve(host, port, family)


def _os_resolver_connector():
    return aiohttp.TCPConnector(resolver=ThreadedResolver())


async def generate_warp_keys():
    private_key = X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_key_b64 = base64.b64encode(private_bytes).decode("utf-8")
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_key_b64 = base64.b64encode(public_bytes).decode("utf-8")
    return priv_key_b64, pub_key_b64


def calculate_reserved(client_id):
    try:
        if isinstance(client_id, str) and not client_id.isdigit():
            decoded = base64.b64decode(client_id)
            if len(decoded) == 3:
                return list(decoded)
        cid = int(client_id)
        return [cid >> 16 & 0xFF, cid >> 8 & 0xFF, cid & 0xFF]
    except Exception:
        return [0, 0, 0]


async def auto_register_warp():
    logger.info("Attempting to register new WARP account...")
    priv_key, pub_key = await generate_warp_keys()
    install_id = str(uuid.uuid4())
    fcm_token = f"{install_id}:APA91b" + "".join(
        random.choices(string.ascii_letters + string.digits, k=134)
    )

    payload = {
        "key": pub_key,
        "install_id": install_id,
        "fcm_token": fcm_token,
        "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        "model": "PC",
        "serial_number": install_id[:10],
        "locale": "en_US",
    }
    headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.11-2223",
    }
    ssl_ctx = ssl.create_default_context()

    for ip in HARDCODED_DNS["api.cloudflareclient.com"]:
        try:
            resolver = ForceIPResolver(target_ip=ip)
            connector = aiohttp.TCPConnector(resolver=resolver, ssl=ssl_ctx)
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=10),
                connector=connector,
                trust_env=False,
            ) as session:
                async with session.post(
                    "https://api.cloudflareclient.com/v0a2223/reg",
                    json=payload,
                    headers=headers,
                ) as resp:
                    result = await process_warp_response(resp, priv_key)
                    if result:
                        return result
        except Exception as e:
            logger.warning(f"Failed with IP {ip}: {e}")

    logger.error("All Cloudflare IPs failed for WARP registration.")
    return None


async def process_warp_response(resp, priv_key):
    if resp.status == 200:
        data = await resp.json()
        client_id = data.get("config", {}).get("client_id", "0")
        endpoint_ip = data["config"]["peers"][0]["endpoint"]["v4"].split(":")[0]
        warp_data = {
            "private_key": priv_key,
            "ipv4_address": data["config"]["interface"]["addresses"]["v4"],
            "ipv6_address": data["config"]["interface"]["addresses"]["v6"],
            "peer_public_key": data["config"]["peers"][0]["public_key"],
            "endpoint": f"{endpoint_ip}:2408",
            "reserved": calculate_reserved(client_id),
        }
        logger.info("WARP registered successfully!")
        return warp_data
    else:
        logger.error(f"WARP registration failed. Status: {resp.status}")
        return None


def extract_configs_from_text(content):
    valid_protos = (
        "vless://",
        "trojan://",
        "hysteria2://",
        "hy2://",
        "vmess://",
        "ss://",
        "tuic://",
        "naive://",
        "naive+https://",
        "shadowtls://",
    )
    links = [
        line.strip()
        for line in content.split("\n")
        if line.strip().startswith(valid_protos)
    ]
    if not links:
        try:
            clean_content = (
                content.replace("\n", "").replace("\r", "").replace("\\", "").strip()
            )
            missing_padding = len(clean_content) % 4
            if missing_padding:
                clean_content += "=" * (4 - missing_padding)
            decoded_str = base64.b64decode(clean_content).decode("utf-8")
            links = [
                line.strip()
                for line in decoded_str.split("\n")
                if line.strip().startswith(valid_protos)
            ]
        except Exception:
            pass
    return list(dict.fromkeys(links))


def deduplicate_configs(links):
    return [
        link
        for link in dict.fromkeys(links)
        if parse_config_link(link)["protocol"] != "unsupported"
    ]


async def filter_alive_configs(links):
    # Availability and credentials are verified during an actual proxy trial.
    return deduplicate_configs(links)


async def fetch_from_url(url, proxy_url=None):
    if not url.startswith("https://"):
        return None
    try:
        connector = _os_resolver_connector()
        if proxy_url:
            from aiohttp_socks import ProxyConnector

            connector = ProxyConnector.from_url(proxy_url)
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=15),
            connector=connector,
            trust_env=False,
        ) as session:
            async with session.get(url, allow_redirects=False) as resp:
                if resp.status != 200:
                    return None
                data = bytearray()
                async for chunk in resp.content.iter_chunked(65536):
                    data.extend(chunk)
                    if len(data) > 4_000_000:
                        return None
                return data.decode("utf-8-sig")
    except Exception as exc:
        logger.warning("Subscription download failed (%s)", type(exc).__name__)
        return None


def load_config(path, legacy=None):
    data = {}
    source = path if os.path.exists(path) else legacy
    if source and os.path.exists(source):
        with open(source, encoding="utf-8-sig") as f:
            data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Invalid configuration object")
    for name in (
        "personal_configs",
        "collected_configs",
        "subscription_urls",
        "configs",
    ):
        values = data.setdefault(name, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError("Invalid " + name)
    data["personal_configs"] = list(
        dict.fromkeys(data["personal_configs"] + data.pop("configs"))
    )
    return data


def source_id(url):
    return hashlib.sha256(url.encode()).hexdigest()


def entries(data, public=False):
    key = "public_cache" if public else "subscription_cache"
    sources = FREE_CONFIGS_URLS if public else data["subscription_urls"]
    links = list(data.get("collected_configs" if public else "personal_configs", []))
    for url in sources:
        links.extend(data.get(key, {}).get(source_id(url), []))
    return list(dict.fromkeys(links))


async def main(override_urls=None, bootstrap_proxy=None, *, path=None, legacy=None):
    path = path or OUTPUT_FILE
    initial_version = os.stat(path).st_mtime_ns if os.path.exists(path) else None
    data = load_config(path, legacy)
    if override_urls is not None:
        data["subscription_urls"] = list(
            dict.fromkeys(data["subscription_urls"] + override_urls)
        )
    failed = 0
    sem = asyncio.Semaphore(6)

    async def update(url, cache):
        try:
            async with sem:
                text = await fetch_from_url(url, proxy_url=bootstrap_proxy)
            links = await filter_alive_configs(
                extract_configs_from_text(text or "")[:500]
            )
            if links:
                cache[source_id(url)] = links
                return True
        except Exception as exc:
            logger.warning("Source refresh failed (%s)", type(exc).__name__)
        return False

    for name, sources in (
        ("subscription_cache", data["subscription_urls"]),
        (
            "public_cache",
            FREE_CONFIGS_URLS if data.get("allow_public_feeds") is True else [],
        ),
    ):
        if sources:
            cache = data.setdefault(name, {})
            results = await asyncio.gather(
                *(update(url, cache) for url in dict.fromkeys(sources))
            )
            failed += results.count(False)
    if data.get("allow_warp_registration") is True and not data.get("warp"):
        try:
            data["warp"] = await auto_register_warp()
        except Exception:
            logger.warning("Account registration failed")
        failed += int(not data.get("warp"))
    # Never replace a manual edit made while the subscriptions were downloading.
    if (os.stat(path).st_mtime_ns if os.path.exists(path) else None) != initial_version:
        raise RuntimeError("Configuration changed during refresh")
    data["refresh_failures"] = failed
    atomic_write_json(path, data)
    return data
