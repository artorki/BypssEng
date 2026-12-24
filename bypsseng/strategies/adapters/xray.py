import logging
import os

from bypsseng.core.logger import log
from bypsseng.core.utils import (
    atomic_write_json,
    get_dynamic_tls_settings,
)
from bypsseng.strategies.base import Strategy

logger = logging.getLogger("NetAnalyzer")


class XrayStrategy(Strategy):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.binary_name = "xray"

    async def prepare(self) -> tuple:
        creds = self.creds
        log("Action: Generating optimized Xray bypass config...", "SOL")

        routing_rules = {
            "domainStrategy": "AsIs",
            "strictRoute": False,
            "rules": [
                {
                    "type": "field",
                    "outboundTag": "block",
                    "port": "137-139",
                    "network": "tcp,udp",
                },
                {
                    "type": "field",
                    "outboundTag": "block",
                    "ip": ["224.0.0.0/8", "169.254.0.0/16", "255.255.255.255/32"],
                },
                {
                    "type": "field",
                    "outboundTag": "dns-out",
                    "port": 53,
                    "network": "tcp,udp",
                },
                {
                    "type": "field",
                    "outboundTag": "direct",
                    "domain": [
                        "geosite:category-ir",
                        "domain:ir",
                        "domain:bank",
                        "domain:paypal",
                    ],
                },
                {
                    "type": "field",
                    "outboundTag": "direct",
                    "ip": ["geoip:ir", "geoip:private"],
                },
            ],
        }
        # Only use optional geographic datasets verified alongside the core.
        if not self.binary_paths.get("geosite"):
            routing_rules["rules"][-2]["domain"].remove("geosite:category-ir")
        if not self.binary_paths.get("geoip"):
            routing_rules["rules"][-1]["ip"] = [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "127.0.0.0/8",
                "::1/128",
                "fc00::/7",
            ]
        dynamic_tls = get_dynamic_tls_settings(self.dpi_state)

        common_inbounds = [
            {
                "port": self.local_socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
            {
                "port": self.local_http_port,
                "listen": "127.0.0.1",
                "protocol": "http",
                "settings": {},
            },
        ]
        common_dns = {
            "servers": ["https+local://8.8.8.8/dns-query", "localhost"],
            "queryStrategy": "UseIP",
        }

        def apply_fragmentation(ob):
            if "streamSettings" not in ob:
                ob["streamSettings"] = {}
            if "sockopt" not in ob["streamSettings"]:
                ob["streamSettings"]["sockopt"] = {}
            ob["streamSettings"]["sockopt"]["dialerProxy"] = "fragment-out"
            ob["streamSettings"]["sockopt"]["tcpNoDelay"] = True
            return ob

        def apply_tcp_nodelay(ob):
            if "streamSettings" not in ob:
                ob["streamSettings"] = {}
            if "sockopt" not in ob["streamSettings"]:
                ob["streamSettings"]["sockopt"] = {}
            ob["streamSettings"]["sockopt"]["tcpNoDelay"] = True
            return ob

        def make_vless_reality_outbound(c, tag="proxy"):
            sni = c.get("vless_sni") or c["vless_server_ip"]
            flow = c.get("vless_flow") or ""
            return apply_fragmentation(
                {
                    "tag": tag,
                    "protocol": "vless",
                    "settings": {
                        "address": c["vless_server_ip"],
                        "port": c["vless_port"],
                        "id": c["vless_uuid"],
                        "encryption": c.get("vless_encryption", "none"),
                        "flow": flow,
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": sni,
                            "fingerprint": c.get("vless_fp")
                            or dynamic_tls["fingerprint"],
                            "password": c["vless_public_key"],
                            "shortId": c["vless_short_id"],
                            "spiderX": c.get("vless_spider", "/"),
                        },
                    },
                }
            )

        def make_vless_outbound(c, tag):
            network = c["vless_type"]
            security = c["vless_security"]
            if security == "reality":
                if network not in ("tcp", "raw"):
                    return None
                return make_vless_reality_outbound(c, tag)
            if security != "tls":
                return None
            host = c.get("vless_host") or c.get("vless_sni") or c["vless_server_ip"]
            stream = {"network": network, "security": security}
            if network == "ws":
                stream["wsSettings"] = {
                    "path": c["vless_path"],
                    "host": host,
                }
            elif network == "grpc":
                stream["grpcSettings"] = {"serviceName": c["vless_service_name"]}
            elif network in ("httpupgrade", "xhttp"):
                settings = {"host": host, "path": c["vless_path"]}
                if network == "xhttp":
                    settings["mode"] = c.get("vless_mode", "auto")
                stream[network + "Settings"] = settings
            elif network not in ("tcp", "raw"):
                return None
            user = {
                "id": c["vless_uuid"],
                "encryption": c.get("vless_encryption", "none"),
            }
            if c.get("vless_flow"):
                user["flow"] = c["vless_flow"]
            ob = {
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "address": c["vless_server_ip"],
                    "port": c["vless_port"],
                    **user,
                },
                "streamSettings": stream,
            }
            tls = {
                "serverName": c.get("vless_sni") or host,
                "fingerprint": c.get("vless_fp") or dynamic_tls["fingerprint"],
            }
            if c.get("vless_alpn"):
                tls["alpn"] = c["vless_alpn"]
            stream["tlsSettings"] = tls
            return apply_fragmentation(ob)

        def make_trojan_outbound(c, tag="proxy"):
            return apply_fragmentation(
                {
                    "tag": tag,
                    "protocol": "trojan",
                    "settings": {
                        "address": c["trojan_server_ip"],
                        "port": c["trojan_port"],
                        "password": c["trojan_password"],
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": c.get("trojan_domain", ""),
                            "fingerprint": dynamic_tls["fingerprint"],
                            "minVersion": "1.2",
                        },
                    },
                }
            )

        def make_shadowtls_outbound(c, tag="proxy"):
            return apply_fragmentation(
                {
                    "tag": tag,
                    "protocol": "shadowtls",
                    "settings": {
                        "address": c["shadowtls_server_ip"],
                        "port": c["shadowtls_port"],
                        "password": c["shadowtls_password"],
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": c.get("shadowtls_sni", "")
                            or c["shadowtls_server_ip"],
                            "fingerprint": dynamic_tls["fingerprint"],
                            "minVersion": "1.2",
                        },
                    },
                }
            )

        def make_vmess_outbound(c, tag="proxy"):
            ob = {
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "address": c["vmess_server_ip"],
                    "port": c["vmess_port"],
                    "id": c["vmess_uuid"],
                    "security": c["vmess_security"],
                },
            }
            stream = {"network": c["vmess_type"]}
            if c["vmess_type"] == "ws":
                stream["wsSettings"] = {
                    "path": c["vmess_path"]
                    if c["vmess_path"].startswith("/")
                    else "/" + c["vmess_path"],
                    "host": c["vmess_host"] or c["vmess_sni"] or c["vmess_server_ip"],
                }
            elif c["vmess_type"] == "grpc":
                stream["grpcSettings"] = {
                    "serviceName": c.get("vmess_service_name", "")
                }
            elif c["vmess_type"] == "http":
                stream["httpSettings"] = {
                    "path": c["vmess_path"],
                    "host": [c["vmess_host"]],
                }
            if c["vmess_tls"] == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {
                    "serverName": c["vmess_sni"]
                    or c["vmess_host"]
                    or c["vmess_server_ip"],
                    "fingerprint": dynamic_tls["fingerprint"],
                    "minVersion": "1.2",
                }
                ob["streamSettings"] = stream
                return apply_fragmentation(ob)
            else:
                stream["security"] = "none"
                ob["streamSettings"] = stream
                return apply_tcp_nodelay(ob)

        def make_ss_outbound(c, tag="proxy"):
            return apply_tcp_nodelay(
                {
                    "tag": tag,
                    "protocol": "shadowsocks",
                    "settings": {
                        "address": c["ss_server_ip"],
                        "port": c["ss_port"],
                        "method": c["ss_method"],
                        "password": c["ss_password"],
                    },
                }
            )

        def make_outbound_for(c, tag="proxy"):
            ob = build_outbound(c, tag)
            if ob and c.get("_profile") == "native":
                opts = ob.get("streamSettings", {}).get("sockopt", {})
                if opts.get("dialerProxy") == "fragment-out":
                    opts.pop("dialerProxy")
            return ob

        def build_outbound(c, tag="proxy"):
            if c["protocol"] == "vless":
                return make_vless_outbound(c, tag)
            elif c["protocol"] == "trojan":
                return make_trojan_outbound(c, tag)
            elif c["protocol"] == "shadowtls":
                return make_shadowtls_outbound(c, tag)
            elif c["protocol"] == "vmess":
                return make_vmess_outbound(c, tag)
            elif c["protocol"] == "ss":
                return make_ss_outbound(c, tag)

        if creds["protocol"] == "warp_over_reality":
            warp_data = creds.get("warp_data")
            reality_config = creds.get("reality_config")
            if not warp_data or not reality_config:
                return None, None
            flow = reality_config.get("vless_flow") or ""
            sni_val = (
                reality_config.get("vless_sni") or reality_config["vless_server_ip"]
            )
            reality_outbound = apply_fragmentation(
                {
                    "tag": "reality_tunnel",
                    "protocol": "vless",
                    "settings": {
                        "address": reality_config["vless_server_ip"],
                        "port": reality_config["vless_port"],
                        "id": reality_config["vless_uuid"],
                        "encryption": reality_config.get("vless_encryption", "none"),
                        "flow": flow,
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": sni_val,
                            "fingerprint": reality_config.get("vless_fp")
                            or dynamic_tls["fingerprint"],
                            "password": reality_config["vless_public_key"],
                            "shortId": reality_config["vless_short_id"],
                            "spiderX": reality_config.get("vless_spider", "/"),
                        },
                    },
                }
            )
            warp_outbound = {
                "tag": "proxy",
                "protocol": "wireguard",
                "proxySettings": {"tag": "reality_tunnel"},
                "settings": {
                    "secretKey": warp_data.get("private_key", ""),
                    "address": [
                        warp_data.get("ipv4_address", ""),
                        warp_data.get("ipv6_address", ""),
                    ],
                    "peers": [
                        {
                            "publicKey": warp_data.get("peer_public_key", ""),
                            "allowedIPs": ["0.0.0.0/0", "::/0"],
                            "endpoint": "162.159.192.1:2408",
                        }
                    ],
                    "reserved": warp_data.get("reserved", [0, 0, 0]),
                    "kernelMode": False,
                },
            }
            config = {
                "log": {"loglevel": "warning"},
                "dns": common_dns,
                "inbounds": common_inbounds,
                "outbounds": [
                    warp_outbound,
                    reality_outbound,
                    {
                        "tag": "fragment-out",
                        "protocol": "freedom",
                        "settings": {"fragment": dynamic_tls["fragment"]},
                    },
                    {"tag": "dns-out", "protocol": "dns"},
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "block", "protocol": "blackhole"},
                ],
                "routing": routing_rules,
            }
            atomic_write_json(
                os.path.join(self.data_dir, "auto_bypass_config_warp_reality.json"),
                config,
            )
            self._config_file = "auto_bypass_config_warp_reality.json"
            return self._config_file, "xray"

        if creds["protocol"] == "warp":
            warp_data = creds.get("warp_data")
            if not warp_data:
                return None, None
            endpoint = creds.get(
                "custom_endpoint", warp_data.get("endpoint", "162.159.192.1:2408")
            )
            config = {
                "log": {"loglevel": "warning"},
                "dns": common_dns,
                "inbounds": common_inbounds,
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "wireguard",
                        "settings": {
                            "secretKey": warp_data.get("private_key", ""),
                            "address": [
                                warp_data.get("ipv4_address", ""),
                                warp_data.get("ipv6_address", ""),
                            ],
                            "peers": [
                                {
                                    "publicKey": warp_data.get("peer_public_key", ""),
                                    "allowedIPs": ["0.0.0.0/0", "::/0"],
                                    "endpoint": endpoint,
                                }
                            ],
                            "reserved": warp_data.get("reserved", [0, 0, 0]),
                            "kernelMode": False,
                            "mtu": 1280,
                        },
                    },
                    {"tag": "dns-out", "protocol": "dns"},
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "block", "protocol": "blackhole"},
                ],
                "routing": routing_rules,
            }
            atomic_write_json(
                os.path.join(self.data_dir, "auto_bypass_config_warp.json"), config
            )
            self._config_file = "auto_bypass_config_warp.json"
            return self._config_file, "xray"

        if creds["protocol"] == "cloudflare_worker":
            worker_data = creds.get("worker_data")
            if (
                not worker_data
                or not worker_data.get("id")
                or not worker_data.get("host")
            ):
                return None, None
            worker_host = worker_data["host"]
            worker_id = worker_data["id"]
            worker_path = worker_data.get("path", "/ws")
            cf_ip = worker_data.get("address") or worker_host
            config = {
                "log": {"loglevel": "warning"},
                "dns": common_dns,
                "inbounds": common_inbounds,
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": cf_ip,
                            "port": int(worker_data.get("port", 443)),
                            "id": worker_id,
                            "encryption": "none",
                        },
                        "streamSettings": {
                            "network": "ws",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": worker_host,
                                "fingerprint": dynamic_tls["fingerprint"],
                                "minVersion": "1.2",
                            },
                            "wsSettings": {
                                "path": worker_path,
                                "host": worker_host,
                            },
                        },
                    }
                ],
                "routing": routing_rules,
            }
            if creds.get("_profile") != "native":
                config["outbounds"][0] = apply_fragmentation(config["outbounds"][0])
            config["outbounds"].append(
                {
                    "tag": "fragment-out",
                    "protocol": "freedom",
                    "settings": {"fragment": dynamic_tls["fragment"]},
                    "streamSettings": {"sockopt": {"tcpNoDelay": True}},
                }
            )
            config["outbounds"].extend(
                [
                    {"tag": "dns-out", "protocol": "dns"},
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "block", "protocol": "blackhole"},
                ]
            )
            atomic_write_json(
                os.path.join(self.data_dir, "auto_bypass_config_cf.json"), config
            )
            self._config_file = "auto_bypass_config_cf.json"
            return self._config_file, "xray"

        use_balancer = self.all_configs and len(self.all_configs) > 1
        config = {
            "log": {"loglevel": "warning"},
            "dns": common_dns,
            "inbounds": common_inbounds,
            "outbounds": [],
            "routing": routing_rules,
        }

        if creds.get("_chain") and use_balancer:
            # Only combine explicitly selected personal endpoints. The first
            # outbound must remain the application-facing proxy.
            inner = make_outbound_for(self.all_configs[0], "proxy")
            outer = make_outbound_for(self.all_configs[1], "outer")
            if not inner or not outer:
                return None, None
            inner.setdefault("streamSettings", {}).setdefault("sockopt", {})[
                "dialerProxy"
            ] = "outer"
            config["outbounds"].extend([inner, outer])
        elif use_balancer:
            balancer_tags = []
            for idx, c in enumerate(self.all_configs):
                tag = f"proxy_{idx}"
                ob = make_outbound_for(c, tag)
                if ob:
                    config["outbounds"].append(ob)
                    balancer_tags.append(tag)
            if len(balancer_tags) != len(self.all_configs):
                return None, None
            if balancer_tags:
                config["routing"]["balancers"] = [
                    {
                        "tag": "balancer",
                        "selector": balancer_tags,
                        "fallbackTag": balancer_tags[0],
                        "strategy": {"type": "leastPing"},
                    }
                ]
                config["routing"]["rules"].append(
                    {"type": "field", "balancerTag": "balancer", "network": "tcp,udp"},
                )
                config["observatory"] = {
                    "subjectSelect": balancer_tags,
                    "probeURL": "https://www.gstatic.com/generate_204",
                    "probeInterval": "30s",
                    "enableConcurrency": True,
                }
            else:
                ob = make_outbound_for(creds, "proxy")
                if not ob:
                    return None, None
                config["outbounds"].append(ob)
        else:
            ob = make_outbound_for(creds, "proxy")
            if not ob:
                return None, None
            config["outbounds"].append(ob)

        config["outbounds"].append(
            {
                "tag": "fragment-out",
                "protocol": "freedom",
                "settings": {"fragment": dynamic_tls["fragment"]},
                "streamSettings": {"sockopt": {"tcpNoDelay": True}},
            }
        )
        config["outbounds"].extend(
            [
                {"tag": "dns-out", "protocol": "dns"},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ]
        )
        atomic_write_json(
            os.path.join(self.data_dir, "auto_bypass_config_xray.json"), config
        )
        self._config_file = "auto_bypass_config_xray.json"
        return self._config_file, "xray"
