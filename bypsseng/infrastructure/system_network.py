import asyncio
import ctypes
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import subprocess
from typing import List

logger = logging.getLogger("NetAnalyzer")


class SystemNetworkManager:
    def __init__(self, state_file: str):
        self.state_file = state_file
        self.system = platform.system().lower()

    def load_state(self) -> dict:
        if os.path.exists(self.state_file):
            try:
                with open(self.state_file, "r") as f:
                    return json.load(f)
            except Exception as exc:
                raise RuntimeError("Unreadable recovery journal") from exc
        return {}

    def save_state(self, state):
        from bypsseng.core.utils import atomic_write_json

        atomic_write_json(self.state_file, state)
        if self.load_state() != state:
            raise IOError("Recovery journal verification failed")

    async def restore_system_state(self):
        if not await self.restore_system_proxy():
            raise RuntimeError("Proxy recovery failed. Saved settings retained.")
        if self.load_state().get("dns_changed") and not await self.restore_system_dns():
            raise RuntimeError("DNS recovery failed")

    async def get_default_interface(self) -> str:
        if self.system == "windows":
            proc = await asyncio.create_subprocess_exec(
                "powershell",
                "-Command",
                "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Select-Object -ExpandProperty InterfaceAlias",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            return stdout.decode().strip().split("\n")[0].strip()
        elif self.system == "darwin":
            route = await self._command("route", "-n", "get", "default")
            iface = route.split("interface:", 1)[1].split()[0]
            services = await self._command("networksetup", "-listnetworkserviceorder")
            current = None
            for line in services.splitlines():
                entry = re.match(r"^\(\d+\) (.+)$", line.strip())
                if entry:
                    current = entry.group(1)
                elif current and f"Device: {iface})" in line:
                    return current
            raise RuntimeError("No matching macOS network service")
        else:
            proc = await asyncio.create_subprocess_exec(
                "ip",
                "route",
                "show",
                "default",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            output = stdout.decode().strip()
            return output.split("dev")[1].split()[0] if "dev" in output else "eth0"

    def _extract_dns_ips(self, text: str) -> List[str]:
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

    async def get_current_dns(self) -> str:
        interface = await self.get_default_interface()
        try:
            if self.system == "windows":
                v4_out = ""
                v6_out = ""
                try:
                    p1 = await asyncio.create_subprocess_exec(
                        "netsh",
                        "interface",
                        "ip",
                        "show",
                        "dns",
                        f'name="{interface}"',
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    stdout, _ = await p1.communicate()
                    v4_out = stdout.decode()
                except Exception:
                    pass
                try:
                    p2 = await asyncio.create_subprocess_exec(
                        "netsh",
                        "interface",
                        "ipv6",
                        "show",
                        "dns",
                        f'name="{interface}"',
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    stdout, _ = await p2.communicate()
                    v6_out = stdout.decode()
                except Exception:
                    pass
                return json.dumps(
                    {
                        "v4_mode": "DHCP" if "DHCP" in v4_out else "STATIC",
                        "v4_servers": self._extract_dns_ips(v4_out),
                        "v6_mode": "DHCP" if "DHCP" in v6_out else "STATIC",
                        "v6_servers": self._extract_dns_ips(v6_out),
                    }
                )
            elif self.system == "darwin":
                proc = await asyncio.create_subprocess_exec(
                    "networksetup",
                    "-getdnsservers",
                    interface,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()
                out = stdout.decode().strip()
                return out if out else "EMPTY"
            else:
                if shutil.which("resolvectl"):
                    proc = await asyncio.create_subprocess_exec(
                        "resolvectl",
                        "dns",
                        interface,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    stdout, _ = await proc.communicate()
                    out = stdout.decode().strip()
                    ips = self._extract_dns_ips(out)
                    return " ".join(ips) if ips else "EMPTY"
                return "EMPTY"
        except Exception:
            return "EMPTY"

    async def restore_system_dns(self) -> bool:
        state = self.load_state()
        if not state.get("dns_changed"):
            return True
        interface = state.get("interface") or await self.get_default_interface()
        original_dns = state.get("original_dns", "")

        try:
            if self.system == "windows":
                try:
                    dns_data = json.loads(original_dns)
                except Exception:
                    state["dns_changed"] = False
                    state["dns_backed_up"] = False
                    self.save_state(state)
                    return False
                if dns_data.get("v4_mode") == "DHCP":
                    p = await asyncio.create_subprocess_exec(
                        "netsh",
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        f'name="{interface}"',
                        "source=dhcp",
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    await p.communicate()
                else:
                    v4_ips = dns_data.get("v4_servers", [])
                    if v4_ips:
                        p = await asyncio.create_subprocess_exec(
                            "netsh",
                            "interface",
                            "ip",
                            "set",
                            "dns",
                            f'name="{interface}"',
                            "static",
                            v4_ips[0],
                            "primary",
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        await p.communicate()
                        for i, ip in enumerate(v4_ips[1:], start=2):
                            p = await asyncio.create_subprocess_exec(
                                "netsh",
                                "interface",
                                "ip",
                                "add",
                                "dns",
                                f'name="{interface}"',
                                ip,
                                f"index={i}",
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                            await p.communicate()
                p_flush = await asyncio.create_subprocess_exec(
                    "ipconfig",
                    "/flushdns",
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                await p_flush.communicate()
            elif self.system == "darwin":
                if original_dns and "There aren't any DNS Servers" not in original_dns:
                    dns_list = original_dns.split()
                    p = await asyncio.create_subprocess_exec(
                        "networksetup",
                        "-setdnsservers",
                        interface,
                        *dns_list,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    await p.communicate()
                else:
                    p = await asyncio.create_subprocess_exec(
                        "networksetup",
                        "-setdnsservers",
                        interface,
                        "empty",
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    await p.communicate()
            else:
                if shutil.which("resolvectl"):
                    if original_dns and original_dns != "EMPTY":
                        dns_ips = original_dns.split()
                        p = await asyncio.create_subprocess_exec(
                            "resolvectl",
                            "dns",
                            interface,
                            *dns_ips,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        await p.communicate()
                    else:
                        p = await asyncio.create_subprocess_exec(
                            "resolvectl",
                            "revert",
                            interface,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        await p.communicate()
            state["dns_changed"] = False
            state["dns_backed_up"] = False
            state.pop("original_dns", None)
            self.save_state(state)
            logger.info("System DNS restored to original settings.")
            return True
        except Exception as e:
            logger.error(f"DNS restore error: {e}")
            return False

    async def set_system_dns(self, dns_list: List[str]):

        interface = await self.get_default_interface()
        state = self.load_state()

        if not state.get("dns_changed"):
            state["original_dns"] = await self.get_current_dns()
            state["interface"] = interface
            state["dns_changed"] = True
            self.save_state(state)

        try:
            if self.system == "windows" and dns_list:
                p = await asyncio.create_subprocess_exec(
                    "netsh",
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    f'name="{interface}"',
                    "static",
                    dns_list[0],
                    "primary",
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                await p.communicate()
                for ip in dns_list[1:]:
                    p = await asyncio.create_subprocess_exec(
                        "netsh",
                        "interface",
                        "ip",
                        "add",
                        "dns",
                        f'name="{interface}"',
                        ip,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    await p.communicate()
                logger.info(f"System DNS set to: {', '.join(dns_list)}")
            return True
        except Exception as e:
            logger.error(f"Set DNS error: {e}")
            return False

    async def _command(self, *args):
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), 10)
        except BaseException:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            raise
        if proc.returncode:
            raise OSError(f"{args[0]} failed ({proc.returncode})")
        return out.decode().strip()

    _registry = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    _gnome = "org.gnome.system.proxy"

    async def _snapshot(self, interface=None):
        if self.system == "windows":
            import winreg

            values = {}
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._registry) as key:
                for name in ("ProxyServer", "ProxyOverride", "ProxyEnable"):
                    try:
                        values[name] = list(winreg.QueryValueEx(key, name))
                    except FileNotFoundError:
                        values[name] = None
            return values
        if self.system == "darwin":
            service = interface or await self.get_default_interface()
            values = {"interface": service}
            for kind in ("web", "secureweb"):
                result = await self._command(
                    "networksetup", f"-get{kind}proxy", service
                )
                fields = dict(
                    line.split(":", 1) for line in result.splitlines() if ":" in line
                )
                if fields.get("Authenticated Proxy Enabled", "0").strip() not in (
                    "0",
                    "No",
                ):
                    raise ValueError("Authenticated proxy cannot be restored safely")
                values[kind] = [
                    fields["Enabled"].strip(),
                    fields["Server"].strip(),
                    fields["Port"].strip(),
                ]
            return values
        values = {}
        for suffix, name in (
            (".http", "host"),
            (".http", "port"),
            (".https", "host"),
            (".https", "port"),
            ("", "mode"),
        ):
            values[suffix + "/" + name] = await self._command(
                "gsettings", "get", self._gnome + suffix, name
            )
        return values

    def _desired(self, current, port):
        if self.system == "windows":
            import winreg

            return {
                "ProxyServer": [f"127.0.0.1:{port}", winreg.REG_SZ],
                "ProxyOverride": ["localhost;127.0.0.1;<local>", winreg.REG_SZ],
                "ProxyEnable": [1, winreg.REG_DWORD],
            }
        if self.system == "darwin":
            setting = ["Yes", "127.0.0.1", str(port)]
            return {
                "interface": current["interface"],
                "web": setting,
                "secureweb": setting,
            }
        return {
            k: (
                "'manual'"
                if k == "/mode"
                else "'127.0.0.1'"
                if k.endswith("host")
                else str(port)
            )
            for k in current
        }

    async def _apply(self, target):
        if self.system == "windows":
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, self._registry, 0, winreg.KEY_SET_VALUE
            ) as key:
                for name in ("ProxyServer", "ProxyOverride", "ProxyEnable"):
                    if target[name] is None:
                        try:
                            winreg.DeleteValue(key, name)
                        except FileNotFoundError:
                            pass
                    else:
                        value, kind = target[name]
                        winreg.SetValueEx(key, name, 0, kind, value)
            for flag in (39, 37):
                if not ctypes.windll.Wininet.InternetSetOptionW(0, flag, 0, 0):
                    raise OSError("WinINet refresh failed")
        elif self.system == "darwin":
            for kind in ("web", "secureweb"):
                enabled, host, port = target[kind]
                service = target["interface"]
                await self._command(
                    "networksetup", f"-set{kind}proxy", service, host, port
                )
                if enabled != "Yes":
                    await self._command(
                        "networksetup", f"-set{kind}proxystate", service, "off"
                    )
        else:
            for field, value in target.items():
                suffix, name = field.split("/")
                await self._command(
                    "gsettings", "set", self._gnome + suffix, name, value
                )
        if await self._snapshot(target.get("interface")) != target:
            raise OSError("Proxy settings did not persist")

    async def get_current_proxy(self):
        return await self._snapshot()

    async def restore_system_proxy(self):
        state = self.load_state()
        if not state.get("proxy_backed_up"):
            return True
        try:
            original = state["original_proxy"]
            current = await self._snapshot(original.get("interface"))
            owned = [original, state["managed_proxy"], state.get("previous_proxy", {})]
            # Leave external edits untouched, including changes made during a crash.
            restored = {
                k: original[k]
                if any(k in snapshot and value == snapshot[k] for snapshot in owned)
                else value
                for k, value in current.items()
            }
            if restored != current:
                await self._apply(restored)
            for k in (
                "original_proxy",
                "managed_proxy",
                "previous_proxy",
                "proxy_backed_up",
                "proxy_enabled",
            ):
                state.pop(k, None)
            self.save_state(state)
            return True
        except Exception:
            logger.exception("Proxy recovery failed")
            return False

    async def set_system_proxy(self, enable, port=None):
        if not enable:
            return await self.restore_system_proxy()
        if not isinstance(port, int) or not 0 < port <= 65535:
            return False
        before = self.load_state()
        try:
            current = await self._snapshot()
            if before.get("proxy_backed_up") and current != before.get("managed_proxy"):
                return False
            target = self._desired(current, port)
            journal = dict(
                before,
                proxy_backed_up=True,
                proxy_enabled=True,
                original_proxy=before.get("original_proxy", current),
                managed_proxy=target,
                previous_proxy=current,
            )
            self.save_state(journal)
            try:
                await self._apply(target)
            except BaseException:
                await self._apply(current)
                self.save_state(before)
                raise
            return True
        except Exception:
            logger.exception("Could not change system proxy")
            return False
