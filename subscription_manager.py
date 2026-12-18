import sys
import os
import json
import base64
import urllib.parse
import urllib.request
import socket
import time
import datetime
import uuid
import hashlib
from concurrent.futures import ThreadPoolExecutor

from vless_manager import parse_vless_uri, vless_to_xray_config, VlessService


def make_stable_server_id(proto: str, host: str, port: int, name: str) -> str:
    """Creates a deterministic 10-character ID for a server."""
    key = f"{proto.lower()}:{host.lower()}:{port}:{name.strip()}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]


def make_stable_sub_id(url: str, name: str) -> str:
    """Creates a deterministic 10-character ID for a subscription."""
    key = url.strip().lower() if url else name.strip().lower()
    return f"sub_{hashlib.sha256(key.encode('utf-8')).hexdigest()[:8]}"


def decode_subscription_content(content: str) -> str:
    """
    Decodes subscription content if it is Base64 encoded.
    Handles standard Base64, URL-safe Base64, and padding.
    """
    content = content.strip()
    if not content:
        return ""
        
    pad = (4 - len(content) % 4) % 4
    padded = content + ("=" * pad)
    
    for decode_fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decode_fn(padded).decode("utf-8", errors="replace")
            # Check for signature keywords
            lower_d = decoded.lower()
            if any(k in lower_d for k in ("vless://", "vmess://", "trojan://", "ss://", "socks://", "#profile")):
                return decoded
        except Exception:
            pass
            
    return content


def parse_userinfo_header(header_val: str) -> dict:
    """
    Parses subscription-userinfo string:
    'upload=0; download=2153701362; total=107374182400; expire=1790951622'
    """
    parts = {}
    for item in header_val.split(";"):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            try:
                parts[k] = int(v)
            except ValueError:
                parts[k] = v
                
    upload = parts.get("upload", 0)
    download = parts.get("download", 0)
    total = parts.get("total", 0)
    expire = parts.get("expire", 0)
    
    used_gb = round((upload + download) / (1024 ** 3), 2)
    total_gb = round(total / (1024 ** 3), 2) if total else 0
    
    expire_str = "Unlimited"
    if expire:
        try:
            expire_str = datetime.date.fromtimestamp(expire).strftime("%Y-%m-%d")
        except Exception:
            expire_str = str(expire)
            
    return {
        "used_gb": used_gb,
        "total_gb": total_gb,
        "expire_date": expire_str,
        "raw_expire": expire
    }


def parse_server_uri(uri: str) -> dict | None:
    """
    Parses any supported proxy URI (vless, trojan, vmess, ss, socks5).
    Returns a standardized dictionary representation of the server.
    """
    uri = uri.strip()
    if not uri:
        return None
        
    scheme = uri.split("://", 1)[0].lower() if "://" in uri else ""
    
    if scheme == "vless":
        try:
            p = parse_vless_uri(uri)
            tag = p.get("tag") or f"VLESS-{p['host']}"
            network = p["params"].get("type") or p["params"].get("network") or "tcp"
            security = p["params"].get("security") or "none"
            desc = f"{network.upper()} + {security.upper()}"
            srv_id = make_stable_server_id("VLESS", p["host"], p["port"], tag)
            return {
                "id": srv_id,
                "type": "VLESS",
                "name": tag,
                "host": p["host"],
                "port": p["port"],
                "security": security,
                "description": desc,
                "raw_uri": uri,
                "parsed": p
            }
        except Exception as e:
            print(f"Error parsing VLESS uri: {e}")
            return None
            
    elif scheme == "trojan":
        try:
            # trojan://password@host:port?security=tls&sni=...#name
            raw = uri[len("trojan://"):]
            tag = ""
            if "#" in raw:
                raw, tag = raw.split("#", 1)
                tag = urllib.parse.unquote(tag)
            query = ""
            if "?" in raw:
                raw, query = raw.split("?", 1)
            password, host_port = raw.split("@", 1)
            if host_port.startswith("["):
                host_part, port_str = host_port.rsplit(":", 1)
                host = host_part.strip("[]")
            else:
                host, port_str = host_port.rsplit(":", 1)
            port = int(port_str)
            params = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
            sni = params.get("sni") or params.get("peer") or host
            tag = tag or f"Trojan-{host}"
            srv_id = make_stable_server_id("TROJAN", host, port, tag)
            return {
                "id": srv_id,
                "type": "TROJAN",
                "name": tag,
                "host": host,
                "port": port,
                "security": params.get("security", "tls"),
                "description": f"TLS (SNI: {sni})",
                "raw_uri": uri,
                "parsed": {
                    "password": password,
                    "host": host,
                    "port": port,
                    "sni": sni,
                    "params": params,
                    "tag": tag
                }
            }
        except Exception as e:
            print(f"Error parsing Trojan uri: {e}")
            return None

    elif scheme == "vmess":
        try:
            # vmess://base64(json)
            b64_content = uri[len("vmess://"):]
            pad = (4 - len(b64_content) % 4) % 4
            json_str = base64.b64decode(b64_content + "=" * pad).decode("utf-8", errors="replace")
            data = json.loads(json_str)
            host = data.get("add", "")
            port = int(data.get("port", 443))
            tag = data.get("ps", f"VMess-{host}")
            net = data.get("net", "tcp")
            tls = data.get("tls", "none")
            srv_id = make_stable_server_id("VMESS", host, port, tag)
            return {
                "id": srv_id,
                "type": "VMESS",
                "name": tag,
                "host": host,
                "port": port,
                "security": tls,
                "description": f"{net.upper()} + {tls.upper()}",
                "raw_uri": uri,
                "parsed": data
            }
        except Exception as e:
            print(f"Error parsing VMess uri: {e}")
            return None

    elif scheme == "ss":
        try:
            # ss://base64(method:password@host:port)#tag or ss://base64(method:password)@host:port#tag
            raw = uri[len("ss://"):]
            tag = ""
            if "#" in raw:
                raw, tag = raw.split("#", 1)
                tag = urllib.parse.unquote(tag)
            if "@" in raw:
                auth_part, host_port = raw.split("@", 1)
                pad = (4 - len(auth_part) % 4) % 4
                decoded_auth = base64.b64decode(auth_part + "=" * pad).decode("utf-8")
                method, password = decoded_auth.split(":", 1)
                host, port_str = host_port.rsplit(":", 1)
                port = int(port_str.split("/")[0])
            else:
                pad = (4 - len(raw) % 4) % 4
                decoded = base64.b64decode(raw + "=" * pad).decode("utf-8")
                method_pass, host_port = decoded.split("@", 1)
                method, password = method_pass.split(":", 1)
                host, port_str = host_port.rsplit(":", 1)
                port = int(port_str.split("/")[0])
            tag = tag or f"SS-{host}"
            srv_id = make_stable_server_id("SHADOWSOCKS", host, port, tag)
            return {
                "id": srv_id,
                "type": "SHADOWSOCKS",
                "name": tag,
                "host": host,
                "port": port,
                "security": method,
                "description": f"Cipher: {method}",
                "raw_uri": uri,
                "parsed": {
                    "method": method,
                    "password": password,
                    "host": host,
                    "port": port,
                    "tag": tag
                }
            }
        except Exception as e:
            print(f"Error parsing SS uri: {e}")
            return None

    return None


def server_to_xray_config(server: dict, local_socks_port: int, local_http_port: int) -> dict:
    """
    Generates an Xray config dict for any supported server (VLESS, Trojan, VMess, SS).
    If full_config is provided (Happ JSON format), injects local inbounds directly.
    If single_outbound is provided, wraps that outbound with local inbounds.
    """
    if server.get("full_config"):
        import copy
        cfg = copy.deepcopy(server["full_config"])
        cfg["inbounds"] = [
            {"tag": "socks-in", "port": local_socks_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
            {"tag": "http-in", "port": local_http_port, "listen": "127.0.0.1", "protocol": "http", "settings": {}}
        ]
        return cfg

    if server.get("single_outbound"):
        import copy
        ob = copy.deepcopy(server["single_outbound"])
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"tag": "socks-in", "port": local_socks_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
                {"tag": "http-in", "port": local_http_port, "listen": "127.0.0.1", "protocol": "http", "settings": {}}
            ],
            "outbounds": [ob, {"tag": "direct", "protocol": "freedom"}]
        }

    stype = server.get("type", "VLESS").upper()
    
    if stype == "VLESS":
        parsed = server.get("parsed") or parse_vless_uri(server["raw_uri"])
        return vless_to_xray_config(parsed, local_socks_port, local_http_port)
        
    elif stype == "TROJAN":
        p = server.get("parsed")
        host = server["host"]
        port = server["port"]
        password = p["password"]
        sni = p.get("sni") or host
        params = p.get("params", {})
        network = params.get("type", "tcp")
        
        outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": host,
                        "port": port,
                        "password": password
                    }
                ]
            },
            "streamSettings": {
                "network": network,
                "security": "tls",
                "tlsSettings": {
                    "serverName": sni,
                    "allowInsecure": params.get("allowInsecure") in ("1", "true", "True")
                }
            }
        }
        if network == "ws":
            outbound["streamSettings"]["wsSettings"] = {
                "path": params.get("path", "/"),
                "headers": {"Host": params.get("host", sni)}
            }
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"tag": "socks-in", "port": local_socks_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
                {"tag": "http-in", "port": local_http_port, "listen": "127.0.0.1", "protocol": "http", "settings": {}}
            ],
            "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}]
        }
        
    elif stype == "VMESS":
        d = server.get("parsed", {})
        host = server["host"]
        port = server["port"]
        user_id = d.get("id", "")
        net = d.get("net", "tcp")
        tls = d.get("tls", "none")
        sni = d.get("sni") or d.get("host") or host
        
        outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": host,
                        "port": port,
                        "users": [{"id": user_id, "alterId": int(d.get("aid", 0)), "security": "auto"}]
                    }
                ]
            },
            "streamSettings": {
                "network": net,
                "security": tls
            }
        }
        if tls == "tls":
            outbound["streamSettings"]["tlsSettings"] = {"serverName": sni}
        if net == "ws":
            outbound["streamSettings"]["wsSettings"] = {
                "path": d.get("path", "/"),
                "headers": {"Host": d.get("host") or sni}
            }
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"tag": "socks-in", "port": local_socks_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
                {"tag": "http-in", "port": local_http_port, "listen": "127.0.0.1", "protocol": "http", "settings": {}}
            ],
            "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}]
        }

    elif stype == "SHADOWSOCKS":
        p = server.get("parsed", {})
        outbound = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": server["host"],
                        "port": server["port"],
                        "method": p.get("method", "aes-256-gcm"),
                        "password": p.get("password", "")
                    }
                ]
            }
        }
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"tag": "socks-in", "port": local_socks_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
                {"tag": "http-in", "port": local_http_port, "listen": "127.0.0.1", "protocol": "http", "settings": {}}
            ],
            "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}]
        }
        
    raise ValueError(f"Unsupported server protocol: {stype}")


def test_tcp_ping(host: str, port: int, timeout: float = 1.5) -> int | None:
    """
    Measures TCP connection latency in milliseconds.
    Returns latency in ms or None if connection failed / timed out.
    """
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.perf_counter() - t0) * 1000)
    except Exception:
        return None


class SubscriptionManager:
    """
    Manages Happ-style proxy subscriptions and individual servers.
    """
    _instance = None
    
    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = SubscriptionManager()
        return cls._instance

    def __init__(self, data_dir: str = None):
        if not data_dir:
            data_dir = os.path.join(os.getcwd(), "axela_data")
        os.makedirs(data_dir, exist_ok=True)
        self.data_dir = data_dir
        self.file_path = os.path.join(data_dir, "subscriptions.json")
        self.subscriptions = []
        self.active_server_id = None
        self.load()

    def load(self):
        """Loads subscriptions from disk."""
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.subscriptions = data.get("subscriptions", [])
                    self.active_server_id = data.get("active_server_id")
            except Exception as e:
                print(f"Error loading subscriptions: {e}")
                self.subscriptions = []
        else:
            self.subscriptions = []

    def save(self):
        """Saves subscriptions to disk."""
        try:
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump({
                    "subscriptions": self.subscriptions,
                    "active_server_id": self.active_server_id
                }, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"Error saving subscriptions: {e}")

    def fetch_subscription_raw(self, url: str, timeout: int = 15) -> tuple[str, dict]:
        """
        Fetches subscription body and headers from an HTTP/HTTPS or sub:// URL.
        Uses SSL context with verification bypass to ensure compatibility with CDN/custom certs.
        """
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        url = url.strip()
        if url.startswith("sub://"):
            raw = url[len("sub://"):]
            try:
                pad = (4 - len(raw) % 4) % 4
                url = base64.b64decode(raw + "=" * pad).decode("utf-8").strip()
            except Exception:
                url = "https://" + raw
        elif not (url.startswith("http://") or url.startswith("https://")):
            url = "https://" + url

        headers = {
            "User-Agent": "Happ/1.0 (Windows NT 10.0; Win64; x64) v2rayN/6.23 ClashforWindows/0.20.39",
            "Accept": "*/*"
        }
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            content = resp.read().decode("utf-8", errors="replace")
            return content, resp_headers

    def _parse_json_server_profiles(self, item: dict) -> list[dict]:
        """
        Parses an Xray / Sing-box / Happ server configuration JSON object.
        Returns a list of servers: the primary full-config profile plus any individual proxy nodes.
        """
        if not isinstance(item, dict):
            return []
        remarks = item.get("remarks") or item.get("name") or item.get("ps") or "Server"
        outbounds = item.get("outbounds", [])
        proxy_obs = [ob for ob in outbounds if ob.get("protocol") not in ("freedom", "blackhole") and ob.get("type") not in ("direct", "block", "dns")]
        if not proxy_obs:
            return []

        results = []

        main_ob = proxy_obs[0]
        proto = (main_ob.get("protocol") or main_ob.get("type") or "VLESS").upper()
        settings = main_ob.get("settings", {})
        host = ""
        port = 443

        if "vnext" in settings and settings["vnext"]:
            host = settings["vnext"][0].get("address", "")
            port = settings["vnext"][0].get("port", 443)
        elif "servers" in settings and settings["servers"]:
            host = settings["servers"][0].get("address", "")
            port = settings["servers"][0].get("port", 443)
        elif "server" in main_ob:
            host = main_ob.get("server", "")
            port = main_ob.get("server_port", 443)

        stream = main_ob.get("streamSettings", {})
        net = stream.get("network", "tcp")
        sec = stream.get("security", "none")

        bundle_name = f"{remarks} (Авто / Smart)" if len(proxy_obs) > 1 else remarks
        results.append({
            "id": make_stable_server_id(proto, host, port, bundle_name),
            "type": proto,
            "name": bundle_name,
            "host": host,
            "port": port,
            "security": sec,
            "description": f"{net.upper()} + {sec.upper()} [Авто-резерв]" if len(proxy_obs) > 1 else f"{net.upper()} + {sec.upper()}",
            "raw_uri": "",
            "full_config": item
        })

        if len(proxy_obs) > 1:
            for ob in proxy_obs:
                tag = ob.get("tag", "")
                stype = (ob.get("protocol") or ob.get("type") or "VLESS").upper()
                ob_settings = ob.get("settings", {})
                ob_host = ""
                ob_port = 443

                if "vnext" in ob_settings and ob_settings["vnext"]:
                    ob_host = ob_settings["vnext"][0].get("address", "")
                    ob_port = ob_settings["vnext"][0].get("port", 443)
                elif "servers" in ob_settings and ob_settings["servers"]:
                    ob_host = ob_settings["servers"][0].get("address", "")
                    ob_port = ob_settings["servers"][0].get("port", 443)
                elif "server" in ob:
                    ob_host = ob.get("server", "")
                    ob_port = ob.get("server_port", 443)

                ob_stream = ob.get("streamSettings", {})
                ob_net = ob_stream.get("network", "tcp")
                ob_sec = ob_stream.get("security", "none")

                label = "Основной" if "main" in tag else tag.replace("proxy-", "Резерв ")
                node_name = f"{remarks} • {label} [{ob_net.upper()}+{ob_sec.upper()}]"
                results.append({
                    "id": make_stable_server_id(stype, ob_host, ob_port, node_name),
                    "type": stype,
                    "name": node_name,
                    "host": ob_host,
                    "port": ob_port,
                    "security": ob_sec,
                    "description": f"{ob_net.upper()} + {ob_sec.upper()}",
                    "raw_uri": "",
                    "single_outbound": ob
                })

        return results

    def parse_subscription_text(self, text: str, headers: dict = None, default_name: str = "New Subscription") -> dict:
        """
        Parses subscription text and metadata into a Subscription dictionary.
        Supports:
        - Happ JSON format (array of full server profiles)
        - Base64 / plain text lines of proxy links (vless://, trojan://, vmess://, ss://)
        """
        if headers is None:
            headers = {}

        # 1. Profile title from headers or default
        name = headers.get("profile-title", default_name).strip()
        if name.startswith("base64:"):
            try:
                pad = (4 - len(name[7:]) % 4) % 4
                name = base64.b64decode(name[7:] + "=" * pad).decode("utf-8").strip()
            except Exception:
                pass

        userinfo_raw = headers.get("subscription-userinfo", "")
        support_url = headers.get("support-url", "")
        web_page_url = headers.get("profile-web-page-url", "")

        # 2. Decode body
        decoded = decode_subscription_content(text).strip()
        
        servers = []

        # Check if decoded body is JSON (Happ / K13 format)
        if (decoded.startswith("[") and decoded.endswith("]")) or (decoded.startswith("{") and decoded.endswith("}")):
            try:
                json_data = json.loads(decoded)
                if isinstance(json_data, list):
                    for item in json_data:
                        servers.extend(self._parse_json_server_profiles(item))
                elif isinstance(json_data, dict):
                    if "outbounds" in json_data and ("remarks" in json_data or "dns" in json_data or "routing" in json_data):
                        servers.extend(self._parse_json_server_profiles(json_data))
                    elif "outbounds" in json_data:
                        for ob in json_data["outbounds"]:
                            servers.extend(self._parse_json_server_profiles({"remarks": ob.get("tag", "Server"), "outbounds": [ob]}))
            except Exception as e:
                print(f"JSON parsing fallback: {e}")

        # If not JSON or no servers from JSON, parse line by line
        if not servers:
            for line in decoded.splitlines():
                line = line.strip()
                if not line:
                    continue
                    
                # Happ metadata lines inside body
                if line.startswith("#"):
                    clean = line[1:].strip()
                    if clean.startswith("profile-title:"):
                        candidate_name = clean.split(":", 1)[1].strip()
                        if candidate_name.startswith("base64:"):
                            try:
                                pad = (4 - len(candidate_name[7:]) % 4) % 4
                                candidate_name = base64.b64decode(candidate_name[7:] + "=" * pad).decode("utf-8").strip()
                            except Exception:
                                pass
                        if candidate_name:
                            name = candidate_name
                    elif clean.startswith("subscription-userinfo:"):
                        userinfo_raw = clean.split(":", 1)[1].strip()
                    elif clean.startswith("support-url:"):
                        support_url = clean.split(":", 1)[1].strip()
                    elif clean.startswith("profile-web-page-url:"):
                        web_page_url = clean.split(":", 1)[1].strip()
                    continue
                    
                # Proxy links
                srv = parse_server_uri(line)
                if srv:
                    servers.append(srv)

        userinfo = parse_userinfo_header(userinfo_raw) if userinfo_raw else {
            "used_gb": 0,
            "total_gb": 0,
            "expire_date": "Unlimited"
        }

        return {
            "id": make_stable_sub_id("", name),
            "name": name,
            "userinfo": userinfo,
            "support_url": support_url,
            "web_page_url": web_page_url,
            "servers": servers,
            "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        }

    def add_subscription_url(self, url: str, custom_name: str = None) -> tuple[bool, str, dict | None]:
        """
        Fetches and adds a subscription by URL.
        """
        try:
            content, headers = self.fetch_subscription_raw(url)
        except Exception as e:
            return False, f"Failed to download subscription: {e}", None

        sub = self.parse_subscription_text(content, headers, default_name=custom_name or "Happ Subscription")
        sub["url"] = url
        sub["id"] = make_stable_sub_id(url, sub["name"])
        if custom_name:
            sub["name"] = custom_name

        if not sub["servers"]:
            return False, "Subscription downloaded but no supported servers (VLESS/Trojan/VMess/SS) found.", None

        # Check if subscription with this URL already exists -> update it
        existing_idx = next((i for i, s in enumerate(self.subscriptions) if s.get("url") == url), -1)
        if existing_idx >= 0:
            self.subscriptions[existing_idx] = sub
        else:
            self.subscriptions.append(sub)

        self.save()
        return True, f"Loaded {len(sub['servers'])} servers from '{sub['name']}'", sub

    def add_subscription_text(self, text: str, name: str = "Imported Subscription") -> tuple[bool, str, dict | None]:
        """
        Adds a subscription from raw text / Base64.
        """
        sub = self.parse_subscription_text(text, default_name=name)
        sub["url"] = ""

        if not sub["servers"]:
            return False, "No valid proxy servers found in the provided text.", None

        self.subscriptions.append(sub)
        self.save()
        return True, f"Imported {len(sub['servers'])} servers into '{sub['name']}'", sub

    def update_subscription(self, sub_id: str) -> tuple[bool, str]:
        """
        Re-fetches and updates an existing subscription by its ID.
        """
        sub = next((s for s in self.subscriptions if s["id"] == sub_id), None)
        if not sub:
            return False, "Subscription not found."
        url = sub.get("url")
        if not url:
            return False, "This subscription has no URL (manually imported)."

        try:
            content, headers = self.fetch_subscription_raw(url)
            updated = self.parse_subscription_text(content, headers, default_name=sub["name"])
            sub["servers"] = updated["servers"]
            sub["userinfo"] = updated["userinfo"]
            sub["updated_at"] = updated["updated_at"]
            if updated.get("support_url"):
                sub["support_url"] = updated["support_url"]
            if updated.get("web_page_url"):
                sub["web_page_url"] = updated["web_page_url"]
            self.save()
            return True, f"Updated: {len(sub['servers'])} servers found."
        except Exception as e:
            return False, f"Update failed: {e}"

    def delete_subscription(self, sub_id: str) -> bool:
        """Deletes a subscription by ID."""
        orig_len = len(self.subscriptions)
        self.subscriptions = [s for s in self.subscriptions if s["id"] != sub_id]
        if len(self.subscriptions) != orig_len:
            self.save()
            return True
        return False

    def find_server(self, server_id: str = None, server_name: str = None) -> tuple[dict | None, dict | None]:
        """
        Finds a server across all subscriptions by its server ID or name.
        Returns: (server_dict, subscription_dict)
        """
        # 1. Exact ID match
        if server_id:
            for sub in self.subscriptions:
                for srv in sub.get("servers", []):
                    if srv.get("id") == server_id:
                        return srv, sub

        # 2. Name match fallback
        if server_name:
            for sub in self.subscriptions:
                for srv in sub.get("servers", []):
                    if srv.get("name") == server_name or server_name in srv.get("name", ""):
                        return srv, sub

        # 3. First server of first subscription
        for sub in self.subscriptions:
            if sub.get("servers"):
                return sub["servers"][0], sub

        return None, None

    def ping_all_servers_for_sub(self, sub_id: str, callback=None):
        """
        Pings all servers in a subscription concurrently.
        """
        sub = next((s for s in self.subscriptions if s["id"] == sub_id), None)
        if not sub or not sub.get("servers"):
            return

        def _worker(srv):
            ping = test_tcp_ping(srv["host"], srv["port"])
            srv["ping"] = ping
            if callback:
                callback(srv["id"], ping)
            return srv["id"], ping

        with ThreadPoolExecutor(max_workers=10) as executor:
            list(executor.map(_worker, sub["servers"]))
            
        self.save()
