import sys
import os
import json
import urllib.parse
import subprocess
import socket
import atexit
import shutil
import time

def parse_vless_uri(uri: str) -> dict:
    """
    Parses a VLESS URI into structured components.
    Format: vless://uuid@host:port?params#tag
    """
    uri = uri.strip()
    if not uri.startswith("vless://"):
        raise ValueError("Invalid VLESS link: must start with 'vless://'")
    
    raw = uri[len("vless://"):]
    tag = ""
    if "#" in raw:
        raw, tag = raw.split("#", 1)
        tag = urllib.parse.unquote(tag)
    
    query = ""
    if "?" in raw:
        raw, query = raw.split("?", 1)
    
    if "@" not in raw:
        raise ValueError("Invalid VLESS link: missing user UUID (format: vless://uuid@host:port)")
    
    uuid, host_port = raw.split("@", 1)
    uuid = uuid.strip()
    if not uuid:
        raise ValueError("Invalid VLESS link: empty UUID")
    
    if host_port.startswith("["):
        # IPv6 address like [2001:db8::1]:443
        if "]:" not in host_port:
            raise ValueError("Invalid VLESS link: invalid IPv6 host/port format")
        host_part, port_str = host_port.rsplit(":", 1)
        host = host_part.strip("[]")
    else:
        if ":" not in host_port:
            raise ValueError("Invalid VLESS link: missing port (format: vless://uuid@host:port)")
        host, port_str = host_port.rsplit(":", 1)
    
    host = host.strip()
    try:
        port = int(port_str.strip())
    except ValueError:
        raise ValueError(f"Invalid VLESS link: invalid port '{port_str}'")
    
    params_raw = urllib.parse.parse_qs(query)
    params = {k: v[0] for k, v in params_raw.items()}
    
    return {
        "uuid": uuid,
        "host": host,
        "port": port,
        "tag": tag,
        "params": params,
        "raw_uri": uri
    }


def vless_to_xray_config(parsed: dict, local_socks_port: int = 10808, local_http_port: int = 10809) -> dict:
    """
    Converts parsed VLESS parameters into an Xray-core configuration dict.
    """
    uuid = parsed["uuid"]
    host = parsed["host"]
    port = parsed["port"]
    p = parsed["params"]
    
    network = (p.get("type") or p.get("network") or "tcp").lower()
    security = (p.get("security") or "none").lower()
    flow = p.get("flow", "")
    sni = p.get("sni") or p.get("serverName") or host
    fp = p.get("fp") or p.get("fingerprint") or "chrome"
    encryption = p.get("encryption", "none")
    
    user_obj = {
        "id": uuid,
        "encryption": encryption
    }
    if flow:
        user_obj["flow"] = flow
        
    outbound = {
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [user_obj]
                }
            ]
        },
        "streamSettings": {
            "network": network,
            "security": security
        }
    }
    
    stream = outbound["streamSettings"]
    
    # Security layer
    if security == "reality":
        pbk = p.get("pbk") or p.get("publicKey", "")
        sid = p.get("sid") or p.get("shortId", "")
        spx = p.get("spx") or p.get("spiderX", "")
        stream["realitySettings"] = {
            "show": False,
            "fingerprint": fp,
            "serverName": sni,
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": spx
        }
    elif security == "tls":
        alpn_raw = p.get("alpn", "")
        tls_settings = {
            "serverName": sni,
            "allowInsecure": p.get("allowInsecure") in ("1", "true", "True"),
            "fingerprint": fp
        }
        if alpn_raw:
            tls_settings["alpn"] = [x.strip() for x in alpn_raw.split(",") if x.strip()]
        stream["tlsSettings"] = tls_settings
        
    # Transport layer
    if network == "ws":
        ws_path = p.get("path", "/")
        ws_host = p.get("host") or sni
        stream["wsSettings"] = {
            "path": ws_path,
            "headers": {"Host": ws_host}
        }
    elif network == "grpc":
        service_name = p.get("serviceName", "")
        stream["grpcSettings"] = {
            "serviceName": service_name,
            "multiMode": p.get("mode") == "multi"
        }
    elif network in ("http", "h2"):
        stream["httpSettings"] = {
            "path": p.get("path", "/"),
            "host": [p.get("host") or sni]
        }
        
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "port": local_socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True}
            },
            {
                "tag": "http-in",
                "port": local_http_port,
                "listen": "127.0.0.1",
                "protocol": "http",
                "settings": {}
            }
        ],
        "outbounds": [
            outbound,
            {"tag": "direct", "protocol": "freedom"}
        ]
    }
    return config


def find_free_port(start_port: int = 10808) -> int:
    """Finds an unused TCP port starting from start_port."""
    for port in range(start_port, start_port + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return start_port


def get_xray_binary_path() -> str | None:
    """
    Finds the xray.exe binary in various candidate locations.
    """
    candidate_dirs = []
    
    # PyInstaller frozen bundle directory
    if getattr(sys, "frozen", False):
        if hasattr(sys, "_MEIPASS"):
            candidate_dirs.append(os.path.join(sys._MEIPASS, "bin"))
        candidate_dirs.append(os.path.join(os.path.dirname(sys.executable), "bin"))
        candidate_dirs.append(os.path.dirname(sys.executable))
        
    # Script directory
    base_dir = os.path.dirname(os.path.abspath(__file__))
    candidate_dirs.append(os.path.join(base_dir, "bin"))
    candidate_dirs.append(base_dir)
    
    # Current working directory
    candidate_dirs.append(os.path.join(os.getcwd(), "bin"))
    candidate_dirs.append(os.getcwd())
    
    for d in candidate_dirs:
        exe = os.path.join(d, "xray.exe")
        if os.path.isfile(exe):
            return exe
            
    # System PATH
    which_xray = shutil.which("xray.exe") or shutil.which("xray")
    if which_xray:
        return which_xray
        
    return None


def download_xray_binary(target_dir: str = None) -> tuple[bool, str]:
    """
    Downloads and extracts Xray-core for Windows 64-bit from GitHub releases.
    """
    import urllib.request
    import zipfile
    import io

    if not target_dir:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        target_dir = os.path.join(base_dir, "bin")

    os.makedirs(target_dir, exist_ok=True)
    
    try:
        # Fetch latest release asset
        api_url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
        req = urllib.request.Request(api_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
        
        download_url = None
        for asset in data.get("assets", []):
            if "windows-64" in asset.get("name", "") and asset.get("name", "").endswith(".zip"):
                download_url = asset.get("browser_download_url")
                break
                
        if not download_url:
            download_url = "https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-windows-64.zip"

        dl_req = urllib.request.Request(download_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(dl_req, timeout=60) as resp:
            content = resp.read()

        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            zf.extractall(target_dir)

        exe_path = os.path.join(target_dir, "xray.exe")
        if os.path.isfile(exe_path):
            return True, exe_path
        return False, "xray.exe not found in extracted archive"
    except Exception as e:
        return False, str(e)


def ensure_xray_binary() -> tuple[bool, str]:
    """Ensures xray.exe is available, downloading it if necessary."""
    path = get_xray_binary_path()
    if path:
        return True, path
    return download_xray_binary()


class VlessService:
    """
    Manages the lifecycle of an Xray background process running VLESS.
    """
    _instance = None
    
    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = VlessService()
        return cls._instance

    def __init__(self):
        self.process = None
        self.active_vless_key = None
        self.local_socks_port = 10808
        self.local_http_port = 10809
        self.config_file = None
        atexit.register(self.stop)

    def is_running(self) -> bool:
        if self.process is not None:
            if self.process.poll() is None:
                return True
            self.process = None
        return False

    def start(self, target, data_dir: str = None) -> tuple[bool, str, int]:
        """
        Starts the Xray-core process with the given VLESS URI or server dictionary.
        Target can be a URI string (vless://, trojan://, vmess://, etc.) or a server dict.
        Returns: (success: bool, message: str, socks_port: int)
        """
        # Stop any existing process first
        self.stop()
        
        xray_ok, xray_res = ensure_xray_binary()
        if not xray_ok:
            return False, f"Xray-core executable not available: {xray_res}", 0
        xray_exe = xray_res

        # Find free local ports for inbounds
        self.local_socks_port = find_free_port(10808)
        self.local_http_port = find_free_port(self.local_socks_port + 1)

        tag = "Proxy"
        try:
            if isinstance(target, dict):
                import subscription_manager
                xray_config = subscription_manager.server_to_xray_config(target, self.local_socks_port, self.local_http_port)
                tag = target.get("name") or f"{target.get('host')}:{target.get('port')}"
                raw_uri = target.get("raw_uri", "")
            elif isinstance(target, str):
                raw_uri = target.strip()
                if raw_uri.startswith("vless://"):
                    parsed = parse_vless_uri(raw_uri)
                    xray_config = vless_to_xray_config(parsed, self.local_socks_port, self.local_http_port)
                    tag = parsed.get("tag") or f"{parsed['host']}:{parsed['port']}"
                else:
                    import subscription_manager
                    srv = subscription_manager.parse_server_uri(raw_uri)
                    if not srv:
                        return False, f"Unsupported or invalid proxy link format: {raw_uri[:30]}...", 0
                    xray_config = subscription_manager.server_to_xray_config(srv, self.local_socks_port, self.local_http_port)
                    tag = srv.get("name") or f"{srv.get('host')}:{srv.get('port')}"
            else:
                return False, "Invalid target type for VlessService", 0
        except Exception as e:
            return False, f"Failed to generate Xray config: {e}", 0

        # Save config file
        if not data_dir:
            data_dir = os.path.join(os.getcwd(), "axela_data")
        os.makedirs(data_dir, exist_ok=True)
        self.config_file = os.path.join(data_dir, "xray_vless_config.json")
        
        with open(self.config_file, "w", encoding="utf-8") as f:
            json.dump(xray_config, f, indent=2)

        # Test configuration with xray -test
        creation_flags = 0x08000000 if sys.platform == "win32" else 0 # CREATE_NO_WINDOW
        test_run = subprocess.run(
            [xray_exe, "-test", "-config", self.config_file],
            capture_output=True,
            text=True,
            creationflags=creation_flags
        )
        if test_run.returncode != 0:
            err = (test_run.stderr or test_run.stdout or "Configuration test failed").strip()
            return False, f"Xray configuration validation error: {err}", 0

        # Launch Xray process
        try:
            self.process = subprocess.Popen(
                [xray_exe, "run", "-config", self.config_file],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=creation_flags
            )
        except Exception as e:
            return False, f"Failed to launch Xray process: {e}", 0

        # Wait briefly to confirm process doesn't exit immediately on error
        time.sleep(0.5)
        if self.process.poll() is not None:
            _, stderr = self.process.communicate()
            err_msg = stderr.decode("utf-8", errors="replace").strip()
            self.process = None
            return False, f"Xray process failed to start: {err_msg}", 0

        self.active_vless_key = raw_uri
        return True, f"Connected to {tag}", self.local_socks_port

    def stop(self):
        """Stops the Xray process if running."""
        if self.process is not None:
            try:
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=1)
            except Exception as e:
                print(f"Error stopping Xray: {e}")
            finally:
                self.process = None
        self.active_vless_key = None
