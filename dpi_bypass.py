import socket
import select
import threading
import time
import os
import sys
import re

DEFAULT_EXCLUDED_DOMAINS = [
    "pusher.com", "live-video.net", "ttvnw.net", "twitch.tv",
    "mail.ru", "citilink.ru", "yandex.com", "yandex.net", "yandex.ru",
    "ya.ru", "dzen.ru", "vk.com", "userapi.com", "vk-cdn.net",
    "sberbank.ru", "sber.ru", "tbank.ru", "tinkoff.ru", "vtb.ru",
    "alfabank.ru", "gosuslugi.ru", "nalog.gov.ru", "cbr.ru", "mos.ru",
    "ozon.ru", "wildberries.ru", "avito.ru", "kinopoisk.ru", "rutube.ru",
    "steamcommunity.com", "steampowered.com", "epicgames.com", "battle.net"
]

def normalize_domain(host: str) -> str:
    host = host.strip().lower()
    if ":" in host:
        host = host.split(":", 1)[0]
    return host.rstrip(".")

def host_matches_rules(host: str, rules: set[str]) -> bool:
    host = normalize_domain(host)
    if host in rules:
        return True
    parts = host.split(".")
    for i in range(1, len(parts)):
        sub = ".".join(parts[i:])
        if sub in rules:
            return True
    return False


# ---------------------------------------------------------------------------
# Independent DNS resolution (bypasses system DNS and any virtual filter
# adapter installed in ncpa.cpl that hijacks/limits domain resolution).
# Raw UDP DNS queries are sent straight to public resolvers.
# ---------------------------------------------------------------------------

DNS_RESOLVERS = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
_dns_cache: dict[str, tuple[float, str]] = {}
_dns_cache_lock = threading.Lock()
DNS_CACHE_TTL = 600.0  # seconds


def _build_dns_query(name: str, qid: int) -> bytes:
    import struct
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q = b""
    try:
        for p in name.split("."):
            if not p:
                continue
            try:
                q += bytes([len(p)]) + p.encode("idna")
            except (UnicodeError, ValueError):
                q += bytes([len(p)]) + p.encode("ascii", errors="replace")
    except Exception:
        return None
    q += b"\x00"
    # A record + IN
    return header + q + struct.pack(">HH", 1, 1)


def _parse_dns_response(data: bytes, qid: int) -> str | None:
    import struct
    try:
        if len(data) < 12:
            return None
        rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
        if rid != qid or not an:
            return None
        # skip question section
        i = 12
        for _ in range(qd):
            while True:
                l = data[i]
                i += 1
                if l == 0:
                    break
                i += l
            i += 4
        # parse answers
        for _ in range(an):
            # name (possibly compressed)
            if data[i] & 0xC0:
                i += 2
            else:
                while True:
                    l = data[i]
                    i += 1
                    if l == 0:
                        break
                    i += l
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                return ".".join(str(b) for b in data[i:i + 4])
            i += rdlen
    except (IndexError, struct.error):
        return None
    return None


def resolve_host_public(host: str, timeout: float = 2.5) -> str | None:
    """Resolve `host` using public DNS servers directly, bypassing the OS resolver."""
    import struct
    host = normalize_domain(host)
    if not host or re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return host
    now = time.time()
    with _dns_cache_lock:
        cached = _dns_cache.get(host)
        if cached and cached[0] > now:
            return cached[1]
    for resolver in DNS_RESOLVERS:
        try:
            qid = int(time.time() * 1000) & 0xFFFF
            query = _build_dns_query(host, qid)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            try:
                s.sendto(query, (resolver, 53))
                while True:
                    data, _ = s.recvfrom(4096)
                    ip = _parse_dns_response(data, qid)
                    if ip:
                        with _dns_cache_lock:
                            _dns_cache[host] = (now + DNS_CACHE_TTL, ip)
                        return ip
            finally:
                try:
                    s.close()
                except OSError:
                    pass
        except (OSError, struct.error):
            continue
    return None


class DpiBypassServer:
    """
    Built-in pure-Python DPI bypass proxy.
    Requires NO external .exe, NO admin rights, and NO kernel drivers.
    Operates as a local HTTP CONNECT proxy that fragments TLS ClientHello
    packets across TCP segments, evading Deep Packet Inspection (DPI)
    for blocked sites (YouTube, Discord, etc.) while allowing user-defined
    allowed/excluded domains to connect directly.
    """
    def __init__(self, host: str = "127.0.0.1", port: int = 10825, exceptions_file: str = None, bypass_enabled: bool = True):
        self.host = host
        self.port = port
        self.exceptions_file = exceptions_file
        self.exceptions: set[str] = set()
        self.bypass_enabled = bool(bypass_enabled)
        self.running = False
        self.server_sock = None
        self.thread = None
        self._lock = threading.Lock()
        self.load_exceptions()

    def load_exceptions(self):
        with self._lock:
            rules = set(d.lower() for d in DEFAULT_EXCLUDED_DOMAINS)
            target_path = self.exceptions_file
            if not target_path or not os.path.isfile(target_path):
                base_dir = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
                cand = os.path.join(base_dir, "bin", "exclude.txt")
                if os.path.isfile(cand):
                    target_path = cand
            if target_path and os.path.isfile(target_path):
                try:
                    with open(target_path, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip().lower()
                            if line and not line.startswith("#"):
                                rules.add(normalize_domain(line))
                except OSError as e:
                    print(f"[DpiBypass] Error reading exceptions file: {e}")
            self.exceptions = rules

    def save_exceptions(self, new_rules: list[str] | set[str]):
        with self._lock:
            cleaned = sorted(list(set(normalize_domain(r) for r in new_rules if r.strip() and not r.startswith("#"))))
            self.exceptions = set(cleaned)
            if self.exceptions_file:
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(self.exceptions_file)), exist_ok=True)
                    with open(self.exceptions_file, "w", encoding="utf-8") as f:
                        for r in cleaned:
                            f.write(f"{r}\n")
                except OSError as e:
                    print(f"[DpiBypass] Error saving exceptions: {e}")

    def get_exceptions_list(self) -> list[str]:
        with self._lock:
            return sorted(list(self.exceptions))

    def is_running(self) -> bool:
        return self.running and self.server_sock is not None

    def start(self) -> bool:
        if self.is_running():
            return True
        try:
            self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_sock.bind((self.host, self.port))
            self.server_sock.listen(128)
            self.server_sock.settimeout(1.0)
            self.running = True
            self.thread = threading.Thread(target=self._accept_loop, daemon=True, name="DpiBypassServer")
            self.thread.start()
            print(f"[DpiBypass] Pure-Python DPI bypass server listening on {self.host}:{self.port}")
            return True
        except Exception as e:
            print(f"[DpiBypass] Failed to start server on {self.host}:{self.port}: {e}")
            self.running = False
            if self.server_sock:
                try:
                    self.server_sock.close()
                except Exception:
                    pass
                self.server_sock = None
            return False

    def stop(self):
        self.running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
            self.server_sock = None
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=1.0)
        print("[DpiBypass] Server stopped.")

    def _accept_loop(self):
        while self.running:
            try:
                client_sock, _ = self.server_sock.accept()
                threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True).start()
            except socket.timeout:
                continue
            except Exception:
                if not self.running:
                    break
                time.sleep(0.05)

    def _resolve_target(self, host: str, is_excluded: bool) -> str:
        """Resolve the target host. Excluded/allowed sites use the system resolver;
        everything else is resolved via public DNS directly, bypassing any
        DNS-level restriction imposed by a virtual network adapter (ncpa.cpl)."""
        if is_excluded:
            return host
        ip = resolve_host_public(host)
        return ip or host

    def _handle_client(self, client_sock: socket.socket):
        remote_sock = None
        try:
            client_sock.settimeout(8.0)
            req_data = b""
            while b"\r\n\r\n" not in req_data and len(req_data) < 65536:
                chunk = client_sock.recv(4096)
                if not chunk:
                    client_sock.close()
                    return
                req_data += chunk

            first_line = req_data.split(b"\r\n")[0].decode("latin1", errors="replace")
            parts = first_line.split(" ")
            if len(parts) < 2:
                client_sock.close()
                return

            method = parts[0].upper()
            target = parts[1]

            if method == "CONNECT":
                # HTTPS Tunnel
                if ":" in target:
                    thost, tport_str = target.split(":", 1)
                    try:
                        tport = int(tport_str)
                    except ValueError:
                        tport = 443
                else:
                    thost = target
                    tport = 443

                thost = thost.strip("[]")
                is_excluded = host_matches_rules(thost, self.exceptions)

                remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                remote_sock.settimeout(10.0)
                raddr = self._resolve_target(thost, is_excluded)
                remote_sock.connect((raddr, tport))
                remote_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                # Send 200 Connection Established
                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

                # Receive TLS ClientHello from browser
                client_sock.settimeout(10.0)
                hello_data = client_sock.recv(16384)
                if hello_data:
                    # Apply TCP segmentation desync if not in excluded list
                    if not is_excluded and len(hello_data) > 5 and hello_data[0] == 0x16:
                        # Split TLS record across two TCP packets:
                        # 2 bytes header, then 5ms delay, then remainder
                        split_pos = 2
                        remote_sock.sendall(hello_data[:split_pos])
                        time.sleep(0.005)
                        remote_sock.sendall(hello_data[split_pos:])
                    else:
                        remote_sock.sendall(hello_data)

                self._tunnel(client_sock, remote_sock)

            else:
                # Direct HTTP (GET, POST, etc.)
                m = re.search(r"http://([^/]+)(.*)", target, re.IGNORECASE)
                if m:
                    host_part = m.group(1)
                    path_part = m.group(2) or "/"
                    if ":" in host_part:
                        thost, tport_str = host_part.split(":", 1)
                        tport = int(tport_str)
                    else:
                        thost, tport = host_part, 80
                    new_first_line = f"{method} {path_part} {parts[2] if len(parts) > 2 else 'HTTP/1.1'}".encode("latin1")
                    req_data = new_first_line + b"\r\n" + req_data.split(b"\r\n", 1)[1]
                else:
                    # Look for Host header
                    host_match = re.search(rb"\r\nHost:\s*([^\r\n:]+)(?::(\d+))?", req_data, re.IGNORECASE)
                    if host_match:
                        thost = host_match.group(1).decode("latin1")
                        tport = int(host_match.group(2)) if host_match.group(2) else 80
                    else:
                        client_sock.close()
                        return

                thost = thost.strip("[]")
                is_excluded = host_matches_rules(thost, self.exceptions)

                remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                remote_sock.settimeout(10.0)
                raddr = self._resolve_target(thost, is_excluded)
                remote_sock.connect((raddr, tport))
                remote_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                if not is_excluded and len(req_data) > 4:
                    # Fragment HTTP request line
                    remote_sock.sendall(req_data[:2])
                    time.sleep(0.005)
                    remote_sock.sendall(req_data[2:])
                else:
                    remote_sock.sendall(req_data)

                self._tunnel(client_sock, remote_sock)

        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except Exception:
                pass
            if remote_sock:
                try:
                    remote_sock.close()
                except Exception:
                    pass

    def _tunnel(self, s1: socket.socket, s2: socket.socket):
        s1.setblocking(False)
        s2.setblocking(False)
        sockets = [s1, s2]
        while self.running:
            try:
                rlist, _, xlist = select.select(sockets, [], sockets, 30.0)
            except Exception:
                break
            if xlist or not rlist:
                break
            for s in rlist:
                other = s2 if s is s1 else s1
                try:
                    data = s.recv(65536)
                    if not data:
                        return
                    other.sendall(data)
                except Exception:
                    return
