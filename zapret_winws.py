"""
Windows Zapret (winws2.exe) service for Axela stealth browser.

The winws2 binaries are EMBEDDED in bin/zapret2 (a real copy inside the
browser folder, not a link to any external zapret installation).
It runs winws2.exe (DPI bypass via WinDivert) as an elevated system-level
process. Requires admin rights (UAC prompt) because WinDivert loads a
kernel driver. The browser itself stays with NoProxy: winws bypasses DPI
transparently at the network layer.
"""
import os
import subprocess
import ctypes
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ZAPRET_DIR = os.path.join(BASE_DIR, "bin", "zapret2")
EXCLUDE_FILE = os.path.join(ZAPRET_DIR, "exclude.txt")


def is_available() -> bool:
    return os.path.isfile(os.path.join(ZAPRET_DIR, "winws2.exe"))


def _refresh_exclude_file(exceptions_file: str):
    """Copy the browser's exception list into the embedded zapret folder."""
    try:
        os.makedirs(ZAPRET_DIR, exist_ok=True)
        if exceptions_file and os.path.isfile(exceptions_file):
            with open(exceptions_file, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        else:
            lines = []
        with open(EXCLUDE_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(set(lines))))
        return True
    except OSError as e:
        print(f"Zapret: failed to write exclude list: {e}")
        return False


def _elevated_run(cmdline_exe: str, args: str):
    """Run elevated (UAC prompt) without a console window blocking Python."""
    params = f'"{cmdline_exe}" {args}'
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", cmdline_exe, args, ZAPRET_DIR, 0)
    return r  # >32 means started


def is_running() -> bool:
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq winws2.exe", "/NH"],
            capture_output=True, text=True, timeout=10,
            creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0))
        ).stdout or ""
        return "winws2.exe" in out.lower()
    except (OSError, subprocess.SubprocessError):
        return False


def start(exceptions_file: str = None) -> tuple[bool, str]:
    if not is_available():
        return False, "Встроенный winws2 не найден (bin\\zapret2).\n"
    if is_running():
        return True, "Zapret уже запущен."
    _refresh_exclude_file(exceptions_file)

    d = ZAPRET_DIR
    wf = os.path.join(d, "windivert.filter")
    fake = os.path.join(d, "fake")
    lua = os.path.join(d, "lua")
    P = lambda n: os.path.join(wf, f"windivert_part.{n}.txt")
    B = lambda n: os.path.join(fake, n)

    exe = os.path.join(d, "winws2.exe")
    args = " ".join([
        "--wf-tcp-out=80,443 --wf-udp-out=443",
        f'--wf-raw-part=@"{P("discord_media")}"',
        f'--wf-raw-part=@"{P("stun")}"',
        f'--wf-raw-part=@"{P("wireguard")}"',
        f'--wf-raw-part=@"{P("quic_initial_ietf")}"',
        # Profile 1: HTTP
        f'--filter-tcp=80 --filter-l7=http --out-range=-d10 '
        f'--payload=http_req '
        f'--lua-desync=fake:blob=fake_default_http:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:tcp_md5 '
        f'--lua-desync=fakedsplit:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:tcp_md5 '
        f'--hostlist-exclude=@"{EXCLUDE_FILE}" '
        f'--new',
        # Profile 2: TLS with YouTube-ish google SNI fake
        f'--filter-tcp=443 --filter-l7=tls --out-range=-d10 '
        f'--payload=tls_client_hello '
        f'--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=11:tls_mod=rnd,rndsni,dupsid '
        f'--lua-desync=multidisorder:pos=1,midsld '
        f'--hostlist-exclude=@"{EXCLUDE_FILE}" '
        f'--new',
        # Profile 3: TLS generic
        f'--filter-tcp=443 --filter-l7=tls --out-range=-d10 '
        f'--payload=tls_client_hello '
        f'--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 '
        f'--lua-desync=multidisorder:pos=midsld '
        f'--new',
        # Profile 4: QUIC default
        f'--filter-udp=443 --filter-l7=quic --out-range=-d10 '
        f'--payload=quic_initial '
        f'--lua-desync=fake:blob=fake_default_quic:repeats=11 '
        f'--new',
        # Profile 5: QUIC google fake
        f'--filter-udp=443 --filter-l7=quic --out-range=-d10 '
        f'--payload=quic_initial '
        f'--lua-desync=fake:blob=@"{B("quic_initial_www_google_com.bin")}":repeats=11 '
        f'--new',
        # Profile 6: wireguard / stun / discord
        f'--filter-l7=wireguard,stun,discord '
        f'--payload=wireguard_initiation,wireguard_cookie,stun,discord_ip_discovery '
        f'--lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=2',
    ])

    # cmd.exe wrapper keeps winws2 detached from the browser process.
    cbat = os.path.join(d, "_start_zapret.cmd")
    try:
        with open(cbat, "w", encoding="utf-8") as f:
            f.write('@echo off\r\ncd /d "%~dp0"\r\nstart "" winws2.exe ' + args + "\r\n")
    except OSError as e:
        return False, f"Не удалось создать launcher: {e}"

    r = _elevated_run("cmd.exe", f'/c "{cbat}"')
    if r <= 32:
        return False, f"Не удалось запустить с правами администратора (код {r}). Нажмите «Да» в окне UAC."
    import time
    time.sleep(1.5)
    if not is_running():
        return False, "winws2 запустился и сразу завершился. Проверьте стратегию или права администратора."
    return True, "Zapret (winws2) запущен как системный DPI bypass."


def stop() -> tuple[bool, str]:
    if not is_running():
        return True, "Zapret уже остановлен."
    # Elevate a taskkill
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", "taskkill.exe", "/F /IM winws2.exe /T", None, 0)
    import time
    for _ in range(10):
        time.sleep(0.5)
        if not is_running():
            return True, "Zapret (winws2) остановлен."
    return False, f"Не удалось остановить winws2 (код {r}). Закройте процесс вручную."
