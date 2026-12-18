#!/usr/bin/env python3
"""VERA-Connect – keeps the WireGuard tunnel of a Windows computer configured, connected and up to date.

    VERA-Connect-Setup.exe                                         install (asks for the address of VERA)
    VERA-Connect-Setup.exe /S URL=https://<VERA_EXTERN> ENROLLKEY=vk_… UPDATEURL=https://<UPDATE_URL> [UPDATEKEY=…] [UMAENROLL=uk_…] [TUNNEL=…]
        UPDATEKEY = public signing key of UMA (pinned on first contact if empty), UMAENROLL = enrolment key of UMA
        (approves this computer in UMA at once – without it the computer waits there for approval)
    vera-connect.exe install --url … [--enroll-key …] [--update-url …] [--update-key …] [--uma-enroll …] [--tunnel …] [--silent]
    vera-connect.exe uninstall | status | version | configure | tray | gui
    vera-connect.exe run [--data DIR] [--simulate]              foreground (the service runs this); --simulate = no WireGuard changes
    vera-connect.exe tunnel list|import FILE|import-qr IMAGE|connect|disconnect|default|rename|delete …   (administrator)
    vera-connect.exe tunnel home NAME on|off [--networks 192.168.99.0/24] [--check host:port]             (administrator)
    vera-connect.exe tunnel auto NAME on|off · tunnel found · tunnel adopt NAME|all [--auto] [--store]     (administrator)
    vera-connect.exe backup create|list|restore ID|delete ID                                            (administrator)
    vera-connect.exe qr-decode IMAGE                                                                    (any user)

What the service (LocalSystem) does:
  1. device identity: machine id (SMBIOS UUID + MachineGuid + BIOS serial, hashed) and an Ed25519 device key (DPAPI)
  2. POST <VERA>/client/enroll → unknown computers wait in VERA for approval (checks again every minute)
  3. approved → fetch the configuration, keep an encrypted copy, install WireGuard if missing (official MSI, signature checked),
     register the tunnel as a Windows service, switch off WireGuard's own tray/manager
  4. watchdog every 30 s: tunnel missing → restore, no handshake for 3 min → restart (with growing pauses)
  5. VERA changes the configuration (new keys, networks) → new configuration is installed automatically
  6. daily: newer WireGuard → install; every 6 h: newer VERA-Connect in UMA (signed) → update itself
Since 1.2: several tunnels – the one from VERA plus own ones (import of a .conf, a QR code image, by hand, from a backup).
Each can be connected on its own; the default tunnel connects after a restart of Windows. Only one tunnel at a time may take
all traffic (0.0.0.0/0). The window (`gui`) shows every tunnel live (handshake, endpoint, transfer with rate graph) and
manages them; changes go to the service as commands in cmd\\ (administrators only). Backups: tunnels + settings,
sealed with a passphrase, stored in VERA (/client/backup/*), with a list of versions and restore.
Since 1.7: existing WireGuard tunnels of the computer (WireGuard for Windows) are found and can be taken over, each tunnel
can connect automatically whenever the computer is outside its home network, home detection works for every tunnel
(VERA, own check address, DNS of the tunnel + learned router), tunnels can be kept as profiles in VERA for this computer
and profiles of other computers can be taken over with the password of a VERA administrator.
Since 1.3: home network detection – a tunnel pauses while an active adapter (not WireGuard) has an address in a network the
tunnel reaches (AllowedIPs or own list) and VERA answers directly through that adapter with its known instance id
(or an own check address answers); it reconnects when the network is left.
The user may disconnect in the tray (the VERA tunnel only if VERA allows it); it stays off until "Verbinden" or the next restart.
Standard library only (+ ed25519.py). Windows: service "VeraConnect", data in C:\\ProgramData\\VERA-Connect.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import ed25519
import netdetect
import wgconf

VERSION = "1.7.2"
PROGRAM = "vera-connect"                         # key of the program in UMA
APP = "VERA-Connect"
SERVICE = "VeraConnect"
WIN = os.name == "nt"
NOWIN = 0x08000000 if WIN else 0
STOP = threading.Event()
COMPILED = "__compiled__" in globals()
SID_SYSTEM, SID_ADMINS, SID_USERS = "*S-1-5-18", "*S-1-5-32-544", "*S-1-5-32-545"
WATCH_EVERY, HANDSHAKE_MAX, WG_CHECK_EVERY, SELF_CHECK_EVERY = 30, 180, 24 * 3600, 6 * 3600
UPDATE_DELAY = float(os.environ.get("VC_UPDATE_DELAY", "120"))     # first update check after the start (like the DORA agent)
HOME_CHECK_EVERY = float(os.environ.get("VC_HOME_CHECK_EVERY", 3600))  # in the home network (tunnel paused): look more often
HOME_ARRIVE_DELAY = float(os.environ.get("VC_HOME_ARRIVE_DELAY", 60))  # … and once shortly after arriving there
UMA_STATE = {"ok": "aktuell", "pending": "wartet auf Freigabe in UMA", "blocked": "in UMA gesperrt",
             "not_allowed": "in UMA für VERA-Connect nicht freigegeben", "disabled": "in UMA ausgeschaltet"}
WG_DOWNLOAD = "https://download.wireguard.com/windows-client/"
POLL_MIN = 20
if os.environ.get("VC_FAST"):                                     # tests: seconds instead of minutes/hours
    WATCH_EVERY, SELF_CHECK_EVERY, POLL_MIN = 2, 8, 2
SELF_CHECK_EVERY = float(os.environ.get("VC_SELF_CHECK_EVERY", SELF_CHECK_EVERY))


# IPv4 first: many connections have an AAAA record (e.g. dynamic DNS) whose IPv6 path does not reach the proxy.
# Browsers hide that (Happy Eyeballs); Python would wait for the timeout on IPv6. IPv6 stays as fallback.
_orig_getaddrinfo = socket.getaddrinfo


def _getaddrinfo_v4_first(*args, **kwargs):
    return sorted(_orig_getaddrinfo(*args, **kwargs), key=lambda r: r[0] != socket.AF_INET)


socket.getaddrinfo = _getaddrinfo_v4_first


def default_data() -> str:
    return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), APP)


def home_dir() -> str:
    return os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), APP)


DATA = default_data()
SIMULATE = False


# ------------------------------------------------------------------ log / files
def log(*a) -> None:
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + " ".join(str(x) for x in a)
    try:
        print(line, flush=True)
    except (OSError, ValueError, AttributeError):
        pass
    try:
        os.makedirs(DATA, exist_ok=True)
        p = os.path.join(DATA, "connect.log")
        if os.path.exists(p) and os.path.getsize(p) > 5 << 20:
            os.replace(p, p + ".1")
        with open(p, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _path(name: str) -> str:
    return os.path.join(DATA, name)


def load(name: str) -> dict:
    try:
        with open(_path(name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


SECRET = ("config.json", "device.json", "state.json")


def _real_install() -> bool:
    return WIN and os.path.normcase(DATA) == os.path.normcase(default_data())


def _lock(path: str) -> None:
    """Readable for SYSTEM and administrators only."""
    if _real_install():
        subprocess.run(["icacls.exe", path, "/inheritance:r", "/grant:r", f"{SID_SYSTEM}:F", f"{SID_ADMINS}:F", "/Q"],
                       stdin=subprocess.DEVNULL, capture_output=True, creationflags=NOWIN)


def save(name: str, data) -> None:
    os.makedirs(DATA, exist_ok=True)
    tmp = _path(name + ".new")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    if name in SECRET:
        _lock(tmp)
    os.replace(tmp, _path(name))


def harden() -> None:
    """Data folder: users may read status + log (tray) and drop flags into ui\\ – nothing else."""
    if not _real_install() or not ctypes.windll.shell32.IsUserAnAdmin():
        return
    os.makedirs(DATA, exist_ok=True)
    subprocess.run(["icacls.exe", DATA, "/inheritance:r", "/grant:r", f"{SID_SYSTEM}:(OI)(CI)F", f"{SID_ADMINS}:(OI)(CI)F",
                    f"{SID_USERS}:(OI)(CI)RX", "/Q"], stdin=subprocess.DEVNULL, capture_output=True, creationflags=NOWIN)
    _secure_cmd_dir()
    for sub, users in (("ui", True), ("tunnel", False), ("update", False), ("downloads", False)):
        d = os.path.join(DATA, sub)
        os.makedirs(d, exist_ok=True)
        if users:
            subprocess.run(["icacls.exe", d, "/grant", f"{SID_USERS}:(OI)(CI)M", "/Q"], stdin=subprocess.DEVNULL, capture_output=True, creationflags=NOWIN)
        else:
            _lock(d)
    for f in SECRET:
        if os.path.exists(_path(f)):
            _lock(_path(f))


def run(cmd, timeout: int = 600, env: dict | None = None) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, creationflags=NOWIN, env=env)
        raw = r.stdout + b"\n" + r.stderr
        out = raw.decode("utf-16-le", "replace") if b"\x00" in raw[:200] else raw.decode("utf-8", "replace")
        return r.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return -1, f"Zeitüberschreitung nach {timeout} s"
    except OSError as e:
        return -1, f"Start fehlgeschlagen: {e}"


def powershell(script: str, timeout: int = 300) -> tuple[int, str]:
    with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8-sig") as f:
        f.write("$ProgressPreference='SilentlyContinue'\n[Console]::OutputEncoding=[Text.Encoding]::UTF8\n" + script)
        p = f.name
    try:
        return run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", p], timeout)
    finally:
        try:
            os.remove(p)
        except OSError:
            pass


def spawn_detached(args: list[str] | str, breakaway: bool = True) -> int:
    """Start a process that outlives this one – directly with CreateProcessW and *no* inherited handles.
    subprocess.Popen fails in the service with WinError 6 (it tries to pass on standard handles a service does not
    have). Without breakaway permission (job without JOB_OBJECT_LIMIT_BREAKAWAY_OK) the second try goes without it."""
    if not WIN:
        return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True).pid
    from ctypes import wintypes

    class SI(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                    ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD), ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                    ("lpReserved2", ctypes.c_void_p), ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
                    ("hStdError", wintypes.HANDLE)]

    class PI(ctypes.Structure):
        _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE), ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD,
                                 ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
    cmd = args if isinstance(args, str) else subprocess.list2cmdline(args)
    base = 0x00000008 | 0x00000200 | NOWIN                          # DETACHED_PROCESS, NEW_PROCESS_GROUP, NO_WINDOW
    err = 0
    for flags in ((base | 0x01000000,) if breakaway else (base,)):  # + CREATE_BREAKAWAY_FROM_JOB
        si, pi = SI(), PI()
        si.cb = ctypes.sizeof(SI)
        buf = ctypes.create_unicode_buffer(cmd)
        if k.CreateProcessW(None, buf, None, None, False, flags, None, None, ctypes.byref(si), ctypes.byref(pi)):
            k.CloseHandle(pi.hThread)
            k.CloseHandle(pi.hProcess)
            return pi.dwProcessId
        err = ctypes.get_last_error()
    if not breakaway:
        raise OSError(err, f"Prozess nicht startbar ({ctypes.FormatError(err).strip()}): {cmd[:200]}")
    # Breakaway refused: this process sits in a job (Nuitka onefile keeps its child in one) – a child would die
    # together with it, i.e. as soon as the upgrade stops the service. Let WMI start it (outside every job),
    # and as last resort a one-time scheduled task as SYSTEM.
    log(f"Prozessstart ohne Job-Ausbruch verweigert ({err}) – starte über WMI")
    env = dict(os.environ, VC_SPAWN_CMD=cmd)
    c, o = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=$env:VC_SPAWN_CMD}; "
                "\"RC=$($r.ReturnValue) PID=$($r.ProcessId)\""], 120, env=env)
    m = re.search(r"RC=0 PID=(\d+)", o)
    if m:
        return int(m.group(1))
    log("WMI-Start fehlgeschlagen:", o[-300:], "– versuche geplante Aufgabe")
    task = f"VERA-Connect-Spawn-{int(time.time())}"
    when = time.strftime("%H:%M", time.localtime(time.time() + 120))
    c, o = run(["schtasks.exe", "/Create", "/F", "/RU", "SYSTEM", "/SC", "ONCE", "/ST", when, "/TN", task, "/TR", cmd[:261]], 60)
    if c == 0:
        run(["schtasks.exe", "/Run", "/TN", task], 60)
        spawn_detached(f'cmd.exe /c ping -n 120 127.0.0.1 >nul & schtasks.exe /Delete /F /TN "{task}"', breakaway=False)
        return 0
    raise OSError(err, f"Prozess nicht startbar (Job, WMI und geplante Aufgabe gescheitert): {o[-200:]}")


# ------------------------------------------------------------------ DPAPI (keys and cached configuration)
class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool, machine: bool = False) -> bytes:
    if not WIN:
        return data
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    src, dst = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _BLOB()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(src), "VERA-Connect" if protect else None, None, None, None, 0x1 | (0x4 if machine else 0), ctypes.byref(dst))   # UI_FORBIDDEN (| LOCAL_MACHINE)
    if not ok:
        raise OSError(f"DPAPI fehlgeschlagen ({ctypes.GetLastError()})")
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        kernel32.LocalFree(dst.pbData)


def protect(b: bytes) -> str:
    return base64.b64encode(_dpapi(b, True)).decode()


def unprotect(s: str) -> bytes:
    return _dpapi(base64.b64decode(s), False)


# ------------------------------------------------------------------ identity
def machine_facts() -> dict:
    if not WIN:
        return {"uuid": "", "guid": socket.gethostname(), "serial": "", "hostname": socket.gethostname(), "domain": "",
                "user": os.environ.get("USER", ""), "os": platform.platform()}
    c, o = powershell(r"""
$p = Get-CimInstance Win32_ComputerSystemProduct; $b = Get-CimInstance Win32_BIOS; $cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem; $bb = Get-CimInstance Win32_BaseBoard
$g = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
$disk = ''
try { $sysd = (Get-Partition -DriveLetter $env:SystemDrive.Substring(0,1) -ErrorAction Stop).DiskNumber
      $disk = (Get-PhysicalDisk | Where-Object DeviceId -eq "$sysd" | Select-Object -First 1).SerialNumber } catch {}
$ek = ''
try { $e = Get-TpmEndorsementKeyInfo -ErrorAction Stop; if ($e.PublicKey) { $ek = [BitConverter]::ToString(
      [Security.Cryptography.SHA256]::Create().ComputeHash($e.PublicKey.RawData)).Replace('-','') } } catch {}
$u = $cs.UserName
if (-not $u) { $e = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
  if ($e) { $o = Invoke-CimMethod -InputObject $e -MethodName GetOwner; if ($o.User) { $u = "$($o.Domain)\$($o.User)" } } }
[pscustomobject]@{uuid=$p.UUID; guid=$g; serial=$b.SerialNumber; board_serial=$bb.SerialNumber; disk_serial=("$disk").Trim(); tpm_ek=$ek
  hostname=$env:COMPUTERNAME; domain=$(if ($cs.PartOfDomain) { $cs.Domain } else { "" }); user=$u; os="$($os.Caption) $($os.Version)"} | ConvertTo-Json -Compress
""", 120)
    try:
        f = json.loads(o[o.index("{"):])
        if not (f.get("uuid") and f.get("guid")):
            raise ValueError("UUID/MachineGuid fehlen")
        save("facts.json", {k: v for k, v in f.items() if k in ("uuid", "guid", "serial", "board_serial", "disk_serial", "tpm_ek")})
        return f
    except ValueError as e:
        log("Rechnerdaten nicht lesbar:", str(e), o[-300:])
        # last good hardware values – a slow/failed WMI answer must not look like other hardware
        return {**load("facts.json"), "hostname": os.environ.get("COMPUTERNAME", ""), "os": platform.platform()} if load("facts.json") \
            else {"uuid": "", "guid": "", "serial": "", "hostname": os.environ.get("COMPUTERNAME", ""), "domain": "", "user": "", "os": platform.platform()}


def compute_machine_id(f: dict) -> str:
    raw = "|".join(str(f.get(k) or "").strip().upper() for k in ("uuid", "guid", "serial"))
    return hashlib.sha256(("vera-connect|" + raw).encode()).hexdigest()

# ------------------------------------------------------------------ stable device identity
# The device key is the identity. It is only replaced when the hardware is proven to be different (cloned disk, other
# computer) – never because WMI/PowerShell answered late or half (that made UMA ask again for known computers and left
# revoked keys behind). "fp" (hardware values) is kept next to the key and compared tolerantly, like UMA does.
_FP_STRONG, _FP_WEAK = ("smbios_uuid", "board_serial", "disk_serial", "tpm_ek"), ("bios_serial", "machine_guid")
_FP_JUNK = {"", "0", "none", "null", "n/a", "na", "default string", "to be filled by o.e.m.", "to be filled by oem", "system serial number",
            "ffffffff-ffff-ffff-ffff-ffffffffffff", "00000000-0000-0000-0000-000000000000", "03000200-0400-0500-0006-000700080009",
            "not applicable", "not specified", "123456789", "chassis serial number", "base board serial number"}


def _fp_clean(fp: dict) -> dict:
    out = {}
    for k in _FP_STRONG + _FP_WEAK:
        v = str((fp or {}).get(k) or "").strip()
        if v.lower() not in _FP_JUNK and len(v) >= 4 and len(set(v.replace("-", ""))) > 1:
            out[k] = v.upper()
    return out


def hardware_readable(fp: dict) -> bool:
    """SMBIOS UUID and MachineGuid both there = the hardware read worked (they make the id)."""
    return bool(str((fp or {}).get("smbios_uuid") or "").strip() and str((fp or {}).get("machine_guid") or "").strip())


def same_hardware(a: dict, b: dict) -> bool:
    """Tolerant comparison (UMA: device_identity.compare != different)."""
    a, b = _fp_clean(a), _fp_clean(b)
    agree = sum(1 for k in _FP_STRONG if k in a and k in b and a[k] == b[k])
    clash = sum(1 for k in _FP_STRONG if k in a and k in b and a[k] != b[k])
    weak = sum(1 for k in _FP_WEAK if k in a and k in b and a[k] == b[k])
    return (agree >= 2 and clash <= 1) or (agree == 1 and clash == 0 and weak >= 1)


def keep_identity(d: dict, id_key: str, new_id: str, fp: dict) -> bool:
    """True = keep the stored key. A new key only when the hardware is readable AND proven different."""
    if not d.get("key"):
        if not hardware_readable(fp):
            raise RuntimeError("Hardware-Merkmale gerade nicht lesbar – Geräteschlüssel wird beim nächsten Versuch angelegt")
        return False
    if d.get(id_key) == new_id or not hardware_readable(fp):
        return True
    return bool(d.get("fp")) and same_hardware(d["fp"], fp)


def wait_for_device(make):
    """First start with unreadable hardware: wait and try again instead of creating a key from empty values."""
    while True:
        try:
            return make()
        except RuntimeError as e:
            log(str(e))
            time.sleep(60)


class Device:
    """Machine id + Ed25519 key. A different machine id (new hardware, cloned disk) creates a new key → VERA asks again."""

    def __init__(self):
        self.facts = machine_facts()
        self.facts_at = time.time()
        mid = compute_machine_id(self.facts)
        d = load("device.json")
        fp = self.fingerprint()
        if not keep_identity(d, "machine_id", mid, fp):
            if d.get("machine_id"):
                log("Andere Hardware erkannt (neuer Rechner oder geklonter Datenträger) – neuer Geräteschlüssel, VERA fragt neu nach")
            d = {"machine_id": mid, "key": protect(ed25519.new_secret()), "created": time.time(), "fp": fp}
            save("device.json", d)
        elif hardware_readable(fp) and d.get("fp") != fp:
            d["fp"] = fp
            save("device.json", d)
        self.machine_id = d["machine_id"]
        self._secret = unprotect(d["key"])
        self.public = base64.b64encode(ed25519.public_key(self._secret)).decode()

    def refresh_facts(self) -> dict:
        if time.time() - self.facts_at > 900:
            self.facts, self.facts_at = machine_facts(), time.time()
        return self.facts

    key_storage = "dpapi" if WIN else "file"

    def fingerprint(self) -> dict:
        """Hardware values for the device identity ("Geräte-Ausweis") – VERA/UMA recognise the computer by them
        (e.g. after a reinstall); they never replace the key as proof."""
        f = self.refresh_facts()
        return {"smbios_uuid": str(f.get("uuid") or ""), "board_serial": str(f.get("board_serial") or ""),
                "disk_serial": str(f.get("disk_serial") or ""), "tpm_ek": str(f.get("tpm_ek") or ""),
                "bios_serial": str(f.get("serial") or ""), "machine_guid": str(f.get("guid") or "")}

    def headers(self, method: str, path: str, body: bytes) -> dict:
        ts, nonce = str(int(time.time())), secrets.token_hex(16)
        msg = f"{method}\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        return {"X-Device": self.machine_id, "X-Time": ts, "X-Nonce": nonce,
                "X-Signature": base64.b64encode(ed25519.sign(self._secret, msg)).decode()}


class HttpError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status, self.detail = status, detail


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    # Python 3.13 trusts any certificate in the store as anchor (PARTIAL_CHAIN). Switched off: an intermediate fetched
    # via AIA must still chain up to a root of Windows – it only fills a gap, it never becomes trusted by itself.
    if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


_ssl = _tls_context()
_aia_tried: set[str] = set()


def _load_extra_ca() -> None:
    p = os.path.join(DATA, "ca-extra.pem")
    if os.path.exists(p):
        try:
            _ssl.load_verify_locations(cafile=p)
        except (OSError, ssl.SSLError) as e:
            log("ca-extra.pem nicht lesbar:", e)


def _aia_issuer_url(der: bytes) -> str | None:
    """URL of the issuing certificate (Authority Information Access, id-ad-caIssuers) inside a DER certificate."""
    oid = bytes.fromhex("06082b06010505073002")
    i = der.find(oid)
    if i < 0:
        return None
    j = i + len(oid)
    if j + 2 > len(der) or der[j] != 0x86:
        return None
    ln, k = der[j + 1], j + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln, k = int.from_bytes(der[k:k + n], "big"), k + n
    url = der[k:k + ln].decode("ascii", "replace")
    return url if url.startswith(("http://", "https://")) else None


def _cert_names(pem: str) -> tuple:
    """(subject, issuer) of a PEM certificate – standard library only."""
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(pem)
        d = ssl._ssl._test_decode_cert(path)                        # noqa: SLF001 – the only stdlib X.509 parser
        return d.get("subject"), d.get("issuer")
    finally:
        os.remove(path)


def windows_chain(der: bytes, host: str) -> list[str]:
    """Ask the Windows certificate engine (the one browsers use) to build the chain for the server certificate.
    Windows fetches missing intermediates and – if needed – the root via its automatic root update, which a service
    using OpenSSL never triggers. Only if Windows reports the chain as trusted are its certificates (intermediates and
    root) handed to OpenSSL; the host name is still checked by Python afterwards."""
    if not WIN or not der:
        return []
    fd, path = tempfile.mkstemp(suffix=".cer")
    with os.fdopen(fd, "wb") as f:
        f.write(der)
    try:
        c, out = powershell(f"""
$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 '{path}'
$ch = New-Object Security.Cryptography.X509Certificates.X509Chain
$ch.ChainPolicy.RevocationMode = 'NoCheck'
$ch.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(30)
$ok = $ch.Build($c)
"OK=$ok"
$ch.ChainElements | Select-Object -Skip 1 | ForEach-Object {{ 'CERT=' + [Convert]::ToBase64String($_.Certificate.RawData) }}
$ch.ChainStatus | ForEach-Object {{ 'STATUS=' + $_.Status + ' ' + ($_.StatusInformation -replace '\\s+', ' ') }}
""", 120)
    finally:
        os.remove(path)
    lines = out.splitlines()
    if "OK=True" not in lines:
        log(f"Windows vertraut dem Zertifikat von {host} nicht:", "; ".join(x[7:] for x in lines if x.startswith("STATUS="))[:300] or out[-300:])
        return []
    return [ssl.DER_cert_to_PEM_cert(base64.b64decode(x[5:])) for x in lines if x.startswith("CERT=")]


def fetch_missing_intermediate(url: str) -> bool:
    """The server sends only its own certificate (chain incomplete). Browsers fill the gap themselves – we do the same:
    follow the issuer addresses (AIA) upwards, at most 4 steps, and load the intermediates. A self-signed root found
    on the way is never loaded: the chain must still end at a root that Windows already trusts."""
    from urllib.parse import urlsplit
    u = urlsplit(url)
    host, port = u.hostname, u.port or 443
    if not host or host in _aia_tried:
        return False
    _aia_tried.add(host)
    raw = ssl.create_default_context()
    raw.check_hostname, raw.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=15) as sock, raw.wrap_socket(sock, server_hostname=host) as t:
        der = t.getpeercert(binary_form=True) or b""
    loaded = []
    for pem in windows_chain(der, host):                            # first: let Windows decide (like the browser)
        _ssl.load_verify_locations(cadata=pem)
        loaded.append(("Windows", pem))
    for _ in range(0 if loaded else 4):
        issuer = _aia_issuer_url(der)
        if not issuer:
            break
        with urllib.request.urlopen(urllib.request.Request(issuer, headers={"User-Agent": f"{APP}/{VERSION}"}), timeout=20) as r:
            data = r.read(200_000)
        pem = data.decode("ascii", "replace") if data.lstrip().startswith(b"-----BEGIN") else ssl.DER_cert_to_PEM_cert(data)
        subj, iss = _cert_names(pem)
        if subj == iss:                                             # a root – never trusted from the network
            break
        _ssl.load_verify_locations(cadata=pem)
        loaded.append((issuer, pem))
        der = ssl.PEM_cert_to_DER_cert(pem)
    if not loaded:
        return False
    try:
        os.makedirs(DATA, exist_ok=True)
        cache = os.path.join(DATA, "ca-extra.pem")
        have = open(cache, encoding="ascii").read() if os.path.exists(cache) else ""
        with open(cache, "a", encoding="ascii") as f:
            for _, pem in loaded:
                if pem.strip() not in have:                         # no duplicates
                    f.write(pem.strip() + "\n")
    except OSError:
        pass
    log(f"{host} schickt die Zertifikatskette unvollständig – {len(loaded)} Zwischenzertifikat(e) nachgeladen "
        f"({', '.join(x for x, _ in loaded)}). Besser: am Server/Reverse-Proxy die vollständige Kette (fullchain) eintragen.")
    return True


def _is_chain_error(e: BaseException) -> bool:
    r = getattr(e, "reason", e)
    return isinstance(r, ssl.SSLCertVerificationError) and getattr(r, "verify_code", 0) in (2, 20, 21)   # unable to get (local) issuer


def explain(e: BaseException) -> str:
    """Short German reason for the tray/log instead of only "not reachable"."""
    r = getattr(e, "reason", e)
    if isinstance(r, ssl.SSLCertVerificationError):
        return f"Zertifikat von VERA nicht prüfbar ({r.verify_message})"
    if isinstance(r, ssl.SSLError):
        return f"TLS-Fehler ({r})"
    if isinstance(r, socket.gaierror):
        return "Name von VERA nicht auflösbar (DNS)"
    if isinstance(r, (TimeoutError, socket.timeout)):
        return "Zeitüberschreitung – Port gesperrt oder Weiterleitung fehlt?"
    if isinstance(r, ConnectionRefusedError):
        return "Verbindung abgelehnt"
    if isinstance(e, ValueError):
        return "VERA antwortet nicht wie erwartet (Anmeldeseite oder Proxy davor?)"
    return str(r)[:200]


# ------------------------------------------------------------------ shared UMA identity (one per computer, all SysriX programs)
def shared_dir() -> str:
    if os.environ.get("SYSRIX_SHARED"):
        return os.environ["SYSRIX_SHARED"]
    return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "SysriX") if WIN else "/var/lib/sysrix"


class SharedUmaDevice:
    """One UMA identity per computer, used by VERA-Connect, DORA-Agent and every later SysriX program
    (C:/ProgramData/SysriX/uma-device.json, key DPAPI machine scope, folder only SYSTEM/administrators).
    UMA then knows the computer once; its approval scope decides which programs it gets. The program's own key proves
    once that its former UMA entry belongs to this computer (`previous`) – UMA moves or merges that entry."""

    FILE = "uma-device.json"
    key_storage = "dpapi" if WIN else "file"

    def __init__(self, own: Device):
        self.own = own
        f = own.refresh_facts()
        raw = "|".join(str(f.get(k) or "").strip().upper() for k in ("uuid", "guid", "serial"))
        mid = hashlib.sha256(("sysrix|" + raw).encode()).hexdigest()
        folder = shared_dir()
        path = os.path.join(folder, self.FILE)
        d = self._read(path)
        fp = own.fingerprint()
        if not keep_identity(d, "machine_id", mid, fp):
            os.makedirs(folder, exist_ok=True)
            if WIN and not os.environ.get("SYSRIX_SHARED"):
                subprocess.run(["icacls.exe", folder, "/inheritance:r", "/grant:r", f"{SID_SYSTEM}:(OI)(CI)F", f"{SID_ADMINS}:(OI)(CI)F", "/Q"],
                               stdin=subprocess.DEVNULL, capture_output=True, creationflags=NOWIN)
            new = {"machine_id": mid, "key": base64.b64encode(_dpapi(ed25519.new_secret(), True, machine=True)).decode(),
                   "created": time.time(), "storage": self.key_storage, "by": PROGRAM, "fp": fp}
            try:                                              # first program on this computer creates it ...
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(new, fh)
            except FileExistsError:                           # ... or the hardware is proven to be different: replace
                if not keep_identity(self._read(path), "machine_id", mid, fp):
                    tmp = f"{path}.{os.getpid()}.new"
                    with open(tmp, "w", encoding="utf-8") as fh:
                        json.dump(new, fh)
                    os.replace(tmp, path)
            d = self._read(path)                              # whatever is on disk now (another program may have won)
            log("Gemeinsamer UMA-Geräteschlüssel:", "angelegt" if d.get("by") == PROGRAM else "übernommen")
        elif hardware_readable(fp) and d.get("fp") != fp:
            self._write_fp(path, d, fp)
        self.machine_id = d["machine_id"]
        self._secret = _dpapi(base64.b64decode(d["key"]), False)
        self.public = base64.b64encode(ed25519.public_key(self._secret)).decode()

    @staticmethod
    def _write_fp(path: str, d: dict, fp: dict) -> None:
        """Remember the hardware values next to the key (older files have none) – the key itself stays."""
        try:
            tmp = f"{path}.{os.getpid()}.fp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({**d, "fp": fp}, fh)
            os.replace(tmp, path)
        except OSError:
            pass

    @staticmethod
    def _read(path: str) -> dict:
        for _ in range(5):
            try:
                with open(path, encoding="utf-8") as fh:
                    return json.load(fh)
            except FileNotFoundError:
                return {}
            except (OSError, ValueError):
                time.sleep(0.2)                               # another program is writing it right now
        return {}

    def refresh_facts(self) -> dict:
        return self.own.refresh_facts()

    def fingerprint(self) -> dict:
        return self.own.fingerprint()

    def previous(self) -> list:
        """Proof with the program's own key – lets UMA take over the entry this program had before UMA 0.4."""
        if self.own.machine_id == self.machine_id:
            return []
        sig = ed25519.sign(self.own._secret, f"uma-link\n{self.machine_id}\n{self.public}".encode())
        return [{"machine_id": self.own.machine_id, "public_key": self.own.public, "signature": base64.b64encode(sig).decode()}]

    def headers(self, method: str, path: str, body: bytes) -> dict:
        ts, nonce = str(int(time.time())), secrets.token_hex(16)
        msg = f"{method}\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        return {"X-Device": self.machine_id, "X-Time": ts, "X-Nonce": nonce,
                "X-Signature": base64.b64encode(ed25519.sign(self._secret, msg)).decode()}


def request(dev, base: str, method: str, path: str, data: dict | None = None, raw: bool = False, timeout: int = 30):
    """Signed request. path without host (signature covers it); base may carry a sub-path (https://host/vera)."""
    from urllib.parse import urlsplit
    full = base.rstrip("/") + path
    body = json.dumps(data).encode() if data is not None else b""
    req = urllib.request.Request(full, data=body if method != "GET" else None, method=method,
                                 headers={"Content-Type": "application/json", "User-Agent": f"{APP}/{VERSION}",
                                          **dev.headers(method, urlsplit(full).path, body)})
    try:
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl) as r:
                b = r.read()
        except urllib.error.URLError as e:
            if isinstance(e, urllib.error.HTTPError) or not _is_chain_error(e) or not fetch_missing_intermediate(full):
                raise
            req = urllib.request.Request(full, data=body if method != "GET" else None, method=method,
                                         headers={"Content-Type": "application/json", "User-Agent": f"{APP}/{VERSION}",
                                                  **dev.headers(method, urlsplit(full).path, body)})
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl) as r:
                b = r.read()
        return b if raw else json.loads(b or b"{}")
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read() or b"{}").get("detail") or e.reason
        except (ValueError, AttributeError):
            detail = e.reason
        raise HttpError(e.code, str(detail)) from e


# ------------------------------------------------------------------ status for the tray
STATUS: dict = {"state": "start"}


def set_status(**kw) -> None:
    STATUS.update(kw, version=VERSION, updated=time.time(), pid=os.getpid())
    try:
        os.makedirs(DATA, exist_ok=True)
        tmp = _path("status.json.new")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(STATUS, f, ensure_ascii=False)
        os.replace(tmp, _path("status.json"))
    except OSError:
        pass


def take_flag(name: str) -> bool:
    p = os.path.join(DATA, "ui", name)
    if os.path.exists(p):
        try:
            os.remove(p)
        except OSError:
            pass
        return True
    return False


# ------------------------------------------------------------------ WireGuard
def arch() -> tuple[str, str]:
    """(UMA arch, WireGuard MSI arch)"""
    a = (os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE") or "AMD64").upper()
    return ("arm64", "arm64") if "ARM" in a else ("x64", "amd64") if "64" in a else ("x86", "x86")


def vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


class WireGuard:
    def __init__(self):
        base = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WireGuard")
        self.exe, self.wg = os.path.join(base, "wireguard.exe"), os.path.join(base, "wg.exe")
        self._sim: dict[str, str] = {}                     # simulation: tunnel -> RUNNING | STOPPED
        self._simc: dict[str, list] = {}

    def installed(self) -> bool:
        return bool(STATUS.get("sim_wg")) if SIMULATE else os.path.exists(self.exe)

    def version(self) -> str:
        if SIMULATE:
            return STATUS.get("sim_wg", "")
        if not os.path.exists(self.exe):
            return ""
        import winreg
        for root in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",):
            try:
                k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            except OSError:
                continue
            for i in range(10000):
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                try:
                    s = winreg.OpenKey(k, sub)
                    if str(winreg.QueryValueEx(s, "DisplayName")[0]).startswith("WireGuard"):
                        return str(winreg.QueryValueEx(s, "DisplayVersion")[0])
                except OSError:
                    continue
        return "?"

    @staticmethod
    def latest() -> tuple[str, str]:
        """(version, url) of the newest official MSI for this computer."""
        with urllib.request.urlopen(urllib.request.Request(WG_DOWNLOAD, headers={"User-Agent": f"{APP}/{VERSION}"}),
                                    timeout=30, context=_ssl) as r:
            html = r.read().decode("utf-8", "replace")
        _, msi_arch = arch()
        vers = sorted(set(re.findall(rf"wireguard-{msi_arch}-(\d+(?:\.\d+)+)\.msi", html)), key=vkey)
        if not vers:
            raise RuntimeError("Keine WireGuard-Version auf download.wireguard.com gefunden")
        return vers[-1], f"{WG_DOWNLOAD}wireguard-{msi_arch}-{vers[-1]}.msi"

    def install(self, version: str, url: str) -> None:
        """Download the official MSI from the vendor and install it (fallback when UMA does not offer WireGuard)."""
        if SIMULATE:
            log("[simuliert] WireGuard", version, "vom Hersteller installieren")
            STATUS["sim_wg"] = version
            return
        d = os.path.join(DATA, "downloads")
        os.makedirs(d, exist_ok=True)
        f = os.path.join(d, url.rsplit("/", 1)[-1])
        log("Lade WireGuard", version, "vom Hersteller …")
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": f"{APP}/{VERSION}"}), timeout=300, context=_ssl) as r, \
                open(f, "wb") as out:
            shutil.copyfileobj(r, out)
        self.install_file(version, f)

    def install_file(self, version: str, f: str) -> None:
        """Check the Authenticode signature (WireGuard LLC) of the MSI and install it silently."""
        if SIMULATE:
            log("[simuliert] WireGuard", version, "aus", os.path.basename(f), "installieren")
            STATUS["sim_wg"] = version
            return
        c, o = powershell(f"$s = Get-AuthenticodeSignature -LiteralPath '{f}'; \"$($s.Status)|$($s.SignerCertificate.Subject)\"", 120)
        if not o.startswith("Valid|") or "WireGuard LLC" not in o:
            os.remove(f)
            raise RuntimeError(f"Signatur des WireGuard-Pakets ungültig: {o[-200:]}")
        c, o = run(["msiexec.exe", "/i", f, "/qn", "/norestart", "DO_NOT_LAUNCH=1"], 900)
        try:
            os.remove(f)
        except OSError:
            pass
        if c not in (0, 3010):
            raise RuntimeError(f"WireGuard-Installation fehlgeschlagen (Code {c}): {o[-300:]}")
        log("WireGuard", version, "installiert")
        self.disable_manager()

    def disable_manager(self) -> None:
        """WireGuard's own tray/manager is not needed – VERA-Connect does its job. Tunnel services keep running."""
        if SIMULATE or not os.path.exists(self.exe):
            return
        c, o = run(["sc.exe", "query", "WireGuardManager"], 30)
        if c == 0:
            run([self.exe, "/uninstallmanagerservice"], 60)
            log("WireGuard-Manager (Tray) abgeschaltet")

    @staticmethod
    def service(name: str) -> str:
        return f"WireGuardTunnel${name}"

    def svc_state(self, name: str) -> str:
        if SIMULATE:
            return self._sim.get(name, "MISSING")
        c, o = run(["sc.exe", "query", self.service(name)], 30)
        m = re.search(r":\s*\d\s+(STOPPED|START_PENDING|STOP_PENDING|RUNNING)", o)
        return m.group(1) if m else "MISSING"

    def conf_path(self, name: str) -> str:
        return os.path.join(DATA, "tunnel", f"{name}.conf")

    def install_tunnel(self, name: str, text: str) -> None:
        p = self.conf_path(name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if self.svc_state(name) != "MISSING":
            self.remove_tunnel(name)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        _lock(p)
        if SIMULATE:
            self._sim[name] = "RUNNING"
            log("[simuliert] Tunnel", name, "eingerichtet")
            return
        c, o = run([self.exe, "/installtunnelservice", p], 120)
        if c != 0:
            raise RuntimeError(f"Tunnel einrichten fehlgeschlagen ({c}): {o[-300:]}")
        log("Tunnel", name, "eingerichtet")

    def remove_tunnel(self, name: str) -> None:
        if SIMULATE:
            self._sim.pop(name, None)
        elif self.svc_state(name) != "MISSING":
            run([self.exe, "/uninstalltunnelservice", name], 120)
            for _ in range(20):
                if self.svc_state(name) == "MISSING":
                    break
                time.sleep(1)
        try:
            os.remove(self.conf_path(name))
        except OSError:
            pass

    def start(self, name: str) -> None:
        if SIMULATE:
            if name in self._sim:
                self._sim[name] = "RUNNING"
            return
        run(["sc.exe", "start", self.service(name)], 60)

    def stop(self, name: str) -> None:
        if SIMULATE:
            if name in self._sim:
                self._sim[name] = "STOPPED"
            return
        run(["sc.exe", "stop", self.service(name)], 60)

    def dump(self) -> dict:
        """All running tunnels at once (`wg show all dump`): name -> {listen_port, peers, rx, tx, last_handshake, endpoint}."""
        out: dict = {}
        if SIMULATE:
            import random
            for n, s in self._sim.items():
                if s != "RUNNING":
                    continue
                c = self._simc.setdefault(n, [0, 0])
                c[0] += random.randint(2_000, 400_000)
                c[1] += random.randint(500, 60_000)
                out[n] = {"listen_port": "51820", "peers": [{"public_key": "SIM", "endpoint": "198.51.100.7:51820",
                                                               "allowed_ips": "10.0.0.0/24", "last_handshake": int(time.time()) - 20,
                                                               "rx": c[0], "tx": c[1]}]}
        else:
            if not os.path.exists(self.wg):
                return {}
            c, o = run([self.wg, "show", "all", "dump"], 30)
            if c != 0:
                return {}
            for line in o.splitlines():
                p = line.split("\t")
                if len(p) == 5:
                    out[p[0]] = {"listen_port": p[3], "peers": []}
                elif len(p) >= 9 and p[0] in out:
                    try:
                        out[p[0]]["peers"].append({"public_key": p[1], "endpoint": "" if p[3] == "(none)" else p[3],
                                                   "allowed_ips": p[4], "last_handshake": int(p[5]), "rx": int(p[6]), "tx": int(p[7])})
                    except ValueError:
                        continue
        for v in out.values():
            ps = v["peers"]
            v.update(rx=sum(x["rx"] for x in ps), tx=sum(x["tx"] for x in ps),
                     last_handshake=max((x["last_handshake"] for x in ps), default=0),
                     endpoint=next((x["endpoint"] for x in ps if x["endpoint"]), ""))
        return out

    def stats(self, name: str) -> dict:
        """latest handshake (unix time) and transfer of one tunnel."""
        d = self.dump().get(name) or {}
        return {k: d[k] for k in ("last_handshake", "rx", "tx") if k in d}


# ------------------------------------------------------------------ the service loop
def boot_time() -> int:
    if WIN:
        return int(time.time() - ctypes.windll.kernel32.GetTickCount64() / 1000) // 60 * 60
    return 0


class CmdError(Exception):
    pass


CMD_DIR = "cmd"


def _secure_cmd_dir() -> str:
    """Folder for commands of the window/CLI: only SYSTEM and administrators may write (and read – may contain keys)."""
    d = os.path.join(DATA, CMD_DIR)
    os.makedirs(d, exist_ok=True)
    if _real_install():
        subprocess.run(["icacls.exe", d, "/inheritance:r", "/grant:r", f"{SID_SYSTEM}:(OI)(CI)F", f"{SID_ADMINS}:(OI)(CI)F", "/Q"],
                       stdin=subprocess.DEVNULL, capture_output=True, creationflags=NOWIN)
    return d


class Agent:
    def __init__(self):
        _load_extra_ca()
        self.dev = wait_for_device(Device)
        self.wg = WireGuard()
        self.state = load("state.json")
        self.events: list[str] = []
        self.next_poll = self.next_wg = 0.0
        self.next_self = time.time() + UPDATE_DELAY
        self.last_self, self.was_home = 0.0, False
        self.state_vera_last, self.last_quick_poll = None, 0.0
        self.uma_wg = None
        self.rt: dict[str, dict] = {}                       # per tunnel: started, pause, next_restart
        self._summaries: dict[str, tuple] = {}
        self.home_cache: dict[str, dict] = {}
        self._local: list = []
        self.net_fp, self.next_net, self._inst_t = None, 0.0, 0.0
        self.state.setdefault("local", {})
        self.state.setdefault("home", {})
        self.state.setdefault("adopted", [])
        self.state.setdefault("foreign_ignored", [])
        self.next_scan, self.profiles_dirty = 0.0, bool(self.state.get("profiles_dirty"))
        if self.state.get("user_off") is None:
            self.state["user_off"] = False
        boot = boot_time()
        if self.state.get("boot", self.state.get("user_off_boot")) != boot:
            self.boot_policy()
        self.state["boot"] = boot
        self.keep()
        try:
            os.makedirs(os.path.join(DATA, "ui"), exist_ok=True)
            _secure_cmd_dir()
        except OSError as e:
            log("Befehlsordner:", e)

    # ----- helpers
    @property
    def conf(self) -> dict:
        return load("config.json")

    def event(self, text: str) -> None:
        log(text)
        self.events = (self.events + [text])[-10:]

    def keep(self) -> None:
        save("state.json", self.state)

    def cached_config(self) -> str:
        try:
            return unprotect(self.state["config"]).decode() if self.state.get("config") else ""
        except OSError:
            return ""

    # ----- tunnels: the one from VERA + own ones (imported, QR, created by hand, restored)
    @property
    def local(self) -> dict:
        return self.state["local"]

    def vera_name(self) -> str | None:
        return self.state.get("tunnel")

    def names(self) -> list[str]:
        return ([self.vera_name()] if self.vera_name() else []) + sorted(self.local, key=str.lower)

    def find(self, name: str) -> str | None:
        return next((n for n in self.names() if n.lower() == (name or "").lower()), None)

    def default_name(self) -> str | None:
        d = self.state.get("default")
        if d and d in self.names():
            return d
        return self.vera_name() or (self.names() or [None])[0]

    def is_on(self, name: str) -> bool:
        if name == self.vera_name():
            return not self.state.get("user_off")
        return bool(self.local.get(name, {}).get("on"))

    def config_of(self, name: str) -> str:
        if name == self.vera_name():
            return self.cached_config()
        t = self.local.get(name)
        try:
            return unprotect(t["config"]).decode() if t and t.get("config") else ""
        except OSError:
            return ""

    def summary(self, name: str) -> dict:
        text = self.config_of(name)
        h = hashlib.sha256(text.encode()).hexdigest()
        if self._summaries.get(name, ("",))[0] != h:
            try:
                s = wgconf.summary(text) if text else {}
            except wgconf.ConfError:
                s = {}
            self._summaries[name] = (h, s)
        return self._summaries[name][1]

    def auto_of(self, name: str) -> bool:
        """Tunnel connects by itself whenever the computer is outside its home network (and pauses inside it)."""
        if name == self.vera_name():
            return bool(self.state.get("vera_auto"))
        return bool(self.local.get(name, {}).get("auto"))

    def boot_policy(self) -> None:
        """After a restart of Windows the default tunnel and every automatic tunnel connect (the VERA tunnel also if VERA
        forbids disconnecting). Of several tunnels that take all traffic only the first (default first) is used."""
        d = self.default_name()
        for n, t in self.local.items():
            t["on"] = n == d or bool(t.get("auto"))
        if self.vera_name():
            self.state["user_off"] = not (d == self.vera_name() or not self.state.get("allow_disconnect", True) or self.state.get("vera_auto"))
        full = [n for n in ([d] if d else []) + self.names() if self.is_on(n) and self.summary(n).get("full_tunnel")]
        for n in dict.fromkeys(full[1:]):
            if n != full[0] and n != self.vera_name():
                self.local[n]["on"] = False
        if self.names():
            on = [n for n in self.names() if self.is_on(n)]
            log(f"Windows neu gestartet – verbunden werden: {', '.join(on) or 'keiner'}")

    def allow_disconnect(self) -> bool:
        return bool(STATUS.get("allow_disconnect", self.state.get("allow_disconnect", True)))

    def set_on(self, name: str, on: bool, who: str = "Benutzer") -> None:
        name = self.find(name) or name
        if name not in self.names():
            raise CmdError(f"Tunnel „{name}“ gibt es nicht")
        if self.is_on(name) == on:
            return
        vt = self.vera_name()
        if not on and name == vt and not self.allow_disconnect():
            raise CmdError("Den Tunnel von VERA zu trennen ist in VERA nicht erlaubt")
        if on and self.summary(name).get("full_tunnel"):            # only one tunnel may take all traffic
            for other in self.names():
                if other != name and self.is_on(other) and self.summary(other).get("full_tunnel"):
                    if other == vt and not self.allow_disconnect():
                        raise CmdError(f"„{other}“ leitet schon den ganzen Verkehr um und darf nicht getrennt werden")
                    self.set_on(other, False, who)
                    self.event(f"Tunnel {other} getrennt – {name} leitet den ganzen Verkehr um")
        if name == vt:
            self.state["user_off"] = not on
        else:
            self.local[name]["on"] = on
        self.keep()
        self.rt.pop(name, None)
        if not on and self.wg.svc_state(name) != "MISSING":
            self.wg.remove_tunnel(name)
        self.event(f"Tunnel {name} {'verbunden' if on else 'getrennt'} ({who})")

    def rows(self, dump: dict) -> list[dict]:
        d = self.default_name()
        out = []
        for n in self.names():
            s = self.summary(n)
            live = dump.get(n) or {}
            peers = s.get("peers") or [{}]
            out.append({"name": n, "source": "vera" if n == self.vera_name() else "local", "on": self.is_on(n), "default": n == d,
                        "state": self.rt.get(n, {}).get("state", "off"), "address": ", ".join(s.get("address", [])),
                        "dns": ", ".join(s.get("dns", [])), "endpoint": live.get("endpoint") or peers[0].get("endpoint", ""),
                        "allowed_ips": ", ".join(a for p in s.get("peers", []) for a in p["allowed_ips"]),
                        "public_key": s.get("public_key", ""), "full_tunnel": bool(s.get("full_tunnel")),
                        "last_handshake": live.get("last_handshake", 0), "origin": self.local.get(n, {}).get("origin", "VERA"),
                        "home": self.home_cfg(n), "home_networks": [str(x) for x in self.home_networks(n)],
                        "home_why": self.rt.get(n, {}).get("home_why", ""), "auto": self.auto_of(n),
                        "vera_store": bool(self.local.get(n, {}).get("vera_store")),
                        "home_fp": (self.state["home"].get(n) or {}).get("fp") or {}})
        return out

    def report(self) -> dict:
        f = self.dev.refresh_facts()
        st = {"version": VERSION, "wg_version": self.wg.version(), "wg_source": STATUS.get("wg_source", ""), "hostname": f.get("hostname"), "user": f.get("user") or "",
              "os": f.get("os"), "user_off": bool(self.state.get("user_off")), "tunnel_state": STATUS.get("tunnel_state", "waiting"),
              "tunnels": [{"name": r["name"], "source": r["source"], "on": r["on"], "state": r["state"], "default": r["default"]}
                          for r in STATUS.get("tunnels", [])][:20]}
        t = self.vera_name()
        if t and STATUS.get("tunnel_state") == "up":
            st.update(self.wg.stats(t))
        if STATUS.get("last_error"):
            st["error"] = STATUS["last_error"][:300]
        return st

    # ----- VERA
    def enroll(self) -> dict:
        c, f = self.conf, self.dev.refresh_facts()
        r = request(self.dev, c["url"], "POST", "/client/enroll",
                    {"machine_id": self.dev.machine_id, "public_key": self.dev.public, "hostname": f.get("hostname"),
                     "domain": f.get("domain"), "user": f.get("user"), "os": f.get("os"), "version": VERSION,
                     "enroll_key": c.get("enroll_key", ""), "fingerprint": self.dev.fingerprint(),
                     "key_storage": self.dev.key_storage})
        self.state["enrolled"] = c["url"]
        self.keep()
        self.keep_credential(r.get("credential"))
        log("Bei VERA angemeldet – Status:", r.get("status"))
        return r

    def keep_credential(self, cred, name: str = "credential.json", issuer: str = "VERA") -> None:
        """Ausweis (credential signed by VERA, or by UMA → uma-credential.json) in the data folder (only when it changed)."""
        if not cred:
            return
        try:
            d = json.loads(cred) if isinstance(cred, str) else cred
        except ValueError:
            return
        if isinstance(d, dict) and d != load(name):
            save(name, d)
            log(f"Ausweis von {issuer} erhalten/erneuert")

    def poll(self) -> None:
        c = self.conf
        if not c.get("url"):
            set_status(state="no_url", message="Adresse von VERA fehlt – Einstellungen öffnen", vera_state="no_url")
            self.next_poll = time.time() + 60
            return
        try:
            if self.state.get("enrolled") != c["url"]:
                self.enroll()
            body = {"config_hash": self.state.get("config_hash", ""), "report": self.report(), "events": self.events,
                    "fingerprint": self.dev.fingerprint()}
            try:
                r = request(self.dev, c["url"], "POST", "/client/poll", body)
            except HttpError as e:
                if e.status not in (401, 404):                     # 401: VERA does not know this key (yet) → enrol it
                    raise
                self.enroll()
                r = request(self.dev, c["url"], "POST", "/client/poll", body)
            self.events = []
            STATUS.pop("last_error", None)
            allow = bool(r.get("allow_disconnect", True))
            if self.state.get("allow_disconnect", True) != allow:
                self.state["allow_disconnect"] = allow
                self.keep()
            set_status(server_ok=time.time(), allow_disconnect=allow, vera=c["url"], backup=bool(r.get("backup")),
                       vera_state={"approved": "ok", "pending": "pending", "blocked": "blocked", "no_config": "no_config"}.get(r.get("status"), "ok"),
                       vera_message=r.get("message") or "")
            self.learn_instance(c["url"])
            self.next_poll = time.time() + (POLL_MIN if os.environ.get("VC_FAST") else max(POLL_MIN, int(r.get("interval") or 60)))
            st = r.get("status")
            if st == "approved":
                self.keep_credential(r.get("credential"))
            set_status(identity="pending_key" if st == "pending" and self.state.get("config") else "",
                       identity_message=(r.get("message") or "") if st == "pending" else "")
            if st == "pending":
                set_status(state="pending", message=r.get("message") or "wartet auf Freigabe in VERA")
            elif st == "blocked":
                if self.vera_name():
                    self.wg.remove_tunnel(self.vera_name())
                    self.event("In VERA gesperrt – Tunnel entfernt")
                    if self.state.get("default") == self.vera_name():
                        self.state["default"] = None
                self.state.update(tunnel=None, config=None, config_hash="")
                self.keep()
                set_status(state="blocked", message="in VERA gesperrt", tunnel_state="missing")
            elif st == "no_config":
                set_status(state="error", message=r.get("message") or "keine Konfiguration")
            elif st == "approved":
                if r.get("config_hash") and r["config_hash"] != self.state.get("config_hash"):
                    self.fetch_and_apply()
                elif STATUS.get("state") in ("pending", "start", "no_url", "offline", "error", "blocked"):
                    set_status(state="ready", message="")
        except HttpError as e:
            set_status(state="error" if e.status != 403 else "denied", message=e.detail, last_error=str(e),
                       vera_state="error" if e.status != 403 else "denied", vera_message=e.detail)
            log("VERA:", e)
            self.next_poll = time.time() + 120
        except (OSError, ValueError) as e:                       # offline: keep using the cached configuration
            why = explain(e)
            set_status(vera_state="offline", vera_message=why)
            set_status(state="offline" if not self.state.get("config") else STATUS.get("state", "offline"),
                       message=f"VERA nicht erreichbar: {why}" + (" – letzte Konfiguration bleibt aktiv" if self.state.get("config") else ""),
                       last_error=why)
            log("VERA nicht erreichbar:", why, "|", repr(e)[:300])
            self.next_poll = time.time() + 120

    def learn_instance(self, url: str) -> None:
        """Instance id of VERA (/.well-known/sysrix-app) – proves later that the VERA in a local network is ours."""
        if time.time() - self._inst_t < 3600 and self.state.get("vera_instance"):
            return
        self._inst_t = time.time()
        try:
            with urllib.request.urlopen(urllib.request.Request(url.rstrip("/") + "/.well-known/sysrix-app",
                                                               headers={"User-Agent": f"{APP}/{VERSION}"}), timeout=15, context=_ssl) as r:
                inst = json.loads(r.read(4000)).get("instance")
            if inst and inst != self.state.get("vera_instance"):
                self.state["vera_instance"] = inst
                self.keep()
        except (OSError, ValueError) as e:
            log("Kennung von VERA nicht lesbar:", e)

    # ----- home network detection
    def home_cfg(self, name: str) -> dict:
        c = self.state["home"].get(name) or {}
        return {"enabled": c.get("enabled", True), "networks": list(c.get("networks") or []), "check": c.get("check") or "",
                "fp": dict(c.get("fp") or {})}

    def tunnel_ips(self) -> set:
        return {a.split("/")[0] for n in self.names() for a in self.summary(n).get("address", [])}

    def refresh_local(self) -> bool:
        """Addresses of the active adapters; True if they changed since the last look."""
        try:
            self._local = netdetect.local_ipv4(self.tunnel_ips(), DATA if SIMULATE else None)
        except Exception as e:  # noqa: BLE001
            log("Netzwerkadapter nicht lesbar:", e)
            self._local = []
        sim = DATA if SIMULATE else None                             # router per address: same addresses, other network
        fp = tuple(sorted((ip, pre, netdetect.gateway_mac(ip, sim)) for ip, pre, _ in self._local))
        changed = fp != self.net_fp
        if changed and self.net_fp is not None:
            log("Netzwerk geändert:", ", ".join(f"{ip}/{pre}" + (f" (Router {mac})" if mac else "") for ip, pre, mac in fp) or "keine Adresse")
        if changed:
            self.home_cache.clear()
        self.net_fp = fp
        return changed

    def home_networks(self, name: str) -> list:
        return netdetect.networks_of(self.summary(name), self.home_cfg(name)["networks"])

    def at_home(self, name: str) -> tuple[bool, str]:
        cfg = self.home_cfg(name)
        if not cfg["enabled"]:
            return False, ""
        nets = self.home_networks(name)
        m = netdetect.match(self._local, nets) if nets else None
        if not m:
            self.home_cache.pop(name, None)
            return False, ""
        key = (m[0], str(m[1]), cfg["check"], self.conf.get("url"), self.state.get("vera_instance"), (cfg["fp"] or {}).get("mac"))
        c = self.home_cache.get(name)
        if c and c["key"] == key and time.time() - c["t"] < (600 if c["home"] else 120):
            return c["home"], c["why"]
        home, why = self.verify_home(m[0], nets, cfg["check"], name, m[1])
        self.home_cache[name] = {"key": key, "t": time.time(), "home": home, "why": why}
        if not home:
            log(f"Tunnel {name}: Adresse {m[0]} liegt in {m[1]}, aber kein Heimnetz – {why}")
        return home, why

    def learn_fp(self, name: str, local_ip: str, net) -> str:
        """Remember the router (MAC of the default gateway) of this home network – later it alone identifies it."""
        mac = netdetect.gateway_mac(local_ip, DATA if SIMULATE else None)
        if mac:
            h = self.state["home"].setdefault(name, {})
            if (h.get("fp") or {}).get("mac") != mac:
                h["fp"] = {"mac": mac, "net": str(net), "learned": time.time()}
                self.keep()
                log(f"Tunnel {name}: Router {mac} von {net} als Heimnetz gemerkt")
        return mac

    def verify_home(self, local_ip: str, nets: list, check: str, name: str = "", net=None) -> tuple[bool, str]:
        """Proof that the computer really is in the home network of this tunnel (not in a hotel with the same addresses):
        1. own check address (host:port) answers through the local adapter, or
        2. VERA (if it lies in these networks) answers through it with its known instance id, or
        3. the router (MAC of the default gateway) is the one learned there before, or
        4. nothing learned yet: a DNS server of the tunnel inside these networks answers on the LAN (TCP 53) –
           then the router is learned and from now on step 3 decides."""
        import ipaddress
        if not check and name:
            ok, why = self._verify_auto(local_ip, nets, name, net)
            if ok is not None:
                return ok, why
        if check:
            u = urlsplit(check if "://" in check else "tcp://" + check)
            host, port = u.hostname or "", u.port or 443
            addrs = netdetect.resolve4(host)
            if not any(ipaddress.ip_address(a) in n for a in addrs for n in nets):
                return False, f"Prüfadresse {host} liegt nicht in den Heimnetzen"
            ok = netdetect.probe_tcp(host, port, local_ip)
            return ok, f"{host}:{port} direkt erreichbar über {local_ip}" if ok else f"{host}:{port} über {local_ip} nicht erreichbar"
        return self._verify_vera(local_ip, nets)

    def _verify_vera(self, local_ip: str, nets: list) -> tuple[bool | None, str]:
        """True/False = VERA lies in these networks and did (not) answer; None = VERA is no proof here."""
        import ipaddress
        url = self.conf.get("url") or ""
        host = urlsplit(url).hostname or ""
        if not host:
            return None, "Adresse von VERA fehlt"
        inst = self.state.get("vera_instance")
        if not inst:
            return None, "Kennung von VERA noch unbekannt"
        addrs = netdetect.resolve4(host)
        if not any(ipaddress.ip_address(a) in n for a in addrs for n in nets):
            return None, f"VERA ({host} → {', '.join(addrs) or '?'}) liegt nicht in den Heimnetzen"
        d = netdetect.probe_vera(url, local_ip, _ssl)
        if not d:
            return False, f"VERA über {local_ip} nicht erreichbar"
        if d.get("instance") != inst:
            return False, "dort antwortet ein anderes VERA"
        return True, f"VERA direkt erreichbar über {local_ip}"

    def _verify_auto(self, local_ip: str, nets: list, name: str, net) -> tuple[bool | None, str]:
        ok, why = self._verify_vera(local_ip, nets)
        if ok:
            self.learn_fp(name, local_ip, net)
            return True, why
        reasons = [why]
        fp = self.home_cfg(name)["fp"]
        if fp.get("mac"):
            mac = netdetect.gateway_mac(local_ip, DATA if SIMULATE else None)
            if mac and mac == fp["mac"]:
                return True, f"Router {mac} des Heimnetzes erkannt (über {local_ip})"
            return False, f"anderer Router ({mac or 'unbekannt'}) als im Heimnetz gelernt ({fp['mac']})" + (f"; {why}" if ok is False else "")
        for d in netdetect.dns_in(self.summary(name), nets):
            if netdetect.probe_tcp(d, 53, local_ip, 2):
                mac = self.learn_fp(name, local_ip, net)
                return True, f"DNS {d} des Tunnels direkt erreichbar über {local_ip}" + (f" – Router {mac} gemerkt" if mac else "")
            reasons.append(f"DNS {d} über {local_ip} nicht erreichbar")
        if ok is False:
            return False, why
        return False, "; ".join(r for r in reasons if r) or "keine Prüfmöglichkeit – unter „Heimnetz …“ eine Prüfadresse eintragen"

    def fetch_and_apply(self) -> None:
        r = request(self.dev, self.conf["url"], "POST", "/client/config", {})
        name = wgconf.safe_name(self.conf.get("tunnel") or r.get("tunnel") or "VERA", "VERA")
        if any(n.lower() == name.lower() for n in self.local):        # name taken by an own tunnel
            name = (name[:27] + "-VERA")
        text = r["text"]
        self.ensure_wireguard()
        old = self.vera_name()
        if old and old != name:
            self.wg.remove_tunnel(old)
            if self.state.get("default") == old:
                self.state["default"] = name
        if not self.vera_name() and not self.state.get("default"):
            self.state["default"] = name
        self.state.update(tunnel=name, config=protect(text.encode()), config_hash=r["hash"])
        self.keep()
        self.rt.pop(name, None)
        if self.is_on(name):
            self.wg.install_tunnel(name, text)
            self.rt[name] = {"started": time.time(), "pause": 60, "next": 0, "state": "connecting"}
        elif self.wg.svc_state(name) != "MISSING":
            self.wg.remove_tunnel(name)
        self.event(f"Neue Konfiguration von VERA eingerichtet (Tunnel {name})")
        set_status(state="ready", message="", tunnel=name)

    # ----- UMA: own updates + components (WireGuard)
    def uma_base(self) -> str:
        return (self.conf.get("update_url") or "").rstrip("/")

    def uma_check(self) -> dict | None:
        """Ask UMA for a newer VERA-Connect and the components (WireGuard). None = no UMA configured."""
        base = self.uma_base()
        if not base:
            return None
        c = self.conf
        if not c.get("update_key"):                              # pin the key of this UMA on first contact
            try:
                with urllib.request.urlopen(base + "/u/info", timeout=30, context=_ssl) as r:
                    info = r.read()
            except urllib.error.URLError as e:
                if isinstance(e, urllib.error.HTTPError) or not _is_chain_error(e) or not fetch_missing_intermediate(base):
                    raise
                with urllib.request.urlopen(base + "/u/info", timeout=30, context=_ssl) as r:
                    info = r.read()
            c["update_key"] = json.loads(info)["public_key"]
            save("config.json", c)
            log("Signaturschlüssel des Update-Servers gemerkt:", c["update_key"][:16] + "…")
        dev = SharedUmaDevice(self.dev)                          # one UMA identity per computer (shared with DORA-Agent …)
        f, uma_arch = dev.refresh_facts(), arch()[0]
        wgv = self.wg.version() if self.wg.installed() else ""
        r = request(dev, base, "POST", "/u/check", {"program": PROGRAM, "version": VERSION, "arch": uma_arch,
                                                          "machine_id": dev.machine_id, "public_key": dev.public,
                                                          "hostname": f.get("hostname"), "domain": f.get("domain"),
                                                          "user": f.get("user"), "os": f.get("os"),
                                                          "fingerprint": dev.fingerprint(), "key_storage": dev.key_storage,
                                                          "enroll_key": c.get("uma_enroll_key", ""), "previous": dev.previous(),
                                                          "components": {"wireguard": wgv} if wgv else {}})
        self.uma_wg = next((x for x in r.get("components") or [] if x.get("name") == "wireguard"), None)
        st = UMA_STATE.get(r.get("status"), r.get("status"))
        if r.get("key_state") == "pending_key":
            st = "neuer Geräteschlüssel wartet auf Freigabe in UMA"
        set_status(update_state=st, update_checked=time.time(), update_server=base, wg_source="UMA" if self.uma_wg else "Hersteller",
                   update_machine=r.get("machine") or "", update_key_state=r.get("key_state") or "")
        self.keep_credential(r.get("credential"), "uma-credential.json", "UMA")
        return r

    def uma_fetch(self, item: dict, program: str) -> bytes:
        """Download from UMA and check SHA-256 + UMA signature for this program/component."""
        blob = request(SharedUmaDevice(self.dev), self.uma_base(), "GET", item["url"], raw=True, timeout=900)
        sha = hashlib.sha256(blob).hexdigest()
        msg = f"uma-release\n{program}\n{item['version']}\n{sha}".encode()
        if sha != item["sha256"] or not ed25519.verify(base64.b64decode(self.conf["update_key"]), msg, base64.b64decode(item["signature"])):
            raise RuntimeError(f"{program} {item['version']} von UMA hat eine ungültige Signatur – wird nicht installiert")
        return blob

    def restart_running(self) -> None:
        """After a WireGuard update: start the tunnels that should run."""
        for n in self.names():
            if self.is_on(n) and self.wg.svc_state(n) not in ("RUNNING", "MISSING"):
                self.wg.start(n)

    def wireguard_from_uma(self) -> bool:
        """Install/update WireGuard from UMA if UMA offers it. True = UMA is responsible for WireGuard."""
        wg = self.uma_wg
        if not wg:
            return False
        have = self.wg.version() if self.wg.installed() else ""
        if have and vkey(wg["version"]) <= vkey(have):
            return True
        set_status(state="installing" if not have else STATUS.get("state"), message=f"WireGuard {wg['version']} wird aus UMA installiert …")
        blob = self.uma_fetch(wg, "wireguard")
        d = os.path.join(DATA, "downloads")
        os.makedirs(d, exist_ok=True)
        f = os.path.join(d, wg.get("filename") or f"wireguard-{wg['version']}.msi")
        with open(f, "wb") as fh:
            fh.write(blob)
        try:
            self.wg.install_file(wg["version"], f)
        finally:
            try:
                os.remove(f)
            except OSError:
                pass
        self.event(f"WireGuard {wg['version']} aus UMA installiert" + (f" (vorher {have})" if have else ""))
        if have:
            self.restart_running()
        set_status(message="")
        return True

    # ----- WireGuard install / update
    def ensure_wireguard(self) -> None:
        if self.wg.installed():
            self.wg.disable_manager()
            return
        set_status(state="installing", message="WireGuard wird installiert …")
        try:
            if self.uma_base() and self.uma_check() is not None and self.wireguard_from_uma():
                return
        except Exception as e:  # noqa: BLE001 – UMA not reachable → vendor
            log("WireGuard aus UMA nicht möglich, nehme den Hersteller:", e)
        v, url = WireGuard.latest()
        self.wg.install(v, url)
        self.event(f"WireGuard {v} vom Hersteller installiert")

    def wireguard_update(self) -> None:
        """Daily: newer WireGuard directly from the vendor – only if UMA does not provide WireGuard."""
        self.next_wg = time.time() + WG_CHECK_EVERY
        if not self.wg.installed() or self.uma_wg:
            return
        try:
            v, url = WireGuard.latest()
            have = self.wg.version()
            if vkey(v) > vkey(have):
                set_status(message=f"WireGuard {v} wird installiert …")
                self.wg.install(v, url)
                self.event(f"WireGuard aktualisiert: {have} → {v} (Hersteller)")
                self.restart_running()
                set_status(message="")
        except Exception as e:  # noqa: BLE001
            log("WireGuard-Update:", e)
            self.next_wg = time.time() + 3600

    # ----- self update + components through UMA
    def self_update(self) -> None:
        self.last_self = time.time()
        self.next_self = time.time() + (HOME_CHECK_EVERY if self.was_home else SELF_CHECK_EVERY)
        try:
            r = self.uma_check()
            if r is None:
                set_status(update_state="kein Update-Server eingetragen", update_checked=time.time())
                return
            if self.wg.installed():
                self.wireguard_from_uma()
            u = r.get("update")
            if not u:
                return
            if COMPILED and u.get("sha256") == own_sha256():           # same file under a higher version number
                log(f"UMA bietet {u['version']} an – das ist aber genau diese EXE ({VERSION}); kein Update (Versionsnummer in UMA prüfen)")
                set_status(update_state=f"UMA bietet {u['version']} an – das ist genau diese Datei ({VERSION}); Version in UMA korrigieren")
                return
            set_status(update_state=f"{u['version']} verfügbar – wird geladen …")
            blob = self.uma_fetch(u, PROGRAM)
            d = os.path.join(DATA, "update")
            os.makedirs(d, exist_ok=True)
            new = os.path.join(d, f"vera-connect-{u['version']}.exe")
            with open(new, "wb") as fh:
                fh.write(blob)
            self.event(f"VERA-Connect {u['version']} geladen und geprüft – wird installiert")
            if SIMULATE or not COMPILED:
                log("[simuliert/nicht kompiliert] Selbst-Update übersprungen:", new)
                set_status(update_state=f"{u['version']} geladen und geprüft (Simulation – nicht installiert)")
                return
            target = os.path.join(home_dir(), "vera-connect.exe")
            set_status(update_state=f"installiert {u['version']} …")
            pid = spawn_detached([new, "upgrade", "--target", target])
            log(f"Update-Prozess gestartet (PID {pid})")
        except HttpError as e:
            log("Update-Server:", e)
            set_status(update_state=f"Fehler: {e.detail}"[:200], update_checked=time.time())
            self.next_self = time.time() + 3600
        except Exception as e:  # noqa: BLE001
            import traceback
            log("Selbst-Update:", e, traceback.format_exc()[-700:])
            set_status(update_state=f"Fehler: {explain(e) if isinstance(e, (OSError, ValueError)) else e}"[:200], update_checked=time.time())
            self.next_self = time.time() + 3600

    # ----- flags of the tray / window (any user)
    def flags(self) -> None:
        d = os.path.join(DATA, "ui")
        try:
            files = os.listdir(d)
        except OSError:
            return
        for f in files:
            if not f.endswith(".flag") or f in ("live.flag", "refresh.flag", "update.flag"):
                continue
            if not take_flag(f):
                continue
            try:
                if f == "disconnect.flag":                         # tray "Trennen": everything the user may switch off
                    for n in self.names():
                        if self.is_on(n):
                            try:
                                self.set_on(n, False)
                            except CmdError as e:
                                self.event(str(e))
                elif f == "connect.flag":
                    if self.default_name():
                        self.set_on(self.default_name(), True)
                elif f.startswith(("connect@", "disconnect@")):
                    on = f.startswith("connect@")
                    self.set_on(f.split("@", 1)[1][:-5], on)
            except CmdError as e:
                self.event(str(e))
                set_status(message=str(e))

    def pending_flags(self) -> bool:
        try:
            return any(f.endswith(".flag") and f != "live.flag" for f in os.listdir(os.path.join(DATA, "ui")))
        except OSError:
            return False

    # ----- watchdog (every tunnel that should run)
    def ensure_multi_tunnels(self) -> None:
        """WireGuard for Windows lets only one tunnel be active unless HKLM\\SOFTWARE\\WireGuard
        MultipleSimultaneousTunnels = 1. Set as soon as the computer has more than one tunnel (own, VERA, found)."""
        count = len(self.names()) + len(STATUS.get("foreign_tunnels") or [])
        if count < 2 or self.state.get("multi_tunnels_set"):
            return
        if SIMULATE or not WIN:
            log("[simuliert] MultipleSimultaneousTunnels = 1 gesetzt")
        else:
            import winreg
            try:
                k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WireGuard", 0,
                                       winreg.KEY_READ | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
                try:
                    have = winreg.QueryValueEx(k, "MultipleSimultaneousTunnels")[0]
                except OSError:
                    have = 0
                if have != 1:
                    winreg.SetValueEx(k, "MultipleSimultaneousTunnels", 0, winreg.REG_DWORD, 1)
                    self.event(f"{count} Tunnel – WireGuard erlaubt jetzt mehrere gleichzeitig (MultipleSimultaneousTunnels = 1)")
                winreg.CloseKey(k)
            except OSError as e:
                log("MultipleSimultaneousTunnels nicht setzbar:", e)
                return
        self.state["multi_tunnels_set"] = True
        self.keep()
        set_status(multi_tunnels=True)

    def watch(self) -> None:
        self.flags()
        names = self.names()
        self.ensure_multi_tunnels()
        if not names:
            set_status(tunnel_state="waiting", tunnels=[])
            return
        self.refresh_local()
        dump = self.wg.dump() if any(self.is_on(n) for n in names) else {}
        for n in names:
            try:
                self.watch_one(n, dump)
            except Exception as e:  # noqa: BLE001
                self.rt.setdefault(n, {})["state"] = "missing"
                set_status(last_error=str(e)[:300])
                log(f"Tunnel {n}:", e)
        rows = self.rows(dump)
        on = [r for r in rows if r["on"]]
        vt = next((r for r in rows if r["source"] == "vera"), None)
        if not on:
            state = "user_off"
        elif any(r["state"] in ("down", "missing") for r in on):
            state = "down"
        elif any(r["state"] == "connecting" for r in on):
            state = "ready"
        elif all(r["state"] == "home" for r in on):
            state = "home"
        else:
            state = "up"
        prim = next((r for r in on if r["default"]), on[0] if on else None)
        extra = {"state": state, **({"message": ""} if state in ("up", "home") else {})}
        home = bool(on) and any(r["state"] == "home" for r in on) and not any(r["state"] in ("up", "idle") for r in on)
        if home and not self.was_home:                              # just arrived at home: look for updates soon
            self.next_self = min(self.next_self, time.time() + HOME_ARRIVE_DELAY)
            log(f"Im Heimnetz – Updates werden ab jetzt stündlich geprüft (nächste Prüfung in {int(HOME_ARRIVE_DELAY)} s)")
        elif home:
            self.next_self = min(self.next_self, self.last_self + HOME_CHECK_EVERY)
        self.was_home = home
        tstate = ("user_off" if not vt["on"] else vt["state"]) if vt else "waiting"
        if vt and tstate != self.state_vera_last:                   # VERA should learn soon why the handshake stopped
            if self.state_vera_last is not None and time.time() - self.last_quick_poll > 30:
                self.next_poll, self.last_quick_poll = min(self.next_poll, time.time() + 5), time.time()
            self.state_vera_last = tstate
        set_status(tunnel_state={"idle": "up", "connecting": "down", "off": "user_off"}.get(tstate, tstate), tunnels=rows,
                   wg_version=self.wg.version() if self.wg.installed() else "",
                   tunnel=prim["name"] if prim else self.default_name(), default=self.default_name(),
                   last_handshake=(prim or {}).get("last_handshake", 0), **extra)

    def watch_one(self, n: str, dump: dict) -> None:
        r = self.rt.setdefault(n, {"started": time.time(), "pause": 60, "next": 0, "state": "off"})
        s = self.wg.svc_state(n)
        if not self.is_on(n):
            if s != "MISSING":
                self.wg.remove_tunnel(n)
            r["state"] = "off"
            return
        home, why = self.at_home(n)
        if home:                                                    # in the home network: no tunnel needed
            if s != "MISSING":
                self.wg.remove_tunnel(n)
            if r.get("state") != "home":
                self.event(f"Tunnel {n} pausiert – im Heimnetz ({why})")
            r.update(state="home", home_why=why)
            return
        if r.get("state") == "home":
            self.event(f"Tunnel {n}: Heimnetz verlassen – wird wieder verbunden")
            r.update(state="connecting", started=time.time(), home_why="")
            s = self.wg.svc_state(n)
        if s == "MISSING":
            text = self.config_of(n)
            if not text:
                if n == self.vera_name():
                    self.state["config_hash"] = ""                  # fetch again at the next poll
                    self.next_poll = 0
                r["state"] = "missing"
                return
            self.ensure_wireguard()
            self.wg.install_tunnel(n, text)
            r.update(started=time.time(), state="connecting")
            if r.get("seen"):
                self.event(f"Tunnel {n} fehlte – aus gespeicherter Konfiguration wiederhergestellt")
            r["seen"] = True
            return
        r["seen"] = True
        if s != "RUNNING":
            if time.time() >= r.get("next", 0):
                self.wg.start(n)
                r["started"] = time.time()
                self.event(f"Tunnel {n} war aus – neu gestartet")
                r["next"] = time.time() + 30
            r["state"] = "down"
            return
        hs = (dump.get(n) or {}).get("last_handshake") or 0
        age = time.time() - hs if hs else None
        if age is not None and age <= HANDSHAKE_MAX:
            r.update(state="up", pause=60)
            return
        watched = self.summary(n).get("keepalive")
        if not watched:                                             # no keepalive (VERA tunnel too): a handshake only comes with traffic
            r["state"] = "idle"
            return
        r["state"] = "down" if time.time() - r["started"] >= HANDSHAKE_MAX else "connecting"
        if time.time() - r["started"] < HANDSHAKE_MAX or time.time() < r.get("next", 0):
            return
        if not internet_ok():
            set_status(message="kein Internet – warte")
            return
        log(f"Tunnel {n}: kein Handshake seit {int(age) if age else 'Start'} s – wird neu verbunden (nächster Versuch frühestens in {r['pause'] // 60} min)")
        self.wg.stop(n)
        time.sleep(2)
        self.wg.start(n)
        r["started"] = time.time()
        r["next"] = time.time() + r["pause"]
        r["pause"] = min(r["pause"] * 2, 1800)
        self.events.append(f"Tunnel {n} ohne Verbindung – neu verbunden")

    # ----- live data for the window (only while it is open: it touches ui\live.flag)
    def live(self) -> None:
        try:
            if time.time() - os.path.getmtime(os.path.join(DATA, "ui", "live.flag")) > 15:
                return
        except OSError:
            return
        dump = self.wg.dump()
        data = {"t": time.time(), "tunnels": {n: {k: v for k, v in (dump.get(n) or {}).items() if k != "peers"} | {"running": n in dump}
                                              for n in self.names()}}
        try:
            tmp = _path("live.json.new")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, _path("live.json"))
        except OSError:
            pass

    # ----- commands of the window / CLI (cmd\ is writable for administrators only)
    def commands(self) -> bool:
        d = os.path.join(DATA, CMD_DIR)
        try:
            files = sorted((f for f in os.listdir(d) if f.endswith(".req.json")), key=lambda f: os.path.getmtime(os.path.join(d, f)))
        except OSError:
            return False
        for f in files:
            p = os.path.join(d, f)
            try:
                with open(p, encoding="utf-8") as fh:
                    req = json.load(fh)
            except (OSError, ValueError):
                req = None
            try:
                os.remove(p)                                        # may contain keys – away at once
            except OSError:
                pass
            if not isinstance(req, dict):
                continue
            rid = re.sub(r"[^A-Za-z0-9]", "", str(req.get("id") or f[:-9]))[:32] or secrets.token_hex(6)
            try:
                res = {"ok": True, "data": self.command(req) or {}}
            except (CmdError, wgconf.ConfError) as e:
                res = {"ok": False, "message": str(e)}
            except HttpError as e:
                res = {"ok": False, "message": e.detail if e.status != 404 or "unbekannt" in e.detail
                       else "VERA kennt keine Sicherungen – VERA 1.3 oder neuer nötig"}
            except (OSError, ValueError) as e:
                res = {"ok": False, "message": f"VERA nicht erreichbar: {explain(e)}"}
            except Exception as e:  # noqa: BLE001
                import traceback
                log("Befehl", req.get("action"), "fehlgeschlagen:", traceback.format_exc()[-600:])
                res = {"ok": False, "message": f"Fehler: {e}"}
            log(f"Befehl {req.get('action')}: {'ok' if res['ok'] else res['message']}")
            try:
                tmp = os.path.join(d, rid + ".res.new")
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(res, fh, ensure_ascii=False)
                os.replace(tmp, os.path.join(d, rid + ".res.json"))
            except OSError as e:
                log("Antwort nicht schreibbar:", e)
        for f in os.listdir(d) if files else []:                     # old answers nobody picked up
            p = os.path.join(d, f)
            try:
                if f.endswith(".res.json") and time.time() - os.path.getmtime(p) > 600:
                    os.remove(p)
            except OSError:
                pass
        return bool(files)

    def _check_new_name(self, name: str, allow: str | None = None) -> str:
        name = (name or "").strip()
        if not wgconf.valid_name(name):
            raise CmdError("Name: 1–32 Zeichen, nur Buchstaben, Ziffern und - _ . = + (keine Leerzeichen)")
        other = self.find(name)
        if other and other != allow:
            raise CmdError(f"Ein Tunnel „{other}“ gibt es schon")
        return name

    def command(self, req: dict) -> dict | None:
        a = req.get("action")
        if a in ("create", "edit"):
            text = str(req.get("text") or "")
            wgconf.parse(text)
            if a == "create":
                name = self._check_new_name(req.get("name"))
                self.local[name] = {"config": protect(text.encode()), "on": False, "created": time.time(),
                                    "origin": str(req.get("origin") or "von Hand")[:40], "auto": bool(req.get("auto")),
                                    "vera_store": bool(req.get("vera_store"))}
                self.profiles_dirty = True
                self.keep()
                self.event(f"Tunnel {name} angelegt ({self.local[name]['origin']})")
                if req.get("connect"):
                    self.set_on(name, True, "Fenster")
                return {"name": name}
            name = self.find(req.get("name"))
            if name not in self.local:
                raise CmdError("Nur eigene Tunnel lassen sich bearbeiten – der Tunnel von VERA kommt aus VERA")
            self.local[name]["config"] = protect(text.encode())
            self.profiles_dirty = True
            self.keep()
            if self.is_on(name):
                self.wg.remove_tunnel(name)                         # the watchdog installs the new version
            self.rt.pop(name, None)
            self.event(f"Tunnel {name} geändert")
            return {"name": name}
        if a == "get":
            name = self.find(req.get("name"))
            if name not in self.local:
                raise CmdError("Die Konfiguration des VERA-Tunnels verwaltet VERA")
            return {"name": name, "text": self.config_of(name)}
        if a == "rename":
            old = self.find(req.get("name"))
            if not old:
                raise CmdError("Tunnel unbekannt")
            new = self._check_new_name(req.get("new"), allow=old)
            if new == old:
                return {"name": new}
            was_on = self.is_on(old)
            if self.wg.svc_state(old) != "MISSING":
                self.wg.remove_tunnel(old)
            if old in self.state["home"]:
                self.state["home"][new] = self.state["home"].pop(old)
            self.home_cache.pop(old, None)
            if old == self.vera_name():
                c = self.conf
                c["tunnel"] = new
                save("config.json", c)
                self.state["tunnel"] = new
            else:
                self.local[new] = self.local.pop(old)
            if self.state.get("default") == old:
                self.state["default"] = new
            self.rt.pop(old, None)
            self.profiles_dirty = True
            self.keep()
            self.event(f"Tunnel {old} heißt jetzt {new}" + (" – wird neu verbunden" if was_on else ""))
            return {"name": new}
        if a == "delete":
            name = self.find(req.get("name"))
            if name not in self.local:
                raise CmdError("Der Tunnel von VERA lässt sich hier nicht löschen (in VERA sperren oder entfernen)")
            self.wg.remove_tunnel(name)
            del self.local[name]
            self.state["home"].pop(name, None)
            if self.state.get("default") == name:
                self.state["default"] = None
            self.rt.pop(name, None)
            self.profiles_dirty = True
            self.keep()
            self.event(f"Tunnel {name} gelöscht")
            return {}
        if a == "home":
            name = self.find(req.get("name"))
            if not name:
                raise CmdError("Tunnel unbekannt")
            import ipaddress
            nets = req.get("networks") or []
            if isinstance(nets, str):
                nets = [x for x in re.split(r"[,;\s]+", nets) if x]
            for x in nets:
                try:
                    if ipaddress.ip_network(x, strict=False).version != 4:
                        raise ValueError
                except ValueError as e:
                    raise CmdError(f"„{x}“ ist kein IPv4-Netz (z. B. 192.168.99.0/24)") from e
            check = str(req.get("check") or "").strip()[:200]
            old_fp = (self.state["home"].get(name) or {}).get("fp")
            self.state["home"][name] = {"enabled": bool(req.get("enabled", True)), "networks": nets, "check": check}
            if old_fp and not req.get("forget"):
                self.state["home"][name]["fp"] = old_fp
            if "auto" in req:
                self.set_auto(name, bool(req["auto"]))
            if "vera_store" in req and name in self.local:
                self.local[name]["vera_store"] = bool(req["vera_store"])
            self.profiles_dirty = True
            self.home_cache.pop(name, None)
            self.keep()
            self.event(f"Heimnetz-Erkennung für {name}: {'an' if req.get('enabled', True) else 'aus'}"
                       + (f", Netze {', '.join(nets)}" if nets else "") + (f", Prüfung {check}" if check else ""))
            return {"name": name}
        if a == "auto":
            name = self.find(req.get("name"))
            if not name:
                raise CmdError("Tunnel unbekannt")
            self.set_auto(name, bool(req.get("auto", True)))
            return {"name": name}
        if a == "foreign_scan":
            return {"tunnels": self.scan_foreign(force=True)}
        if a == "adopt":
            return self.adopt(list(req.get("names") or []), dict(req.get("auto") or {}), bool(req.get("vera_store")))
        if a == "foreign_ignore":
            fs = {f["name"]: f for f in self.scan_foreign(force=True)}
            for n in req.get("names") or list(fs):
                if n in fs and fs[n]["key"] not in self.state["foreign_ignored"]:
                    self.state["foreign_ignored"].append(fs[n]["key"])
            self.keep()
            self.scan_foreign(force=True)
            return {}
        if a == "profiles_own":
            return self.vera_call("/client/profiles/list", {})
        if a == "profiles_others":
            return self.vera_call("/client/profiles/others", {"username": str(req.get("username") or ""), "password": str(req.get("password") or "")})
        if a == "profiles_import":
            return self.profiles_import(int(req.get("client_id") or 0), list(req.get("names") or []), str(req.get("username") or ""),
                                        str(req.get("password") or ""), dict(req.get("auto") or {}), bool(req.get("vera_store")))
        if a == "profiles_sync":
            self.profiles_dirty = True
            return self.sync_profiles()
        if a == "default":
            name = self.find(req.get("name"))
            if not name:
                raise CmdError("Tunnel unbekannt")
            self.state["default"] = name
            self.keep()
            self.event(f"Standard-Tunnel: {name}")
            return {"name": name}
        if a in ("connect", "disconnect"):
            self.set_on(req.get("name"), a == "connect", "Fenster")
            return {}
        if a == "backup_create":
            return self.backup_create(str(req.get("passphrase") or ""), str(req.get("comment") or "")[:200])
        if a == "backup_list":
            return self.vera_call("/client/backup/list", {})
        if a == "backup_delete":
            return self.vera_call("/client/backup/delete", {"id": int(req.get("backup_id") or 0)})
        if a == "backup_restore":
            return self.backup_restore(int(req.get("backup_id") or 0), str(req.get("passphrase") or ""), bool(req.get("settings")))
        raise CmdError(f"Unbekannter Befehl {a}")

    # ----- automatic tunnels
    def set_auto(self, name: str, auto: bool) -> None:
        if name == self.vera_name():
            self.state["vera_auto"] = auto
        elif name in self.local:
            self.local[name]["auto"] = auto
        else:
            raise CmdError("Tunnel unbekannt")
        self.profiles_dirty = True
        self.keep()
        self.event(f"Tunnel {name}: automatisch {'an' if auto else 'aus'}")
        if auto and not self.is_on(name):                          # outside the home network it connects now
            try:
                self.set_on(name, True, "Automatik")
            except CmdError as e:
                self.event(str(e))

    # ----- WireGuard tunnels that were on the computer before (WireGuard for Windows)
    def _foreign_candidates(self) -> list[tuple[str, str]]:
        """(name, file) of tunnel configurations of WireGuard for Windows that VERA-Connect does not manage."""
        out: dict[str, str] = {}
        base = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WireGuard", "Data", "Configurations")
        if SIMULATE:
            base = os.path.join(DATA, "sim-wireguard", "Configurations")
        try:
            for f in sorted(os.listdir(base)):
                if f.lower().endswith((".conf.dpapi", ".conf")):
                    out.setdefault(f[: f.lower().index(".conf")], os.path.join(base, f))
        except OSError:
            pass
        if WIN and not SIMULATE:                                    # tunnel services pointing to a file elsewhere
            import winreg
            try:
                k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
                for i in range(100000):
                    try:
                        sub = winreg.EnumKey(k, i)
                    except OSError:
                        break
                    if not sub.lower().startswith("wireguardtunnel$"):
                        continue
                    try:
                        img = str(winreg.QueryValueEx(winreg.OpenKey(k, sub), "ImagePath")[0])
                    except OSError:
                        continue
                    m = re.search(r'/tunnelservice\s+"?([^"]+\.conf(?:\.dpapi)?)', img, re.I)
                    if m:
                        out.setdefault(sub.split("$", 1)[1], m.group(1))
            except OSError:
                pass
        ours = os.path.normcase(os.path.join(DATA, "tunnel"))
        return [(n, p) for n, p in out.items() if not os.path.normcase(p).startswith(ours)]

    @staticmethod
    def _read_foreign(path: str) -> str:
        with open(path, "rb") as f:
            raw = f.read(200_000)
        if path.lower().endswith(".dpapi"):
            raw = _dpapi(raw, False)                                # WireGuard's manager (SYSTEM) encrypted it for SYSTEM
        return raw.decode("utf-8-sig", "replace")

    def scan_foreign(self, force: bool = False, full: bool = False) -> list[dict]:
        """Find WireGuard tunnels set up before VERA-Connect (or beside it). Without keys in the result unless full."""
        if not force and time.time() < self.next_scan:
            return STATUS.get("foreign_tunnels") or []
        self.next_scan = time.time() + 600
        skip = set(self.state["adopted"]) | set(self.state["foreign_ignored"])
        found = []
        for name, path in self._foreign_candidates():
            try:
                text = self._read_foreign(path)
                s = wgconf.summary(text)
            except (OSError, ValueError, wgconf.ConfError) as e:
                log(f"Vorhandener Tunnel {name} nicht lesbar ({path}):", e)
                continue
            key = hashlib.sha256(text.strip().encode()).hexdigest()[:24]
            if key in skip or any(self.config_of(n).strip() == text.strip() for n in self.local):
                continue
            peer = (s.get("peers") or [{}])[0]
            item = {"name": name, "key": key, "path": path, "running": self.wg.svc_state(name) == "RUNNING" if not SIMULATE else False,
                    "address": ", ".join(s.get("address", [])), "endpoint": peer.get("endpoint", ""),
                    "allowed_ips": ", ".join(a for p in s.get("peers", []) for a in p["allowed_ips"]), "full_tunnel": s.get("full_tunnel"),
                    "home_networks": [str(n) for n in netdetect.networks_of(s)]}
            if full:
                item["text"] = text
            found.append(item)
        public = [{k: v for k, v in f.items() if k != "text"} for f in found]
        if [f["key"] for f in public] != [f["key"] for f in STATUS.get("foreign_tunnels") or []]:
            if public:
                self.event(f"Vorhandene WireGuard-Tunnel gefunden: {', '.join(f['name'] for f in public)} – im Fenster übernehmen")
        set_status(foreign_tunnels=public, foreign_scanned=time.time())
        adopt = self.conf.get("adopt")                              # setup ADOPT=all (silent installation)
        if adopt and public:
            c = self.conf
            c.pop("adopt", None)
            save("config.json", c)
            if adopt == "all":
                self.adopt([f["name"] for f in public], {f["name"]: bool(c.get("adopt_auto")) for f in public}, bool(c.get("adopt_store")))
        return found if full else public

    def _unique(self, name: str) -> str:
        name = wgconf.safe_name(name)
        if not self.find(name):
            return name
        for i in range(2, 100):
            n = f"{name[:28]}-{i}"
            if not self.find(n):
                return n
        raise CmdError("kein freier Name")

    def _take_over(self, name: str, text: str, origin: str, on: bool, auto: bool, store: bool) -> str:
        wgconf.parse(text)
        new = self._unique(name)
        self.local[new] = {"config": protect(text.encode()), "on": False, "created": time.time(), "origin": origin[:40],
                           "auto": auto, "vera_store": store}
        self.profiles_dirty = True
        self.keep()
        if on or auto:
            try:
                self.set_on(new, True, "Übernahme")
            except CmdError as e:
                self.event(str(e))
        return new

    def adopt(self, names: list, auto: dict, store: bool) -> dict:
        found = {f["name"]: f for f in self.scan_foreign(force=True, full=True)}
        done = []
        for n in names:
            f = found.get(n)
            if not f:
                continue
            if self.wg.svc_state(n) != "MISSING" and not self.find(n):  # WireGuard's own service of this name: ours replaces it
                if not SIMULATE:
                    run([self.wg.exe, "/uninstalltunnelservice", n], 120)
            new = self._take_over(n, f["text"], "WireGuard (übernommen)", f["running"], bool(auto.get(n)), store)
            self.state["adopted"].append(f["key"])
            if bool(auto.get(n)) and not self.state.get("default"):
                self.state["default"] = new
            done.append(new)
            self.event(f"Vorhandener WireGuard-Tunnel {n} übernommen" + (f" als {new}" if new != n else "")
                       + (" – automatisch" if auto.get(n) else "") + (" – wird in VERA gespeichert" if store else ""))
        self.keep()
        self.scan_foreign(force=True)
        if store and done:
            try:
                self.sync_profiles()
            except (HttpError, OSError, ValueError, CmdError) as e:
                log("Profile nach VERA:", e)
        return {"tunnels": done}

    # ----- profiles in VERA (tunnels of this computer, stored encrypted by VERA; others' only with an admin password)
    def sync_profiles(self) -> dict:
        if not self.conf.get("url"):
            raise CmdError("Adresse von VERA fehlt")
        prof = []
        for n, t in sorted(self.local.items()):
            if not t.get("vera_store"):
                continue
            s = self.summary(n)
            prof.append({"name": n, "config": self.config_of(n),
                         "meta": {"auto": bool(t.get("auto")), "home": {k: v for k, v in self.home_cfg(n).items() if k != "fp"},
                                  "origin": t.get("origin", ""), "address": ", ".join(s.get("address", [])),
                                  "endpoint": ((s.get("peers") or [{}])[0]).get("endpoint", "")}})
        h = hashlib.sha256(json.dumps(prof, sort_keys=True).encode()).hexdigest()
        if h == self.state.get("profiles_hash") and not self.profiles_dirty:
            return {"count": len(prof), "unchanged": True}
        r = self.vera_call("/client/profiles/sync", {"profiles": prof})
        self.state["profiles_hash"], self.profiles_dirty = h, False
        self.state["profiles_dirty"] = False
        self.keep()
        log(f"{len(prof)} Tunnel-Profil(e) in VERA gespeichert")
        return {"count": len(prof), **(r or {})}

    def profiles_import(self, client_id: int, names: list, username: str, password: str, auto: dict, store: bool) -> dict:
        r = self.vera_call("/client/profiles/fetch", {"client_id": client_id, "names": names, "username": username, "password": password})
        done = []
        for p in r.get("profiles") or []:
            meta = p.get("meta") or {}
            src = r.get("hostname") or "VERA"
            new = self._take_over(p["name"], p["config"], f"VERA-Profil ({src})", False,
                                  bool(auto.get(p["name"], meta.get("auto"))), store)
            if isinstance(meta.get("home"), dict):
                self.state["home"][new] = {k: v for k, v in meta["home"].items() if k in ("enabled", "networks", "check")}
            done.append(new)
            self.event(f"Profil {p['name']} von {src} aus VERA übernommen" + (f" als {new}" if new != p["name"] else ""))
        self.keep()
        return {"tunnels": done}

    # ----- backup in VERA (tunnels + settings; sealed with a passphrase VERA never sees)
    def vera_call(self, path: str, data: dict) -> dict:
        url = self.conf.get("url")
        if not url:
            raise CmdError("Adresse von VERA fehlt")
        return request(self.dev, url, "POST", path, data, timeout=60)

    def backup_create(self, passphrase: str, comment: str) -> dict:
        c = self.conf
        tunnels = [{"name": n, "config": self.config_of(n), "on": self.is_on(n), "origin": t.get("origin", ""),
                    "created": t.get("created"), "home": self.home_cfg(n)} for n, t in sorted(self.local.items())]
        payload = {"format": "vera-connect-backup", "version": 1, "client_version": VERSION, "created": time.time(),
                   "hostname": self.dev.facts.get("hostname", ""), "default": self.default_name(), "vera_tunnel": self.vera_name(),
                   "settings": {k: c.get(k, "") for k in ("url", "update_url", "update_key", "tunnel")}, "tunnels": tunnels,
                   "vera_home": self.home_cfg(self.vera_name()) if self.vera_name() else None}
        blob = wgconf.seal(payload, passphrase)
        meta = {"tunnels": [t["name"] for t in tunnels], "vera_tunnel": self.vera_name() or "", "default": self.default_name() or "",
                "client_version": VERSION, "hostname": payload["hostname"], "comment": comment}
        r = self.vera_call("/client/backup/upload", {"meta": meta, "blob": blob})
        self.event(f"Sicherung in VERA angelegt ({len(tunnels)} eigene Tunnel)")
        return r

    def backup_restore(self, bid: int, passphrase: str, settings: bool) -> dict:
        r = self.vera_call("/client/backup/get", {"id": bid})
        data = wgconf.unseal(r["blob"], passphrase)
        if data.get("format") != "vera-connect-backup":
            raise CmdError("Das ist keine Sicherung von VERA-Connect")
        new = {}
        for t in data.get("tunnels") or []:
            text = t.get("config") or ""
            wgconf.parse(text)
            name = wgconf.safe_name(t.get("name") or "Tunnel")
            if self.vera_name() and name.lower() == self.vera_name().lower():
                name = name[:28] + "-alt"
            new[name] = {"config": protect(text.encode()), "on": bool(t.get("on")), "created": t.get("created") or time.time(),
                         "origin": (t.get("origin") or "Sicherung")[:40]}
            if isinstance(t.get("home"), dict):
                self.state["home"][name] = t["home"]
        for n in list(self.local):                                  # replace the own tunnels completely
            if n not in new or self.config_of(n) != unprotect(new[n]["config"]).decode():
                self.wg.remove_tunnel(n)
                self.rt.pop(n, None)
        self.state["local"] = new
        if isinstance(data.get("vera_home"), dict) and self.vera_name():
            self.state["home"][self.vera_name()] = data["vera_home"]
        self.home_cache.clear()
        d = data.get("default")
        if d == data.get("vera_tunnel") and self.vera_name():
            d = self.vera_name()
        self.state["default"] = d if d in self.names() else None
        applied = ["Tunnel"]
        if settings:
            c, s = self.conf, data.get("settings") or {}
            changed_url = s.get("url") and s["url"] != c.get("url")
            for k in ("url", "update_url", "update_key", "tunnel"):
                if s.get(k) is not None:
                    c[k] = s[k]
            save("config.json", c)
            if changed_url:
                self.state.pop("enrolled", None)
                self.next_poll = 0
            applied.append("Einstellungen")
        self.keep()
        self.event(f"Sicherung vom {time.strftime('%d.%m.%Y %H:%M', time.localtime(data.get('created') or 0))} "
                   f"wiederhergestellt: {len(new)} eigene Tunnel" + (" + Einstellungen" if settings else ""))
        return {"tunnels": sorted(new), "applied": applied}

    def loop(self) -> None:
        log(f"{APP} {VERSION} startet (Daten: {DATA}{', SIMULATION' if SIMULATE else ''})")
        if COMPILED:                                                # leftovers of a self-update (renamed running EXE)
            import glob
            for f in glob.glob(os.path.join(home_dir(), "vera-connect.exe.old-*")):
                try:
                    os.remove(f)
                except OSError:
                    pass
        set_status(state="start", message="", tunnel=self.default_name(), vera=self.conf.get("url", ""),
                   uma=self.conf.get("update_url", ""))
        while not STOP.is_set():
            try:
                if take_flag("refresh.flag"):
                    self.state["config_hash"] = ""
                    self.next_poll = 0
                    log("Konfiguration neu holen (Tray)")
                if take_flag("update.flag"):                        # tray/window: "Nach Updates suchen"
                    self.next_self = 0
                    log("Nach Updates suchen (Tray/Fenster)")
                    set_status(update_state="sucht nach Updates …")
                if time.time() >= self.next_poll:
                    self.poll()
                self.scan_foreign()
                if self.profiles_dirty and STATUS.get("vera_state") == "ok":
                    try:
                        self.sync_profiles()
                    except (HttpError, OSError, ValueError, CmdError) as e:
                        log("Profile nach VERA:", getattr(e, "detail", e))
                        self.state["profiles_dirty"] = True
                self.watch()
                if time.time() >= self.next_wg and self.names():
                    self.wireguard_update()
                if time.time() >= self.next_self:
                    self.self_update()
            except Exception as e:  # noqa: BLE001 – the service must never die
                import traceback
                log("Fehler:", e, traceback.format_exc()[-800:])
                set_status(last_error=str(e)[:300])
            end = time.time() + WATCH_EVERY
            while not STOP.is_set() and time.time() < end:
                try:
                    if self.pending_flags() or self.commands():
                        break
                    if time.time() >= self.next_net:
                        self.next_net = time.time() + 5
                        if self.refresh_local() and self.names():
                            self.home_cache.clear()
                            break
                    self.live()
                except Exception as e:  # noqa: BLE001
                    log("Fehler:", e)
                STOP.wait(1)
        log(f"{APP} beendet")


def diagnose(data: str | None = None) -> str:
    """Connection check step by step (name → port → certificate → answer of VERA/UMA) plus status and the end of the
    log. Runs as normal user (tray) or admin – it only reads status.json/connect.log and the addresses in it."""
    from urllib.parse import urlsplit
    d = data or DATA
    out = [f"VERA-Connect {VERSION} – Diagnose {time.strftime('%d.%m.%Y %H:%M:%S')}",
           f"Rechner: {os.environ.get('COMPUTERNAME', socket.gethostname())} · Benutzer: {os.environ.get('USERNAME', '')}", ""]
    try:
        st = json.load(open(os.path.join(d, "status.json"), encoding="utf-8"))
    except (OSError, ValueError):
        st = {}
    conf = load("config.json") if os.access(os.path.join(d, "config.json"), os.R_OK) else {}
    targets = [("VERA", conf.get("url") or st.get("vera") or ""), ("UMA", conf.get("update_url") or st.get("uma") or "")]
    out.append(f"Dienst: Zustand „{st.get('state', '?')}“ · {st.get('message') or ''}")
    if st.get("last_error"):
        out.append(f"Letzter Fehler des Dienstes: {st['last_error']}")
    out.append("")
    for name, base in targets:
        if not base:
            out.append(f"{name}: keine Adresse eingetragen")
            continue
        u = urlsplit(base)
        host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
        out.append(f"── {name}: {base}")
        try:
            ips = sorted({a[4][0] for a in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)})
            out.append(f"  1. Name aufgelöst: {', '.join(ips)}")
        except OSError as e:
            out.append(f"  1. Name NICHT auflösbar: {e}  → DNS prüfen")
            continue
        reach = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            t0 = time.time()
            try:
                with socket.socket(fam, socket.SOCK_STREAM) as sk:
                    sk.settimeout(6)
                    sk.connect((ip, port))
                reach.append(ip)
                out.append(f"  2. {'IPv6' if fam == socket.AF_INET6 else 'IPv4'} {ip} Port {port}: erreichbar ({int((time.time() - t0) * 1000)} ms)")
            except OSError as e:
                out.append(f"  2. {'IPv6' if fam == socket.AF_INET6 else 'IPv4'} {ip} Port {port}: NICHT erreichbar ({e.__class__.__name__}: {e})")
        if not reach:
            out.append("     → keine Adresse erreichbar: Weiterleitung/Firewall/Proxy prüfen")
            continue
        if len(reach) < len(ips):
            out.append("     → nicht alle Adressen erreichbar. Ist nur IPv6 betroffen: am Proxy/Firewall Port %d für IPv6 freigeben "
                       "oder den AAAA-Eintrag im DNS entfernen. VERA-Connect nimmt IPv4 zuerst." % port)
        if u.scheme == "https":
            raw = ssl.create_default_context()
            raw.check_hostname, raw.verify_mode = False, ssl.CERT_NONE
            try:
                with socket.create_connection((host, port), timeout=10) as sk, raw.wrap_socket(sk, server_hostname=host) as tl:
                    der = tl.getpeercert(binary_form=True) or b""
                subj, iss = _cert_names(ssl.DER_cert_to_PEM_cert(der))
                cn = lambda x: ", ".join(v for rdn in (x or ()) for k, v in rdn if k in ("commonName", "organizationName"))  # noqa: E731
                out.append(f"  3. Zertifikat: {cn(subj)} · ausgestellt von {cn(iss)}")
                plain = ssl.create_default_context()
                try:
                    with socket.create_connection((host, port), timeout=10) as sk, plain.wrap_socket(sk, server_hostname=host):
                        pass
                    out.append("     Prüfung (OpenSSL): in Ordnung")
                except ssl.SSLError as e:
                    out.append(f"     Prüfung (OpenSSL): {getattr(e, 'verify_message', e)}")
                    if getattr(e, "verify_code", 0) in (2, 20, 21):
                        out.append("     → der Server schickt die Zertifikatskette unvollständig (am Proxy „fullchain“ eintragen)")
                chain = windows_chain(der, host)
                out.append(f"     Prüfung (Windows): {'vertrauenswürdig, Kette mit ' + str(len(chain)) + ' Zertifikat(en)' if chain else 'NICHT vertrauenswürdig'}")
            except (OSError, ssl.SSLError, ValueError) as e:
                out.append(f"  3. TLS-Fehler: {e}")
        path = "/.well-known/sysrix-app" if name == "VERA" else "/u/info"
        try:
            ctx = _ssl
            try:
                r = urllib.request.urlopen(base.rstrip("/") + path, timeout=15, context=ctx)
            except urllib.error.URLError as e:
                if isinstance(e, urllib.error.HTTPError) or not _is_chain_error(e) or not fetch_missing_intermediate(base):
                    raise
                r = urllib.request.urlopen(base.rstrip("/") + path, timeout=15, context=_ssl)
            body = r.read(400)
            try:
                info = json.loads(body)
                out.append(f"  4. Antwort: {info.get('name', '?')} {info.get('version', '')} – in Ordnung")
            except ValueError:
                out.append(f"  4. Antwort ist kein JSON (Anmeldeseite/Proxy davor?): {body[:120]!r}")
        except urllib.error.HTTPError as e:
            out.append(f"  4. Antwort HTTP {e.code} {e.reason}")
        except (OSError, ValueError) as e:
            out.append(f"  4. Keine Antwort: {explain(e)}")
        out.append("")
    try:
        lines = open(os.path.join(d, "connect.log"), encoding="utf-8", errors="replace").read().splitlines()[-40:]
        out += ["── Protokoll (letzte 40 Zeilen)", *lines]
    except OSError as e:
        out.append(f"Protokoll nicht lesbar: {e}")
    return "\n".join(out)


def internet_ok() -> bool:
    for host in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.create_connection((host, 53), timeout=3):
                return True
        except OSError:
            continue
    return False


# ------------------------------------------------------------------ install / uninstall
RUN_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VERA-Connect"


def exe_path() -> str:
    return os.path.join(home_dir(), "vera-connect.exe")


def _reg(path: str, values: dict | None) -> None:
    import winreg
    if values is None:
        try:
            winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, path, winreg.KEY_WOW64_64KEY, 0)
        except OSError:
            pass
        return
    k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
    for n, v in values.items():
        winreg.SetValueEx(k, n, 0, winreg.REG_DWORD if isinstance(v, int) else winreg.REG_SZ, v)
    winreg.CloseKey(k)


def tray_autostart(on: bool) -> None:
    import winreg
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RUN_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        if on:
            winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, f'"{exe_path()}" tray')
        else:
            try:
                winreg.DeleteValue(k, APP)
            except FileNotFoundError:
                pass
        winreg.CloseKey(k)
    except OSError as e:
        log("Tray-Autostart:", e)


CONFIG_MARK = b"\nVERA-CONNECT-CONFIG:"
CONFIG_KEYS = {"url": "URL", "update_url": "UPDATEURL", "update_key": "UPDATEKEY", "enroll_key": "ENROLLKEY", "tunnel": "TUNNEL",
               "uma_enroll_key": "UMAENROLL"}


def embedded_config() -> dict:
    """Settings appended to the EXE (VERA › Rechner › Installer): a line "VERA-CONNECT-CONFIG:{json}" at the very end.
    Windows ignores data behind the program; setup parameters given on the command line still win."""
    if not COMPILED:
        return {}
    try:
        with open(os.path.abspath(sys.argv[0]), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 65536))
            tail = f.read()
        i = tail.rfind(CONFIG_MARK)
        if i < 0:
            return {}
        d = json.loads(tail[i + len(CONFIG_MARK):].split(b"\n", 1)[0])
        return {CONFIG_KEYS[k]: str(v) for k, v in d.items() if k in CONFIG_KEYS and v is not None}
    except (OSError, ValueError):
        return {}


def parse_params(argv: list[str]) -> dict:
    """MSI-like KEY=VALUE parameters and /S (silent) – for GPO, DORA, Intune."""
    out = {}
    for a in argv:
        if a.upper() in ("/S", "/SILENT", "/QUIET", "/Q", "-S"):
            out["silent"] = True
        elif "=" in a:
            k, v = a.split("=", 1)
            k = k.strip().lstrip("/-").upper()
            if k in ("URL", "ENROLLKEY", "UPDATEURL", "UPDATEKEY", "UMAENROLL", "TUNNEL", "ADOPT", "ADOPTAUTO", "ADOPTSTORE"):
                out[k] = v.strip().strip('"')
    return out


def ask(title: str, prompt: str, default: str = "") -> str | None:
    """Small input box (PowerShell / VisualBasic InputBox) – None = cancelled."""
    esc = lambda s: s.replace("'", "''")  # noqa: E731
    c, o = powershell("Add-Type -AssemblyName Microsoft.VisualBasic\n"
                      f"$r = [Microsoft.VisualBasic.Interaction]::InputBox('{esc(prompt)}', '{esc(title)}', '{esc(default)}')\n"
                      "if ($r -eq '') { 'ABBRUCH' } else { 'WERT:' + $r }", 3600)
    line = (o.strip().splitlines() or [""])[-1]
    return line[5:].strip() if line.startswith("WERT:") else None


def box(text: str, icon: int = 0x40) -> None:
    if WIN:
        ctypes.windll.user32.MessageBoxW(None, text, APP, icon)
    else:
        print(text)


def normalize_url(u: str) -> str:
    u = (u or "").strip().rstrip("/")
    if u and not u.startswith(("http://", "https://")):
        u = "https://" + u
    for suffix in ("/client", "/getconfig"):
        if u.endswith(suffix):
            u = u[: -len(suffix)]
    return u


def install(p: dict) -> None:
    if not WIN:
        raise SystemExit("VERA-Connect läuft nur unter Windows.")
    import winservice
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Bitte als Administrator ausführen.")
    conf = load("config.json")
    silent = p.get("silent")
    if p.get("URL"):
        conf["url"] = normalize_url(p["URL"])
    elif not conf.get("url") and not silent:
        v = ask(APP, "Adresse von VERA (z. B. https://vera.<Domain>)\nLeer lassen = später in den Einstellungen eintragen.")
        if v is None:
            raise SystemExit("Abgebrochen.")
        conf["url"] = normalize_url(v)
    if "UPDATEURL" in p:                                             # also "" = no updates on purpose
        conf["update_url"] = normalize_url(p["UPDATEURL"])
    elif "update_url" not in conf and not silent:
        v = ask(APP, "Adresse des Update-Servers (UMA), z. B. https://update.<Domain>\nLeer = keine automatischen Updates von VERA-Connect.")
        conf["update_url"] = normalize_url(v or "")
    for k, n in (("ENROLLKEY", "enroll_key"), ("UPDATEKEY", "update_key"), ("UMAENROLL", "uma_enroll_key"), ("TUNNEL", "tunnel")):
        if p.get(k):
            conf[n] = p[k]
    if p.get("ADOPT"):                                              # take over existing WireGuard tunnels: all | none
        conf["adopt"] = p["ADOPT"].strip().lower()
        conf["adopt_auto"] = p.get("ADOPTAUTO", "").strip() in ("1", "ja", "yes", "true")
        conf["adopt_store"] = p.get("ADOPTSTORE", "").strip() in ("1", "ja", "yes", "true")
    if conf.get("url", "").startswith("http://"):
        log("Achtung: VERA ohne HTTPS – nur für Tests")
    save("config.json", conf)
    if COMPILED:                                                   # keep a copy in Program Files
        me, target = os.path.abspath(sys.argv[0]), exe_path()
        if os.path.normcase(me) != os.path.normcase(target):
            if winservice._query_state() is not None:
                winservice.stop()
            os.makedirs(home_dir(), exist_ok=True)
            try:                                                   # the tray of this session holds the EXE open
                import tray
                if tray.close_running():
                    time.sleep(2)
            except Exception:  # noqa: BLE001
                pass
            if not replace_exe(me, target):
                raise SystemExit(f"{target} ist gesperrt und ließ sich nicht ersetzen – VERA-Connect-Fenster/Tray schließen und erneut starten.")
            sys.argv[0] = target
    winservice.install(DATA)
    harden()
    tray_autostart(True)
    _reg(UNINSTALL_KEY, {"DisplayName": APP, "DisplayVersion": VERSION, "Publisher": "SysriX",
                         "UninstallString": f'"{exe_path()}" uninstall', "QuietUninstallString": f'"{exe_path()}" uninstall /S',
                         "DisplayIcon": exe_path(), "InstallLocation": home_dir(), "NoModify": 1, "NoRepair": 1})
    log(f"{APP} {VERSION} installiert – VERA: {conf.get('url') or '(fehlt)'}, Updates: {conf.get('update_url') or '(aus)'}")


def start_tray() -> None:
    u = os.environ.get("USERNAME", "").upper()
    if u.endswith("$") or u == "SYSTEM" or not COMPILED:
        return
    try:
        subprocess.Popen([exe_path(), "tray"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, creationflags=0x00000008 | 0x00000200)
    except OSError as e:
        log("Tray-Start:", e)


def uninstall(silent: bool) -> None:
    import winservice
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Bitte als Administrator ausführen.")
    if not silent and ctypes.windll.user32.MessageBoxW(None, "VERA-Connect entfernen? Die WireGuard-Tunnel dieses Rechners werden dabei ebenfalls entfernt "
                                                       "(eigene Tunnel bleiben für eine Neuinstallation gespeichert). WireGuard selbst bleibt installiert.", APP, 0x34) != 6:
        return
    tray_autostart(False)
    try:
        import tray
        tray.close_running()
    except Exception:  # noqa: BLE001
        pass
    if winservice._query_state() is not None:
        winservice.remove()
    st = load("state.json")
    wg = WireGuard()
    for n in ([st["tunnel"]] if st.get("tunnel") else []) + list(st.get("local") or {}):
        wg.remove_tunnel(n)
    if st.get("local"):                                             # own tunnels stay (DPAPI) for a reinstall – switched off
        save("state.json", {"local": {n: {**t, "on": False} for n, t in st["local"].items()}, "default": st.get("default")})
    for f in (("state.json",) if not st.get("local") else ()) + ("status.json", "live.json"):
        try:
            os.remove(_path(f))
        except OSError:
            pass
    _reg(UNINSTALL_KEY, None)
    log(f"{APP} entfernt (Geräteschlüssel bleibt – bei Neuinstallation erkennt VERA den Rechner wieder)")
    if COMPILED and os.path.isdir(home_dir()):
        spawn_detached(f'cmd.exe /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "{home_dir()}"', breakaway=False)
    if not silent:
        box("VERA-Connect wurde entfernt.")


_OWN_SHA: str | None = None


def own_sha256() -> str:
    global _OWN_SHA
    if _OWN_SHA is None:
        try:
            with open(os.path.abspath(sys.argv[0]), "rb") as f:
                _OWN_SHA = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            _OWN_SHA = ""
    return _OWN_SHA


def replace_exe(src: str, target: str, tries: int = 15) -> bool:
    """Copy the new EXE over the installed one. A running EXE (tray/window of a logged-on user) cannot be overwritten,
    but renamed: it keeps running from the old file, every new start uses the new one (*.old-* removed later)."""
    for _ in range(tries):
        try:
            shutil.copy2(src, target)
            return True
        except OSError:
            try:
                old = f"{target}.old-{int(time.time())}"
                os.replace(target, old)
                shutil.copy2(src, target)
                log("Laufende EXE umbenannt nach", os.path.basename(old), "– neue Version liegt bereit")
                return True
            except OSError:
                time.sleep(1)
    return False


def upgrade(target: str) -> None:
    """Run from the downloaded new exe: stop the service, replace the installed exe, start the service."""
    import winservice
    log(f"Selbst-Update auf {VERSION}: ersetze {target}")
    winservice.stop()
    if not replace_exe(os.path.abspath(sys.argv[0]), target, 30):
        log("Selbst-Update: Datei blieb gesperrt – alte Version läuft weiter")
    _reg(UNINSTALL_KEY, {"DisplayVersion": VERSION})
    winservice.start()
    log("Selbst-Update fertig")


def configure() -> None:
    """Settings (admin, from the tray): addresses of VERA and UMA."""
    if not ctypes.windll.shell32.IsUserAnAdmin():
        elevate(["configure"])
        return
    conf = load("config.json")
    v = ask(APP, "Adresse von VERA", conf.get("url", ""))
    if v is None:
        return
    u = ask(APP, "Adresse des Update-Servers (UMA) – leer = keine Updates", conf.get("update_url", ""))
    if u is None:
        return
    conf["url"], new_update = normalize_url(v), normalize_url(u)
    if new_update != conf.get("update_url"):
        conf.pop("update_key", None)                     # different UMA → pin its key again
    conf["update_url"] = new_update
    save("config.json", conf)
    st = load("state.json")
    st.pop("enrolled", None)
    save("state.json", st)
    os.makedirs(os.path.join(DATA, "ui"), exist_ok=True)
    open(os.path.join(DATA, "ui", "refresh.flag"), "w").close()
    box("Gespeichert – VERA-Connect meldet sich gleich bei der neuen Adresse.")


def elevate(args: list[str]) -> bool:
    exe = os.path.abspath(sys.argv[0]) if COMPILED else sys.executable
    params = subprocess.list2cmdline(args if COMPILED else [os.path.abspath(__file__), *args])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32


def setup(argv: list[str]) -> None:
    """Double-click / setup parameters: elevate, install, start the tray."""
    emb = embedded_config()
    p = {**emb, **parse_params(argv)}
    if emb:
        log("Eingebaute Einstellungen gefunden:", ", ".join(f"{k}={'…' if 'KEY' in k else v}" for k, v in emb.items()))
    if not ctypes.windll.shell32.IsUserAnAdmin():
        if not elevate(argv):
            box("Für die Installation werden Administratorrechte gebraucht.", 0x10)
        return
    try:
        install(p)
    except SystemExit as e:
        if not p.get("silent") and str(e) != "Abgebrochen.":
            box(f"Installation fehlgeschlagen:\n{e}", 0x10)
        return
    except Exception as e:  # noqa: BLE001
        log("Installation:", e)
        if not p.get("silent"):
            box(f"Installation fehlgeschlagen:\n{e}", 0x10)
        sys.exit(1)
    if not p.get("silent"):                     # silent (GPO/DORA/Intune): the tray starts at the next logon
        start_tray()
        url = load("config.json").get("url")
        box("VERA-Connect ist installiert und läuft als Dienst.\n\n"
            + (f"Der Rechner meldet sich bei {url} an und erscheint dort unter „Rechner“ zur Freigabe. "
               "Danach richtet sich die VPN-Verbindung von selbst ein." if url else
               "Die Adresse von VERA fehlt noch – Rechtsklick auf das Symbol in der Taskleiste › Einstellungen.")
            + "\n\nSind auf dem Rechner schon WireGuard-Tunnel eingerichtet, bietet das Fenster gleich an, sie zu übernehmen.")
        if COMPILED:                            # the window asks about WireGuard tunnels that were there before
            try:
                spawn_detached([exe_path(), "gui", "--adopt"], breakaway=False)
            except OSError as e:
                log("Fenster nach dem Setup:", e)


def send_command(req: dict, timeout: int = 180) -> dict:
    """Hand a command to the service (folder cmd, administrators only) and wait for its answer."""
    d = os.path.join(DATA, CMD_DIR)
    os.makedirs(d, exist_ok=True)
    rid = req.setdefault("id", secrets.token_hex(8))
    tmp = os.path.join(d, rid + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(req, f, ensure_ascii=False)
    os.replace(tmp, os.path.join(d, rid + ".req.json"))
    res = os.path.join(d, rid + ".res.json")
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(res):
            time.sleep(0.05)
            try:
                with open(res, encoding="utf-8") as f:
                    r = json.load(f)
                os.remove(res)
                return r
            except (OSError, ValueError):
                pass
        time.sleep(0.25)
    try:
        os.remove(os.path.join(d, rid + ".req.json"))
    except OSError:
        pass
    return {"ok": False, "message": "Der Dienst VeraConnect antwortet nicht – läuft er?"}


def admin_cmd(path: str) -> None:
    """Started elevated by the window of a normal user: pass the request on, write the answer next to it."""
    try:
        with open(path, encoding="utf-8") as f:
            req = json.load(f)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    try:
        r = send_command(req)
    except OSError as e:
        r = {"ok": False, "message": f"Befehl nicht übergeben: {e}"}
    tmp = path + ".res.new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(r, f, ensure_ascii=False)
    os.replace(tmp, path + ".res")


def _cli_result(r: dict) -> None:
    if not r.get("ok"):
        raise SystemExit("Fehler: " + str(r.get("message")))
    print(json.dumps(r.get("data") or {}, indent=2, ensure_ascii=False))


def cli_tunnel(a) -> None:
    if a.action == "list":
        st = load("status.json")
        for t in st.get("tunnels") or []:
            print(f"{'*' if t['default'] else ' '} {t['name']:<32} {'VERA ' if t['source'] == 'vera' else 'eigen'} "
                  f"{'an ' if t['on'] else 'aus'} {t['state']:<10} {t.get('endpoint', '')}"
                  + (f"  Heimnetz: {', '.join(t.get('home_networks') or []) or '–'}" if (t.get("home") or {}).get("enabled", True) else "  Heimnetz: aus")
                  + (f" ({t['home_why']})" if t.get("home_why") else ""))
        return
    req = {"action": a.action, "name": a.name}
    if a.action in ("import", "import-qr"):
        if a.action == "import":
            text = open(a.name, encoding="utf-8-sig").read()
            origin = "Datei " + os.path.basename(a.name)
        else:
            import qrdecode
            text = qrdecode.decode_file(a.name)
            origin = "QR-Code " + os.path.basename(a.name)
        wgconf.parse(text)
        req = {"action": "create", "name": a.new or wgconf.safe_name(os.path.splitext(os.path.basename(a.name))[0]), "text": text,
               "origin": origin, "connect": a.connect}
    elif a.action == "rename":
        req["new"] = a.new
    elif a.action == "found":                                      # WireGuard tunnels that were there before
        req = {"action": "foreign_scan"}
    elif a.action == "adopt":                                      # tunnel adopt <Name>|all [--auto] [--store]
        r = send_command({"action": "foreign_scan"})
        found = [f["name"] for f in (r.get("data") or {}).get("tunnels") or []]
        names = found if a.name.lower() in ("", "all", "alle") else [a.name]
        req = {"action": "adopt", "names": names, "auto": {n: a.auto for n in names}, "vera_store": a.store}
    elif a.action == "auto":                                       # tunnel auto <Name> on|off
        req.update(auto=(a.new or "on").lower() not in ("off", "aus", "0"))
    elif a.action == "home":                                       # tunnel home <Name> on|off [--networks …] [--check …]
        req.update(enabled=(a.new or "on").lower() not in ("off", "aus", "0"), networks=a.networks, check=a.check)
    _cli_result(send_command(req))


def cli_backup(a) -> None:
    req: dict = {"action": "backup_" + a.action}
    if a.action in ("create", "restore"):
        pw = os.environ.get("VC_BACKUP_PASSPHRASE")
        if not pw:
            import getpass
            pw = getpass.getpass("Kennwort der Sicherung: ")
        req["passphrase"] = pw
    if a.action == "create":
        req["comment"] = a.comment
    if a.action in ("restore", "delete"):
        req["backup_id"] = a.id
    if a.action == "restore":
        req["settings"] = a.settings
    _cli_result(send_command(req))


def main() -> None:
    global DATA, SIMULATE
    argv = sys.argv[1:]
    if not argv or argv[0].startswith("/") or "=" in argv[0]:
        if WIN:
            setup(argv)
            return
    ap = argparse.ArgumentParser(description=APP)
    sub = ap.add_subparsers(dest="cmd")
    i = sub.add_parser("install", help="installieren und als Dienst starten")
    for n in ("url", "enroll-key", "update-url", "update-key", "uma-enroll", "tunnel"):
        i.add_argument("--" + n, default="")
    i.add_argument("--silent", action="store_true")
    r = sub.add_parser("run", help="im Vordergrund laufen")
    r.add_argument("--data", default="")
    r.add_argument("--simulate", action="store_true", help="WireGuard nicht anfassen (Test)")
    r.add_argument("--service", action="store_true", help=argparse.SUPPRESS)
    u = sub.add_parser("uninstall")
    u.add_argument("--silent", action="store_true")
    sub.add_parser("status")
    dg = sub.add_parser("diagnose", help="Verbindung zu VERA/UMA prüfen und Bericht ausgeben")
    dg.add_argument("--out", default="", help="Bericht zusätzlich in diese Datei schreiben")
    sub.add_parser("version")
    sub.add_parser("update", help="den Dienst sofort nach einer neuen Version fragen lassen (UMA)")
    sub.add_parser("embedded", help="eingebaute Einstellungen dieser EXE anzeigen")
    sub.add_parser("configure")
    g = sub.add_parser("upgrade", help=argparse.SUPPRESS)
    g.add_argument("--target", required=True)
    t = sub.add_parser("tray")
    t.add_argument("--data", default="")
    t.add_argument("--selbsttest", type=float, default=0, help=argparse.SUPPRESS)
    gu = sub.add_parser("gui", help="Fenster: Tunnel, Live-Anzeige, Import, Sicherung")
    gu.add_argument("--data", default="")
    gu.add_argument("--selbsttest", type=float, default=0, help=argparse.SUPPRESS)
    gu.add_argument("--adopt", action="store_true", help="gefundene WireGuard-Tunnel gleich zur Übernahme anbieten (nach dem Setup)")
    tu = sub.add_parser("tunnel", help="Tunnel verwalten (Administrator)")
    tu.add_argument("action", choices=["list", "import", "import-qr", "connect", "disconnect", "default", "rename", "delete", "home",
                                       "auto", "found", "adopt"])
    tu.add_argument("name", nargs="?", default="", help="Tunnel bzw. Datei/Bild beim Import")
    tu.add_argument("new", nargs="?", default="", help="neuer Name (rename) bzw. Name beim Import")
    tu.add_argument("--connect", action="store_true", help="nach dem Import verbinden")
    tu.add_argument("--auto", action="store_true", help="adopt: automatisch außerhalb des Heimnetzes verbinden")
    tu.add_argument("--store", action="store_true", help="adopt: in VERA für diesen Rechner speichern")
    tu.add_argument("--networks", default="", help="home: eigene Heimnetze, z. B. 192.168.99.0/24 (leer = aus AllowedIPs)")
    tu.add_argument("--check", default="", help="home: eigene Prüfadresse host:port (leer = VERA)")
    tu.add_argument("--data", default="")
    bk = sub.add_parser("backup", help="Sicherung in VERA (Administrator; Kennwort aus VC_BACKUP_PASSPHRASE oder Abfrage)")
    bk.add_argument("action", choices=["create", "list", "restore", "delete"])
    bk.add_argument("id", nargs="?", type=int, default=0)
    bk.add_argument("--comment", default="")
    bk.add_argument("--settings", action="store_true", help="beim Wiederherstellen auch die Adressen übernehmen")
    bk.add_argument("--data", default="")
    qd = sub.add_parser("qr-decode", help="QR-Code in einem Bild lesen und Text ausgeben")
    qd.add_argument("image")
    ac = sub.add_parser("admin-cmd", help=argparse.SUPPRESS)
    ac.add_argument("request")
    ac.add_argument("--data", default="")
    if argv[0] == "uninstall":                                   # also "uninstall /S" (Apps & Features, quiet)
        argv = ["uninstall"] + ["--silent" if x.upper() in ("/S", "/SILENT", "/QUIET") else x for x in argv[1:]]
    a = ap.parse_args(argv)
    if a.cmd == "install":
        p = {"URL": a.url, "ENROLLKEY": a.enroll_key, "UPDATEURL": a.update_url, "UPDATEKEY": a.update_key, "UMAENROLL": a.uma_enroll,
             "TUNNEL": a.tunnel,
             "silent": a.silent}
        install({k: v for k, v in p.items() if v})
        print(f"{APP} installiert.")
    elif a.cmd == "uninstall":
        uninstall(a.silent)
    elif a.cmd == "status":
        import winservice
        print(winservice.status())
        print(json.dumps(load("status.json"), indent=2, ensure_ascii=False))
    elif a.cmd == "diagnose":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
        rep = diagnose()
        print(rep)
        if a.out:
            open(a.out, "w", encoding="utf-8-sig").write(rep)
    elif a.cmd == "embedded":
        e = embedded_config()
        print(json.dumps({k: ("…" if "KEY" in k and v else v) for k, v in e.items()}, ensure_ascii=False) if e else "keine eingebauten Einstellungen")
    elif a.cmd == "version":
        print(VERSION)
    elif a.cmd == "update":
        os.makedirs(os.path.join(DATA, "ui"), exist_ok=True)
        open(os.path.join(DATA, "ui", "update.flag"), "w").close()
        print("Der Dienst fragt jetzt bei UMA nach – Ergebnis unter „Status anzeigen“ bzw. im Protokoll.")
    elif a.cmd == "configure":
        configure()
    elif a.cmd == "upgrade":
        upgrade(a.target)
    elif a.cmd == "tray":
        import tray
        sys.exit(tray.run(a.data or DATA, a.selbsttest))
    elif a.cmd == "gui":
        import gui
        sys.exit(gui.run(a.data or DATA, a.selbsttest, a.adopt))
    elif a.cmd in ("tunnel", "backup", "admin-cmd"):
        DATA = a.data or DATA
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
        try:
            if a.cmd == "admin-cmd":
                admin_cmd(a.request)
            else:
                {"tunnel": cli_tunnel, "backup": cli_backup}[a.cmd](a)
        except (wgconf.ConfError, OSError) as e:
            raise SystemExit(f"Fehler: {e}") from e
    elif a.cmd == "qr-decode":
        import qrdecode
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
        try:
            print(qrdecode.decode_file(a.image))
        except qrdecode.QRError as e:
            raise SystemExit(f"Kein QR-Code lesbar: {e}") from e
    elif a.cmd == "run":
        DATA = a.data or DATA
        SIMULATE = a.simulate
        if WIN and a.service:
            import winservice
            try:
                sys.stdout = sys.stderr = open(_path("connect.out"), "a", encoding="utf-8", buffering=1)
                winservice.run_as_service(lambda: Agent().loop(), STOP)
            except BaseException:
                import traceback
                with open(_path("connect-crash.txt"), "a", encoding="utf-8") as f:
                    f.write(time.strftime("%Y-%m-%d %H:%M:%S\n") + traceback.format_exc() + "\n")
                raise
        else:
            try:
                Agent().loop()
            except KeyboardInterrupt:
                STOP.set()
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
