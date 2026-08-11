"""
Scam Shield - Remote Access Watchdog (App Edition)
----------------------------------------------------
A real desktop app (not just a console script) that watches this Windows PC
for 20+ remote-access tools (TeamViewer, AnyDesk, Quick Assist, Ammyy Admin,
and more). The moment one connects, it pops up an alert asking whether you
recognize the person - unless they're on your Trusted Users list, in which
case it's logged silently and you're never bothered.

Main features, all toggleable live from the Settings window:
  - Screenshot evidence, alert sound, and firewall blocking on disconnect
  - Per-tool monitoring on/off
  - Trusted Users: allowlist by RS Username/ID (TeamViewer/AnyDesk) or by
    IP address (works for any tool) so known helpers stop triggering popups
  - Minimizes to the system tray if `pystray` is installed, so it can run
    quietly in the background

Everything here only touches THIS machine: local process list, local log
files the remote-access tools already write, and local Windows settings
(firewall rules, startup shortcuts). Nothing is sent anywhere.

Requirements: Windows, Python 3.8+, `pip install psutil`
Optional:     `pip install pillow pystray` for screenshots + system tray
Recommended:  run as Administrator so the kill switch can stop
              remote-access services and add firewall rules.

Prefer not to run this by hand? Use setup_wizard.py (same folder) - it
walks through dependencies, install location, and shortcuts for you.
"""

import os
import sys
import time
import json
import uuid
import copy
import queue
import socket
import urllib.request
import urllib.error
import urllib.parse
import webbrowser
import threading
import subprocess
import ctypes
from datetime import datetime

try:
    import tkinter as tk
    from tkinter import ttk, messagebox
except ImportError:
    print("This program needs tkinter (included with standard Python on Windows).")
    sys.exit(1)

try:
    import psutil
except ImportError:
    print("This program needs the 'psutil' library.")
    print("Install it with:  pip install psutil")
    sys.exit(1)

# Optional: screenshots + tray icon image drawing.
try:
    from PIL import Image, ImageDraw, ImageGrab
    _HAS_PIL = True
except ImportError:
    _HAS_PIL = False

# Optional: alert sound. winsound ships with Python on Windows only.
try:
    import winsound
    _HAS_WINSOUND = True
except ImportError:
    _HAS_WINSOUND = False

# Optional: system tray icon (needs Pillow too, for the icon image).
try:
    import pystray
    _HAS_PYSTRAY = True
except ImportError:
    _HAS_PYSTRAY = False
_HAS_PYSTRAY = _HAS_PYSTRAY and _HAS_PIL


# ----------------------------------------------------------------------
# Paths
# ----------------------------------------------------------------------

def _get_base_dir():
    # When frozen by PyInstaller (--onefile), __file__ isn't reliable and
    # sys._MEIPASS is a temp extraction folder that's wiped on exit - use
    # the actual .exe's own location instead, so config/log/evidence
    # persist across runs.
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = _get_base_dir()
CONFIG_FILE = os.path.join(BASE_DIR, "scam_shield_config.json")
LOG_FILE = os.path.join(BASE_DIR, "scam_shield_log.txt")
EVIDENCE_DIR = os.path.join(BASE_DIR, "scam_shield_evidence")

CHECK_INTERVAL_SECONDS = 4

# Bump this with every release you put out. The updater compares this
# against "latest_version" in the JSON file at UPDATE_CHECK_URL.
APP_VERSION = "1.1.0"
UPDATE_CHECK_URL = "https://projectscamshield.pages.dev/latest.json"


# ----------------------------------------------------------------------
# Remote-software catalog: friendly name -> known process (image) names.
# If a tool you use isn't detected, open Task Manager -> Details tab,
# find its .exe name, and add it to the matching list below.
# ----------------------------------------------------------------------

REMOTE_SOFTWARE_IMAGES = {
    "TeamViewer": ["TeamViewer.exe", "TeamViewer_Service.exe"],
    "AnyDesk": ["AnyDesk.exe"],
    "Quick Assist": ["quickassist.exe"],
    "Windows Remote Assistance": ["msra.exe"],
    "VNC": ["winvnc.exe", "vncserver.exe", "uvnc_service.exe", "winvnc4.exe"],
    "ScreenConnect / ConnectWise Control": [
        "screenconnect.windowsclient.exe",
        "screenconnect.clientservice.exe",
    ],
    "LogMeIn": ["logmein.exe", "lmiguardiansvc.exe", "logmeinsystray.exe"],
    "Splashtop": ["srserver.exe", "srmanager.exe", "splashtopsos.exe"],
    "GoTo / GoToAssist": ["g2mcomm.exe", "g2mlauncher.exe"],
    "Supremo": ["supremo.exe", "supremoservice.exe"],
    "AeroAdmin": ["aeroadmin.exe"],
    "DWService / DWAgent": ["dwagent.exe", "dwagsvc.exe"],
    "RemotePC": ["remotepc.exe", "rpcsuite.exe"],
    "Chrome Remote Desktop": ["remoting_host.exe", "remote_assistance_host.exe"],
    "Ammyy Admin": ["AA_v3.exe", "AA_v4.exe"],
    "ShowMyPC": ["showmypc.exe"],
    "Iperius Remote": ["IperiusRemote.exe", "IperiusUnab.exe"],
    "NetSupport Manager / Remote Control": ["client32.exe", "nsclient32ui.exe"],
    "RustDesk": ["rustdesk.exe"],
    "Radmin": ["r_server.exe"],
    "LiteManager": ["romfus.exe"],
}

IMAGE_TO_FRIENDLY = {}
for _friendly, _images in REMOTE_SOFTWARE_IMAGES.items():
    for _img in _images:
        IMAGE_TO_FRIENDLY[_img.lower()] = _friendly


# ----------------------------------------------------------------------
# Config (persisted to scam_shield_config.json, editable live from the UI)
# ----------------------------------------------------------------------

DEFAULT_CONFIG = {
    "enable_screenshots": True,
    "enable_sound_alert": True,
    "enable_firewall_block": True,
    "enable_ip_lookup": True,
    "enable_update_check": True,
    "auto_start_monitoring": True,
    "run_at_windows_startup": False,
    "enabled_tools": list(REMOTE_SOFTWARE_IMAGES.keys()),
    "trusted_users": [],
}


def load_config():
    config = copy.deepcopy(DEFAULT_CONFIG)
    if os.path.isfile(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                config.update(loaded)
        except Exception:
            pass
    return config


def save_config(config):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        return True
    except Exception:
        return False


CONFIG = load_config()


# ----------------------------------------------------------------------
# Windows helpers: admin check, shortcuts, startup toggle
# ----------------------------------------------------------------------

def parse_version(v):
    """Parse 'a.b.c' into (a, b, c) ints so 1.9.0 correctly sorts before
    1.10.0 - a plain string compare would get that backwards."""
    parts = []
    for p in str(v).strip().split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) if parts else (0,)


def _is_safe_url(url):
    try:
        parsed = urllib.parse.urlparse(url)
        return parsed.scheme in ("https", "http") and bool(parsed.netloc)
    except Exception:
        return False


def check_for_updates(timeout=5):
    """Fetches the small JSON manifest from UPDATE_CHECK_URL and returns
    it if a newer version is listed, else None. Never raises - a network
    hiccup or the file not existing yet just means 'nothing to report',
    which is the expected state before that file is deployed."""
    if not CONFIG.get("enable_update_check", True):
        return None
    try:
        req = urllib.request.Request(
            UPDATE_CHECK_URL, headers={"User-Agent": f"ScamShield/{APP_VERSION}"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        latest = data.get("latest_version")
        if latest and parse_version(latest) > parse_version(APP_VERSION):
            return data
        return None
    except Exception:
        return None


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_pythonw_path():
    exe = sys.executable
    pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return pythonw if os.path.isfile(pythonw) else exe


def create_shortcut(shortcut_path, target_path, arguments, working_dir):
    ps = (
        f'$WshShell = New-Object -ComObject WScript.Shell; '
        f'$Shortcut = $WshShell.CreateShortcut("{shortcut_path}"); '
        f'$Shortcut.TargetPath = "{target_path}"; '
        f'$Shortcut.Arguments = \'{arguments}\'; '
        f'$Shortcut.WorkingDirectory = "{working_dir}"; '
        f'$Shortcut.Description = "Scam Shield - Remote Access Watchdog"; '
        f'$Shortcut.Save()'
    )
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
            capture_output=True, text=True, timeout=15,
        )
        return os.path.isfile(shortcut_path)
    except Exception:
        return False


def get_startup_shortcut_path():
    appdata = os.environ.get("APPDATA", "")
    return os.path.join(appdata, "Microsoft", "Windows", "Start Menu",
                         "Programs", "Startup", "Scam Shield.lnk")


def set_run_at_startup(enabled):
    shortcut_path = get_startup_shortcut_path()
    if enabled:
        script = os.path.abspath(__file__)
        return create_shortcut(shortcut_path, get_pythonw_path(), f'"{script}"', BASE_DIR)
    try:
        if os.path.isfile(shortcut_path):
            os.remove(shortcut_path)
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------
# Detection helpers (log parsing, IPs, screenshots, sound)
# ----------------------------------------------------------------------

def read_last_nonempty_line(path):
    """Read a text file defensively across a few likely encodings and
    return its last non-empty line (the most recent log entry)."""
    for encoding in ("utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            with open(path, "r", encoding=encoding, errors="strict") as f:
                lines = [ln.strip("\r\n") for ln in f if ln.strip()]
            return lines[-1] if lines else None
        except (UnicodeError, LookupError):
            continue
        except OSError:
            return None
    return None


def get_remote_ips(pid):
    """Live remote IP:port pairs this process currently has open, read
    straight from the OS connection table (same data `netstat` shows)."""
    ips = []
    try:
        proc = psutil.Process(pid)
        try:
            conns = proc.net_connections(kind="inet")
        except AttributeError:
            conns = proc.connections(kind="inet")
        for c in conns:
            if c.status == psutil.CONN_ESTABLISHED and c.raddr:
                entry = f"{c.raddr.ip}:{c.raddr.port}"
                if entry not in ips:
                    ips.append(entry)
    except Exception:
        pass
    return ips


def find_teamviewer_log():
    candidates = [
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                     "TeamViewer", "Connections_incoming.txt"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                     "TeamViewer", "Connections_incoming.txt"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def get_teamviewer_partner_info():
    """Best-effort read of TeamViewer's own local incoming-connections log."""
    path = find_teamviewer_log()
    if not path:
        return None
    line = read_last_nonempty_line(path)
    if not line:
        return None
    fields = [f.strip() for f in line.split("\t")]
    labels = ["TeamViewer ID", "RS Username", "Session Start",
              "Session End", "Local Account", "Connection Type", "Connection GUID"]
    info = {label: fields[i] for i, label in enumerate(labels) if i < len(fields) and fields[i]}
    return info or None


def find_anydesk_log():
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return None
    for filename in ("connection_trace.txt", "ad.trace"):
        path = os.path.join(appdata, "AnyDesk", filename)
        if os.path.isfile(path):
            return path
    return None


def get_anydesk_partner_info():
    """Best-effort read of AnyDesk's local incoming-connection log."""
    path = find_anydesk_log()
    if not path:
        return None
    line = read_last_nonempty_line(path)
    if not line:
        return None
    parts = line.split("\t") if "\t" in line else line.split()
    info = {"Raw log entry": line}
    numeric_tokens = [p for p in parts if p.strip(",").isdigit() and len(p.strip(",")) >= 5]
    if numeric_tokens:
        info["RS Username"] = numeric_tokens[-1]
    if parts and parts[0].strip().lower() in ("incoming", "outgoing"):
        info["Direction"] = parts[0].strip()
    return info


def gather_connection_info(friendly_name, pid):
    """Fetch everything we can about a connection ONCE, so the trust check
    and the popup message see the exact same snapshot."""
    rs_identifiers = []
    display_lines = []

    if friendly_name == "TeamViewer":
        info = get_teamviewer_partner_info()
        if info:
            if "RS Username" in info:
                rs_identifiers.append(info["RS Username"])
                display_lines.append(f"RS Username: {info['RS Username']}")
            if "TeamViewer ID" in info:
                rs_identifiers.append(info["TeamViewer ID"])
                display_lines.append(f"TeamViewer ID: {info['TeamViewer ID']}")
            if "Connection Type" in info:
                display_lines.append(f"Connection Type: {info['Connection Type']}")
            if "Session Start" in info:
                display_lines.append(f"Session Start: {info['Session Start']}")
    elif friendly_name == "AnyDesk":
        info = get_anydesk_partner_info()
        if info:
            if "RS Username" in info:
                rs_identifiers.append(info["RS Username"])
                display_lines.append(f"RS Username (AnyDesk ID): {info['RS Username']}")
            if "Direction" in info:
                display_lines.append(f"Direction: {info['Direction']}")

    ips = get_remote_ips(pid)
    if ips:
        display_lines.append(f"Remote address: {', '.join(ips)}")

    if not display_lines:
        display_lines.append("RS Username: not available for this tool")
        display_lines.append("(No local log to read for this one, but it IS running -")
        display_lines.append(" clicking No below will still close it.)")

    try:
        running_for = time.time() - psutil.Process(pid).create_time()
        if running_for < 60:
            uptime_str = f"{int(running_for)}s"
        elif running_for < 3600:
            uptime_str = f"{int(running_for // 60)}m"
        else:
            uptime_str = f"{running_for / 3600:.1f}h"
        display_lines.append(f"Process running for: {uptime_str}")
    except Exception:
        pass

    return {"rs_identifiers": rs_identifiers, "display_lines": display_lines, "ips": ips}


def reverse_dns_lookup(ip):
    """Standard PTR/reverse-DNS lookup - this is normal DNS resolution,
    the same thing every internet-connected device does constantly, not a
    third-party data broker. Often reveals the ISP or hosting provider."""
    try:
        socket.setdefaulttimeout(2)
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(None)


def ip_geolocation_lookup(ip):
    """Optional: looks up the public geolocation/ISP/org for an IP via
    ip-api.com's free, no-key-required API (45 req/min limit, plenty for
    this use case). This is the one thing in the app that sends data (the
    bare IP) to a third party instead of staying fully local - toggle off
    with enable_ip_lookup if you'd rather skip it."""
    if not CONFIG.get("enable_ip_lookup", True):
        return None
    try:
        url = ("http://ip-api.com/json/" + ip +
               "?fields=status,country,regionName,city,isp,org,proxy,hosting")
        with urllib.request.urlopen(url, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data if data.get("status") == "success" else None
    except Exception:
        return None


def enrich_with_network_lookups(conn_info):
    """Adds hostname/geolocation/ISP lines for the first remote IP. Only
    called for connections that will actually show a popup - trusted
    auto-allows skip this entirely and stay instant."""
    ips = conn_info.get("ips") or []
    if not ips:
        return conn_info
    first_ip = ips[0].split(":")[0]

    hostname = reverse_dns_lookup(first_ip)
    if hostname:
        conn_info["display_lines"].append(f"Hostname: {hostname}")

    geo = ip_geolocation_lookup(first_ip)
    if geo:
        location_bits = [b for b in (geo.get("city"), geo.get("regionName"), geo.get("country")) if b]
        if location_bits:
            conn_info["display_lines"].append(f"Approx. location: {', '.join(location_bits)}")
        if geo.get("isp"):
            conn_info["display_lines"].append(f"ISP: {geo['isp']}")
        if geo.get("org") and geo.get("org") != geo.get("isp"):
            conn_info["display_lines"].append(f"Org: {geo['org']}")
        flags = []
        if geo.get("proxy"):
            flags.append("VPN/proxy")
        if geo.get("hosting"):
            flags.append("hosting/datacenter IP - not a typical home connection")
        if flags:
            conn_info["display_lines"].append(f"Flags: {', '.join(flags)}")

    return conn_info


def is_trusted(friendly_name, conn_info):
    """A match on EITHER RS Username/ID OR IP (for an entry whose Tool is
    'Any' or matches this tool) means the connection is auto-allowed."""
    rs_ids_lower = {rid.strip().lower() for rid in conn_info["rs_identifiers"] if rid}
    ip_only = {ip.split(":")[0] for ip in conn_info["ips"]}
    for entry in CONFIG.get("trusted_users", []):
        if entry.get("tool", "Any") not in ("Any", friendly_name):
            continue
        entry_rs = (entry.get("rs_username") or "").strip().lower()
        entry_ip = (entry.get("ip") or "").strip()
        if entry_rs and entry_rs in rs_ids_lower:
            return entry
        if entry_ip and entry_ip in ip_only:
            return entry
    return None


def build_alert_message(friendly_name, conn_info):
    return (f"Someone is using {friendly_name} on your computer.\n\n"
            f"Info on the other user:\n" + "\n".join(conn_info["display_lines"]))


def capture_screenshot(friendly_name, pid):
    """Grabs a screenshot the moment a connection is detected. Silently
    skipped if Pillow isn't installed, the toggle is off, or the screen
    can't be captured for any reason."""
    if not (CONFIG.get("enable_screenshots", True) and _HAS_PIL):
        return None
    try:
        os.makedirs(EVIDENCE_DIR, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = "".join(c if c.isalnum() else "_" for c in friendly_name)
        path = os.path.join(EVIDENCE_DIR, f"{safe_name}_{pid}_{timestamp}.png")
        ImageGrab.grab().save(path)
        return path
    except Exception:
        return None


def play_alert_sound():
    if not (CONFIG.get("enable_sound_alert", True) and _HAS_WINSOUND):
        return
    try:
        for _ in range(2):
            winsound.Beep(1000, 180)
            winsound.Beep(1500, 180)
    except Exception:
        pass


def kill_by_image_name(image_name):
    try:
        result = subprocess.run(
            ["taskkill", "/F", "/T", "/IM", image_name],
            capture_output=True, text=True, timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


def add_firewall_block(exe_path, rule_label):
    if not (CONFIG.get("enable_firewall_block", True) and exe_path):
        return False
    try:
        rule_name = f"ScamShield Block - {rule_label}"
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={rule_name}", "dir=out", f"program={exe_path}", "action=block"],
            capture_output=True, text=True, timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


_log_lock = threading.Lock()


def log_event(friendly_name, pid, message, decision):
    try:
        with _log_lock:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(f"\n[{datetime.now().isoformat(timespec='seconds')}] "
                        f"{friendly_name} (PID {pid})\n")
                f.write(message + "\n")
                if decision:
                    f.write(f"Decision: {decision}\n")
                f.write("-" * 40 + "\n")
    except Exception:
        pass


# ----------------------------------------------------------------------
# Background monitor
# ----------------------------------------------------------------------

class Monitor:
    """Runs the detection loop on a background thread and hands events to
    the GUI thread through a queue - never touches Tkinter directly.

    Only alerts when a watched process actually has someone connected to
    it (an established remote network connection), not just when the
    software happens to be running. TeamViewer/AnyDesk/etc. often sit
    launched-but-idle in the background waiting for a connection - this
    tracks each pid's connected/not-connected state and only fires on the
    not-connected -> connected transition, so a still-idle tool stays
    silent and a genuinely new session (including a reconnect after a
    disconnect) still gets caught."""

    def __init__(self, event_queue):
        self.event_queue = event_queue
        self.stop_event = threading.Event()
        self.thread = None
        self._connected_pids = set()

    def is_running(self):
        return self.thread is not None and self.thread.is_alive()

    def start(self):
        if self.is_running():
            return
        self.stop_event.clear()
        self._connected_pids = set()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()

    def _run(self):
        while not self.stop_event.is_set():
            try:
                enabled_tools = set(CONFIG.get("enabled_tools", list(REMOTE_SOFTWARE_IMAGES.keys())))
                seen_this_scan = set()

                for proc in psutil.process_iter(["pid", "name"]):
                    name = (proc.info.get("name") or "").lower()
                    friendly = IMAGE_TO_FRIENDLY.get(name)
                    if not friendly or friendly not in enabled_tools:
                        continue
                    pid = proc.info["pid"]
                    seen_this_scan.add(pid)

                    ips = get_remote_ips(pid)
                    time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    if not ips:
                        # Not currently connected. If it just dropped from
                        # "connected", clear the flag so a future reconnect
                        # is treated as a fresh event instead of staying
                        # silent forever.
                        if pid in self._connected_pids:
                            self._connected_pids.discard(pid)
                            self.event_queue.put({
                                "type": "session_ended", "time": time_str,
                                "friendly_name": friendly, "pid": pid,
                            })
                        continue

                    if pid in self._connected_pids:
                        # Already alerted for this ongoing session - don't
                        # re-pop-up every few seconds while it continues.
                        continue

                    # Transition: just went from not-connected to connected.
                    self._connected_pids.add(pid)

                    conn_info = gather_connection_info(friendly, pid)
                    trusted_entry = is_trusted(friendly, conn_info)

                    if trusted_entry:
                        msg = build_alert_message(friendly, conn_info)
                        log_event(friendly, pid, msg,
                                  f"AUTO-ALLOWED (trusted: {trusted_entry['label']})")
                        self.event_queue.put({
                            "type": "auto_allowed", "time": time_str,
                            "friendly_name": friendly, "pid": pid,
                            "trusted_label": trusted_entry["label"],
                        })
                    else:
                        conn_info = enrich_with_network_lookups(conn_info)
                        self.event_queue.put({
                            "type": "needs_decision", "time": time_str, "pid": pid,
                            "image_name": proc.info["name"], "friendly_name": friendly,
                            "conn_info": conn_info,
                        })

                # Forget pids that no longer exist at all (process fully exited).
                self._connected_pids &= seen_this_scan
            except Exception as exc:
                self.event_queue.put({"type": "error", "message": str(exc)})
            self.stop_event.wait(CHECK_INTERVAL_SECONDS)


# ----------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------

class ScamShieldApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"Scam Shield - Remote Access Watchdog (v{APP_VERSION})")
        self.root.geometry("680x520")
        self.root.minsize(560, 420)

        self.event_queue = queue.Queue()
        self.monitor = Monitor(self.event_queue)
        self.tray_icon = None
        self.tray_available = False

        self._build_menu()
        self._build_layout()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        if CONFIG.get("auto_start_monitoring", True):
            self.start_monitoring()

        self._setup_tray()
        self.root.after(200, self.poll_queue)
        self.root.after(3000, lambda: self.check_for_updates(manual=False))

    # ---------- layout ----------

    def _build_menu(self):
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Minimize to Tray", command=self.minimize_to_tray)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.quit_app)
        menubar.add_cascade(label="File", menu=file_menu)

        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="Settings...", command=self.open_settings)
        tools_menu.add_command(label="Trusted Users...", command=self.open_trusted_users)
        tools_menu.add_separator()
        tools_menu.add_command(label="Open Evidence Folder", command=self.open_evidence_folder)
        tools_menu.add_command(label="Open Log File", command=self.open_log_file)
        menubar.add_cascade(label="Tools", menu=tools_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="Check for Updates...", command=lambda: self.check_for_updates(manual=True))
        help_menu.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

    def _build_layout(self):
        status_frame = ttk.Frame(self.root, padding=10)
        status_frame.pack(fill="x")

        self.status_var = tk.StringVar(value="Stopped")
        self.status_label = ttk.Label(status_frame, textvariable=self.status_var,
                                       font=("Segoe UI", 12, "bold"))
        self.status_label.pack(side="left")

        self.toggle_btn = ttk.Button(status_frame, text="Start Monitoring",
                                      command=self.toggle_monitoring)
        self.toggle_btn.pack(side="right")

        summary_frame = ttk.Frame(self.root, padding=(10, 0))
        summary_frame.pack(fill="x")
        self.summary_var = tk.StringVar()
        ttk.Label(summary_frame, textvariable=self.summary_var,
                  foreground="#666666").pack(side="left")
        self._refresh_summary()

        columns = ("time", "tool", "details")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", height=14)
        self.tree.heading("time", text="Time")
        self.tree.heading("tool", text="Tool")
        self.tree.heading("details", text="Details")
        self.tree.column("time", width=150, anchor="w")
        self.tree.column("tool", width=180, anchor="w")
        self.tree.column("details", width=320, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)

        btn_frame = ttk.Frame(self.root, padding=10)
        btn_frame.pack(fill="x")
        ttk.Button(btn_frame, text="Settings", command=self.open_settings).pack(side="left", padx=4)
        ttk.Button(btn_frame, text="Trusted Users", command=self.open_trusted_users).pack(side="left", padx=4)
        ttk.Button(btn_frame, text="Open Evidence Folder", command=self.open_evidence_folder).pack(side="left", padx=4)

        if not is_admin():
            ttk.Label(
                self.root,
                text="Tip: restart as Administrator so disconnecting can also stop "
                     "Windows services and block via firewall.",
                foreground="#8a6d00", padding=(10, 0, 10, 10), wraplength=640,
            ).pack(fill="x")

    def _refresh_summary(self):
        enabled = len(CONFIG.get("enabled_tools", []))
        total = len(REMOTE_SOFTWARE_IMAGES)
        trusted = len(CONFIG.get("trusted_users", []))
        self.summary_var.set(f"Watching {enabled}/{total} tools  |  {trusted} trusted user(s)")

    def add_activity_row(self, time_str, tool, details):
        self.tree.insert("", 0, values=(time_str, tool, details))

    # ---------- monitoring control ----------

    def toggle_monitoring(self):
        if self.monitor.is_running():
            self.stop_monitoring()
        else:
            self.start_monitoring()

    def start_monitoring(self):
        self.monitor.start()
        self.status_var.set("\u25cf Monitoring Active")
        self.status_label.configure(foreground="#2e7d32")
        self.toggle_btn.configure(text="Stop Monitoring")

    def stop_monitoring(self):
        self.monitor.stop()
        self.status_var.set("\u25cf Stopped")
        self.status_label.configure(foreground="#c62828")
        self.toggle_btn.configure(text="Start Monitoring")

    # ---------- event loop ----------

    def poll_queue(self):
        try:
            while True:
                item = self.event_queue.get_nowait()
                self._handle_event(item)
        except queue.Empty:
            pass
        self.root.after(200, self.poll_queue)

    def _handle_event(self, item):
        if item["type"] == "auto_allowed":
            self.add_activity_row(item["time"], item["friendly_name"],
                                   f"Auto-allowed (trusted: {item['trusted_label']})")
        elif item["type"] == "needs_decision":
            self.handle_decision(item)
        elif item["type"] == "session_ended":
            self.add_activity_row(item["time"], item["friendly_name"], "Session ended")
        elif item["type"] == "error":
            self.add_activity_row(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "\u2014",
                                   f"Monitoring error: {item['message']}")

    def handle_decision(self, item):
        pid = item["pid"]
        image_name = item["image_name"]
        friendly_name = item["friendly_name"]
        conn_info = item["conn_info"]

        screenshot_path = capture_screenshot(friendly_name, pid)
        play_alert_sound()

        msg = build_alert_message(friendly_name, conn_info)
        if screenshot_path:
            msg += f"\n\n(Screenshot saved: {os.path.basename(screenshot_path)})"
        log_event(friendly_name, pid, msg, decision=None)

        knows_them = messagebox.askyesno("Do you know this person?", msg, parent=self.root)

        if knows_them:
            log_event(friendly_name, pid, msg, decision="YES - user says they know them")
            self.add_activity_row(item["time"], friendly_name, "Allowed by user")
            messagebox.showwarning(
                "Final Check",
                "If this person is saying they are from a company to refund "
                "money, DO NOT CONTINUE!",
                parent=self.root,
            )
            return

        images = REMOTE_SOFTWARE_IMAGES.get(friendly_name, [image_name])
        lowered = {i.lower() for i in images}

        exe_paths = set()
        for p in psutil.process_iter(["name", "pid"]):
            if (p.info.get("name") or "").lower() in lowered:
                try:
                    exe_paths.add(psutil.Process(p.info["pid"]).exe())
                except Exception:
                    pass

        for img in images:
            kill_by_image_name(img)
        time.sleep(1)

        blocked = False
        if is_admin():
            for path in exe_paths:
                if add_firewall_block(path, friendly_name):
                    blocked = True

        still_running = any(
            (p.info.get("name") or "").lower() in lowered
            for p in psutil.process_iter(["name"])
        )

        if not still_running:
            decision = "NO - disconnected" + (" + firewall blocked" if blocked else "")
            log_event(friendly_name, pid, msg, decision=decision)
            self.add_activity_row(item["time"], friendly_name,
                                   "Closed" + (" + firewall blocked" if blocked else ""))
            confirmation = f"{friendly_name} has been closed."
            if blocked:
                confirmation += "\nIt's also been blocked from reconnecting via Windows Firewall."
            elif CONFIG.get("enable_firewall_block") and not is_admin():
                confirmation += "\n(Run as Administrator to also block it from reconnecting.)"
            messagebox.showinfo("Disconnected", confirmation, parent=self.root)
        else:
            log_event(friendly_name, pid, msg, decision="NO - kill FAILED")
            self.add_activity_row(item["time"], friendly_name,
                                   "Kill FAILED - try running as Administrator")
            messagebox.showerror(
                "Could not fully disconnect",
                f"Tried to close {friendly_name}, but it may still be running.\n"
                f"Try re-running this program as Administrator.",
                parent=self.root,
            )

    # ---------- settings ----------

    def open_settings(self):
        win = tk.Toplevel(self.root)
        win.title("Settings")
        win.geometry("440x560")
        win.transient(self.root)
        win.grab_set()

        toggles = [
            ("enable_screenshots", "Save screenshot evidence on detection"),
            ("enable_sound_alert", "Play alert sound on detection"),
            ("enable_firewall_block", "Block via firewall when disconnecting (No)"),
            ("enable_ip_lookup", "Look up approx. location/ISP for the remote IP "
                                  "(sends the IP to ip-api.com)"),
            ("enable_update_check", "Automatically check projectscamshield.pages.dev for new versions"),
            ("auto_start_monitoring", "Start monitoring automatically when app opens"),
            ("run_at_windows_startup", "Run Scam Shield when Windows starts"),
        ]

        top = ttk.Frame(win, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text="Features", font=("Segoe UI", 10, "bold")).pack(anchor="w")

        toggle_vars = {}
        for key, label in toggles:
            v = tk.BooleanVar(value=CONFIG.get(key, True))
            toggle_vars[key] = v
            ttk.Checkbutton(top, text=label, variable=v).pack(anchor="w", pady=2)

        ttk.Separator(win).pack(fill="x", pady=4)

        mid_header = ttk.Frame(win, padding=(10, 6, 10, 0))
        mid_header.pack(fill="x")
        ttk.Label(mid_header, text="Monitored Tools", font=("Segoe UI", 10, "bold")).pack(side="left")

        tool_vars = {}
        enabled_tools = set(CONFIG.get("enabled_tools", list(REMOTE_SOFTWARE_IMAGES.keys())))

        select_frame = ttk.Frame(win, padding=(10, 4))
        select_frame.pack(fill="x")

        def select_all():
            for v in tool_vars.values():
                v.set(True)

        def select_none():
            for v in tool_vars.values():
                v.set(False)

        ttk.Button(select_frame, text="Select All", command=select_all).pack(side="left", padx=2)
        ttk.Button(select_frame, text="Select None", command=select_none).pack(side="left", padx=2)

        container = ttk.Frame(win)
        container.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        canvas = tk.Canvas(container, height=180, highlightthickness=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        scroll_frame = ttk.Frame(canvas)
        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        for tool_name in REMOTE_SOFTWARE_IMAGES:
            v = tk.BooleanVar(value=tool_name in enabled_tools)
            tool_vars[tool_name] = v
            ttk.Checkbutton(scroll_frame, text=tool_name, variable=v).pack(anchor="w", pady=1)

        def on_save():
            for key, _ in toggles:
                CONFIG[key] = toggle_vars[key].get()
            CONFIG["enabled_tools"] = [name for name, v in tool_vars.items() if v.get()]
            save_config(CONFIG)
            set_run_at_startup(CONFIG["run_at_windows_startup"])
            self._refresh_summary()
            win.destroy()

        btns = ttk.Frame(win, padding=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Save", command=on_save).pack(side="right", padx=4)
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right")

    # ---------- trusted users ----------

    def open_trusted_users(self):
        win = tk.Toplevel(self.root)
        win.title("Trusted Users")
        win.geometry("580x420")
        win.transient(self.root)
        win.grab_set()

        columns = ("label", "rs_username", "ip", "tool")
        tree = ttk.Treeview(win, columns=columns, show="headings", height=10)
        tree.heading("label", text="Label")
        tree.heading("rs_username", text="RS Username / ID")
        tree.heading("ip", text="IP (optional)")
        tree.heading("tool", text="Tool")
        tree.column("label", width=140)
        tree.column("rs_username", width=140)
        tree.column("ip", width=120)
        tree.column("tool", width=140)
        tree.pack(fill="both", expand=True, padx=10, pady=10)

        def refresh():
            tree.delete(*tree.get_children())
            for entry in CONFIG.get("trusted_users", []):
                tree.insert("", "end", iid=entry["id"], values=(
                    entry.get("label", ""), entry.get("rs_username", ""),
                    entry.get("ip", ""), entry.get("tool", "Any")))

        refresh()

        def add_entry():
            self._open_add_trusted_dialog(win, refresh)

        def remove_entry():
            sel = tree.selection()
            if not sel:
                return
            if not messagebox.askyesno("Remove", "Remove the selected trusted entry?", parent=win):
                return
            ids_to_remove = set(sel)
            CONFIG["trusted_users"] = [e for e in CONFIG.get("trusted_users", [])
                                        if e["id"] not in ids_to_remove]
            save_config(CONFIG)
            refresh()
            self._refresh_summary()

        btns = ttk.Frame(win, padding=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Add...", command=add_entry).pack(side="left", padx=4)
        ttk.Button(btns, text="Remove Selected", command=remove_entry).pack(side="left", padx=4)
        ttk.Button(btns, text="Close", command=win.destroy).pack(side="right")

        note = ("A connection is auto-allowed (no popup) if its RS Username/ID OR its "
                "IP matches an entry above. IP-based entries work for every tool; RS "
                "Username matching currently works for TeamViewer and AnyDesk, since "
                "those are the only ones with a readable local ID.")
        ttk.Label(win, text=note, wraplength=540, foreground="#666666").pack(
            fill="x", padx=10, pady=(0, 10))

    def _open_add_trusted_dialog(self, parent, on_added):
        win = tk.Toplevel(parent)
        win.title("Add Trusted User")
        win.transient(parent)
        win.grab_set()
        win.resizable(False, False)

        form = ttk.Frame(win, padding=12)
        form.pack(fill="both", expand=True)

        ttk.Label(form, text='Label (e.g. "Dad\'s IT guy")').grid(row=0, column=0, sticky="w", pady=4)
        label_entry = ttk.Entry(form, width=32)
        label_entry.grid(row=0, column=1, pady=4)

        ttk.Label(form, text="RS Username / ID (optional)").grid(row=1, column=0, sticky="w", pady=4)
        rs_entry = ttk.Entry(form, width=32)
        rs_entry.grid(row=1, column=1, pady=4)

        ttk.Label(form, text="IP address (optional)").grid(row=2, column=0, sticky="w", pady=4)
        ip_entry = ttk.Entry(form, width=32)
        ip_entry.grid(row=2, column=1, pady=4)

        ttk.Label(form, text="Applies to").grid(row=3, column=0, sticky="w", pady=4)
        tool_options = ["Any"] + list(REMOTE_SOFTWARE_IMAGES.keys())
        tool_var = tk.StringVar(value="Any")
        ttk.Combobox(form, textvariable=tool_var, values=tool_options,
                     state="readonly", width=29).grid(row=3, column=1, pady=4)

        def on_add():
            label = label_entry.get().strip()
            rs_username = rs_entry.get().strip()
            ip = ip_entry.get().strip()
            if not label or not (rs_username or ip):
                messagebox.showerror(
                    "Missing info",
                    "Please enter a label, and either an RS Username/ID or an IP address.",
                    parent=win,
                )
                return
            entry = {
                "id": str(uuid.uuid4()),
                "label": label,
                "rs_username": rs_username,
                "ip": ip,
                "tool": tool_var.get(),
                "added": datetime.now().isoformat(timespec="seconds"),
            }
            CONFIG.setdefault("trusted_users", []).append(entry)
            save_config(CONFIG)
            on_added()
            self._refresh_summary()
            win.destroy()

        btns = ttk.Frame(win, padding=(12, 0, 12, 12))
        btns.pack(fill="x")
        ttk.Button(btns, text="Add", command=on_add).pack(side="right", padx=4)
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right")

    # ---------- misc actions ----------

    def open_evidence_folder(self):
        os.makedirs(EVIDENCE_DIR, exist_ok=True)
        try:
            os.startfile(EVIDENCE_DIR)
        except Exception:
            messagebox.showinfo("Evidence Folder", EVIDENCE_DIR, parent=self.root)

    def open_log_file(self):
        if not os.path.isfile(LOG_FILE):
            open(LOG_FILE, "a", encoding="utf-8").close()
        try:
            os.startfile(LOG_FILE)
        except Exception:
            messagebox.showinfo("Log File", LOG_FILE, parent=self.root)

    def show_about(self):
        messagebox.showinfo(
            "About Scam Shield",
            f"Scam Shield - Remote Access Watchdog\nVersion {APP_VERSION}\n\n"
            "Watches for remote-access software connecting to this PC and "
            "helps you shut it down fast if you don't recognize who's on "
            "the other end.\n\nBuilt for personal, protective use.",
            parent=self.root,
        )

    def check_for_updates(self, manual=False):
        """Runs the network check off the main thread; manual=True means
        the person explicitly asked, so it's allowed to say 'you're up to
        date' too instead of staying silent when there's nothing new."""
        if manual and not CONFIG.get("enable_update_check", True):
            messagebox.showinfo(
                "Update Check Disabled",
                "Update checking is turned off in Settings.",
                parent=self.root,
            )
            return

        def worker():
            result = check_for_updates()
            self.root.after(0, lambda: self._on_update_result(result, manual))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_result(self, result, manual):
        if result:
            latest = result.get("latest_version", "?")
            notes = (result.get("notes") or "").strip()
            msg = f"A new version ({latest}) is available.\nYou're running {APP_VERSION}."
            if notes:
                msg += f"\n\nWhat's new:\n{notes}"
            msg += "\n\nOpen the download page?"
            if messagebox.askyesno("Update Available", msg, parent=self.root):
                url = result.get("download_url") or result.get("release_notes_url")
                if not (url and _is_safe_url(url)):
                    url = "https://projectscamshield.pages.dev"
                webbrowser.open(url)
        elif manual:
            messagebox.showinfo(
                "Up to Date", f"You're running the latest version ({APP_VERSION}).",
                parent=self.root,
            )
        # Silent when it's the automatic startup check and nothing's new -
        # no point interrupting anyone just to say "nothing happened."

    # ---------- system tray ----------

    def _setup_tray(self):
        if not _HAS_PYSTRAY:
            self.tray_available = False
            return
        try:
            image = self._make_tray_image()
            menu = pystray.Menu(
                pystray.MenuItem("Open Scam Shield", self._tray_open),
                pystray.MenuItem("Exit", self._tray_exit),
            )
            self.tray_icon = pystray.Icon("scam_shield", image, "Scam Shield", menu)
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
            self.tray_available = True
        except Exception:
            self.tray_available = False

    @staticmethod
    def _make_tray_image():
        size = 64
        img = Image.new("RGB", (size, size), "#1e3a5f")
        dc = ImageDraw.Draw(img)
        dc.polygon(
            [(size * 0.5, size * 0.08), (size * 0.9, size * 0.25), (size * 0.9, size * 0.55),
             (size * 0.5, size * 0.92), (size * 0.1, size * 0.55), (size * 0.1, size * 0.25)],
            fill="#4fc3f7",
        )
        dc.ellipse([size * 0.36, size * 0.36, size * 0.64, size * 0.64], fill="#1e3a5f")
        return img

    def _tray_open(self, icon, item):
        self.root.after(0, self._show_window)

    def _tray_exit(self, icon, item):
        self.root.after(0, self.quit_app)

    def _show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def minimize_to_tray(self):
        if self.tray_available:
            self.root.withdraw()
        else:
            self.root.iconify()

    def on_close(self):
        if self.tray_available:
            self.minimize_to_tray()
            return
        if self.monitor.is_running():
            if not messagebox.askyesno(
                "Exit Scam Shield?",
                "Monitoring is still active. Exit anyway and stop protection?",
                parent=self.root,
            ):
                return
        self.quit_app()

    def quit_app(self):
        self.monitor.stop()
        if self.tray_icon:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
        self.root.destroy()


def find_icon_path():
    """Locate scam_shield_icon.ico, whether bundled into a frozen exe
    (extracted to sys._MEIPASS at runtime) or sitting next to the script
    during development. PyInstaller's --icon flag only sets the .exe
    file's icon in Explorer/shortcuts - the RUNNING window needs its own
    icon set via iconbitmap(), which is what this enables."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = os.path.join(sys._MEIPASS, "scam_shield_icon.ico")
        if os.path.isfile(candidate):
            return candidate
    candidate = os.path.join(BASE_DIR, "scam_shield_icon.ico")
    return candidate if os.path.isfile(candidate) else None


def main():
    root = tk.Tk()
    icon_path = find_icon_path()
    if icon_path:
        try:
            root.iconbitmap(icon_path)
        except Exception:
            pass
    try:
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")
    except Exception:
        pass
    ScamShieldApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
