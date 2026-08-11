"""
Scam Shield - Remote Access Watchdog (Linux Edition)
-------------------------------------------------------
Watches this Linux machine for remote-access tools connecting in
(TeamViewer, AnyDesk, RustDesk, Chrome Remote Desktop, GNOME's built-in
RDP, and others) and alerts the moment someone's actually connected - not
just when the software happens to be running. Click "No" and it closes
the session and (with root) blocks the remote IP from reconnecting.

This is a sibling to the Windows edition (scam_shield_app.py), built with
the same architecture on purpose - GUI layout, config schema, Trusted
Users, update checker, and the connection-gated alerting logic are all
the same. Only the OS-level primitives differ (how to kill a process,
block a connection, play a sound, autostart, etc.), which is what this
file implements for Linux specifically.

Honest differences from the Windows edition:
  - No log-based RS Username/ID lookup (Windows uses TeamViewer's and
    AnyDesk's own local connection logs - Linux equivalents weren't
    available to verify, so Linux relies on IP/hostname/geolocation
    instead). Trusted Users on Linux therefore match by IP only, not by
    RS Username/ID.
  - "Block via firewall" blocks the REMOTE IP (via ufw or iptables,
    whichever is present), not the local program - Linux has no simple,
    universal equivalent to Windows Firewall's per-executable rules.
    Arguably more useful anyway: it targets the actual other party, not
    just the tool they happened to use.
  - Far fewer of the 21 Windows tools have real Linux clients at all -
    the watched list here is shorter and reflects what's actually
    common on Linux (see README for confidence levels per tool).
  - System tray needs a tray/indicator area to exist - GNOME strips this
    out by default and needs an extension (e.g. "AppIndicator and
    KStatusNotifierItem Support") for the tray icon to show up at all.
    Everything else works fine without it; it just can't minimize to
    tray on a stock GNOME session.

Requirements: Linux, Python 3.8+, `pip install psutil`
Optional:     `pip install pillow pystray` for screenshots + tray icon
Recommended:  run with sudo so the kill switch can stop root-owned
              processes and the IP block can actually be added.
"""

import os
import sys
import time
import json
import uuid
import copy
import queue
import socket
import shutil
import urllib.request
import urllib.error
import urllib.parse
import webbrowser
import threading
import subprocess
from datetime import datetime

try:
    import tkinter as tk
    from tkinter import ttk, messagebox
except ImportError:
    print("This program needs tkinter. On Debian/Ubuntu: sudo apt install python3-tk")
    print("On Fedora: sudo dnf install python3-tkinter")
    sys.exit(1)

try:
    import psutil
except ImportError:
    print("This program needs the 'psutil' library.")
    print("Install it with:  pip install psutil")
    sys.exit(1)

try:
    from PIL import Image, ImageDraw, ImageGrab
    _HAS_PIL = True
except ImportError:
    _HAS_PIL = False

try:
    import pystray
    _pystray_import_ok = True
except ImportError:
    _pystray_import_ok = False
_HAS_PYSTRAY = _pystray_import_ok and _HAS_PIL


# ----------------------------------------------------------------------
# Paths
# ----------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "scam_shield_config.json")
LOG_FILE = os.path.join(BASE_DIR, "scam_shield_log.txt")
EVIDENCE_DIR = os.path.join(BASE_DIR, "scam_shield_evidence")

AUTOSTART_DIR = os.path.join(os.path.expanduser("~"), ".config", "autostart")
APPS_DIR = os.path.join(os.path.expanduser("~"), ".local", "share", "applications")
DESKTOP_ENTRY_NAME = "scam-shield.desktop"

CHECK_INTERVAL_SECONDS = 4
APP_VERSION = "1.1.0"
UPDATE_CHECK_URL = "https://projectscamshield.pages.dev/latest.json"


# ----------------------------------------------------------------------
# Remote-software catalog: friendly name -> known process names.
# Confidence varies - see the module docstring / README. If a tool you
# use isn't detected, run `ps aux | grep <toolname>` while it's running
# to find its real process name, and add it below.
# ----------------------------------------------------------------------

REMOTE_SOFTWARE_PROCESSES = {
    "TeamViewer": ["teamviewerd", "teamviewer"],
    "AnyDesk": ["anydesk"],
    "RustDesk": ["rustdesk"],
    "Chrome Remote Desktop": ["crd"],
    "GNOME Remote Desktop": ["gnome-remote-desktop-daemon"],
    # VNC has many independent implementations - included with lower
    # confidence; verify against `ps aux` on your own distro if unsure.
    "VNC (various servers)": ["x11vnc", "vino-server", "xvnc", "tigervncserver", "x0vncserver", "vncserver"],
    "NoMachine": ["nxserver", "nxnode", "nxd"],
    "DWService / DWAgent": ["dwagent", "dwagsvc"],
}

PROCESS_TO_FRIENDLY = {}
for _friendly, _procs in REMOTE_SOFTWARE_PROCESSES.items():
    for _p in _procs:
        PROCESS_TO_FRIENDLY[_p.lower()] = _friendly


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
    "run_at_startup": False,
    "enabled_tools": list(REMOTE_SOFTWARE_PROCESSES.keys()),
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
# Linux platform primitives
# ----------------------------------------------------------------------

def is_admin():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _desktop_entry_content():
    python_exe = sys.executable
    script = os.path.abspath(__file__)
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Scam Shield\n"
        "Comment=Remote Access Watchdog\n"
        f"Exec={python_exe} {script}\n"
        "Terminal=false\n"
        "Categories=Utility;Security;\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


def create_app_menu_entry():
    """Makes Scam Shield show up in the desktop's application menu."""
    try:
        os.makedirs(APPS_DIR, exist_ok=True)
        path = os.path.join(APPS_DIR, DESKTOP_ENTRY_NAME)
        with open(path, "w", encoding="utf-8") as f:
            f.write(_desktop_entry_content())
        os.chmod(path, 0o755)
        return True
    except Exception:
        return False


def set_run_at_startup(enabled):
    path = os.path.join(AUTOSTART_DIR, DESKTOP_ENTRY_NAME)
    if enabled:
        try:
            os.makedirs(AUTOSTART_DIR, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(_desktop_entry_content())
            os.chmod(path, 0o755)
            return True
        except Exception:
            return False
    try:
        if os.path.isfile(path):
            os.remove(path)
        return True
    except Exception:
        return False


def open_path(path):
    """Cross-desktop-environment 'open in default app' - Linux's
    equivalent of Windows' os.startfile()."""
    try:
        subprocess.run(["xdg-open", path], capture_output=True, timeout=5)
        return True
    except Exception:
        return False


def read_last_nonempty_line(path):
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
    """Live remote IP:port pairs this process currently has open - same
    data `ss`/`netstat` would show. Nothing here is sent anywhere."""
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


def gather_connection_info(friendly_name, pid):
    """Fetch everything we can about a connection ONCE, so the trust
    check and the popup message see the exact same snapshot.

    Unlike the Windows edition, there's no log-based RS Username/ID
    lookup here (TeamViewer/AnyDesk's Linux log locations weren't
    available to verify) - IP, hostname, and geolocation carry the load.
    """
    rs_identifiers = []
    display_lines = []

    ips = get_remote_ips(pid)
    if ips:
        display_lines.append(f"Remote address: {', '.join(ips)}")

    if not display_lines:
        display_lines.append("No connection details available for this tool yet.")
        display_lines.append("(It IS connected - clicking No below will still close it.)")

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
    try:
        socket.setdefaulttimeout(2)
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(None)


def ip_geolocation_lookup(ip):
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
    """Matches by IP only on Linux (see module docstring)."""
    ip_only = {ip.split(":")[0] for ip in conn_info["ips"]}
    for entry in CONFIG.get("trusted_users", []):
        if entry.get("tool", "Any") not in ("Any", friendly_name):
            continue
        entry_ip = (entry.get("ip") or "").strip()
        if entry_ip and entry_ip in ip_only:
            return entry
    return None


def build_alert_message(friendly_name, conn_info):
    return (f"Someone is using {friendly_name} on your computer.\n\n"
            f"Info on the other user:\n" + "\n".join(conn_info["display_lines"]))


def capture_screenshot(friendly_name, pid):
    """Pillow's ImageGrab has real Linux support (X11 natively, with
    automatic fallback to gnome-screenshot/grim/spectacle depending on
    what's installed) - this just calls it and handles failure quietly."""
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
    if not CONFIG.get("enable_sound_alert", True):
        return
    candidates = [
        ["paplay", "/usr/share/sounds/freedesktop/stereo/dialog-warning.oga"],
        ["paplay", "/usr/share/sounds/freedesktop/stereo/bell.oga"],
        ["aplay", "-q", "/usr/share/sounds/alsa/Front_Center.wav"],
        ["canberra-gtk-play", "-i", "dialog-warning"],
    ]
    for cmd in candidates:
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, capture_output=True, timeout=3)
                return
            except Exception:
                continue
    try:
        print("\a", end="", flush=True)
    except Exception:
        pass


def kill_processes(process_names):
    """Terminates every running process matching any of these names,
    waits briefly, then force-kills stragglers. Uses psutil directly
    rather than shelling out to pkill, so it works the same regardless
    of distro."""
    lowered = {n.lower() for n in process_names}
    targets = []
    for proc in psutil.process_iter(["pid", "name"]):
        if (proc.info.get("name") or "").lower() in lowered:
            targets.append(proc)
            try:
                proc.terminate()
            except Exception:
                pass
    if not targets:
        return False
    gone, alive = psutil.wait_procs(targets, timeout=3)
    for p in alive:
        try:
            p.kill()
        except Exception:
            pass
    return True


def add_ip_block(remote_ip, rule_label):
    """Linux has no simple, universal equivalent to Windows Firewall's
    per-executable rules, so this blocks the REMOTE IP instead, via
    whichever of ufw/iptables is available. Requires root."""
    if not (CONFIG.get("enable_firewall_block", True) and remote_ip):
        return False
    try:
        if shutil.which("ufw"):
            result = subprocess.run(
                ["ufw", "deny", "out", "to", remote_ip],
                capture_output=True, text=True, timeout=10,
            )
            return result.returncode == 0
        if shutil.which("iptables"):
            result = subprocess.run(
                ["iptables", "-A", "OUTPUT", "-d", remote_ip, "-j", "DROP"],
                capture_output=True, text=True, timeout=10,
            )
            return result.returncode == 0
        return False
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


def parse_version(v):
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
    if not CONFIG.get("enable_update_check", True):
        return None
    try:
        req = urllib.request.Request(
            UPDATE_CHECK_URL, headers={"User-Agent": f"ScamShield-Linux/{APP_VERSION}"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        latest = data.get("latest_version")
        if latest and parse_version(latest) > parse_version(APP_VERSION):
            return data
        return None
    except Exception:
        return None


# ----------------------------------------------------------------------
# Background monitor
# ----------------------------------------------------------------------

class Monitor:
    """Same connection-gated design as the Windows edition: only alerts
    when a watched process transitions from not-connected to actually
    connected, not just when the software is running."""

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
                enabled_tools = set(CONFIG.get("enabled_tools", list(REMOTE_SOFTWARE_PROCESSES.keys())))
                seen_this_scan = set()

                for proc in psutil.process_iter(["pid", "name"]):
                    name = (proc.info.get("name") or "").lower()
                    friendly = PROCESS_TO_FRIENDLY.get(name)
                    if not friendly or friendly not in enabled_tools:
                        continue
                    pid = proc.info["pid"]
                    seen_this_scan.add(pid)

                    ips = get_remote_ips(pid)
                    time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    if not ips:
                        if pid in self._connected_pids:
                            self._connected_pids.discard(pid)
                            self.event_queue.put({
                                "type": "session_ended", "time": time_str,
                                "friendly_name": friendly, "pid": pid,
                            })
                        continue

                    if pid in self._connected_pids:
                        continue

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
                            "process_name": proc.info["name"], "friendly_name": friendly,
                            "conn_info": conn_info,
                        })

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
        self.root.title(f"Scam Shield - Remote Access Watchdog (Linux, v{APP_VERSION})")
        self.root.geometry("680x520")
        self.root.minsize(560, 420)

        self.event_queue = queue.Queue()
        self.monitor = Monitor(self.event_queue)
        self.tray_icon = None
        self.tray_available = False

        create_app_menu_entry()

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
                                       font=("Sans", 12, "bold"))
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
                text="Tip: restart with sudo so disconnecting can also block the "
                     "remote IP via the firewall.",
                foreground="#8a6d00", padding=(10, 0, 10, 10), wraplength=640,
            ).pack(fill="x")

    def _refresh_summary(self):
        enabled = len(CONFIG.get("enabled_tools", []))
        total = len(REMOTE_SOFTWARE_PROCESSES)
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
        process_name = item["process_name"]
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

        process_names = REMOTE_SOFTWARE_PROCESSES.get(friendly_name, [process_name])
        remote_ip = conn_info["ips"][0].split(":")[0] if conn_info.get("ips") else None

        killed = kill_processes(process_names)
        time.sleep(1)

        blocked = False
        if is_admin() and remote_ip:
            blocked = add_ip_block(remote_ip, friendly_name)

        lowered = {n.lower() for n in process_names}
        still_running = any(
            (p.info.get("name") or "").lower() in lowered
            for p in psutil.process_iter(["name"])
        )

        if not still_running:
            decision = "NO - disconnected" + (" + IP blocked" if blocked else "")
            log_event(friendly_name, pid, msg, decision=decision)
            self.add_activity_row(item["time"], friendly_name,
                                   "Closed" + (" + IP blocked" if blocked else ""))
            confirmation = f"{friendly_name} has been closed."
            if blocked:
                confirmation += f"\n{remote_ip} has also been blocked via the firewall."
            elif CONFIG.get("enable_firewall_block") and not is_admin():
                confirmation += "\n(Run with sudo to also block the remote IP.)"
            messagebox.showinfo("Disconnected", confirmation, parent=self.root)
        else:
            log_event(friendly_name, pid, msg, decision="NO - kill FAILED")
            self.add_activity_row(item["time"], friendly_name,
                                   "Kill FAILED - try running with sudo")
            messagebox.showerror(
                "Could not fully disconnect",
                f"Tried to close {friendly_name}, but it may still be running.\n"
                f"Try re-running this program with sudo.",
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
            ("enable_firewall_block", "Block the remote IP when disconnecting (No)"),
            ("enable_ip_lookup", "Look up approx. location/ISP for the remote IP "
                                  "(sends the IP to ip-api.com)"),
            ("enable_update_check", "Automatically check for new versions"),
            ("auto_start_monitoring", "Start monitoring automatically when app opens"),
            ("run_at_startup", "Run Scam Shield when I log in"),
        ]

        top = ttk.Frame(win, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text="Features", font=("Sans", 10, "bold")).pack(anchor="w")

        toggle_vars = {}
        for key, label in toggles:
            v = tk.BooleanVar(value=CONFIG.get(key, True))
            toggle_vars[key] = v
            ttk.Checkbutton(top, text=label, variable=v).pack(anchor="w", pady=2)

        ttk.Separator(win).pack(fill="x", pady=4)

        mid_header = ttk.Frame(win, padding=(10, 6, 10, 0))
        mid_header.pack(fill="x")
        ttk.Label(mid_header, text="Monitored Tools", font=("Sans", 10, "bold")).pack(side="left")

        tool_vars = {}
        enabled_tools = set(CONFIG.get("enabled_tools", list(REMOTE_SOFTWARE_PROCESSES.keys())))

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
        canvas = tk.Canvas(container, height=140, highlightthickness=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        scroll_frame = ttk.Frame(canvas)
        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        for tool_name in REMOTE_SOFTWARE_PROCESSES:
            v = tk.BooleanVar(value=tool_name in enabled_tools)
            tool_vars[tool_name] = v
            ttk.Checkbutton(scroll_frame, text=tool_name, variable=v).pack(anchor="w", pady=1)

        def on_save():
            for key, _ in toggles:
                CONFIG[key] = toggle_vars[key].get()
            CONFIG["enabled_tools"] = [name for name, v in tool_vars.items() if v.get()]
            save_config(CONFIG)
            set_run_at_startup(CONFIG["run_at_startup"])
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

        columns = ("label", "ip", "tool")
        tree = ttk.Treeview(win, columns=columns, show="headings", height=10)
        tree.heading("label", text="Label")
        tree.heading("ip", text="IP address")
        tree.heading("tool", text="Tool")
        tree.column("label", width=180)
        tree.column("ip", width=180)
        tree.column("tool", width=180)
        tree.pack(fill="both", expand=True, padx=10, pady=10)

        def refresh():
            tree.delete(*tree.get_children())
            for entry in CONFIG.get("trusted_users", []):
                tree.insert("", "end", iid=entry["id"], values=(
                    entry.get("label", ""), entry.get("ip", ""), entry.get("tool", "Any")))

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

        note = ("Matches by IP address only on Linux - a connection from this IP is "
                "auto-allowed (no popup) for the tool selected, or any tool if set to "
                "\"Any\". (The Windows edition can also match by RS Username/ID; Linux "
                "doesn't have a reliable local log to read that from yet.)")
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

        ttk.Label(form, text="IP address").grid(row=1, column=0, sticky="w", pady=4)
        ip_entry = ttk.Entry(form, width=32)
        ip_entry.grid(row=1, column=1, pady=4)

        ttk.Label(form, text="Applies to").grid(row=2, column=0, sticky="w", pady=4)
        tool_options = ["Any"] + list(REMOTE_SOFTWARE_PROCESSES.keys())
        tool_var = tk.StringVar(value="Any")
        ttk.Combobox(form, textvariable=tool_var, values=tool_options,
                     state="readonly", width=29).grid(row=2, column=1, pady=4)

        def on_add():
            label = label_entry.get().strip()
            ip = ip_entry.get().strip()
            if not label or not ip:
                messagebox.showerror(
                    "Missing info", "Please enter a label and an IP address.", parent=win,
                )
                return
            entry = {
                "id": str(uuid.uuid4()),
                "label": label,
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
        if not open_path(EVIDENCE_DIR):
            messagebox.showinfo("Evidence Folder", EVIDENCE_DIR, parent=self.root)

    def open_log_file(self):
        if not os.path.isfile(LOG_FILE):
            open(LOG_FILE, "a", encoding="utf-8").close()
        if not open_path(LOG_FILE):
            messagebox.showinfo("Log File", LOG_FILE, parent=self.root)

    def show_about(self):
        messagebox.showinfo(
            "About Scam Shield",
            f"Scam Shield - Remote Access Watchdog (Linux)\nVersion {APP_VERSION}\n\n"
            "Watches for remote-access software connecting to this machine and "
            "helps you shut it down fast if you don't recognize who's on "
            "the other end.\n\nBuilt for personal, protective use.",
            parent=self.root,
        )

    def check_for_updates(self, manual=False):
        if manual and not CONFIG.get("enable_update_check", True):
            messagebox.showinfo(
                "Update Check Disabled", "Update checking is turned off in Settings.",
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


def main():
    root = tk.Tk()
    try:
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass
    ScamShieldApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
