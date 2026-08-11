# Scam Shield - Linux Edition

Same idea as the Windows app: watches for remote-access software
connecting to this machine and alerts the moment someone's actually
connected, with a one-click way to shut it down. Built as a sibling to
the Windows edition with the same architecture, config format, and GUI -
only the OS-level plumbing differs.

## Setup

```
sudo apt install python3-tk          # Debian/Ubuntu (Fedora: python3-tkinter)
pip install psutil
pip install pillow pystray           # optional: screenshots + system tray
python3 scam_shield_linux.py
```

Run with `sudo` if you want the kill switch to work against root-owned
processes and want the firewall IP-block to actually take effect -
otherwise the app runs fine unprivileged, those two things just won't
have full effect.

There's no installer or standalone-binary build script for Linux yet -
contributions welcome (a `.desktop`-based installer and a PyInstaller
build script analogous to the Windows edition's `build_exe.py` would
both be very doable).

## What it detects, and how confident each entry is

Linux's remote-access landscape is far more fragmented than Windows' -
there's no single dominant tool, and process names vary more by distro
and version.

| Tool | Process name(s) | Confidence |
|---|---|---|
| TeamViewer | `teamviewerd`, `teamviewer` | High |
| AnyDesk | `anydesk` | High |
| RustDesk | `rustdesk` | High |
| GNOME Remote Desktop (built-in) | `gnome-remote-desktop-daemon` | High |
| Chrome Remote Desktop | `crd` | Moderate |
| VNC (x11vnc/vino/TigerVNC/etc.) | `x11vnc`, `vino-server`, `xvnc`, `tigervncserver`, `x0vncserver`, `vncserver` | Lower - many independent implementations |
| NoMachine | `nxserver`, `nxnode`, `nxd` | Lower - unverified |
| DWService / DWAgent | `dwagent`, `dwagsvc` | Moderate - inferred from the Windows client's naming |

If something's not being caught, run `ps aux | grep <toolname>` while
it's connected and add the real process name to
`REMOTE_SOFTWARE_PROCESSES` near the top of `scam_shield_linux.py` -
pull requests with verified entries (especially for the "Lower"
confidence ones above) are very welcome.

## What's different from the Windows edition, and why

- **No RS Username/ID from a connection log.** The Windows app reads
  TeamViewer's and AnyDesk's own local log files for a partner ID; the
  Linux equivalents aren't documented here yet (see Contributing). IP
  address, reverse-DNS hostname, and geolocation/ISP lookup all still
  work the same, since those don't depend on any tool-specific log format.
- **Trusted Users match by IP only** on Linux, for the same reason.
- **"Block via firewall" blocks the remote IP, not the local program.**
  Windows Firewall has first-class support for per-executable rules;
  `ufw`/`iptables` don't have a simple equivalent for "block this
  specific binary." Blocking the remote IP directly is arguably more
  useful anyway - it stops that specific party regardless of which local
  tool they used. Needs `ufw` or `iptables` installed and root; does
  nothing (the kill switch still works) if neither condition is met.
- **System tray needs a tray/indicator area to exist.** Works out of the
  box on KDE, XFCE, and most others. GNOME removed the tray by default -
  install an "AppIndicator and KStatusNotifierItem Support" extension for
  tray support there. Without it, the window just minimizes normally.
- **Screenshots use Pillow's built-in Linux support** - X11 directly,
  with automatic fallback to `gnome-screenshot`, `grim` (Wayland/Sway),
  or `spectacle` (KDE), whichever is installed.

## Autostart

Toggle "Run Scam Shield when I log in" in Settings - this writes a
standard XDG autostart `.desktop` file to `~/.config/autostart/`,
respected by GNOME, KDE, XFCE, and most other desktop environments. The
app also adds itself to the application menu
(`~/.local/share/applications/`) on first run.

## Testing

The connection-detection and kill logic, `.desktop` file generation, and
trust-matching have all been tested against a real Linux environment
(real spawned processes, real file writes, verified content) rather than
only reviewed. GUI rendering itself is the one thing that hasn't been
verified on a real display - the code follows the same patterns already
working in the Windows edition, but if a window looks or behaves oddly,
please open an issue.

## Contributing

Most useful right now:
- Verified process names for the "Lower confidence" tools in the table
  above, or for anything not yet listed
- TeamViewer/AnyDesk log file locations on Linux, to bring RS
  Username/ID detection to parity with Windows
- An installer script and/or PyInstaller build script, mirroring the
  Windows edition's `setup_wizard.py` / `build_exe.py`

See the repository root [`CONTRIBUTING.md`](../CONTRIBUTING.md).
