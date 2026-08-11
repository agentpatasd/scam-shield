# Scam Shield - Windows Edition

## Requirements

- Windows 10/11
- Python 3.8+ with `pip install psutil` (only if running from source; not
  needed if you use a pre-built `.exe`)
- Optional: `pip install pillow pystray` for screenshot evidence and the
  system tray icon

## Files

| File | What it is |
|---|---|
| `build_exe.py` | Optional, run once: turns the two files below into standalone `.exe` files. |
| `setup_wizard.py` | Installer. Works as a `.py` script or, after building, as `ScamShieldSetup.exe`. |
| `scam_shield_app.py` | The app itself. Works as a `.py` script or, after building, as `ScamShield.exe`. |
| `uninstall.py` | Removes Scam Shield - firewall rules, shortcuts, and all its files. |

## Installing

**Option A — run from source.** Install Python 3.8+ (check "Add Python to
PATH" during setup), then double-click `setup_wizard.py` or run
`python setup_wizard.py`. The wizard checks/installs dependencies, lets
you pick an install folder (a per-user folder by default, so no admin
rights are needed just to install), optionally creates Desktop/Start
Menu shortcuts and a "run at Windows startup" entry, then copies the app
in.

**Option B — build standalone `.exe` files first**, so Python isn't
needed on the machine that ends up running Scam Shield:

```
pip install pyinstaller psutil pillow pystray
python build_exe.py
```

This produces `ScamShield.exe` and `ScamShieldSetup.exe` in a
`dist_release` folder. From there, `ScamShieldSetup.exe` is a fully
standalone installer - the wizard automatically detects and installs the
`.exe` instead of the Python source when it's present. Building has to
happen on a real Windows machine; executable builders don't cross-compile.

Either way: **run Scam Shield itself as Administrator** afterward (right-click
the shortcut → Properties → Advanced → "Run as administrator"). Some
remote-access tools run as a Windows service under the SYSTEM account,
and the kill switch / firewall blocking need elevation to fully stop those.

## Using the app

- **Main window**: a Start/Stop toggle and a running history of every
  detection with what happened.
- **Settings**: live on/off switches for screenshot evidence, sound
  alerts, firewall blocking, IP geolocation lookups, update checking,
  auto-start-on-open, run-at-Windows-startup, and a checkbox per
  monitored tool. Changes apply immediately, no restart needed.
- **Trusted Users**: add someone by RS Username/ID (the TeamViewer or
  AnyDesk ID they connect from) and/or IP address, optionally scoped to
  one tool or "Any." A match on either field auto-allows the connection
  silently, logged but with no popup.
- **System tray**: if `pystray` is installed, closing the window
  minimizes to tray instead of quitting. Right-click the tray icon for
  Open / Exit.

## What it detects (21 tools)

TeamViewer, AnyDesk, Microsoft Quick Assist, Windows Remote Assistance,
VNC (UltraVNC/RealVNC), ScreenConnect/ConnectWise Control, LogMeIn,
Splashtop, GoTo/GoToAssist, Supremo, AeroAdmin, DWService/DWAgent,
RemotePC, Chrome Remote Desktop (both its persistent-access and
support-code processes), Ammyy Admin, ShowMyPC, Iperius Remote,
NetSupport Manager, RustDesk, Radmin, and LiteManager.

If a tool isn't detected, open Task Manager → Details tab, find its
`.exe` name, and add it to `REMOTE_SOFTWARE_IMAGES` near the top of
`scam_shield_app.py` - pull requests for new confirmed entries welcome.

## Alerts fire only when someone's actually connected

The app tracks each watched process's connection state and only alerts
on the moment it goes from *not connected* to *actually connected* (an
established network connection to a remote address), not just when the
software happens to be running - most remote-access tools sit
launched-but-idle in the background much of the time. A disconnect logs
a quiet "Session ended" entry with no popup; a later reconnect is treated
as a fresh event and alerts again.

This uses "has an established network connection" as the signal, which
is accurate for most of the 21 tools but not airtight: a few maintain a
lightweight always-on connection to their own vendor's relay servers even
while idle, so those could in principle still alert a touch early. If you
notice a specific tool alerting while genuinely idle, please open an
issue with which tool it is.

## Info gathered on the other user

- **RS Username/ID**: TeamViewer and AnyDesk both keep a local log of
  incoming connections, read directly from the log file the software
  itself already writes - no scraping, no external calls. Every other
  tool falls back to IP address instead, since there's no equivalent log
  to read.
- **Reverse-DNS hostname**: standard DNS resolution, fully local.
- **Approximate location, ISP, and VPN/datacenter flag**: a lookup to
  [ip-api.com](https://ip-api.com) (free, no key required) using only
  the already-connected IP address. This is the one feature that sends
  anything off the machine - toggle it off in Settings if you'd rather
  everything stay fully local.

Two honest caveats: log formats can shift between software versions, so
if a field ever looks wrong, open the log file directly to check (the
code comments say where to find it). And the shown remote address may be
a relay server rather than the other party's own IP, since several of
these tools route through the vendor's cloud relay by default.

## Auto-update checking

The app carries a version number (`APP_VERSION` near the top of
`scam_shield_app.py`) and checks the URL in `UPDATE_CHECK_URL` for a
newer one - once shortly after startup (silent unless there's actually
something new), and any time via Help → Check for Updates. It only
*checks* automatically; it never installs automatically. Finding an
update prompts to open the download page in your browser rather than
silently replacing the running executable, which matters more for a tool
that runs elevated and can kill processes / edit firewall rules than it
would for an ordinary app.

If you fork this project, either point `UPDATE_CHECK_URL` at your own
hosting or set `enable_update_check` to `False` by default, so your
users aren't checking against the upstream maintainer's version file.
