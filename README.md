# Project Scam Shield

A free, open-source watchdog for remote-access tech-support scams.

Scam Shield watches your computer for remote-access software (TeamViewer,
AnyDesk, Quick Assist, and many others) connecting in. The moment someone's
actually connected — not just when the software happens to be running — it
alerts you with details about the other party (IP, approximate location,
ISP, and more) and lets you disconnect them in one click.

**Website:** [projectscamshield.pages.dev](https://projectscamshield.pages.dev)

## Why

Tech-support scams typically work the same way: the scammer convinces the
victim to install remote-access software, then either "fixes" a fake
problem or runs a refund scam ("we accidentally sent you $1,000 too much,
please send it back"). Scam Shield is built to catch that connection the
moment it happens and put a clear decision in front of the person being
targeted, instead of leaving them to figure out on their own whether the
person controlling their screen is legitimate.

## Features

- **Detects 20+ remote-access tools** on Windows, 8+ on Linux (see the
  platform READMEs for the full list and per-tool confidence notes)
- **Alerts only on an actual connection**, not just when the software is
  running in the background
- **Shows who's connected**: RS Username/ID where available, IP address,
  reverse-DNS hostname, approximate geolocation, ISP, and a flag for
  VPN/datacenter addresses vs. an ordinary home connection
- **One-click disconnect**, plus a firewall block so the same party can't
  silently reconnect
- **Trusted Users list** so known helpers stop triggering alerts
- **Screenshot evidence** of the moment a connection was detected
- **Every feature is toggleable** from Settings, and everything runs
  locally — the only thing that ever leaves your machine is an optional
  IP lookup for the geolocation feature, which can be turned off

## Getting started

| Platform | Guide |
|---|---|
| Windows | [`windows/README.md`](windows/README.md) |
| Linux | [`linux/README.md`](linux/README.md) |
| macOS | Not built yet — contributions welcome |

Both platforms need only Python 3.8+ and `pip install psutil` to run from
source. Windows additionally has a setup wizard and can be built into a
standalone `.exe` (see the Windows guide).

## Repository layout

```
windows/    Windows edition - app, installer wizard, exe build script, uninstaller
linux/      Linux edition - app
website/    Source for the download site (projectscamshield.pages.dev)
```

## Contributing

Contributions are welcome, especially:
- Verified process names for remote-access tools not yet detected
  (particularly on Linux, where the ecosystem is more fragmented)
- A macOS port
- Bug reports with your OS version and what you were running

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

## Safety notes

This only ever acts on the machine it's running on: reading local process
lists, reading log files that remote-access tools already write locally,
and killing processes / adding firewall rules on that same machine.
Nothing about a session is transmitted anywhere except the optional IP
geolocation lookup (a single IP address, sent to a public lookup API,
off by default toggle available), which you can disable in Settings.

This is provided as-is, with no warranty (see [`LICENSE`](LICENSE)).
Always use your own judgment about who you grant remote access to — this
tool is an aid, not a replacement for caution.

## License

[MIT](LICENSE) — use it, fork it, build on it, no attribution required
(though a link back is always appreciated).
