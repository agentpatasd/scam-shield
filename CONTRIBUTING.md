# Contributing to Scam Shield

Thanks for considering it. This started as a personal tool and is still
early - there's real room to make it better, and a few kinds of
contribution are especially useful right now.

## The most useful things to contribute

**Verified process names.** Both the Windows and Linux tool catalogs
(`REMOTE_SOFTWARE_IMAGES` in `windows/scam_shield_app.py`,
`REMOTE_SOFTWARE_PROCESSES` in `linux/scam_shield_linux.py`) are lists of
`friendly name -> [process names]`. Some entries are marked lower-confidence
in the platform READMEs because they weren't independently verified. If
you can confirm one - ideally with the actual output of Task Manager's
Details tab (Windows) or `ps aux | grep <name>` (Linux) while the tool is
genuinely connected - that's a very welcome PR.

**Bug reports.** Include your OS/version, which remote-access tool was
involved, what you expected vs. what happened, and (if relevant) a
snippet from `scam_shield_log.txt`. If the app crashed, the console
output or traceback is the single most useful thing to include.

**A macOS port.** Doesn't exist yet. The Windows and Linux editions
share the same overall architecture (GUI layout, config schema, the
connection-gated Monitor loop) with only the OS-level primitives
swapped out (process kill, firewall/connection blocking, sound alert,
autostart, admin check) - a macOS port would follow the same pattern.
Worth reading through `linux/scam_shield_linux.py` first, since it's the
more recent and more directly analogous example.

**An installer and standalone-build script for Linux**, mirroring the
Windows edition's `setup_wizard.py` and `build_exe.py`.

## Reporting a security concern

If you find something that could let this tool be used to harm the
person running it (rather than protect them), or a way it could be
tricked into doing the wrong thing, please open an issue describing it
clearly. There's no dedicated security contact yet - a regular issue is
fine for now, just flag it clearly in the title.

## Making a change

1. Fork the repo and create a branch for your change.
2. Keep platform-specific changes inside their own folder
   (`windows/` or `linux/`) unless you're intentionally changing both.
3. Test what you can before opening a PR. There's no CI pipeline yet, so
   this matters more than it otherwise would:
   - Config load/save, trust matching, and the connection-gating logic
     in `Monitor._run()` can all be tested without a real GUI - stub out
     `tkinter` and drive the functions directly (see the module
     docstrings for the shape of these).
   - If you're changing anything Windows-specific (firewall rules,
     shortcuts, log parsing), note in the PR description what you
     tested it against, since not everyone reviewing can run Windows.
   - `python -m py_compile <file>` at minimum, always.
4. Update the relevant platform README if behavior changes.
5. Open a PR describing what changed and why.

## Code style

Nothing formal - match what's already there. Prefer clear names and
short functions over cleverness; this is a security tool people are
trusting with process-killing and firewall access, so readability matters
more than brevity.

## A note on the update checker

`scam_shield_app.py` and `scam_shield_linux.py` both check a
`latest.json` hosted at the project's own site for new versions. If
you're maintaining a fork, either point `UPDATE_CHECK_URL` at your own
hosting or set `enable_update_check` to `False` in `DEFAULT_CONFIG`, so
people running your fork aren't checking against the upstream version.
