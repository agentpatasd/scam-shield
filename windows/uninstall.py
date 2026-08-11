"""
Scam Shield - Uninstaller
--------------------------
Removes what Scam Shield created on this PC: the Windows Firewall rules
it added whenever you clicked "No" on a detection, its Desktop/Start
Menu/Startup shortcuts, and (once you confirm) its own files - the app,
config, log, and evidence screenshots.

This does NOT touch TeamViewer, AnyDesk, or any other software it was
watching for - only things Scam Shield itself created.

Run this from Administrator if you want the firewall-rule cleanup to
actually take effect - otherwise that one step fails harmlessly and you
can remove those rules by hand afterward (instructions get printed if so).

Run with:  python uninstall.py
"""

import os
import sys
import shutil
import subprocess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
THIS_FILE = os.path.abspath(__file__)

KNOWN_APP_FILES = [
    "scam_shield_app.py", "ScamShield.exe",
    "scam_shield_config.json", "scam_shield_log.txt",
    "setup_wizard.py", "ScamShieldSetup.exe", "build_exe.py",
    "scam_shield_icon.ico", "README.md",
]


def remove_firewall_rules():
    print("Removing Windows Firewall rules named 'ScamShield Block*'...")
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             'Get-NetFirewallRule -DisplayName "ScamShield Block*" | Remove-NetFirewallRule'],
            capture_output=True, text=True, timeout=20,
        )
        if result.returncode == 0:
            print("  Done (or there simply weren't any).")
        else:
            print("  Couldn't confirm removal - try re-running this as Administrator,")
            print("  or remove them by hand: Windows Defender Firewall with Advanced")
            print("  Security -> Outbound Rules -> delete anything named 'ScamShield Block ...'")
    except Exception as exc:
        print(f"  Skipped ({exc}). Remove manually if needed, see above.")


def remove_shortcuts():
    print("Removing shortcuts...")
    appdata = os.environ.get("APPDATA", "")
    candidates = [
        os.path.join(os.path.expanduser("~"), "Desktop", "Scam Shield.lnk"),
        os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Scam Shield.lnk"),
        os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "Scam Shield.lnk"),
    ]
    found_any = False
    for path in candidates:
        if os.path.isfile(path):
            found_any = True
            try:
                os.remove(path)
                print(f"  Removed: {path}")
            except Exception as exc:
                print(f"  Couldn't remove {path}: {exc}")
    if not found_any:
        print("  None found (nothing to do).")


def remove_app_files():
    print(f"Removing app files in: {BASE_DIR}")
    removed_any = False
    for name in KNOWN_APP_FILES:
        path = os.path.join(BASE_DIR, name)
        if os.path.isfile(path) and os.path.abspath(path) != THIS_FILE:
            removed_any = True
            try:
                os.remove(path)
                print(f"  Removed: {name}")
            except Exception as exc:
                print(f"  Couldn't remove {name}: {exc}")

    evidence_dir = os.path.join(BASE_DIR, "scam_shield_evidence")
    if os.path.isdir(evidence_dir):
        removed_any = True
        try:
            shutil.rmtree(evidence_dir)
            print("  Removed: scam_shield_evidence/ (including any saved screenshots)")
        except Exception as exc:
            print(f"  Couldn't remove scam_shield_evidence/: {exc}")

    pycache_dir = os.path.join(BASE_DIR, "__pycache__")
    if os.path.isdir(pycache_dir):
        removed_any = True
        try:
            shutil.rmtree(pycache_dir)
            print("  Removed: __pycache__/")
        except Exception as exc:
            print(f"  Couldn't remove __pycache__/: {exc}")

    if not removed_any:
        print("  Nothing found here - maybe already removed, or run this from")
        print("  the actual install folder instead.")

    print(f"\nEverything's removed except this uninstaller itself, since it can't")
    print(f"reliably delete itself while running. Delete '{os.path.basename(THIS_FILE)}'")
    print(f"and the folder it's in ({BASE_DIR}) by hand to finish - it's empty now.")


def main():
    print("=" * 60)
    print("  Scam Shield - Uninstaller")
    print("=" * 60)
    print("This removes Scam Shield's firewall rules, shortcuts, and app files")
    print("(config, log, evidence screenshots included). It will NOT touch")
    print("TeamViewer/AnyDesk/etc. - only what Scam Shield itself created.\n")

    answer = input("Continue? [y/N]: ").strip().lower()
    if answer != "y":
        print("Cancelled - nothing was removed.")
        return

    remove_firewall_rules()
    remove_shortcuts()
    remove_app_files()
    print("\nDone.")


if __name__ == "__main__":
    main()
