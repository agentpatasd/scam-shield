"""
Scam Shield - Build Script
---------------------------
Run this ONCE on a Windows PC with Python installed, and it produces two
real, standalone .exe files that need no Python at all to run:

    dist_release/ScamShield.exe        <- the app
    dist_release/ScamShieldSetup.exe   <- the installer

After that, you (or anyone else) can just use those two .exe files - copy
them anywhere, run ScamShieldSetup.exe, done. You never need to run this
build script again unless you change the source code.

Requires: Python 3.8+ on Windows. This script installs PyInstaller (and
psutil/pillow/pystray, so they get bundled into the .exe) automatically.

Run with:  python build_exe.py
"""

import os
import sys
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(HERE, "dist_release")
ICON_PATH = os.path.join(HERE, "scam_shield_icon.ico")

BUILD_PACKAGES = ["pyinstaller", "psutil", "pillow", "pystray"]


def ensure_packages():
    print("Checking build dependencies (pyinstaller, psutil, pillow, pystray)...")
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--user", *BUILD_PACKAGES],
        check=True,
    )


def generate_icon():
    """Draws a simple shield icon with Pillow so both exes (and their
    shortcuts) show something better than the generic default icon."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        print("Pillow not available yet - skipping custom icon this run.")
        return None

    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    dc = ImageDraw.Draw(img)
    outer = [
        (size * 0.5, size * 0.05), (size * 0.93, size * 0.24), (size * 0.93, size * 0.56),
        (size * 0.5, size * 0.96), (size * 0.07, size * 0.56), (size * 0.07, size * 0.24),
    ]
    dc.polygon(outer, fill=(30, 58, 95, 255))
    inner = [
        (size * 0.5, size * 0.13), (size * 0.85, size * 0.29), (size * 0.85, size * 0.545),
        (size * 0.5, size * 0.88), (size * 0.15, size * 0.545), (size * 0.15, size * 0.29),
    ]
    dc.polygon(inner, fill=(79, 195, 247, 255))
    dc.line(
        [(size * 0.32, size * 0.53), (size * 0.45, size * 0.66), (size * 0.71, size * 0.36)],
        fill=(30, 58, 95, 255), width=max(2, int(size * 0.055)), joint="curve",
    )
    try:
        img.save(ICON_PATH, sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
        print(f"Generated icon: {ICON_PATH}")
        return ICON_PATH
    except Exception as exc:
        print(f"Could not save icon ({exc}) - continuing without one.")
        return None


def build_one(script_name, exe_name, icon_path):
    import PyInstaller.__main__

    print(f"\nBuilding {exe_name} from {script_name} ...")
    args = [
        os.path.join(HERE, script_name),
        "--onefile",
        "--windowed",
        "--name", exe_name.replace(".exe", ""),
        "--noconfirm",
        "--distpath", os.path.join(HERE, "dist"),
        "--workpath", os.path.join(HERE, "build"),
        "--specpath", HERE,
    ]
    if icon_path and os.path.isfile(icon_path):
        args += ["--icon", icon_path]
        # Bundle it as a data file too, so the running window can load it
        # via iconbitmap() - --icon alone only sets the .exe's file icon.
        args += ["--add-data", f"{icon_path};."]
    PyInstaller.__main__.run(args)


def collect_output():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    dist = os.path.join(HERE, "dist")
    for name in ("ScamShield.exe", "ScamShieldSetup.exe"):
        src = os.path.join(dist, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(OUTPUT_DIR, name))
            print(f"  -> {os.path.join(OUTPUT_DIR, name)}")
        else:
            print(f"  !! Expected {name} but it wasn't produced - check the build log above.")

    readme_src = os.path.join(HERE, "README.md")
    if os.path.isfile(readme_src):
        shutil.copy2(readme_src, os.path.join(OUTPUT_DIR, "README.md"))


def main():
    print("=" * 60)
    print("  Scam Shield - Build Script")
    print("=" * 60)

    if os.name != "nt":
        print("This must be run on Windows to produce a Windows .exe -")
        print("PyInstaller does not cross-compile between operating systems.")
        sys.exit(1)

    ensure_packages()
    icon_path = generate_icon()

    build_one("scam_shield_app.py", "ScamShield.exe", icon_path)
    build_one("setup_wizard.py", "ScamShieldSetup.exe", icon_path)

    collect_output()

    print("\nDone! Your standalone files are in:")
    print(f"  {OUTPUT_DIR}")
    print("\nRun ScamShieldSetup.exe from that folder to install - no Python")
    print("required on whatever PC you run it on from here on out.")


if __name__ == "__main__":
    main()
