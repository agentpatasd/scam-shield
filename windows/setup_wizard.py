"""
Scam Shield Setup Wizard
-------------------------
A simple step-by-step installer: checks/installs dependencies, lets you
pick an install folder, optionally creates Desktop/Start Menu shortcuts
and a "run at Windows startup" entry, copies the app in, and offers to
launch it.

Works two ways:
  - If ScamShield.exe (built by build_exe.py) is sitting next to this
    wizard, it installs THAT - no Python needed on the target PC at all.
  - Otherwise it falls back to installing scam_shield_app.py as source,
    which needs Python + the dependencies below.

Keep this file in the SAME folder as ScamShield.exe (or scam_shield_app.py)
before running it - the wizard looks for either one right next to itself.

Run with:  python setup_wizard.py
(or, once built by build_exe.py, just double-click ScamShieldSetup.exe)
"""

import os
import sys
import json
import shutil
import importlib
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

APP_PY_FILE = "scam_shield_app.py"
APP_EXE_FILE = "ScamShield.exe"
DEFAULT_INSTALL_DIR = os.path.join(
    os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "ScamShield"
)

REQUIRED_PACKAGES = ["psutil"]
OPTIONAL_PACKAGES = ["pillow", "pystray"]
PACKAGE_IMPORT_NAMES = {"pillow": "PIL"}


# ----------------------------------------------------------------------
# Shared Windows helpers (small, self-contained copies so this wizard
# doesn't depend on scam_shield_app.py being importable yet)
# ----------------------------------------------------------------------

def get_base_dir():
    # When this wizard is itself frozen into ScamShieldSetup.exe, look next
    # to the actual exe rather than a temp extraction folder.
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def find_app_to_install():
    """Prefer a pre-built ScamShield.exe next to this wizard (no Python
    needed on the target PC); fall back to the raw .py source."""
    base = get_base_dir()
    exe_path = os.path.join(base, APP_EXE_FILE)
    if os.path.isfile(exe_path):
        return exe_path, True
    py_path = os.path.join(base, APP_PY_FILE)
    if os.path.isfile(py_path):
        return py_path, False
    return None, False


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


def is_package_installed(pkg):
    module_name = PACKAGE_IMPORT_NAMES.get(pkg, pkg)
    try:
        importlib.import_module(module_name)
        return True
    except ImportError:
        return False


# ----------------------------------------------------------------------
# Wizard
# ----------------------------------------------------------------------

class SetupWizard:
    def __init__(self, root):
        self.root = root
        self.root.title("Scam Shield Setup Wizard")
        self.root.geometry("580x460")
        self.root.resizable(False, False)

        self.install_dir = tk.StringVar(value=DEFAULT_INSTALL_DIR)
        self.create_desktop_shortcut = tk.BooleanVar(value=True)
        self.create_start_menu_shortcut = tk.BooleanVar(value=True)
        self.run_at_startup = tk.BooleanVar(value=False)
        self.launch_after_install = tk.BooleanVar(value=True)

        self.app_src_path, self.app_is_exe = find_app_to_install()
        self.installed_filename = APP_EXE_FILE if self.app_is_exe else APP_PY_FILE

        self.dep_labels = {}
        self.install_deps_btn = None
        self.dep_status_var = None
        self.progress = None
        self.install_log_var = None

        self.steps = [
            self._build_welcome,
            self._build_dependencies,
            self._build_location,
            self._build_options,
            self._build_install,
            self._build_finish,
        ]
        self.step_index = 0

        self.body = ttk.Frame(self.root, padding=20)
        self.body.pack(fill="both", expand=True)

        nav = ttk.Frame(self.root, padding=10)
        nav.pack(fill="x", side="bottom")
        self.back_btn = ttk.Button(nav, text="< Back", command=self.go_back)
        self.back_btn.pack(side="left")
        self.next_btn = ttk.Button(nav, text="Next >", command=self.go_next)
        self.next_btn.pack(side="right")
        ttk.Button(nav, text="Cancel", command=self.root.destroy).pack(side="right", padx=6)

        self.render_step()

    # ---------- navigation ----------

    def clear_body(self):
        for w in self.body.winfo_children():
            w.destroy()

    def render_step(self):
        self.clear_body()
        self.next_btn.configure(text="Next >", command=self.go_next, state="normal")
        self.back_btn.configure(state=("disabled" if self.step_index == 0 else "normal"))
        self.steps[self.step_index]()

    def go_next(self):
        if self.step_index < len(self.steps) - 1:
            self.step_index += 1
            self.render_step()

    def go_back(self):
        if self.step_index > 0:
            self.step_index -= 1
            self.render_step()

    # ---------- step 1: welcome ----------

    def _build_welcome(self):
        ttk.Label(self.body, text="Welcome to the Scam Shield Setup Wizard",
                  font=("Segoe UI", 14, "bold"), wraplength=500).pack(anchor="w", pady=(0, 10))
        ttk.Label(
            self.body, wraplength=500, justify="left",
            text=(
                "This installs Scam Shield, a watchdog that detects remote-access "
                "software (TeamViewer, AnyDesk, Quick Assist, and 18 others) connecting "
                "to this PC, and helps you shut it down fast if you don't recognize who's "
                "on the other end.\n\nClick Next to continue."
            ),
        ).pack(anchor="w")

    # ---------- step 2: dependencies ----------

    def _build_dependencies(self):
        ttk.Label(self.body, text="Checking Dependencies",
                  font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(0, 10))

        if self.app_is_exe:
            ttk.Label(
                self.body, wraplength=500, justify="left",
                text=(
                    f"Installing the pre-built {APP_EXE_FILE} - it already has "
                    "psutil, Pillow, and pystray bundled inside, so there's "
                    "nothing to check or install here. Python isn't needed on "
                    "this PC at all.\n\nClick Next to continue."
                ),
            ).pack(anchor="w")
            return

        dep_frame = ttk.Frame(self.body)
        dep_frame.pack(fill="x", pady=6)
        self.dep_labels = {}
        for pkg in REQUIRED_PACKAGES + OPTIONAL_PACKAGES:
            row = ttk.Frame(dep_frame)
            row.pack(fill="x", pady=2)
            tag = "(required)" if pkg in REQUIRED_PACKAGES else "(optional)"
            ttk.Label(row, text=f"{pkg} {tag}", width=22).pack(side="left")
            lbl = ttk.Label(row, text="Checking...")
            lbl.pack(side="left")
            self.dep_labels[pkg] = lbl

        self.install_deps_btn = ttk.Button(
            self.body, text="Install Missing Dependencies", command=self.install_dependencies
        )
        self.install_deps_btn.pack(anchor="w", pady=10)

        self.dep_status_var = tk.StringVar(value="")
        ttk.Label(self.body, textvariable=self.dep_status_var, foreground="#666666").pack(anchor="w")

        ttk.Label(
            self.body, wraplength=500, foreground="#666666",
            text="Optional packages enable screenshot evidence and the system tray icon. "
                 "Scam Shield runs fine without them - it just skips those two features.",
        ).pack(anchor="w", pady=(14, 0))

        self.refresh_dependency_status()

    def refresh_dependency_status(self):
        for pkg, lbl in self.dep_labels.items():
            installed = is_package_installed(pkg)
            lbl.configure(text=("Installed" if installed else "Not installed"),
                          foreground=("#2e7d32" if installed else "#c62828"))

    def install_dependencies(self):
        self.install_deps_btn.configure(state="disabled")
        self.dep_status_var.set("Installing... this may take a minute.")

        def worker():
            missing = [p for p in REQUIRED_PACKAGES + OPTIONAL_PACKAGES
                       if not is_package_installed(p)]
            for pkg in missing:
                subprocess.run([sys.executable, "-m", "pip", "install", "--user", pkg],
                               capture_output=True, text=True)
            self.root.after(0, self._after_install_deps)

        threading.Thread(target=worker, daemon=True).start()

    def _after_install_deps(self):
        self.refresh_dependency_status()
        self.install_deps_btn.configure(state="normal")
        self.dep_status_var.set("Done.")

    # ---------- step 3: location ----------

    def _build_location(self):
        ttk.Label(self.body, text="Choose Install Location",
                  font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        ttk.Label(self.body, text="Scam Shield will be installed to:").pack(anchor="w")

        row = ttk.Frame(self.body)
        row.pack(fill="x", pady=8)
        ttk.Entry(row, textvariable=self.install_dir, width=48).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", command=self.browse_folder).pack(side="left", padx=6)

        ttk.Label(
            self.body, wraplength=500, foreground="#666666",
            text=(
                "This is a per-user folder, so no Administrator rights are needed just "
                "to install. (You'll still want to run Scam Shield itself as Administrator "
                "afterwards, so its kill switch and firewall blocking work fully.)"
            ),
        ).pack(anchor="w", pady=(10, 0))

    def browse_folder(self):
        chosen = filedialog.askdirectory(initialdir=os.path.dirname(self.install_dir.get()) or "/")
        if chosen:
            self.install_dir.set(os.path.join(chosen, "ScamShield"))

    # ---------- step 4: options ----------

    def _build_options(self):
        ttk.Label(self.body, text="Options", font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        ttk.Checkbutton(self.body, text="Create a Desktop shortcut",
                         variable=self.create_desktop_shortcut).pack(anchor="w", pady=4)
        ttk.Checkbutton(self.body, text="Create a Start Menu shortcut",
                         variable=self.create_start_menu_shortcut).pack(anchor="w", pady=4)
        ttk.Checkbutton(self.body, text="Run Scam Shield automatically when Windows starts",
                         variable=self.run_at_startup).pack(anchor="w", pady=4)
        ttk.Label(
            self.body, wraplength=500, foreground="#666666",
            text="All of these can be changed later from Scam Shield's own Settings window.",
        ).pack(anchor="w", pady=(14, 0))

    # ---------- step 5: install ----------

    def _build_install(self):
        ttk.Label(self.body, text="Installing...", font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        self.progress = ttk.Progressbar(self.body, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=10)
        self.install_log_var = tk.StringVar(value="Starting...")
        ttk.Label(self.body, textvariable=self.install_log_var).pack(anchor="w")

        self.next_btn.configure(state="disabled")
        self.back_btn.configure(state="disabled")
        self.root.after(200, self.run_install)

    def run_install(self):
        steps = [
            ("Creating install folder...", self._step_make_dir),
            ("Copying application files...", self._step_copy_files),
            ("Writing default configuration...", self._step_write_config),
            ("Setting up shortcuts...", self._step_shortcuts),
        ]
        try:
            n = len(steps)
            for i, (label, fn) in enumerate(steps, start=1):
                self.install_log_var.set(label)
                self.root.update_idletasks()
                fn()
                self.progress["value"] = int(i / n * 100)
                self.root.update_idletasks()
            self.install_log_var.set("Done!")
            self.next_btn.configure(state="normal")
        except Exception as exc:
            messagebox.showerror("Install failed", str(exc), parent=self.root)
            self.install_log_var.set(f"Failed: {exc}")
            self.back_btn.configure(state="normal")

    def _step_make_dir(self):
        os.makedirs(self.install_dir.get(), exist_ok=True)

    def _step_copy_files(self):
        if not self.app_src_path:
            raise FileNotFoundError(
                f"Could not find {APP_EXE_FILE} or {APP_PY_FILE} next to the "
                f"wizard. Run build_exe.py first if you want a standalone "
                f".exe, or keep scam_shield_app.py alongside setup_wizard.py."
            )
        shutil.copy2(self.app_src_path,
                     os.path.join(self.install_dir.get(), self.installed_filename))

    def _step_write_config(self):
        # Only write keys the wizard actually knows about (like the startup
        # choice). Leaving everything else out lets scam_shield_app.py fill
        # in its own defaults (e.g. all 21 tools enabled) on first run.
        config_path = os.path.join(self.install_dir.get(), "scam_shield_config.json")
        if not os.path.isfile(config_path):
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"run_at_windows_startup": self.run_at_startup.get()}, f, indent=2)

    def _step_shortcuts(self):
        installed_path = os.path.join(self.install_dir.get(), self.installed_filename)
        working_dir = self.install_dir.get()
        if self.app_is_exe:
            target = installed_path
            args = ""
        else:
            target = get_pythonw_path()
            args = f'"{installed_path}"'

        if self.create_desktop_shortcut.get():
            desktop = os.path.join(os.path.expanduser("~"), "Desktop")
            create_shortcut(os.path.join(desktop, "Scam Shield.lnk"), target, args, working_dir)

        if self.create_start_menu_shortcut.get():
            start_menu = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows",
                                       "Start Menu", "Programs")
            create_shortcut(os.path.join(start_menu, "Scam Shield.lnk"), target, args, working_dir)

        if self.run_at_startup.get():
            startup = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows",
                                    "Start Menu", "Programs", "Startup")
            create_shortcut(os.path.join(startup, "Scam Shield.lnk"), target, args, working_dir)

    # ---------- step 6: finish ----------

    def _build_finish(self):
        ttk.Label(self.body, text="Setup Complete!", font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(0, 10))
        mode_note = ("standalone .exe - no Python needed to run it" if self.app_is_exe
                     else "Python source - needs Python installed to run")
        ttk.Label(
            self.body, wraplength=500, justify="left",
            text=(f"Scam Shield has been installed to:\n{self.install_dir.get()}\n\n"
                  f"Installed as: {mode_note}"),
        ).pack(anchor="w")
        ttk.Checkbutton(self.body, text="Launch Scam Shield now",
                         variable=self.launch_after_install).pack(anchor="w", pady=20)

        self.next_btn.configure(text="Finish", command=self.finish, state="normal")
        self.back_btn.configure(state="disabled")

    def finish(self):
        if self.launch_after_install.get():
            installed_path = os.path.join(self.install_dir.get(), self.installed_filename)
            try:
                if self.app_is_exe:
                    subprocess.Popen([installed_path], cwd=self.install_dir.get())
                else:
                    subprocess.Popen([get_pythonw_path(), installed_path],
                                      cwd=self.install_dir.get())
            except Exception:
                pass
        self.root.destroy()


def find_icon_path():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = os.path.join(sys._MEIPASS, "scam_shield_icon.ico")
        if os.path.isfile(candidate):
            return candidate
    candidate = os.path.join(get_base_dir(), "scam_shield_icon.ico")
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
    SetupWizard(root)
    root.mainloop()


if __name__ == "__main__":
    main()
