"""Build stand-alone Oyster binaries with PyInstaller.

  uv sync --locked --extra gui --group package
  uv run python scripts/build_binaries.py cli   # Oyster-PKI-<v>-<platform>-cli[.exe], one file
  uv run python scripts/build_binaries.py gui   # Oyster desktop app, folder + archive

Artifacts land in dist/binaries/. The GUI is a folder bundle (fast start; Qt stays as
separate, replaceable libraries as the LGPL expects) packed as .zip on Windows and as
.tar.gz with an installer script on Linux.
"""

from __future__ import annotations

import argparse
import platform
import shutil
import sys
import tarfile
from pathlib import Path

import PyInstaller.__main__

from oyster_pki import __version__

ROOT = Path(__file__).resolve().parent.parent
PACKAGING = ROOT / "packaging"
OUT = ROOT / "dist" / "binaries"
WORK = ROOT / "build" / "pyinstaller"
ICON = PACKAGING / "icons" / "oyster.ico"
APP_ID = "io.abysss.Oyster"
GUI_NAME = "Oyster"
CLI_NAME = "oyster"
RELEASE_NAME = "Oyster-PKI"
WINDOWS = sys.platform == "win32"
ARCH = {"amd64": "x64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "aarch64"}
COMMON = ["--noconfirm", "--clean", "--copy-metadata", "oyster-pki", "--collect-data", "oyster_pki"]
# Build and dev tools reachable through optional imports; none of them runs in the app.
EXCLUDES = ("PIL", "mypy", "ast_serialize", "pytest", "_pytest", "pytestqt", "setuptools")


def _platform_tag() -> str:
    machine = platform.machine().lower()
    return f"{'windows' if WINDOWS else 'linux'}-{ARCH.get(machine, machine)}"


def _release_stem() -> str:
    return f"{RELEASE_NAME}-{__version__}-{_platform_tag()}"


def _run(args: list[str]) -> None:
    excludes = [item for name in EXCLUDES for item in ("--exclude-module", name)]
    PyInstaller.__main__.run([*COMMON, *excludes, "--distpath", str(WORK / "dist"), *args])


def build_cli() -> Path:
    _run(
        [
            "--onefile",
            "--console",
            "--name",
            CLI_NAME,
            "--icon",
            str(ICON),
            "--collect-submodules",
            "textual",
            "--collect-data",
            "textual",
            "--collect-submodules",
            "rich",
            "--exclude-module",
            "PySide6",
            "--exclude-module",
            "shiboken6",
            "--workpath",
            str(WORK / "cli"),
            "--specpath",
            str(WORK),
            str(PACKAGING / "entry_cli.py"),
        ]
    )
    suffix = ".exe" if WINDOWS else ""
    target = OUT / f"{_release_stem()}-cli{suffix}"
    shutil.copy2(WORK / "dist" / f"{CLI_NAME}{suffix}", target)
    return target


def build_gui() -> Path:
    _run(
        [
            "--onedir",
            "--windowed",
            "--name",
            GUI_NAME,
            "--icon",
            str(ICON),
            "--collect-submodules",
            "segno",
            "--exclude-module",
            "textual",
            "--exclude-module",
            "tkinter",
            "--workpath",
            str(WORK / "gui"),
            "--specpath",
            str(WORK),
            str(PACKAGING / "entry_gui.py"),
        ]
    )
    bundle = WORK / "dist" / GUI_NAME
    if WINDOWS:
        stem = f"{_release_stem()}-desktop-portable"
        return Path(shutil.make_archive(str(OUT / stem), "zip", bundle.parent, GUI_NAME))
    stem = f"{_release_stem()}-desktop"
    return _linux_archive(bundle, OUT / f"{stem}.tar.gz", stem)


def _linux_archive(bundle: Path, target: Path, stem: str) -> Path:
    with tarfile.open(target, "w:gz") as archive:
        archive.add(bundle, arcname=f"{stem}/{GUI_NAME}")
        archive.add(PACKAGING / "linux" / "install.sh", arcname=f"{stem}/install.sh")
        desktop = PACKAGING / "linux" / f"{APP_ID}.desktop"
        archive.add(desktop, arcname=f"{stem}/{desktop.name}")
        for png in sorted((PACKAGING / "icons").glob("oyster-*.png")):
            archive.add(png, arcname=f"{stem}/icons/{png.name}")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", choices=["cli", "gui"])
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    built = build_cli() if args.target == "cli" else build_gui()
    print(f"built {built.relative_to(ROOT)} ({built.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()
