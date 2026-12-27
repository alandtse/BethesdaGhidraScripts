"""The supported titles: find installed copies, pick them, fetch their sources.

Game folders are read from the registry.  Nothing here is allowed to stop the
pipeline: every failure is a warning.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import toolchain
from pe_version import get_pe_version

EXES_DIR = toolchain.REPO_DIR / "exes"


def _build(*wanted):
    return lambda version: tuple(version[:len(wanted)]) == wanted


def _starfield(version):
    # Any build with an address library in addresslibrary/starfield/.
    name = "versionlib-{}-0.bin".format("-".join(str(x) for x in version[:3]))
    return (toolchain.REPO_DIR / "addresslibrary" / "starfield" / name).is_file()


@dataclass(frozen=True)
class Title:
    label: str
    game: str          # exes/<game>/
    exe: str
    folders: dict      # folder under exes/<game>/ -> accepts(version)
    registry: str      # key name under Bethesda Softworks
    steam_ids: tuple   # for the "Steam App <id>" registry key


TITLES = (
    Title("Skyrim Special Edition", "skyrim", "SkyrimSE.exe",
          {"v1.5": _build(1, 5), "v1.6": _build(1, 6), "v1.7": _build(1, 7)},
          "Skyrim Special Edition", (489830,)),
    Title("Skyrim VR", "skyrim", "SkyrimVR.exe", {"vr": _build(1, 4, 15)},
          "Skyrim VR", (611670,)),
    Title("Fallout 4", "f4", "Fallout4.exe",
          {"og": _build(1, 10, 163), "ng": _build(1, 10, 984),
           "ae": _build(1, 11, 191), "221": _build(1, 11, 221)},
          "Fallout4", (377160,)),
    Title("Fallout 4 VR", "f4", "Fallout4VR.exe", {"vr": _build(1, 2, 72)},
          "Fallout 4 VR", (611660,)),
    Title("Fallout: New Vegas", "fnv", "FalloutNV.exe", {"og": _build(1, 4, 0, 525)},
          "FalloutNV", (22380, 22490)),
    Title("Starfield 1.16.244", "starfield", "Starfield.exe", {"sf": _starfield},
          "Starfield", (1716740,)),
)


def warn(message: str) -> None:
    print("  WARNING: " + message)


# ---------------------------------------------------------------------------
# Finding installed games
# ---------------------------------------------------------------------------

def _registry_keys(title: Title):
    """(key path, value name) pairs that may hold the game folder."""
    for root in (r"SOFTWARE\WOW6432Node", "SOFTWARE"):
        yield root + "\\Bethesda Softworks\\" + title.registry, "Installed Path"
    # Windows' uninstall entry, for games that write no Bethesda key.
    for app in title.steam_ids:
        for root in ("SOFTWARE", r"SOFTWARE\WOW6432Node"):
            yield (root + r"\Microsoft\Windows\CurrentVersion\Uninstall\Steam App {}".format(app),
                   "InstallLocation")


def find_installed_exe(title: Title):
    """Path of the installed executable, or None."""
    try:
        import winreg
    except ImportError:
        return None
    for path, value in _registry_keys(title):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                folder = winreg.QueryValueEx(key, value)[0]
        except OSError:
            continue
        if folder and (Path(folder) / title.exe).is_file():
            return Path(folder) / title.exe
    return None


def _version_of(exe: Path):
    version = get_pe_version(str(exe))
    return tuple(version) if version else None


def _text(version) -> str:
    return ".".join(str(x) for x in version) if version else "unknown"


def _folder_for(title: Title, version):
    if version:
        for name, accepts in title.folders.items():
            if accepts(version):
                return name
    return None


# ---------------------------------------------------------------------------
# exes/<game>/<folder>/
# ---------------------------------------------------------------------------

def existing_exe(game: str, folder: str):
    path = EXES_DIR / game / folder
    found = [p for p in sorted(path.glob("*.exe")) if "unpacked" not in p.name.lower()]
    return found[0] if found else None


def present_folders(title: Title):
    return [name for name in title.folders if existing_exe(title.game, name)]


def detect():
    """(title, installed exe or None) for every title there is something to do for."""
    try:
        import runtimes
        runtimes.migrate_exe_folders()
    except Exception as e:
        warn("could not move the old Skyrim folders: {}".format(e))
    found = []
    for title in TITLES:
        installed = None
        try:
            installed = find_installed_exe(title)
            if installed and not _folder_for(title, _version_of(installed)):
                warn("{} {} is installed, which is not a supported version.".format(
                    title.label, _text(_version_of(installed))))
                installed = None
        except Exception as e:
            warn("could not inspect {}: {}".format(title.label, e))
        if installed or present_folders(title):
            found.append((title, installed))
    return found


def _set_aside(exe: Path, version) -> None:
    """Rename out of the way of the *.exe lookup, never over an earlier backup."""
    base = "{}.replaced-{}".format(exe.name, _text(version))
    target, number = exe.with_name(base), 1
    while target.exists():
        number += 1
        target = exe.with_name("{}-{}".format(base, number))
    exe.rename(target)
    print("  Kept the previous {} as {}".format(exe.name, target.name))


def import_installed(title: Title, exe: Path) -> None:
    """Copy the installed game unless its version folder already has that build."""
    version = _version_of(exe)
    name = _folder_for(title, version)
    if not name:
        return
    folder = EXES_DIR / title.game / name
    print("  Installed {}: {} ({})".format(title.label, _text(version), exe))
    current = existing_exe(title.game, name)
    have = _version_of(current) if current else None
    if current and have == version:
        print("  exes/{}/{}/ already has this version.".format(title.game, name))
        return
    folder.mkdir(parents=True, exist_ok=True)
    # An unpacked copy of an older executable must never be reused.
    for stale in folder.glob("*unpacked*"):
        stale.unlink()
    partial = folder / (title.exe + ".part")
    shutil.copyfile(exe, partial)
    destination = folder / title.exe
    for old in dict.fromkeys(p for p in (current, destination) if p and p.exists()):
        if old.exists():  # current and destination can differ only in case
            _set_aside(old, _version_of(old))
    partial.replace(destination)
    print("  Copied to exes/{}/{}/".format(title.game, name))


# ---------------------------------------------------------------------------
# Choosing
# ---------------------------------------------------------------------------

def choose(found):
    """Which of the detected games to process.  Asks only when there are several."""
    if len(found) <= 1 or not (sys.stdin and sys.stdin.isatty()):
        return list(found)
    print("\n  Several games were found:")
    for number, (title, installed) in enumerate(found, 1):
        print("    {}) {}".format(number, title.label))
    print('  Enter numbers separated by commas (e.g. 1,3), "all", or "none"')
    print("  to only download what is needed.")
    while True:
        try:
            answer = input("  process > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return []
        if answer == "all":
            return list(found)
        if answer == "none":
            return []
        parts = [p.strip() for p in answer.split(",")]
        if all(p.isdecimal() and 1 <= int(p) <= len(found) for p in parts):
            return [found[n - 1] for n in sorted({int(p) for p in parts})]
        print("  Invalid selection: {!r}".format(answer))


# ---------------------------------------------------------------------------
# Upstream sources
# ---------------------------------------------------------------------------

# Skyrim's are handled by runtimes.sync_sources().
OTHER_SOURCES = {
    "f4": ("CommonLibF4", "https://github.com/libxse/commonlibf4.git", "main"),
    "starfield": ("CommonLibSF", "https://github.com/libxse/commonlibsf.git", "main"),
    "fnv": ("xNVSE", "https://github.com/xNVSE/NVSE", None),
}


def fetch_sources(wanted, update: bool = False) -> None:
    """Fetch the sources for the given ``exes/`` games.

    Skyrim follows its CommonLib branches.  For the others a git checkout
    gets the commits the repository pins; ``update`` moves to the latest.
    """
    import runtimes
    wanted = set(wanted)
    if "skyrim" in wanted:
        runtimes.sync_sources(update=update)
    others = [g for g in OTHER_SOURCES if g in wanted]
    if not others:
        return
    state = {}
    state_file = Path(runtimes.STATE_FILE)
    if state_file.is_file():
        state = json.loads(state_file.read_text(encoding="utf-8"))
    repos = [OTHER_SOURCES[g] for g in others]
    repos.append(("AddressLibraryDatabase", runtimes.ALDB_URL, None))
    in_git = (toolchain.REPO_DIR / ".git").exists()
    for name, url, branch in repos:
        path = Path(runtimes.EXTERN_DIR) / name
        if not update and (path / ".git").exists():
            continue
        if not update and in_git:
            subprocess.run(["git", "submodule", "update", "--init", "--recursive",
                            "--", "extern/" + name], cwd=str(toolchain.REPO_DIR), check=True)
        else:
            runtimes._sync_repo(str(path), url, branch, update, state)
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
