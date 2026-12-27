#!/usr/bin/env python3
"""
Interactive launcher for Bethesda Ghidra Scripts.

Presents a menu of actions: update submodules, rebuild import scripts,
run the headless Ghidra import, open Ghidra, etc.

Usage:
  python run.py            Interactive menu
  python run.py setup      Install prerequisites + tools (non-interactive)
  python run.py build      Generate scripts + headless import (non-interactive)
  python run.py all        Full pipeline: setup + build

The first run creates .venv and installs the pinned toolchain listed in
toolchain.lock.json / requirements.lock (Python 3.14, Ghidra 12.1.4, JDK 25,
JPype1 1.5.2, LLVM 23.1.7).  Windows 10 or 11, x64 only.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_DIR      = Path(__file__).resolve().parent
EXES_ROOT     = REPO_DIR / "exes"
SCRIPTS_DIR   = REPO_DIR / "scripts"
TOOLS_DIR     = REPO_DIR / "tools"
GHIDRA_DIR    = TOOLS_DIR / "ghidra"
STEAMLESS_DIR = TOOLS_DIR / "Steamless"
LLVM_DIR      = TOOLS_DIR / "llvm"

GHIDRA_SCRIPTS_DIR  = REPO_DIR / "ghidrascripts"
PROJECTS_DIR        = REPO_DIR / "ghidraprojects"
GHIDRA_PROJECT_NAME = "BethesdaGhidraScripts"
STATE_FILE          = REPO_DIR / ".last_run_state"

sys.path.insert(0, str(SCRIPTS_DIR / "core"))
sys.path.insert(0, str(SCRIPTS_DIR / "commonlibsse"))
import toolchain  # noqa: E402  (stdlib only; safe before .venv exists)
import games as titles  # noqa: E402  (stdlib only)


# Supported runtime versions.  Entries marked "fork" are added by this fork
# on top of doodlum's upstream (which ships SE/AE + F4 AE only).
# Each tuple: (key, game, version_label, exe_subdir, script_name, source)
VERSION_CATALOG = [
    ("v1.5",  "skyrim",    "Skyrim 1.5.x",         "skyrim/v1.5",  "CommonLibImport_v1_5.py",  "upstream"),
    ("v1.6",  "skyrim",    "Skyrim 1.6.x",         "skyrim/v1.6",  "CommonLibImport_v1_6.py",  "upstream"),
    ("v1.7",  "skyrim",    "Skyrim 1.7.x",         "skyrim/v1.7",  "CommonLibImport_v1_7.py",  "fork"),
    ("vr",    "skyrim",    "Skyrim VR 1.4.15",     "skyrim/vr",    "CommonLibImport_VR.py",    "fork"),
    ("f4og",  "f4",        "Fallout 4 OG 1.10.163","f4/og",        "CommonLibImport_F4_OG.py", "fork"),
    ("f4ng",  "f4",        "Fallout 4 NG 1.10.984","f4/ng",        "CommonLibImport_F4_NG.py", "fork"),
    ("f4ae",  "f4",        "Fallout 4 AE 1.11.191","f4/ae",        "CommonLibImport_F4_AE.py", "upstream"),
    ("f4221", "f4",        "Fallout 4 1.11.221",   "f4/221",       "CommonLibImport_F4_221.py","fork"),
    ("f4vr",  "f4",        "Fallout 4 VR 1.2.72",  "f4/vr",        "CommonLibImport_F4_VR.py", "fork"),
    ("fnv",   "fnv",       "Fallout NV 1.4.0.525", "fnv/og",       "CommonLibImport_FNV.py",   "fork"),
    ("sf",    "starfield", "Starfield 1.16.244",   "starfield/sf", "CommonLibImport_SF.py",    "fork"),
]

# =====================================================================
#  Helpers
# =====================================================================

def _header(msg):
    print(f"\n{'=' * 60}\n  {msg}\n{'=' * 60}")


# =====================================================================
#  Status detection
# =====================================================================

def _discover_exes():
    """Return list of (game, version, exe_path) tuples."""
    found = []
    if not EXES_ROOT.is_dir():
        return found
    for game_dir in sorted(EXES_ROOT.iterdir()):
        if not game_dir.is_dir():
            continue
        for ver_dir in sorted(game_dir.iterdir()):
            if not ver_dir.is_dir():
                continue
            exes = [f for f in sorted(ver_dir.glob("*.exe"))
                    if "unpacked" not in f.name.lower()]
            if exes:
                found.append((game_dir.name, ver_dir.name, exes[0]))
    return found


def _discover_games():
    return {g for g, _, _ in _discover_exes()}


def _project_exists():
    gpr = PROJECTS_DIR / GHIDRA_PROJECT_NAME / f"{GHIDRA_PROJECT_NAME}.gpr"
    return gpr.is_file()


def _scripts_exist(games):
    # One parse pass per game emits scripts for every version that game's
    # CommonLib + address libraries support, so check the full set.
    if "skyrim" in games:
        for name in ("CommonLibImport_v1_5.py",
                     "CommonLibImport_v1_6.py",
                     "CommonLibImport_v1_7.py",
                     "CommonLibImport_VR.py"):
            if not (GHIDRA_SCRIPTS_DIR / name).is_file():
                return False
    if "f4" in games:
        for name in ("CommonLibImport_F4_OG.py",
                     "CommonLibImport_F4_NG.py",
                     "CommonLibImport_F4_AE.py",
                     "CommonLibImport_F4_VR.py"):
            if not (GHIDRA_SCRIPTS_DIR / name).is_file():
                return False
    if "starfield" in games:
        if not (GHIDRA_SCRIPTS_DIR / "CommonLibImport_SF.py").is_file():
            return False
    if "fnv" in games:
        if not (GHIDRA_SCRIPTS_DIR / "CommonLibImport_FNV.py").is_file():
            return False
    return True


def _get_submodule_hashes():
    hashes = {}
    if (REPO_DIR / ".git").exists():
        r = subprocess.run(
            ["git", "submodule", "status", "--recursive"],
            cwd=str(REPO_DIR), capture_output=True, text=True)
        for line in r.stdout.strip().splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                hashes[parts[1]] = parts[0].lstrip("+-")
    # Skyrim sources are tracked by runtimes.sync_sources().
    state = REPO_DIR / ".commonlib_state.json"
    if state.is_file():
        for name, info in json.loads(state.read_text()).items():
            hashes["extern/" + name] = info["commit"]
    return hashes


def _get_exe_fingerprints():
    fps = {}
    if EXES_ROOT.is_dir():
        for exe in EXES_ROOT.rglob("*.exe"):
            if "unpacked" in exe.name:
                continue
            rel = exe.relative_to(EXES_ROOT).as_posix()
            st = exe.stat()
            fps[rel] = {"mtime": st.st_mtime, "size": st.st_size}
    return fps


def _load_state():
    if STATE_FILE.is_file():
        try:
            return json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def _save_state(submodules, exes):
    STATE_FILE.write_text(json.dumps(
        {"submodules": submodules, "exes": exes}, indent=2))


# =====================================================================
#  Actions
# =====================================================================

def check_prerequisites():
    """The pinned environment is installed by toolchain.bootstrap() in main()."""
    _header("Prerequisites")
    toolchain.require()
    print(f"  Python      {sys.version.split()[0]} (.venv)")
    print(f"  Ghidra      {toolchain.ghidra_version()}")
    print(f"  JDK         {toolchain.java_version()}")
    print(f"  Clang       {toolchain.clang_version()}")


def update_submodules():
    """Fetch the latest CommonLib (and address database) sources for every title."""
    _header("Update CommonLib Sources")
    titles.fetch_sources({t.game for t in titles.TITLES}, update=True)
    print("  Up to date.")


def generate_scripts(games=None):
    if games is None:
        games = _discover_games()
    if not games:
        print("  No executables found -- nothing to generate.")
        return

    _header("Generating Import Scripts")
    titles.fetch_sources(games)

    if "skyrim" in games:
        print("  Skyrim v1.5 / v1.6 / v1.7 / VR ...")
        subprocess.run(
            [sys.executable,
             str(SCRIPTS_DIR / "commonlibsse" / "parse_commonlib_types.py")],
            cwd=str(REPO_DIR), check=True)
    if "f4" in games:
        print("  Fallout 4 OG / NG / AE / VR ...")
        subprocess.run(
            [sys.executable,
             str(SCRIPTS_DIR / "commonlibf4" / "parse_commonlib_types.py")],
            cwd=str(REPO_DIR), check=True)
        # F4 OG and VR use disjoint ID namespaces from NG/AE -- CommonLibF4
        # IDs don't resolve there.  When AE (or NG) and OG/VR binaries are
        # both present, port AE-known function names across via masked
        # byte-signature matching so OG/VR scripts apply function names
        # instead of types-only.  Skipped when the helper script isn't
        # present (e.g. on a branch where the F4 OG/NG/VR support hasn't
        # landed yet); no-op when AE/NG inputs aren't installed.
        bytesig_port = SCRIPTS_DIR / "commonlibf4" / "run_bytesig_port.py"
        if bytesig_port.is_file():
            print("  Fallout 4 cross-version byte-signature port ...")
            subprocess.run(
                [sys.executable, str(bytesig_port)],
                cwd=str(REPO_DIR), check=False)
    if "starfield" in games:
        print("  Starfield (auto-detect 1.16.x) ...")
        subprocess.run(
            [sys.executable,
             str(SCRIPTS_DIR / "commonlibsf" / "parse_commonlib_types.py")],
            cwd=str(REPO_DIR), check=True)
    if "fnv" in games:
        print("  Fallout New Vegas 1.4.0.525 (x86) ...")
        subprocess.run(
            [sys.executable,
             str(SCRIPTS_DIR / "commonlibnvse" / "parse_commonlib_types.py")],
            cwd=str(REPO_DIR), check=True)


def run_headless(*filters):
    _header("Headless Ghidra Import")
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "run_headless.py"), *filters],
        cwd=str(REPO_DIR)).returncode


def sf_shift_check():
    """Post-pipeline SF shift-map check.

    Idempotent: cheap no-op when the user's SF PE version already has
    matching reference + shift artifacts.  First run on a non-1.16.236
    build dumps vtable layouts (~30s) and builds refs/shift_sf.json
    against the committed 1.16.236 reference; user re-runs `python
    run.py build` to apply the slot shifts at the next script-gen pass.
    """
    sf_dir = EXES_ROOT / "starfield" / "sf"
    if not sf_dir.is_dir() or not any(sf_dir.glob("*.exe")):
        return  # No SF binary, skip entirely
    _header("SF Shift-Map Check")
    subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "commonlibsf" / "sf_shift_check.py")],
        cwd=str(REPO_DIR))


def clean_project():
    _header("Clean Ghidra Project")
    project_dir = PROJECTS_DIR / GHIDRA_PROJECT_NAME
    if project_dir.exists():
        shutil.rmtree(project_dir)
        print("  Removed project directory.")
    if STATE_FILE.is_file():
        STATE_FILE.unlink()
        print("  Removed state file.")
    print("  Done. Next import will start fresh.")


# =====================================================================
#  Status display
# =====================================================================

def _version_status(entry):
    """Return (exe_present, script_present, exe_path) for a catalog entry."""
    _, game, _, subdir, script_name, _ = entry
    ver_dir = EXES_ROOT / subdir
    exe = None
    if ver_dir.is_dir():
        exes = [f for f in sorted(ver_dir.glob("*.exe"))
                if "unpacked" not in f.name.lower()]
        if exes:
            exe = exes[0]
    script_present = (GHIDRA_SCRIPTS_DIR / script_name).is_file()
    return (exe is not None), script_present, exe


def _print_status():
    """Print current environment status and return discovered games set."""
    print()
    print("=" * 60)
    print("  Bethesda Ghidra Scripts")
    print("=" * 60)

    # Tools
    print()
    print("  Tools:")
    print(f"    Ghidra      : {toolchain.ghidra_version() or 'not installed'}")
    print(f"    JDK         : {toolchain.java_version() or 'not installed'}")
    print(f"    Clang       : {toolchain.clang_version() or 'not installed'}")
    ok = (STEAMLESS_DIR / "Steamless.CLI.exe").is_file()
    print(f"    Steamless   : {'OK' if ok else 'not installed'}")

    # Versions (catalog-driven)
    print()
    print("  Supported games")
    print(f"    {'':<25} {'exe':<5} {'script':<7}")
    for title in titles.TITLES:
        exe_ok, script_ok, found = _title_status(title)
        detail = f"({', '.join(found)})" if len(title.folders) > 1 and found else ""
        print(f"    {title.label:<25} {'✓' if exe_ok else '·':<5} "
              f"{'✓' if script_ok else '·':<7}{detail}")

    # Generated scripts + project
    has_project = _project_exists()
    print()
    print("  Output:")
    print(f"    Ghidra project : {'OK' if has_project else 'not created'}")

    return {entry[1] for entry in VERSION_CATALOG
            if _version_status(entry)[0]}


def _title_status(title):
    """(any exe present, every present exe has its script, folders found)."""
    found, scripts = [], []
    for folder in titles.present_folders(title):
        found.append(folder)
        entry = next(e for e in VERSION_CATALOG if e[3] == f"{title.game}/{folder}")
        scripts.append((GHIDRA_SCRIPTS_DIR / entry[4]).is_file())
    return bool(found), bool(scripts) and all(scripts), found


def _create_desktop_shortcut():
    """Desktop shortcut to ghidraRun.bat.  Never fatal."""
    target = GHIDRA_DIR / "ghidraRun.bat"
    if not target.is_file():
        return
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "$link = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Ghidra (Bethesda).lnk'; "
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut($link); "
        "$s.TargetPath = $env:BGS_TARGET; "
        "$s.WorkingDirectory = $env:BGS_WORKDIR; "
        "if (Test-Path -LiteralPath $env:BGS_ICON) { $s.IconLocation = $env:BGS_ICON }; "
        "$s.Save()")
    env = dict(os.environ, BGS_TARGET=str(target), BGS_WORKDIR=str(GHIDRA_DIR),
               BGS_ICON=str(GHIDRA_DIR / "support" / "ghidra.ico"))
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       env=env, check=True, capture_output=True, timeout=60)
        print("  Desktop shortcut: Ghidra (Bethesda)")
    except (OSError, subprocess.SubprocessError) as e:
        print(f"  WARNING: could not create the desktop shortcut: {e}")


def _finish_import(rc):
    """Bookkeeping after a headless import."""
    if rc == 0:
        sf_shift_check()
        _save_state(_get_submodule_hashes(), _get_exe_fingerprints())
    if _project_exists():
        _create_desktop_shortcut()


def process_titles(selected):
    """Copy, generate and import the given (title, installed exe) pairs."""
    for title, installed in selected:
        if installed:
            try:
                titles.import_installed(title, installed)
            except OSError as e:
                print(f"  WARNING: could not copy {title.label}: {e}")

    # One generator per game; a failure only drops that game.
    generated = set()
    for game in dict.fromkeys(title.game for title, _ in selected):
        try:
            generate_scripts({game})
            generated.add(game)
        except (Exception, SystemExit) as e:
            print(f"  WARNING: could not generate the {game} scripts: {e}")

    targets = [f"{title.game}/{folder}" for title, _ in selected if title.game in generated
               for folder in titles.present_folders(title)]
    if not targets:
        print("  Nothing to import.")
        return 1
    rc = run_headless(*targets)
    _finish_import(rc)
    complete = len(generated) == len({title.game for title, _ in selected})
    return rc if complete else 1


def download_sources(found):
    """The "none" answer: fetch what processing would need, process nothing."""
    _header("Downloading Prerequisites")
    try:
        titles.fetch_sources({title.game for title, _ in found})
        print("  Done.")
    except (Exception, KeyboardInterrupt) as e:
        print(f"  WARNING: download did not finish: {e!r}")


def _nothing_found():
    print("\n  No supported game was found. Run the game's launcher once, or put its")
    print("  executable in the matching folder under exes/.")


def full_rebuild():
    """Delete the Ghidra project and build it again."""
    found = titles.detect()
    if not found:
        _nothing_found()
        return 1
    selected = titles.choose(found)
    if not selected:
        download_sources(found)
        return 0
    if _project_exists():
        if not sys.stdin.isatty():
            print("  Not deleting the Ghidra project without confirmation.")
            return 1
        print("\n  This deletes the Ghidra project, including any manual edits in it.")
        if input("  Continue? (y/N) > ").strip().lower() != "y":
            print("  Cancelled.")
            return 0
    clean_project()
    return process_titles(selected)


def _first_run():
    """No Ghidra project yet: process the games that can be found."""
    if _project_exists():
        return
    try:
        found = titles.detect()
        if not found:
            _nothing_found()
            return
        selected = titles.choose(found)
        if not selected:
            download_sources(found)
            return
        print("\n  First run: found " + ", ".join(t.label for t, _ in selected) + ".")
        if not sys.stdin.isatty():
            return
        if input("  Import now? This can take hours. (y/N) > ").strip().lower() != "y":
            return
        process_titles(selected)
    except (Exception, KeyboardInterrupt) as e:
        print(f"  WARNING: automatic processing did not finish: {e!r}")


# =====================================================================
#  Menu
# =====================================================================

MENU_ITEMS = [
    ("1", "Update CommonLib sources to latest"),
    ("2", "Process a specific game"),
    ("3", "Generate import scripts (all detected versions)"),
    ("4", "Run headless Ghidra import"),
    ("5", "Full rebuild (fresh project, generate + import)"),
    ("6", "Enrich an existing Ghidra project (RTTI vtable pipeline)"),
    ("q", "Quit"),
]

# =====================================================================
#  Ghidra project discovery + RTTI vtable enrichment menu
# =====================================================================

EXTERNAL_GHIDRA_ROOTS = [
    Path("C:/GhidraProjects"),
]


def _discover_ghidra_projects():
    """Find all .gpr Ghidra projects in known roots.

    Includes the in-repo project plus any under EXTERNAL_GHIDRA_ROOTS
    (e.g., C:/GhidraProjects/Combined.gpr if the user has a separate
    pre-analyzed corpus).  Returns a list of (display_name, project_dir,
    project_name) tuples.
    """
    out = []
    in_repo_gpr = PROJECTS_DIR / GHIDRA_PROJECT_NAME / f"{GHIDRA_PROJECT_NAME}.gpr"
    if in_repo_gpr.is_file():
        out.append(("(this repo) " + GHIDRA_PROJECT_NAME,
                    str(PROJECTS_DIR / GHIDRA_PROJECT_NAME),
                    GHIDRA_PROJECT_NAME))
    seen = {(in_repo_gpr.parent.resolve())}
    for root in EXTERNAL_GHIDRA_ROOTS:
        if not root.is_dir():
            continue
        for gpr in sorted(root.glob("*.gpr")):
            project_dir = gpr.parent.resolve()
            if project_dir in seen:
                continue
            seen.add(project_dir)
            out.append((gpr.stem, str(project_dir), gpr.stem))
        # Also probe one level down (e.g., C:/GhidraProjects/Fallout/F4VR.gpr)
        for sub in sorted(root.iterdir()):
            if not sub.is_dir():
                continue
            for gpr in sorted(sub.glob("*.gpr")):
                project_dir = gpr.parent.resolve()
                if project_dir in seen:
                    continue
                seen.add(project_dir)
                out.append((f"{sub.name}/{gpr.stem}", str(project_dir), gpr.stem))
    return out


def _project_lock_files(project_dir, project_name):
    """Return a list of any present Ghidra lock files for the project.

    Ghidra writes <project>.lock (and sometimes <project>.lock~) into the
    project directory whenever the project is opened, whether by the GUI
    or a headless/pyghidra session.  Presence of either indicates the
    project is currently held by another JVM.
    """
    base = Path(project_dir) / project_name
    return [p for p in (base.with_suffix(".lock"),
                        Path(str(base) + ".lock~"))
            if p.exists()]


_LOCK_HINTS = ("LockException", "Unable to lock", "already locked",
               "already opened", "is in use", "lock is held")


def _wait_for_unlock(project_dir, project_name, step_label):
    """Block until the project lock is released (or the user skips).

    pyghidra subprocesses sometimes don't release their JVM lock cleanly,
    so a subsequent step run back-to-back hits a LockException.  Rather
    than crash, prompt the user to close any open Ghidra session and
    retry.  Returns True if the project is unlocked (proceed), False if
    the user skipped this step.
    """
    while True:
        locks = _project_lock_files(project_dir, project_name)
        if not locks:
            return True
        print()
        print("=" * 60)
        print(f"  Project {project_name!r} is locked -- cannot run {step_label}.")
        print("  Close any open Ghidra GUI / pyghidra session, then retry.")
        print()
        for p in locks:
            print(f"  Lock file: {p}")
        print("=" * 60)
        print()
        try:
            ans = input("  Press Enter to retry, or 's' to skip this step > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if ans == 's':
            return False


def _list_programs_in_project(project_dir, project_name):
    """Return list of (program_path, ...) tuples, or {"locked": "<reason>"}
    on lock detection, or None on any other failure.
    """
    locks = _project_lock_files(project_dir, project_name)
    if locks:
        return {"locked": f"lock file(s) present: {', '.join(str(p) for p in locks)}"}

    os.environ.setdefault("GHIDRA_INSTALL_DIR", str(GHIDRA_DIR))
    try:
        import pyghidra
        pyghidra.start(install_dir=GHIDRA_DIR)
        import java.lang  # noqa: F401
        from ghidra.util.task import ConsoleTaskMonitor  # noqa: F401
    except Exception as e:
        print(f"  ERROR starting pyghidra: {e}")
        return None

    programs = []
    try:
        with pyghidra.open_project(project_dir, project_name, create=False) as project:
            root_folder = project.getProjectData().getRootFolder()
            def walk(folder, prefix=""):
                for f in folder.getFiles():
                    if f.getContentType() == "Program":
                        programs.append((prefix + "/" + f.getName(), None))
                for sub in folder.getFolders():
                    walk(sub, prefix + "/" + sub.getName())
            walk(root_folder, "")
    except Exception as e:
        msg = str(e)
        if any(h in msg for h in _LOCK_HINTS):
            return {"locked": msg.splitlines()[0][:200]}
        print(f"  ERROR opening project: {e}")
        return None
    return programs


def _enrich_menu():
    """Submenu: pick a Ghidra project + program, run RTTI vtable pipeline.

    Detects pre-analyzed projects (this repo + C:/GhidraProjects).  Useful
    when you already have a fully-analyzed binary somewhere and just want
    to apply our RTTI-driven vtable expansion to bump its named-function
    count.
    """
    projects = _discover_ghidra_projects()
    if not projects:
        print("  No Ghidra projects discovered.")
        return

    print()
    print("-" * 60)
    print("  Enrich existing Ghidra project — RTTI vtable pipeline")
    print("-" * 60)
    print("  Discovered Ghidra projects:")
    for i, (label, _, _) in enumerate(projects, 1):
        print(f"    {i}) {label}")
    print("    b) Back")
    print("-" * 60)
    try:
        sel = input("\n  project > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if sel == "b" or not sel.isdigit():
        return
    idx = int(sel)
    if not (1 <= idx <= len(projects)):
        print("  Invalid choice.")
        return
    label, pdir, pname = projects[idx - 1]
    print(f"\n  Opening {label} to list programs ...")
    result = _list_programs_in_project(pdir, pname)

    if isinstance(result, dict) and result.get("locked"):
        print()
        print("=" * 60)
        print(f"  Project {label!r} is locked — close Ghidra to continue.")
        print(f"  Close any open CodeBrowser / Ghidra Project Manager that")
        print(f"  has this project open, then try option 9 again.")
        print()
        print(f"  Reason: {result['locked']}")
        print("=" * 60)
        print()
        input("  Press Enter to return to main menu ... ")
        return
    if result is None:
        print()
        print("=" * 60)
        print(f"  Could not open project {label!r}.  See error above.")
        print("=" * 60)
        print()
        input("  Press Enter to return to main menu ... ")
        return
    programs = result
    if not programs:
        print("  No programs in project.")
        input("  Press Enter to return to main menu ... ")
        return

    print()
    print("-" * 60)
    print(f"  Programs in {label}")
    print("-" * 60)
    for i, (path, _) in enumerate(programs, 1):
        print(f"    {i:>3}) {path}")
    print("    b) Back")
    print("-" * 60)
    try:
        sel = input("\n  program > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if sel == "b" or not sel.isdigit():
        return
    pidx = int(sel)
    if not (1 <= pidx <= len(programs)):
        print("  Invalid choice.")
        return
    program_path, _ = programs[pidx - 1]

    # Opt-in: apply the matching CommonLibImport_*.py first.  Names types,
    # enums, vtable structs and tens of thousands of functions/labels --
    # the bulk of the enrichment for projects that have never been touched
    # by the per-version import pass (the RTTI walk only walks vtables).
    _offer_commonlib_apply(pdir, pname, program_path)

    if not _wait_for_unlock(pdir, pname, "RTTI vtable pipeline"):
        return
    args = [sys.executable,
            str(SCRIPTS_DIR / "core" / "run_vtable_pipeline.py"),
            pdir, pname, program_path]
    _header(f"RTTI vtable pipeline: {label} {program_path}")
    subprocess.run(args, check=False)

    # Opt-in: reconcile stale CommonLib-style vtable slot names against
    # today's AST.  Only useful when a prior CommonLibImport_*.py was
    # applied to this project (otherwise everything is FUN_* placeholders
    # and the main import pass would do the job).  Off by default since
    # it rewrites existing names.
    _offer_vtable_reconciler(pdir, pname, program_path)


def _infer_commonlib_script(program_name):
    """Return the best-fit ``CommonLibImport_*.py`` basename for a program.

    Order is specific-to-generic so e.g. ``Fallout4_1_11_221.exe`` resolves
    to the 221 script rather than the catch-all AE one.
    """
    n = program_name.lower()
    if 'starfield' in n:
        return 'CommonLibImport_SF.py'
    if 'fallout4vr' in n or 'fallout4_vr' in n:
        return 'CommonLibImport_F4_VR.py'
    if 'falloutnv' in n:
        return 'CommonLibImport_FNV.py'
    if 'skyrimvr' in n:
        return 'CommonLibImport_VR.py'
    if 'skyrim' in n and 'gog' in n:
        # Built by: parse_commonlib_types.py --runtime v1.6=1.6.1179
        return 'CommonLibImport_v1_6_1179.py'
    if 'skyrim' in n:
        # The name must carry the version (e.g. SkyrimSE_1_6_1170.exe or
        # skyrim/v1.6/...); guessing would apply offsets for the wrong build.
        m = re.search(r'(?<![0-9])(?:v)?1[._]([567])(?![0-9])', n)
        return 'CommonLibImport_v1_{}.py'.format(m.group(1)) if m else None
    if 'fallout4' in n:
        # Disambiguate by version tag embedded in the name.
        if '1_11_221' in n or '1.11.221' in n or '_221' in n or n.endswith('221.exe'):
            return 'CommonLibImport_F4_221.py'
        if '1_11_191' in n or '1.11.191' in n or '_ae' in n or ' ae' in n:
            return 'CommonLibImport_F4_AE.py'
        if '1_10_984' in n or '1.10.984' in n or '_ng' in n:
            return 'CommonLibImport_F4_NG.py'
        if '1_10_163' in n or '1.10.163' in n or '_og' in n:
            return 'CommonLibImport_F4_OG.py'
        # Unknown F4 variant -- AE is the most-common modder target.
        return 'CommonLibImport_F4_AE.py'
    return None


# Per-version pyghidra applier in scripts/.  Each takes
# ``--project-dir``, ``--project-name`` and ``--program-path``.  Values are
# (applier_basename, [extra args]); the unified F4 applier accepts
# ``--version`` so all five F4 variants share one entry point.
_COMMONLIB_APPLY_SCRIPTS = {
    'CommonLibImport_v1_5.py':   ('apply_skyrim_to_user_project.py', ['--version', 'v1.5']),
    'CommonLibImport_v1_6.py':   ('apply_skyrim_to_user_project.py', ['--version', 'v1.6']),
    'CommonLibImport_v1_7.py':   ('apply_skyrim_to_user_project.py', ['--version', 'v1.7']),
    'CommonLibImport_v1_6_1179.py':
        ('apply_skyrim_to_user_project.py',
         ['--version', 'v1.6', '--script',
          str(GHIDRA_SCRIPTS_DIR / 'CommonLibImport_v1_6_1179.py')]),
    'CommonLibImport_VR.py':     ('apply_skyrim_to_user_project.py', ['--version', 'vr']),
    'CommonLibImport_F4_OG.py':  ('apply_f4_to_user_project.py',  ['--version', 'og']),
    'CommonLibImport_F4_NG.py':  ('apply_f4_to_user_project.py',  ['--version', 'ng']),
    'CommonLibImport_F4_AE.py':  ('apply_f4_to_user_project.py',  ['--version', 'ae']),
    'CommonLibImport_F4_VR.py':  ('apply_f4_to_user_project.py',  ['--version', 'vr']),
    'CommonLibImport_F4_221.py': ('apply_f4_to_user_project.py',  ['--version', '221']),
    'CommonLibImport_FNV.py':    ('apply_fnv_to_user_project.py', []),
    'CommonLibImport_SF.py':     ('apply_sf_to_user_project.py',  []),
}


def _offer_commonlib_apply(pdir, pname, program_path):
    """Optional pre-step: apply CommonLibImport_<inferred>.py via pyghidra.

    Detects the matching import script from the program name and runs the
    per-version applier if one exists.  No-op when there's no applier for
    this version (e.g. F4 OG/NG/AE/VR -- those still go through menu 5's
    headless import path against the in-repo project).
    """
    suggested = _infer_commonlib_script(program_path)
    if not suggested:
        return
    import_script = GHIDRA_SCRIPTS_DIR / suggested
    if not import_script.is_file():
        return
    entry = _COMMONLIB_APPLY_SCRIPTS.get(suggested)
    if not entry:
        # No standalone applier for this version yet.
        return
    applier_name, extra_args = entry
    applier = SCRIPTS_DIR / applier_name
    if not applier.is_file():
        return

    print()
    print("-" * 60)
    print(f"  Apply {suggested} first? (recommended)")
    print("-" * 60)
    print(f"  Adds CommonLib enums + struct layouts + function/label names")
    print(f"  to this program before the RTTI vtable walk runs.  Skip if")
    print(f"  you've already applied it to this project.")
    print()
    try:
        ans = input("  Apply now? (Y/n) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if ans == 'n':
        return

    if not _wait_for_unlock(pdir, pname, f"CommonLib apply ({suggested})"):
        return
    cmd = [sys.executable, str(applier),
           *extra_args,
           '--project-dir',  pdir,
           '--project-name', pname,
           '--program-path', program_path]
    _header(f"CommonLib apply ({suggested})")
    subprocess.run(cmd, check=False)


def _offer_vtable_reconciler(pdir, pname, program_path):
    """Opt-in pass: rewrite stale CommonLib-style vtable slot names.

    Lists available generated import scripts and lets the user pick which
    one's AST-derived VTABLES to reconcile against.  Skipped by default.
    """
    available = sorted(GHIDRA_SCRIPTS_DIR.glob('CommonLibImport_*.py'))
    if not available:
        return  # No generated scripts -- nothing to reconcile against
    print()
    print("-" * 60)
    print("  Reconcile stale CommonLib vtable slot names? (opt-in)")
    print("-" * 60)
    print("  Overwrites function names that look like stale CommonLib")
    print("  labels disagreeing with today's AST (e.g. an older buggy")
    print("  emission named slot 9 with slot 10's method name).  Leaves")
    print("  FUN_*/sub_* placeholders and non-CommonLib-style names alone.")
    print()
    try:
        ans = input("  Run reconciler? (y/N) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if ans != 'y':
        return

    # Pick the import script whose VTABLES should be the source of truth.
    program_name = Path(program_path).name
    suggested = _infer_commonlib_script(program_path)

    print()
    print("  Available CommonLibImport scripts:")
    for i, p in enumerate(available, 1):
        marker = '  *' if suggested and p.name == suggested else '   '
        print(f"    {i:>2}){marker} {p.name}")
    try:
        sel = input("  script # (Enter for *) > ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if not sel:
        chosen = next((p for p in available if p.name == suggested), None)
        if chosen is None:
            print("  No suggestion matched; aborting reconciler.")
            return
    elif sel.isdigit() and 1 <= int(sel) <= len(available):
        chosen = available[int(sel) - 1]
    else:
        print("  Invalid choice; aborting.")
        return

    # Ask for dry-run first (lower-impact default)
    try:
        dry_ans = input("  Dry-run first? (Y/n) > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    dry_run = dry_ans != 'n'

    if not _wait_for_unlock(pdir, pname, f"vtable reconciler ({chosen.name})"):
        return
    cmd = [sys.executable,
           str(SCRIPTS_DIR / 'core' / 'vtable_name_reconciler.py'),
           '--project-dir',  pdir,
           '--project-name', pname,
           '--program',      program_name,
           '--import-script', str(chosen)]
    if dry_run:
        cmd.append('--dry-run')
    _header(f"Vtable name reconciler ({chosen.name}{' [DRY-RUN]' if dry_run else ''})")
    subprocess.run(cmd, check=False)


def _show_menu():
    print()
    print("-" * 40)
    for key, label in MENU_ITEMS:
        print(f"  {key}) {label}")
    print("-" * 40)


def _version_submenu():
    """Pick one game and process it end to end."""
    while True:
        print()
        print("-" * 60)
        print("  Process a specific game")
        print("-" * 60)
        print(f"  {'#':<3} {'game':<25} {'exe':<5} {'script':<7}")
        for i, title in enumerate(titles.TITLES, 1):
            exe_ok, script_ok, _ = _title_status(title)
            print(f"  {i:<3} {title.label:<25} {'✓' if exe_ok else '·':<5} "
                  f"{'✓' if script_ok else '·':<7}")
        print("  b   Back to main menu")
        print("-" * 60)

        try:
            choice = input("\n  game > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice == "b":
            return
        if not choice.isdecimal() or not (1 <= int(choice) <= len(titles.TITLES)):
            print("  Invalid choice.")
            continue
        title = titles.TITLES[int(choice) - 1]
        installed = dict(titles.detect()).get(title)
        if not installed and not titles.present_folders(title):
            print(f"  {title.label} was not found. Put {title.exe} in one of: "
                  + ", ".join(f"exes/{title.game}/{f}" for f in title.folders))
            continue
        process_titles([(title, installed)])
        return


def _run_menu():
    _first_run()
    _print_status()
    _show_menu()

    while True:
        try:
            choice = input("\n  > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if choice == "q":
            break
        elif choice == "1":
            update_submodules()
        elif choice == "2":
            _version_submenu()
        elif choice == "3":
            generate_scripts(_discover_games())
        elif choice == "4":
            _finish_import(run_headless())
        elif choice == "5":
            full_rebuild()
        elif choice == "6":
            _enrich_menu()
        else:
            print("  Invalid choice.")
            continue

        _print_status()
        _show_menu()


# =====================================================================
#  CLI subcommands for non-interactive use
# =====================================================================

def _cmd_setup():
    check_prerequisites()
    update_submodules()


def _cmd_build():
    found = titles.detect()
    if not found:
        _nothing_found()
        sys.exit(1)
    selected = titles.choose(found)
    if not selected:
        download_sources(found)
        sys.exit(0)
    sys.exit(process_titles(selected))


def _cmd_all():
    _cmd_setup()
    _cmd_build()


def _enable_log_tee():
    """Tee stdout+stderr to .last_run.log via FD-level redirect so subprocess
    output (clang, pyghidra, headless import) is captured too.  Original
    streams stay on the terminal; the log is truncated each invocation.
    """
    import threading
    log_path = REPO_DIR / ".last_run.log"
    try:
        log_file = open(log_path, "wb")
    except OSError:
        return  # No-op if the repo is read-only / log path inaccessible.

    try:
        orig_stdout = os.dup(1)
        orig_stderr = os.dup(2)
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        os.dup2(out_w, 1); os.close(out_w)
        os.dup2(err_w, 2); os.close(err_w)
        sys.stdout = os.fdopen(1, "w", buffering=1, encoding="utf-8", errors="replace")
        sys.stderr = os.fdopen(2, "w", buffering=1, encoding="utf-8", errors="replace")
    except OSError:
        log_file.close()
        return

    def _pump(read_fd, term_fd):
        try:
            while True:
                chunk = os.read(read_fd, 4096)
                if not chunk:
                    break
                os.write(term_fd, chunk)
                log_file.write(chunk)
                log_file.flush()
        except Exception:
            pass

    threading.Thread(target=_pump, args=(out_r, orig_stdout), daemon=True).start()
    threading.Thread(target=_pump, args=(err_r, orig_stderr), daemon=True).start()


def main():
    # Creates .venv on first run and re-executes inside it.  Must precede the
    # log tee so the child process owns the log.
    try:
        toolchain.bootstrap(str(Path(__file__).resolve()), sys.argv[1:])
    except (toolchain.ToolchainError, OSError, subprocess.CalledProcessError) as e:
        sys.exit(f"ERROR: {e}")
    _enable_log_tee()
    args = sys.argv[1:]
    if not args:
        _run_menu()
    elif args[0] == "setup":
        _cmd_setup()
    elif args[0] == "build":
        _cmd_build()
    elif args[0] == "all":
        _cmd_all()
    else:
        print(f"Unknown command: {args[0]}")
        print("Usage: python run.py [setup|build|all]")
        sys.exit(1)


if __name__ == "__main__":
    main()
