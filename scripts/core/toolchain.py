"""Pinned toolchain: Python venv, Ghidra, JDK, LLVM/Clang and Steamless.

Exact versions, URLs and SHA-256 digests live in ``toolchain.lock.json``;
Python packages live in ``requirements.lock``.  Nothing here asks a server
for "latest".

Windows 10 or 11, x64 only.

BGS_GHIDRA_DIR, BGS_JDK_DIR, BGS_LLVM_DIR and BGS_PYTHON point at an
existing install instead.  Other versions are unsupported, and such an
install is never renamed, edited or replaced.

Standard library only: ``bootstrap()`` runs before the venv exists, possibly
under an older Python, so keep this module importable on Python 3.8+.
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_DIR / "tools"
VENV_DIR = REPO_DIR / ".venv"
OVERRIDE_VARS = {"ghidra": "BGS_GHIDRA_DIR", "jdk": "BGS_JDK_DIR",
                 "llvm": "BGS_LLVM_DIR", "python": "BGS_PYTHON"}


# Child processes may start in another folder.
for _var in OVERRIDE_VARS.values():
    if os.path.exists(os.environ.get(_var) or ""):
        os.environ[_var] = os.path.abspath(os.environ[_var])


def overridden(tool: str) -> bool:
    return bool(os.environ.get(OVERRIDE_VARS[tool]))


def _tool_dir(tool: str) -> Path:
    custom = os.environ.get(OVERRIDE_VARS[tool])
    return Path(custom).resolve() if custom else TOOLS_DIR / tool


GHIDRA_DIR = _tool_dir("ghidra")
JDK_DIR = _tool_dir("jdk")
LLVM_DIR = _tool_dir("llvm")
STEAMLESS_DIR = TOOLS_DIR / "Steamless"
DOWNLOAD_DIR = TOOLS_DIR / "downloads"

LOCK = json.loads((REPO_DIR / "toolchain.lock.json").read_text(encoding="utf-8"))
REQUIREMENTS = REPO_DIR / "requirements.lock"
MINIMUM_PYTHON = (3, 12)  # tarfile's extraction filter


def _wanted_python():
    custom = os.environ.get(OVERRIDE_VARS["python"])
    if custom:
        try:
            out = subprocess.run([custom, "-S", "-c", "import sys; print(*sys.version_info[:2])"],
                                 capture_output=True, text=True, check=True).stdout
            found = tuple(int(x) for x in out.split())
            if found >= MINIMUM_PYTHON:
                return found
        except (OSError, ValueError, subprocess.CalledProcessError):
            pass  # _find_python reports it
    return tuple(int(x) for x in LOCK["python"].split("."))


PYTHON_VERSION = _wanted_python()


class ToolchainError(RuntimeError):
    pass


def require_windows() -> None:
    if sys.platform != "win32" or sys.getwindowsversion().major < 10:
        raise ToolchainError("Windows 10 or later is required.")
    if platform.machine().upper() != "AMD64":
        raise ToolchainError("x64 Windows is required, found " + platform.machine())


def _windows_sdk_root() -> Path:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows Kits\Installed Roots",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_32KEY) as key:
            return Path(winreg.QueryValueEx(key, "KitsRoot10")[0])
    except OSError:
        return Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                    "Windows Kits", "10")


def ensure_build_tools() -> None:
    """MSVC and the Windows SDK: needed to build JPype and parse the headers."""
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                   "Microsoft Visual Studio", "Installer", "vswhere.exe")
    msvc = ""
    if vswhere.is_file():
        msvc = subprocess.run(
            [str(vswhere), "-latest", "-products", "*", "-requires",
             "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
             "-property", "installationPath"],
            capture_output=True, text=True, errors="replace").stdout.strip()
    missing = []
    if not msvc:
        missing.append("MSVC x64 C++ compiler")
    if not any(_windows_sdk_root().glob("Include/*/um/Windows.h")):
        missing.append("Windows SDK")
    if missing:
        raise ToolchainError(
            "Missing: {}.\nInstall the Visual Studio Build Tools with the "
            "\"Desktop development with C++\" workload, then run again:\n"
            "  https://visualstudio.microsoft.com/downloads/".format(", ".join(missing)))


# ---------------------------------------------------------------------------
# Version probes
# ---------------------------------------------------------------------------

def ghidra_version(root: Path = GHIDRA_DIR):
    props = root / "Ghidra" / "application.properties"
    if props.is_file():
        for line in props.read_text(encoding="utf-8").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    return None


def java_version(root: Path = JDK_DIR):
    release = root / "release"
    if release.is_file():
        for line in release.read_text(encoding="utf-8").splitlines():
            if line.startswith("JAVA_VERSION="):
                return line.split("=", 1)[1].strip().strip('"')
    return None


def clang_path() -> Path:
    return LLVM_DIR / "bin" / "clang.exe"


def clang_version(binary: Path = None):
    binary = binary or clang_path()
    if not binary.is_file():
        return None
    try:
        out = subprocess.run([str(binary), "--version"], capture_output=True,
                             text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    words = out.split()
    return words[words.index("version") + 1] if "version" in words else None


# ---------------------------------------------------------------------------
# Download + extract
# ---------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(url: str, sha256: str, label: str) -> Path:
    """Download ``url`` into tools/downloads and verify its digest."""
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    dest = DOWNLOAD_DIR / url.rsplit("/", 1)[1]
    if not (dest.is_file() and _sha256(dest) == sha256):
        print("  Downloading {} ...".format(label))
        partial = dest.with_name(dest.name + ".part")
        with urllib.request.urlopen(url) as resp, partial.open("wb") as fh:
            total = int(resp.headers.get("Content-Length", 0))
            done, shown = 0, -1
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                pct = done * 100 // total if total else 0
                if total and pct // 10 != shown:
                    shown = pct // 10
                    print("    {}%".format(pct), flush=True)
        partial.replace(dest)
    actual = _sha256(dest)
    if actual != sha256:
        dest.unlink()
        raise ToolchainError("{}: checksum mismatch\n  expected {}\n  got      {}".format(
            label, sha256, actual))
    return dest


def _extract(archive: Path, dest: Path, keep=None) -> None:
    """Extract an archive, dropping its single top-level folder, into ``dest``.

    ``keep`` optionally limits extraction: a predicate on the path without
    the top folder.
    """
    staging = dest.with_name(dest.name + ".extracting")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)

    def wanted(name):
        rel = name.split("/", 1)[1] if "/" in name else ""
        return keep is None or not rel or keep(rel)

    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if not wanted(info.filename):
                    continue
                zf.extract(info, staging)
    else:
        with tarfile.open(archive) as tar:
            members = (m for m in tar if wanted(m.name))
            tar.extractall(staging, members=members, filter="data")

    children = list(staging.iterdir())
    root = children[0] if len(children) == 1 and children[0].is_dir() else staging
    root.rename(dest)
    shutil.rmtree(staging, ignore_errors=True)


def set_aside(path: Path, version) -> None:
    """Keep a wrong-version install instead of deleting the user's files."""
    if not path.exists():
        return
    base = path.with_name("{}.replaced-{}".format(path.name, version or "unknown"))
    target, n = base, 1
    while target.exists():
        n += 1
        target = base.with_name("{}-{}".format(base.name, n))
    print("  Moving existing {} ({}) to {}".format(path.name, version or "unknown", target.name))
    path.rename(target)


# ---------------------------------------------------------------------------
# Individual tools
# ---------------------------------------------------------------------------

def _check_override(tool: str, found) -> None:
    if not found:
        raise ToolchainError("{} does not point at a usable {} install: {}".format(
            OVERRIDE_VARS[tool], tool, os.environ[OVERRIDE_VARS[tool]]))


def warn_overrides() -> None:
    found = {"ghidra": ghidra_version, "jdk": java_version, "llvm": clang_version,
             "python": lambda: "{}.{}".format(*PYTHON_VERSION)}
    for tool, probe in found.items():
        if overridden(tool):
            pinned = LOCK[tool] if tool == "python" else LOCK[tool]["version"]
            have = probe()
            print("  {} {} from {} (pinned {}){}".format(
                tool, have, OVERRIDE_VARS[tool], pinned,
                "" if have == pinned else " -- unsupported, may not work"))


def ensure_ghidra() -> None:
    if overridden("ghidra"):
        _check_override("ghidra", ghidra_version(GHIDRA_DIR))
        return
    pin = LOCK["ghidra"]
    have = ghidra_version()
    if have != pin["version"]:
        set_aside(GHIDRA_DIR, have)
        _extract(fetch(pin["url"], pin["sha256"], "Ghidra " + pin["version"]), GHIDRA_DIR)
    if ghidra_version() != pin["version"]:
        raise ToolchainError("Ghidra {} required".format(pin["version"]))


def ensure_jdk() -> None:
    if overridden("jdk"):
        _check_override("jdk", java_version(JDK_DIR))
        return
    pin = LOCK["jdk"]
    have = java_version()
    if have != pin["version"]:
        set_aside(JDK_DIR, have)
        _extract(fetch(pin["url"], pin["sha256"], "JDK " + pin["version"]), JDK_DIR)
    if java_version() != pin["version"]:
        raise ToolchainError("JDK {} required, found {}".format(pin["version"], java_version()))


# The full release unpacks to ~9 GB.  The pipeline only needs the clang
# driver, its resource headers and two PDB/demangling tools.
_LLVM_BIN = re.compile(
    r"bin/(clang(\+\+|-cl|-cpp|-\d+)?(\.exe)?|llvm-(pdbutil|undname)(\.exe)?|[^/]+\.dll)$")


def _llvm_wanted(rel: str) -> bool:
    return rel.startswith("lib/clang/") or bool(_LLVM_BIN.match(rel))


def ensure_llvm() -> None:
    if overridden("llvm"):
        _check_override("llvm", clang_version())
        return
    pin = LOCK["llvm"]
    have = clang_version()
    if have != pin["version"]:
        set_aside(LLVM_DIR, have)
        _extract(fetch(pin["url"], pin["sha256"], "LLVM " + pin["version"]),
                 LLVM_DIR, keep=_llvm_wanted)
    if clang_version() != pin["version"]:
        raise ToolchainError("clang {} required, found {}".format(pin["version"], clang_version()))


def ensure_steamless() -> None:
    pin = LOCK["steamless"]
    marker = STEAMLESS_DIR / ".bgs-version"
    have = marker.read_text().strip() if marker.is_file() else None
    if have == pin["version"] and (STEAMLESS_DIR / "Steamless.CLI.exe").is_file():
        return
    set_aside(STEAMLESS_DIR, have)
    archive = fetch(pin["url"], pin["sha256"], "Steamless " + pin["version"])
    STEAMLESS_DIR.mkdir(parents=True)
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(STEAMLESS_DIR)
    if not (STEAMLESS_DIR / "Steamless.CLI.exe").is_file():
        raise ToolchainError("Steamless.CLI.exe missing from the pinned archive")
    marker.write_text(pin["version"])


def _point_ghidra_at_jdk() -> None:
    """Make ghidraRun / analyzeHeadless use the pinned JDK, not a system one."""
    if overridden("ghidra"):
        return
    props = GHIDRA_DIR / "support" / "launch.properties"
    if not props.is_file():
        return
    wanted = "JAVA_HOME_OVERRIDE=" + JDK_DIR.as_posix()
    lines = props.read_text(encoding="utf-8").splitlines()
    kept = [ln for ln in lines if not ln.startswith("JAVA_HOME_OVERRIDE=")]
    new = kept + [wanted]
    if new != lines:
        props.write_text("\n".join(new) + "\n", encoding="utf-8")


def utf8_console() -> None:
    """Switch the Windows console to UTF-8, restoring it when Python exits."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        before = kernel32.GetConsoleOutputCP()
        if before and before != 65001 and kernel32.SetConsoleOutputCP(65001):
            atexit.register(kernel32.SetConsoleOutputCP, before)
    except (OSError, AttributeError):
        pass


def apply_env() -> None:
    """Point this process (and its children) at the pinned tools."""
    home = JDK_DIR
    os.environ["JAVA_HOME"] = str(home)
    os.environ["JAVA_HOME_OVERRIDE"] = str(home)
    os.environ["GHIDRA_INSTALL_DIR"] = str(GHIDRA_DIR)
    os.environ["BGS_ACTIVE_GHIDRA_DIR"] = str(GHIDRA_DIR)
    os.environ["BGS_CLANG"] = str(clang_path())
    front = [str(home / "bin"), str(LLVM_DIR / "bin")]
    rest = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p and p not in front]
    os.environ["PATH"] = os.pathsep.join(front + rest)
    # Without this, cp437/cp737 consoles show "·" and "✓" as line noise.
    os.environ["PYTHONIOENCODING"] = "utf-8:replace"
    utf8_console()


# ---------------------------------------------------------------------------
# Virtual environment
# ---------------------------------------------------------------------------

def _venv_python() -> Path:
    return VENV_DIR / "Scripts" / "python.exe"


def in_venv() -> bool:
    return Path(sys.prefix).resolve() == VENV_DIR.resolve()


_PROBE = ("import sys; v = sys.version_info; "
          "print(sys.executable if v[:2] == {!r} and v.releaselevel == 'final' "
          "and sys.maxsize > 2**32 else '')").format(PYTHON_VERSION)


def _find_python() -> str:
    dotted = "{}.{}".format(*PYTHON_VERSION)
    if overridden("python"):
        custom = os.environ["BGS_PYTHON"]
        if VENV_DIR.resolve() in Path(custom).resolve().parents:
            raise ToolchainError("BGS_PYTHON must not point into " + str(VENV_DIR))
        candidates = [[custom]]
    else:
        candidates = [[sys.executable], ["py", "-" + dotted]]
    for cmd in candidates:
        try:
            out = subprocess.run(cmd + ["-S", "-c", _PROBE], capture_output=True,
                                 text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            continue
        if out:
            return out
    if overridden("python"):
        raise ToolchainError("BGS_PYTHON is not a 64-bit final release of Python {}.{} or later: {}"
                             .format(*MINIMUM_PYTHON, os.environ["BGS_PYTHON"]))
    raise ToolchainError(
        "64-bit Python {0} (a final release) is required and was not found.\n"
        "Install it from https://www.python.org/downloads/ or set BGS_PYTHON "
        "to its path.".format(dotted))


def _base_prefix(python) -> str:
    return subprocess.run([str(python), "-S", "-c", "import sys; print(sys.base_prefix)"],
                          capture_output=True, text=True, check=True).stdout.strip()


def _requirements_fingerprint() -> str:
    data = (REQUIREMENTS.read_bytes() + LOCK["ghidra"]["sha256"].encode()
            + LOCK["jpype"]["version"].encode())
    if overridden("ghidra"):
        data += "{}|{}".format(GHIDRA_DIR, ghidra_version(GHIDRA_DIR)).encode()
    return hashlib.sha256(data).hexdigest()


def _install_packages() -> None:
    marker = VENV_DIR / "bgs-packages.sha256"
    fingerprint = _requirements_fingerprint()
    if marker.is_file() and marker.read_text() == fingerprint:
        return
    # Before any large download: without these the JPype build cannot succeed.
    ensure_build_tools()
    ensure_ghidra()
    ensure_jdk()
    apply_env()  # the JPype build compiles Java with the pinned JDK
    dist = GHIDRA_DIR / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"

    def bundled(*patterns):
        paths = []
        for pattern in patterns:
            if overridden("ghidra"):  # take whatever that Ghidra ships
                pattern = re.sub(r"-\d+(\.\d+)+", "-*", pattern)
            found = sorted(dist.glob(pattern))
            if not found:
                raise ToolchainError("Ghidra download is missing " + pattern)
            paths.append(str(found[0]))
        return paths

    pip = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
           "--no-deps"]
    # --no-deps throughout: the lists are complete, so pip can never pull in an
    # unpinned package.  Only JPype is compiled from source.
    print("  Installing pinned Python packages into .venv ...")
    subprocess.check_call(pip + ["--only-binary=:all:", "-r", str(REQUIREMENTS)])
    subprocess.check_call(pip + ["--no-index"] + bundled(
        "setuptools-80.9.0-*.whl", "wheel-0.45.1-*.whl", "packaging-25.0-*.whl"))
    jpype = LOCK["jpype"]["version"]
    print("  Building JPype1 {} (takes a few minutes) ...".format(jpype))
    subprocess.check_call(pip + ["--no-index", "--no-build-isolation", "--no-cache-dir"]
                          + bundled("jpype1-{}.tar.gz".format(jpype)))
    subprocess.check_call(pip + ["--no-index"] + bundled(
        "pyghidra-{}-*.whl".format(LOCK["ghidra"]["pyghidra"])))
    subprocess.check_call([sys.executable, "-m", "pip", "--disable-pip-version-check", "check"])
    marker.write_text(fingerprint)


def _write_env_hook() -> None:
    """A .pth file so *any* script run with .venv's Python gets the pinned env."""
    import sysconfig
    site = Path(sysconfig.get_paths()["purelib"])
    core = str(REPO_DIR / "scripts" / "core")
    (site / "bgs_toolchain.pth").write_text(
        "import sys; sys.path.append({!r}); import toolchain; toolchain.apply_env()\n".format(core),
        encoding="utf-8")


def _package_problems():
    """Installed packages that do not match the pins."""
    from importlib.metadata import PackageNotFoundError, version
    wanted = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)",
                             REQUIREMENTS.read_text(encoding="utf-8"), re.M))
    if not overridden("ghidra"):
        wanted["jpype1"] = LOCK["jpype"]["version"]
        wanted["pyghidra"] = LOCK["ghidra"]["pyghidra"]
    problems = []
    for name, pin in wanted.items():
        try:
            have = version(name)
        except PackageNotFoundError:
            have = None
        if have != pin:
            problems.append("{} {} (found {})".format(name, pin, have or "nothing"))
    return problems


def _repair() -> None:
    """Make anything damaged get reinstalled by the steps that follow."""
    marker = VENV_DIR / "bgs-packages.sha256"
    problems = _package_problems() if marker.is_file() else []
    if problems:
        print("  Repairing Python packages: " + ", ".join(problems))
        marker.unlink()
    # A tool whose version file survived but whose program did not.
    for tool, folder, needed in (("ghidra", GHIDRA_DIR, "ghidraRun.bat"),
                                 ("jdk", JDK_DIR, "bin/java.exe")):
        if not overridden(tool) and folder.is_dir() and not (folder / needed).is_file():
            set_aside(folder, "damaged")
    try:
        ensure_build_tools()
    except ToolchainError as e:
        print("  WARNING: {}".format(e))
    if not shutil.which("git"):
        print("  WARNING: git was not found on PATH; CommonLib sources cannot be fetched.")


def bootstrap(script: str, args) -> None:
    """First run creates .venv; every run ends up inside it, fully pinned."""
    require_windows()
    if not in_venv():
        py = _venv_python()
        base = _find_python() if overridden("python") else None
        ok = False
        if py.is_file():
            try:
                ok = bool(subprocess.run([str(py), "-c", _PROBE], capture_output=True,
                                         text=True, check=True).stdout.strip())
                if ok and base:
                    ok = _base_prefix(py) == _base_prefix(base)
            except (OSError, subprocess.CalledProcessError):
                ok = False
        if not ok:
            base = base or _find_python()
            set_aside(VENV_DIR, "other-python")
            print("Creating virtual environment in .venv ...")
            subprocess.check_call([base, "-m", "venv", str(VENV_DIR)])
        cmd = [str(py), script] + list(args)
        sys.exit(subprocess.call(cmd))

    warn_overrides()
    _repair()
    _install_packages()
    ensure_ghidra()
    ensure_jdk()
    ensure_llvm()
    try:
        ensure_steamless()
    except (OSError, ToolchainError) as e:
        print("  WARNING: Steamless unavailable ({}); DRM removal skipped".format(e))
    _point_ghidra_at_jdk()
    _write_env_hook()
    apply_env()


def require(clang: bool = True, ghidra: bool = True) -> None:
    """Fail fast when a script is run outside the pinned environment."""
    try:
        require_windows()
    except ToolchainError as e:
        sys.exit("ERROR: " + str(e))
    problems = []
    if tuple(sys.version_info[:2]) != PYTHON_VERSION:
        problems.append("Python {}.{} required".format(*PYTHON_VERSION))
    if not in_venv():
        problems.append("not running inside .venv")
    if ghidra:
        try:
            from importlib.metadata import version
            have = version("jpype1")
        except Exception:
            have = None
        if not overridden("ghidra") and have != LOCK["jpype"]["version"]:
            problems.append("JPype1 {} required, found {}".format(LOCK["jpype"]["version"], have))
        for tool, label, found in (("ghidra", "Ghidra", ghidra_version(GHIDRA_DIR)),
                                   ("jdk", "JDK", java_version(JDK_DIR))):
            if not found or (not overridden(tool) and found != LOCK[tool]["version"]):
                problems.append("{} {} required".format(label, LOCK[tool]["version"]))
    if clang:
        found = clang_version()
        if not found or (not overridden("llvm") and found != LOCK["llvm"]["version"]):
            problems.append("clang {} required".format(LOCK["llvm"]["version"]))
    if problems:
        sys.exit("ERROR: pinned environment not satisfied:\n  - " + "\n  - ".join(problems)
                 + "\nRun `python run.py setup` first, then use .venv's Python.")
    apply_env()
