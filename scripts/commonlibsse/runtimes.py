"""Skyrim runtimes: CommonLib branch, version gate and address library.

Folders under ``exes/skyrim/`` are named for the minor version they accept:
``v1.5``, ``v1.6``, ``v1.7`` (plus ``vr``, which is exactly 1.4.15).  Any
build inside a minor line is accepted if an address library for that exact
build exists.  Another minor line (1.8, say) is rejected.

Offsets move between builds (about 310k addresses differ between 1.7.99 and
1.7.104), so an address library is never substituted for a different build.
"""
from __future__ import annotations

import glob
import json
import os
import re
import struct
import subprocess
from dataclasses import dataclass

from address_library import AddressLibrary, get_pe_version, load_relib_version

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(os.path.dirname(SCRIPT_DIR))
EXTERN_DIR = os.path.join(PROJECT_DIR, 'extern')
SSE_ADDRLIB = os.path.join(PROJECT_DIR, 'addresslibrary', 'sse')
ALDB_DIR = os.path.join(EXTERN_DIR, 'AddressLibraryDatabase')
STATE_FILE = os.path.join(PROJECT_DIR, '.commonlib_state.json')

COMMONLIB_URL = 'https://github.com/powerof3/CommonLibSSE.git'
ALDB_URL = 'https://github.com/meh321/AddressLibraryDatabase.git'


@dataclass(frozen=True)
class Runtime:
    key: str           # folder name and version tag
    minor: int         # accepted 1.<minor>.x
    default: tuple     # build assumed when no executable is present
    checkout: str      # directory under extern/
    branch: str        # powerof3/CommonLibSSE branch
    extended_ids: bool  # compile with SKYRIM_SUPPORT_AE (upstream's macro name)

    @property
    def script_name(self):
        return 'CommonLibImport_{}.py'.format('VR' if self.key == 'vr' else self.key.replace('.', '_'))

    @property
    def defines(self):
        # SKYRIM_SUPPORT_AE is CommonLib's own switch for the 1.6+ ID set and
        # layouts; it cannot be renamed here.
        return ['-DSKYRIM_SUPPORT_AE'] if self.extended_ids else []

    @property
    def include_dir(self):
        return os.path.join(EXTERN_DIR, self.checkout, 'include')

    @property
    def src_dir(self):
        return os.path.join(EXTERN_DIR, self.checkout, 'src')

    @property
    def shared_include_dir(self):
        return os.path.join(EXTERN_DIR, self.checkout, 'lib', 'commonlib-shared', 'include')


RUNTIMES = {r.key: r for r in (
    Runtime('v1.5', 5, (1, 5, 97, 0), 'CommonLibSSE', 'dev', False),
    Runtime('v1.6', 6, (1, 6, 1170, 0), 'CommonLibSSE-v1.6', 'dev-1.6.1170', True),
    Runtime('v1.7', 7, None, 'CommonLibSSE', 'dev', True),  # default: newest bundled
    Runtime('vr', 4, (1, 4, 15, 0), 'CommonLibSSE', 'dev', False),
)}


class RuntimeRejected(ValueError):
    pass


def _fmt(version):
    return '.'.join(str(x) for x in version)


def check_version(rt: Runtime, version) -> None:
    """Enforce the major.minor gate for a runtime folder."""
    version = tuple(version)
    if rt.key == 'vr':
        ok = version[:3] == (1, 4, 15)
        want = '1.4.15'
    else:
        ok = version[:2] == (1, rt.minor)
        want = '1.{}.x'.format(rt.minor)
    if not ok:
        raise RuntimeRejected('{}: executable is {}, only {} is accepted here'.format(
            rt.key, _fmt(version), want))


def find_exe(rt: Runtime):
    folder = os.path.join(PROJECT_DIR, 'exes', 'skyrim', rt.key)
    exes = [p for p in sorted(glob.glob(os.path.join(folder, '*.exe')))
            if 'unpacked' not in os.path.basename(p).lower()]
    return exes[0] if exes else None


def migrate_exe_folders() -> None:
    """Move executables from the old ``se``/``ae`` folders to their version folder."""
    skyrim = os.path.join(PROJECT_DIR, 'exes', 'skyrim')
    for old in ('se', 'ae'):
        source = os.path.join(skyrim, old)
        exes = [p for p in glob.glob(os.path.join(source, '*.exe'))
                if 'unpacked' not in os.path.basename(p).lower()]
        version = get_pe_version(exes[0]) if exes else None
        key = next((rt.key for rt in RUNTIMES.values()
                    if version and rt.key != 'vr' and tuple(version[:2]) == (1, rt.minor)), None)
        if not key:
            continue
        target = os.path.join(skyrim, key)
        if glob.glob(os.path.join(target, '*.exe')):
            continue
        os.makedirs(target, exist_ok=True)
        for name in os.listdir(source):
            if not os.path.exists(os.path.join(target, name)):
                os.rename(os.path.join(source, name), os.path.join(target, name))
        if not os.listdir(source):
            os.rmdir(source)
        print('  Moved exes/skyrim/{}/ to exes/skyrim/{}/'.format(old, key))


def check_exe_folders() -> None:
    """Reject folders that are not one of the supported runtimes."""
    migrate_exe_folders()
    root = os.path.join(PROJECT_DIR, 'exes', 'skyrim')
    if not os.path.isdir(root):
        return
    for name in sorted(os.listdir(root)):
        folder = os.path.join(root, name)
        if os.path.isdir(folder) and name not in RUNTIMES and glob.glob(os.path.join(folder, '*.exe')):
            raise RuntimeRejected(
                'exes/skyrim/{}/ is not a supported folder. Use {}.'.format(
                    name, ', '.join(RUNTIMES)))


def bundled_builds(minor: int):
    """{build tuple: path} of address libraries shipped for a minor line."""
    out = {}
    for path in glob.glob(os.path.join(SSE_ADDRLIB, 'version*-1-{}-*.bin'.format(minor))):
        m = re.search(r'-(\d+)-(\d+)-(\d+)-(\d+)\.bin$', path)
        if m:
            out[tuple(int(x) for x in m.groups())] = path
    return out


def resolve_build(rt: Runtime, override=None):
    """The exact build to generate for, after the minor-version gate."""
    if override:
        version = tuple(override)
    else:
        exe = find_exe(rt)
        if exe:
            version = get_pe_version(exe)
            if not version:
                raise RuntimeRejected('{}: cannot read the version of {}'.format(rt.key, exe))
        elif rt.default:
            version = rt.default
        else:
            builds = bundled_builds(rt.minor)
            if not builds:
                raise RuntimeRejected('{}: no address library in {}'.format(rt.key, SSE_ADDRLIB))
            version = max(builds)
    check_version(rt, version)
    return (tuple(version) + (0, 0, 0, 0))[:max(4, len(version))]


def _load_bin(path, build):
    with open(path, 'rb') as fh:
        header = fh.read(20)
    fmt, *inside = struct.unpack('<i4I', header)
    if tuple(inside) != tuple(build[:4]):
        raise RuntimeRejected('{} contains {}, not {}'.format(
            os.path.basename(path), _fmt(inside), _fmt(build)))
    if fmt == 5:
        return AddressLibrary.load_bin_v5(path)
    if fmt in (1, 2):
        return AddressLibrary().load_bin(path)
    raise RuntimeRejected('{}: unknown address library format {}'.format(path, fmt))


def load_address_db(rt: Runtime, build):
    """{id: rva} for exactly this build."""
    if rt.key == 'vr':
        db = AddressLibrary.load_csv(os.path.join(SSE_ADDRLIB, 'version-1-4-15-0.csv'))
        if db:
            return db
    else:
        path = bundled_builds(rt.minor).get(tuple(build))
        if path:
            return _load_bin(path, build)
        # meh321's all-builds database covers the 1.6 releases.
        db = load_relib_version(os.path.join(ALDB_DIR, 'skyrimae.relib'), tuple(build)) \
            if rt.minor == 6 else {}
        if not db and rt.minor == 6 and len(build) == 4 and build[3] == 0:
            db = load_relib_version(os.path.join(ALDB_DIR, 'skyrimae.relib'), tuple(build[:3]) + (0,))
        if db:
            return db
    prefix = 'version' if rt.minor == 5 else 'versionlib'
    raise RuntimeRejected(
        '{}: no address library for {}. Get "Address Library for SKSE Plugins" and copy '
        '{}-{}.bin into addresslibrary/sse/.'.format(
            rt.key, _fmt(build), prefix, '-'.join(str(x) for x in build[:4])))


# ---------------------------------------------------------------------------
# Upstream checkouts
# ---------------------------------------------------------------------------

def _git(path, *args, capture=False):
    return subprocess.run(['git', '-C', path] + list(args), check=True,
                          capture_output=capture, text=True).stdout


def _sync_repo(path, url, branch, update, state):
    """Put a checkout at the pinned commit, or at the branch head when ``update``.

    A checkout the user updated stays there until it is updated again.
    """
    name = os.path.basename(path)
    cloned = os.path.exists(os.path.join(path, '.git'))

    def head():
        return _git(path, 'rev-parse', 'HEAD', capture=True).strip()

    updated = state.get(name, {}).get('updated')
    in_git = os.path.exists(os.path.join(PROJECT_DIR, '.git'))
    if in_git and not update:
        if not (cloned and updated == head()):
            relative = os.path.relpath(path, PROJECT_DIR).replace(os.sep, '/')
            _git(PROJECT_DIR, 'submodule', 'update', '--init', '--recursive', '--', relative)
    elif not cloned:
        if os.path.isdir(path) and os.listdir(path):
            # Sources shipped in a release bundle.
            print('  {} is not a git checkout; using it as it is.'.format(name))
            return
        cmd = ['git', 'clone', url, path]
        if branch:
            cmd[2:2] = ['--branch', branch]
        subprocess.run(cmd, check=True)
    elif update:
        _git(path, 'fetch', url, branch or 'HEAD')
        _git(path, 'checkout', '--quiet', '--detach', 'FETCH_HEAD')
    # Nested submodules stay at the commits the checkout pins (no --remote).
    _git(path, 'submodule', 'update', '--init', '--recursive')
    commit = head()
    state[name] = {'branch': branch or 'HEAD', 'commit': commit,
                   'updated': commit if update else (updated if updated == commit else None)}
    print('  {:<24} {:<14} {}'.format(name, branch or 'default', commit[:10]))


def _save_state(state) -> None:
    # Saved after each repository so that a later failure cannot undo an update.
    with open(STATE_FILE, 'w', encoding='utf-8') as fh:
        json.dump(state, fh, indent=2)


def sync_sources(update: bool = False) -> dict:
    """Check out the Skyrim CommonLib branches and the address database."""
    state = {}
    if os.path.isfile(STATE_FILE):
        with open(STATE_FILE, encoding='utf-8') as fh:
            state = json.load(fh)
    done = set()
    for rt in RUNTIMES.values():
        if rt.checkout not in done:
            done.add(rt.checkout)
            _sync_repo(os.path.join(EXTERN_DIR, rt.checkout), COMMONLIB_URL, rt.branch, update, state)
            _save_state(state)
    _sync_repo(ALDB_DIR, ALDB_URL, None, update, state)
    _save_state(state)
    return state
