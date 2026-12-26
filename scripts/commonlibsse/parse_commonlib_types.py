#!/usr/bin/env python3
"""
Parse powerof3/CommonLibSSE headers and generate Ghidra import scripts for Skyrim.

Run with .venv's Python:  python parse_commonlib_types.py [--runtime v1.6[=1.6.1179]] ...

One independent pass per runtime (v1.5, v1.6, v1.7, vr):
  CommonLib:    runtimes.py       (branch, minor-version gate, address library)
  Types:        clang_types.py    (clang AST dump + record layouts)
  Symbols:      symbols.py        (REL::ID / RELOCATION_ID scan)
  Fallbacks:    SkyrimSE.pdb publics (1.5.97), skyrimae.rename (1.6 / 1.7)
  Script gen:   ghidra_import_gen.py

CommonLibSSE is GPL-3.0 with modding and linking exceptions; generated scripts
contain material derived from it and carry the same terms.
"""

import os
import sys
import re

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'core'))

import runtimes as _runtimes
import symbols as _symbols
import toolchain as _toolchain
from ghidra_import_gen import (
    build_vtable_structs as _build_vtable_structs,
    inject_vtable_fields as _inject_vtable_fields,
    flatten_structs as _flatten_structs,
    apply_secondary_vtable_typing as _apply_secondary_vtable_typing,
    generate_script,
)
from anchor_verifier import verify_or_exit as _verify_anchors_or_exit
from vtable_matcher import load_json as _load_shift_map_json
from vtable_patcher import patch_vtable_structs as _patch_vtable_structs

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(os.path.dirname(SCRIPT_DIR))
# Defaults kept as module globals: scripts/commonlibvr overrides them.
COMMONLIB_INCLUDE = os.path.join(PROJECT_DIR, 'extern', 'CommonLibSSE', 'include')
SKYRIM_H = os.path.join(COMMONLIB_INCLUDE, 'RE', 'Skyrim.h')
RE_INCLUDE = os.path.join(COMMONLIB_INCLUDE, 'RE')
OUTPUT_DIR = os.path.join(PROJECT_DIR, 'ghidrascripts')


def load_rename_db(file_path, db):
    """Load skyrimae.rename ('<id> <name>' after a version line) as {rva: name}."""
    result = {}
    if not os.path.exists(file_path):
        return result
    with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()
    for line in lines[1:]:
        parts = line.strip().split(' ', 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        ident = int(parts[0])
        if ident in db:
            result[db[ident]] = (parts[1].rstrip('*').rstrip('_'), ident)
    return result


def _version_config(rt):
    return {
        'defines': rt.defines,
        'output': os.path.join(OUTPUT_DIR, rt.script_name),
        'include': rt.include_dir,
        'extra_includes': [rt.shared_include_dir],
        'require_types': True,
    }


VERSIONS = {key: _version_config(rt) for key, rt in _runtimes.RUNTIMES.items()}


# A descriptor that ends in a single-letter uppercase qualified path is an
# uninstantiated template parameter (``T``, ``K``, ``V``...).  Signatures
# containing such tokens can't point at the exact correct type and are
# dropped instead of being applied with a stale ``RE::T`` placeholder.
_UNRESOLVED_TPARAM_RE = re.compile(r'(?:^|[:>])([A-Z])(?=$|\W)')


def _has_unresolved_tparam(desc):
    if not desc:
        return False
    if 'struct:' not in desc and 'enum:' not in desc:
        return False
    return bool(_UNRESOLVED_TPARAM_RE.search(desc))


def _enrich_symbols_with_sigs(symbols_json, structs):
    """Cross-reference symbols with AST method signatures.

    For each function symbol like 'Actor::AddSpell', look up the method
    signature from structs['Actor']['methods']['AddSpell'] and store
    structured pipeline type data for direct FunctionDefinitionDataType
    construction (bypasses CParserUtils).
    """
    import json as _json
    symbols = _json.loads(symbols_json)
    structs_by_suffix = {}
    for key, val in structs.items():
        parts = key.split('::')
        for i in range(len(parts)):
            suffix = '::'.join(parts[i:])
            if suffix not in structs_by_suffix:
                structs_by_suffix[suffix] = val
    enriched = 0
    skipped = 0
    for sym in symbols:
        if sym['t'] != 'func' or sym.get('sd'):
            continue
        name = sym['n']
        if '::' not in name:
            continue
        idx = name.rfind('::')
        class_name = name[:idx]
        method_name = name[idx + 2:]
        st = structs.get(class_name) or structs_by_suffix.get(class_name)
        if not st:
            continue
        methods = st.get('methods', {})
        info = methods.get(method_name)
        if not info and method_name == 'operator':
            info = methods.get('operator()')
        if not info:
            continue
        ret, params, is_static = info
        if _has_unresolved_tparam(ret) or any(_has_unresolved_tparam(p[1]) for p in params):
            skipped += 1
            continue
        sym['sd'] = [ret, params, 1 if is_static else 0]
        enriched += 1
    if enriched:
        print('Enriched {} symbols with AST method signatures'.format(enriched))
    if skipped:
        print('Skipped {} symbols with uninstantiated template params in signature'.format(skipped))
    return _json.dumps(symbols, separators=(',', ':'))


def run_version(version, symbols_json, fallback_symbols_json='[]',
                address_lib_map=None, pdb_structs=None, pdb_enums=None,
                only=None, expected_runtime=None):
    from clang_types import collect_types, _setup_include_paths

    cfg = VERSIONS[version]
    output_path = cfg['output']
    stub_dir = os.path.join(os.path.dirname(SCRIPT_DIR), 'core', '_clang_stubs')
    include = cfg.get('include', COMMONLIB_INCLUDE)
    skyrim_h = os.path.join(include, 'RE', 'Skyrim.h') if 'include' in cfg else SKYRIM_H
    re_include = os.path.join(include, 'RE') if 'include' in cfg else RE_INCLUDE
    parse_args = _setup_include_paths(
        include, stub_dir, cfg.get('extra_includes', ())) + cfg['defines']

    print('\n=== {} ==='.format(version))

    if not os.path.isfile(skyrim_h):
        print('ERROR: Could not find Skyrim.h at', skyrim_h)
        sys.exit(1)

    # Capture types from sibling namespaces (REL, REX, SKSE) under the
    # CommonLibSSE include root — without this the AST extraction would skip
    # methods declared outside the RE/ subdirectory.
    enums, structs, template_source = collect_types(
        skyrim_h, re_include, parse_args,
        verbose=True,
        extra_scope_paths=[include],
    )
    print('Found {} enums, {} structs/classes'.format(len(enums), len(structs)))
    # clang runs with -ferror-limit=0, so a broken toolchain would otherwise
    # yield a silently incomplete script.
    if cfg.get('require_types') and not any(
            st.get('name') == 'Actor' and st.get('size', 0) > 0 for st in structs.values()):
        sys.exit('ERROR: clang produced no layout for RE::Actor. Install the Visual Studio '
                 'C++ build tools and Windows SDK, then run again. To see the errors: '
                 'clang -fsyntax-only with the include paths above on ' + skyrim_h)

    # Merge SkyrimSE.pdb-derived enums (AST wins on name collision).
    if pdb_enums:
        n_added = n_members = 0
        for cls, en in pdb_enums.items():
            if cls in enums:
                continue
            en2 = dict(en)
            en2['values'] = [tuple(v) for v in en.get('values', [])]
            enums[cls] = en2
            n_added += 1
            n_members += len(en2['values'])
        if n_added:
            print('PDB enum merge: {} new ({} members)'.format(n_added, n_members))

    # Merge SkyrimSE.pdb-derived types into the clang AST result so SE/AE/VR
    # all inherit Bethesda's full internal class hierarchy (the parts
    # CommonLibSSE doesn't document).  Mirrors the FNV pdb-types merge.
    if pdb_structs:
        n_added = n_upgraded = 0
        for cls, st in pdb_structs.items():
            existing = structs.get(cls)
            if existing is None:
                structs[cls] = st
                n_added += 1
                continue
            ex_fields = existing.get('fields', [])
            non_vft = [f for f in ex_fields
                       if not f.get('name', '').startswith('__vftable')]
            if existing.get('size', 0) == 0 or not non_vft:
                # Empty clang stub -- upgrade with PDB layout, keep clang's
                # class methods + vtable info if any
                upgraded = dict(st)
                upgraded['vmethods']         = existing.get('vmethods', {})
                upgraded['methods']          = existing.get('methods', {})
                upgraded['has_vtable']       = existing.get('has_vtable', False)
                upgraded['bases']            = existing.get('bases', [])
                upgraded['_overload_aliases'] = existing.get('_overload_aliases', {})
                structs[cls] = upgraded
                n_upgraded += 1
        print('PDB type merge: {} new + {} upgraded (clang AST is authoritative '
              'for documented types)'.format(n_added, n_upgraded))
        # Re-run flatten so PDB-introduced bases cascade fields down into
        # their derived classes (mirrors FNV's post-PDB flatten pass).
        try:
            from ghidra_import_gen import flatten_structs as _flatten
            _flatten(structs)
        except Exception as e:
            print('  WARNING: post-PDB flatten failed: {}: {}'.format(
                type(e).__name__, e))

    symbols_json = _enrich_symbols_with_sigs(symbols_json, structs)

    vtable_structs = _build_vtable_structs(structs)
    _inject_vtable_fields(structs, vtable_structs)
    _flatten_structs(structs)
    _apply_secondary_vtable_typing(structs)

    # Apply per-version shift map (if one exists) to remap vtable struct
    # slot offsets onto this binary's actual layout.  Missing shift map ->
    # fall back to header-shaped layout; the anchor verifier below will
    # catch any silent drift the missing map would have corrected.
    shift_map_path = os.path.join(SCRIPT_DIR, 'refs', 'shift_{}.json'.format(version))
    shift_map = _load_shift_map_json(shift_map_path)
    if shift_map:
        print('Applying per-version vtable shift map: {}'.format(shift_map_path))
        _patch_vtable_structs(vtable_structs, shift_map, version)

    # Verify hand-checked vtable slot anchors for this runtime before emitting
    # the script.  Catches silent layout drift (e.g. VR insertion points) that
    # the shared-header AST parse cannot otherwise see.  Fatal on mismatch.
    anchors_csv = os.path.join(SCRIPT_DIR, 'anchors', '{}.csv'.format(version))
    _verify_anchors_or_exit(version, vtable_structs, anchors_csv)

    if only:
        from ghidra_import_gen import select_types
        structs, enums, vtable_structs = select_types(structs, enums, vtable_structs, only)
        output_path = output_path.replace('.py', '_only.py')
        symbols_json = fallback_symbols_json = '[]'
        address_lib_map = None
        print('--only {}: {} structs, {} enums, {} vtables'.format(
            ', '.join(only), len(structs), len(enums), len(vtable_structs)))

    print('Generating Ghidra script...')
    n_enums, n_structs = generate_script(
        enums, structs, vtable_structs, output_path, version, symbols_json,
        fallback_symbols_json, template_source, address_lib_map=address_lib_map,
        expected_runtime=expected_runtime)
    print('Output: {} ({} enums, {} structs)'.format(output_path, n_enums, n_structs))


def _merge_bytesig_csv(fallback, version, build):
    """Names persisted by bytesig_port_combined.py --write-back-script.

    They are raw RVAs, so the file name carries the build they belong to.
    """
    csv_path = os.path.join(SCRIPT_DIR, 'refs', 'bytesig_ported_{}_{}.csv'.format(
        version, '.'.join(str(x) for x in build[:3])))
    if not os.path.isfile(csv_path):
        return
    used = {s['off'] for s in fallback}
    with open(csv_path, encoding='utf-8') as f:
        for ln in f:
            parts = ln.strip().split(',', 2)
            if len(parts) < 2 or parts[0].startswith('#'):
                continue
            rva = int(parts[0], 16)
            if rva not in used:
                used.add(rva)
                fallback.append({'n': parts[1], 't': 'func', 'sig': '', 'off': rva,
                                 'src': parts[2] if len(parts) > 2 else 'bytesig-port'})


def _attach_pdb_signatures(symbols):
    """Typed signatures from SkyrimSE.pdb globals.  RVAs are 1.5.97 only."""
    import json as _json
    refs = os.path.join(SCRIPT_DIR, 'refs')
    sigs_path = os.path.join(refs, 'skyrimse_pdb_func_sigs.json')
    if not os.path.isfile(sigs_path):
        return
    sys.path.insert(0, os.path.join(PROJECT_DIR, 'scripts', 'commonlibnvse'))
    from pdb_sig_to_structured import parse_sig
    with open(sigs_path, encoding='utf-8') as f:
        rva_sigs = _json.load(f)
    types_known, enums_known = set(), set()
    for name, target in (('skyrimse_pdb_types.json', types_known),
                         ('skyrimse_pdb_enums.json', enums_known)):
        path = os.path.join(refs, name)
        if os.path.isfile(path):
            with open(path, encoding='utf-8') as f:
                for cls in _json.load(f):
                    target.add(cls)
                    if target is enums_known:
                        target.add(cls.replace('::', '_'))
    attached = failed = 0
    for s in symbols:
        rec = rva_sigs.get('0x{:08X}'.format(s['off'])) if s['t'] == 'func' and not s.get('sd') else None
        if not rec:
            continue
        try:
            sd = parse_sig(rec['sig'], types_known, enums_known, {})
        except Exception:
            sd = None
        if sd is None:
            failed += 1
        else:
            s['sd'] = sd
            attached += 1
    print('  Attached {} PDB signatures ({} unparseable)'.format(attached, failed))


def _collect_for(rt, build):
    """(symbols, fallback symbols) for one runtime and exact build."""
    db = _runtimes.load_address_db(rt, build)
    print('  Address library: {:,} entries'.format(len(db)))
    symbols = _symbols.collect(rt.include_dir, rt.src_dir, rt.extended_ids, db)
    by_name = {s['n'] for s in symbols}
    used = {s['off'] for s in symbols}
    rva_to_id = {v: k for k, v in db.items()}
    fallback = []

    def add(rva, name, source):
        if rva not in used and name not in by_name:
            used.add(rva)
            by_name.add(name)
            entry = {'n': name, 't': 'func', 'sig': '', 'off': rva, 'src': source}
            if rva in rva_to_id:
                entry['id'] = rva_to_id[rva]
            fallback.append(entry)

    exact_pdb = rt.key == 'v1.5' and tuple(build[:3]) == (1, 5, 97)
    if exact_pdb:
        from pdb_publics_skyrim import load_pdb_names
        for rva, name in load_pdb_names().items():
            add(rva, name, 'SkyrimSE.pdb')
    if rt.key in ('v1.6', 'v1.7'):
        rename = os.path.join(_runtimes.ALDB_DIR, 'skyrimae.rename')
        for rva, (name, _ident) in load_rename_db(rename, db).items():
            add(rva, name, 'skyrimae.rename')
    _merge_bytesig_csv(fallback, rt.key, build)

    for s in symbols + fallback:
        if '__' in s['n']:
            s['n'] = re.sub(r':{3,}', '::', s['n'].replace('__', '::'))
    if exact_pdb:
        _attach_pdb_signatures(symbols + fallback)
    print('  Fallback symbols: {}'.format(len(fallback)))
    return symbols, fallback


def _load_pdb_types():
    """Bethesda's class layouts and enums from SkyrimSE.pdb (checked-in JSON)."""
    import json as _json
    pdb_structs, pdb_enums = {}, {}
    types_json = os.path.join(SCRIPT_DIR, 'refs', 'skyrimse_pdb_types.json')
    if os.path.isfile(types_json):
        from pathlib import Path
        sys.path.insert(0, os.path.join(PROJECT_DIR, 'scripts', 'commonlibnvse'))
        from pdb_types_to_pipeline import convert_pdb_types
        pdb_structs, skipped, fields = convert_pdb_types(Path(types_json), category='/CommonLibSSE/PDB')
        print('Loaded {} PDB structs ({} fields, {} skipped)'.format(len(pdb_structs), fields, skipped))
    enums_json = os.path.join(SCRIPT_DIR, 'refs', 'skyrimse_pdb_enums.json')
    if os.path.isfile(enums_json):
        with open(enums_json, encoding='utf-8') as f:
            pdb_enums = _json.load(f)
        for en in pdb_enums.values():
            en['category'] = '/CommonLibSSE/PDB'
        print('Loaded {} PDB enums'.format(len(pdb_enums)))
    return pdb_structs, pdb_enums


def _parse_args(argv):
    import argparse

    def runtime_spec(value):
        key, _, build = value.partition('=')
        if key not in _runtimes.RUNTIMES:
            raise argparse.ArgumentTypeError(
                'unknown runtime {!r}; choose from {}'.format(key, ', '.join(_runtimes.RUNTIMES)))
        try:
            return key, tuple(int(x) for x in build.split('.')) if build else None
        except ValueError:
            raise argparse.ArgumentTypeError('bad build number: ' + build)

    ap = argparse.ArgumentParser(description='Generate Skyrim Ghidra import scripts.')
    ap.add_argument('--runtime', action='append', type=runtime_spec, metavar='KEY[=BUILD]',
                    help='v1.5, v1.6, v1.7 or vr; repeatable (default: all).  With =BUILD '
                         'the script name gets a build suffix')
    ap.add_argument('--symbols-only', action='store_true',
                    help='report symbol counts without running clang (no script written)')
    return ap.parse_args(argv)


def main(argv=None):
    import copy
    import json as _json

    args = _parse_args(argv)
    _toolchain.require(clang=not args.symbols_only, ghidra=False)
    _runtimes.sync_sources()

    selected = args.runtime or [(key, None) for key in _runtimes.RUNTIMES]
    # Reject bad folders and versions before doing any slow work.
    try:
        _runtimes.check_exe_folders()
        builds = [(_runtimes.RUNTIMES[key],
                   _runtimes.resolve_build(_runtimes.RUNTIMES[key], override), override)
                  for key, override in selected]
    except _runtimes.RuntimeRejected as e:
        sys.exit('ERROR: {}'.format(e))

    pdb_structs, pdb_enums = ({}, {}) if args.symbols_only else _load_pdb_types()

    for rt, build, override in builds:
        print('\n--- {} (build {}, branch {}) ---'.format(
            rt.key, '.'.join(str(x) for x in build), rt.branch))
        try:
            symbols, fallback = _collect_for(rt, build)
        except _runtimes.RuntimeRejected as e:
            sys.exit('ERROR: {}'.format(e))
        if args.symbols_only:
            continue
        # An explicitly requested build gets its own file, so it never
        # replaces the script generated for the executable in exes/.
        VERSIONS[rt.key] = _version_config(rt)
        if override:
            tail = list(build[2:])
            while len(tail) > 1 and tail[-1] == 0:
                tail.pop()
            stem = rt.script_name[:-3]
            VERSIONS[rt.key]['output'] = os.path.join(
                OUTPUT_DIR, '{}_{}.py'.format(stem, '_'.join(str(x) for x in tail)))
        run_version(rt.key,
                    _json.dumps(symbols, separators=(',', ':')),
                    _json.dumps(fallback, separators=(',', ':')),
                    pdb_structs=copy.deepcopy(pdb_structs),
                    pdb_enums=pdb_enums,
                    expected_runtime=tuple(build[:3]))


if __name__ == '__main__':
    main()
