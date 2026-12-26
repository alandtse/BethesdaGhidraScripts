"""Collect Skyrim symbols from one powerof3/CommonLibSSE checkout, one runtime at a time.

Each pass sees only the preprocessor branch that runtime compiles, so every
symbol carries a single offset (``off``) and a single ID (``id``).
"""
from __future__ import annotations

import glob
import os
import re

from reloc_parser import _ContextTracker

_MACRO = 'SKYRIM_SUPPORT_AE'
_DIRECTIVE_RE = re.compile(r'^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b\s*(.*)')
_PAIR_RE = re.compile(r'\bRELOCATION_ID\s*\(\s*(\d+)\s*,\s*(\d+)\s*\)')
# Only a bare ID names a function start; ``{ id, offset }`` is a patch site.
_RELOC_RE = re.compile(
    r'REL::Relocation<.*?>\s+(\w+)\s*[\{\(]\s*REL::ID\s*\(\s*(\d+)\s*\)\s*[\}\)]')
# Upstream writes these as ``X{ n }`` in one branch and
# ``X(static_cast<std::uint64_t>(n))`` in the other.
_RTTI_RE = re.compile(
    r'inline\s+constexpr\s+REL::ID\s+((?:Ni)?RTTI_\w+)\s*[\{\(]\s*'
    r'(?:static_cast<std::uint64_t>\s*\(\s*)?(\d+)')
_VTABLE_RE = re.compile(
    r'inline\s+constexpr\s+std::array<REL::ID,\s*\d+>\s+(VTABLE_\w+)\s*\{([^;]+?)\}\s*;')
_REL_ID_RE = re.compile(r'REL::ID\s*\(\s*(\d+)\s*\)')
_DECLTYPE_RE = re.compile(r'decltype\(&([\w:]+)\)')
_FUNC_DEF_RE = re.compile(
    r'^[^=;]*?\b((?:\w+::)+)(~?\w+)\s*\([^;]*?\)\s*(?:const\s*)?(?:noexcept\s*)?(?:->[^;{]*)?\{?\s*$')


# The scanners can mistake a control statement for the enclosing method.
_KEYWORDS = frozenset(('if', 'else', 'for', 'while', 'switch', 'do', 'return'))


def preprocess(text: str, extended_ids: bool) -> str:
    """Blank the inactive SKYRIM_SUPPORT_AE branches and resolve RELOCATION_ID."""
    out = []
    stack = []  # None = unrelated conditional; True/False = this branch active?
    for line in text.split('\n'):
        m = _DIRECTIVE_RE.match(line)
        if m:
            word, rest = m.group(1), m.group(2)
            if word in ('ifdef', 'ifndef', 'if'):
                if re.fullmatch(r'(?:defined\s*\(?\s*)?' + _MACRO + r'\s*\)?\s*(?://.*)?', rest):
                    stack.append(extended_ids != (word == 'ifndef'))
                elif re.fullmatch(r'!\s*defined\s*\(?\s*' + _MACRO + r'\s*\)?\s*(?://.*)?', rest):
                    stack.append(not extended_ids)
                else:
                    stack.append(None)
            elif word == 'else' and stack and stack[-1] is not None:
                stack[-1] = not stack[-1]
            elif word == 'endif' and stack:
                stack.pop()
            out.append('')
            continue
        out.append(line if all(s is not False for s in stack) else '')
    pick = 2 if extended_ids else 1
    return _PAIR_RE.sub(lambda m: 'REL::ID({})'.format(m.group(pick)), '\n'.join(out))


def _read(path, extended_ids):
    with open(path, encoding='utf-8', errors='replace') as fh:
        return preprocess(fh.read(), extended_ids)


def _strip_ns(name):
    return name[4:] if name and name.startswith('RE::') else name


def _scan_labels(include_re, extended_ids, db):
    labels = {}

    def add(name, ident):
        rva = db.get(ident)
        if rva:
            labels.setdefault(name, {'n': name, 't': 'label', 'sig': '', 'off': rva,
                                     'id': ident, 'src': 'CommonLibSSE'})

    for fname in ('Offsets_RTTI.h', 'Offsets_NiRTTI.h', 'Offsets_VTABLE.h'):
        path = os.path.join(include_re, fname)
        if not os.path.isfile(path):
            raise RuntimeError('missing ' + path)
        text = _read(path, extended_ids)
        for m in _RTTI_RE.finditer(text):
            add(m.group(1), int(m.group(2)))
        for m in _VTABLE_RE.finditer(text):
            for idx, ident in enumerate(_REL_ID_RE.findall(m.group(2))):
                add(m.group(1) if idx == 0 else '{}_{}'.format(m.group(1), idx + 1), int(ident))
    return list(labels.values())


def _entry(cls, name, rva, ident):
    return {'n': '{}::{}'.format(cls, name) if cls else name, 't': 'func', 'sig': '',
            'off': rva, 'id': ident, 'src': 'CommonLibSSE'}


def _from_decltype(cls, name, var, line, prev):
    if name in _KEYWORDS:
        name = None
    if not name or name == var:
        m = _DECLTYPE_RE.search(prev) or _DECLTYPE_RE.search(line)
        if m:
            parts = m.group(1).split('::')
            name = parts[-1]
            if not cls and len(parts) > 1:
                cls = '::'.join(parts[:-1])
    return cls, name or var


def _scan_header(path, extended_ids, db):
    ctx, prev = _ContextTracker(), ''
    for line in _read(path, extended_ids).split('\n'):
        ctx.feed_line(line)
        for m in _RELOC_RE.finditer(line):
            var, ident = m.group(1), int(m.group(2))
            if ident in db:
                cls, name = _from_decltype(_strip_ns(ctx.full_class), ctx.method_name, var, line, prev)
                yield _entry(cls, name, db[ident], ident)
        prev = line


def _scan_source(path, extended_ids, db):
    cls = name = None
    pending, prev = None, ''
    for line in _read(path, extended_ids).split('\n'):
        stripped = line.strip()
        if stripped.startswith('//'):
            continue
        m = _FUNC_DEF_RE.match(line)
        if m:
            qual = (_strip_ns(m.group(1).rstrip(':')), m.group(2))
            if stripped.endswith('{'):
                cls, name = qual
                pending = None
            else:
                pending = qual
        elif pending and stripped == '{':
            (cls, name), pending = pending, None
        for r in _RELOC_RE.finditer(line):
            var, ident = r.group(1), int(r.group(2))
            if ident in db:
                c, n = _from_decltype(cls, name, var, line, prev)
                yield _entry(c, n, db[ident], ident)
        prev = line


def collect(include_dir: str, src_dir: str, extended_ids: bool, db: dict, verbose=True):
    """All function and label symbols that resolve in ``db``."""
    include_re = os.path.join(include_dir, 'RE')
    labels = _scan_labels(include_re, extended_ids, db)
    funcs, seen = [], set()
    scans = [(p, _scan_header) for p in sorted(glob.glob(os.path.join(include_re, '**', '*.h'), recursive=True))
             if not os.path.basename(p).startswith('Offsets')]
    scans += [(p, _scan_source) for p in sorted(glob.glob(os.path.join(src_dir, '**', '*.cpp'), recursive=True))]
    for path, scan in scans:
        for sym in scan(path, extended_ids, db):
            if sym['off'] not in seen:
                seen.add(sym['off'])
                funcs.append(sym)
    if verbose:
        print('  CommonLib symbols: {} functions, {} labels'.format(len(funcs), len(labels)))
    return funcs + labels
