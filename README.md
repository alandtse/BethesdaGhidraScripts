# Bethesda Ghidra Scripts

Automatically imports CommonLib type definitions, vtable layouts, function
signatures, and address-library symbols into Ghidra for Bethesda game binaries.

## Quick start

Runs on **Windows 10 or 11 (x64)** only. Install the Visual Studio Build Tools with the
"Desktop development with C++" workload first (see Requirements).

1. Clone the repo:

```bash
git clone https://github.com/1001Bits/BethesdaGhidraScripts.git
cd BethesdaGhidraScripts
```

2. Installed games need no copying. They are found through the registry, and on
   the first run (no Ghidra project yet) you are asked whether to import them. With
   several installed you are asked which: numbers such as `1,3`, `all`, or
   `none` (only download what is needed). For other versions, drop the
   executables into the matching folders:

```
exes/skyrim/v1.5/SkyrimSE.exe     Skyrim 1.5.x
exes/skyrim/v1.6/SkyrimSE.exe     Skyrim 1.6.x (Steam or GOG)
exes/skyrim/v1.7/SkyrimSE.exe     Skyrim 1.7.x
exes/skyrim/vr/SkyrimVR.exe       Skyrim VR    (1.4.15)
exes/f4/og/Fallout4.exe           Fallout 4 OG (1.10.163) — types only
exes/f4/ng/Fallout4.exe           Fallout 4 NG (1.10.984)
exes/f4/ae/Fallout4.exe           Fallout 4 AE (1.11.191)
exes/f4/221/Fallout4.exe          Fallout 4 AE (1.11.221)
exes/f4/vr/Fallout4VR.exe         Fallout 4 VR (1.2.72)   — types only
exes/starfield/sf/Starfield.exe   Starfield    (1.16.244)
exes/fnv/og/FalloutNV.exe         Fallout NV   (1.4.0.525, x86) — xNVSE-sourced
```

Fallout New Vegas now flows through the same pipeline as the other versions
(symbol source: xNVSE headers + optional `scripts/commonlibnvse/refs/fnv_names.csv`
overlay). Menu option 6 (enrich-existing) still works against any other FNV
project you have lying around, but option 5 (full rebuild) handles FNV
end-to-end like Skyrim / F4 / Starfield.

3. Run:

```bash
python run.py
```

This opens an interactive menu:

```
============================================================
  Bethesda Ghidra Scripts
============================================================

  Tools:
    Ghidra      : 12.1.4
    JDK         : 25.0.5.1
    Clang       : 23.1.7
    Steamless   : OK

  Supported games
                              exe   script
    Skyrim Special Edition    ✓     ✓      (v1.6, v1.7)
    Skyrim VR                 ·     ·
    Fallout 4                 ✓     ✓      (ae)
    Fallout 4 VR              ·     ·
    Fallout: New Vegas        ·     ·
    Starfield 1.16.244        ✓     ✓

  Output:
    Ghidra project : OK

----------------------------------------
  1) Update CommonLib sources to latest
  2) Process a specific game
  3) Generate import scripts (all detected versions)
  4) Run headless Ghidra import
  5) Full rebuild (fresh project, generate + import)
  6) Enrich an existing Ghidra project (RTTI vtable pipeline)
  q) Quit
----------------------------------------
```

The status panel at the top shows what's installed and detected. Menu options:

| Option | What it does |
|--------|-------------|
| **1** | Fetches the latest CommonLib and AddressLibraryDatabase commits for every title. Other Skyrim runs use the commits this repository pins. |
| **2** | Picks one title, then copies its installed executable, generates its scripts and imports it. |
| **3** | Generates the import scripts under `ghidrascripts/` for all detected games. |
| **4** | Runs the generated scripts against your executables in headless Ghidra. Steam DRM is stripped with Steamless. |
| **5** | Deletes the Ghidra project (after confirming; manual edits are lost), then copies, generates and imports the games you choose. |
| **6** | Runs the RTTI vtable-naming pipeline against any existing, auto-analyzed Ghidra project. It only renames default `FUN_*` names. |

The pinned toolchain is checked on every start and repaired where possible.
After an import, open Ghidra with the **Ghidra (Bethesda)** desktop shortcut.

### Non-interactive mode

For CI or scripting, pass a subcommand instead of using the menu:

```bash
python run.py setup   # install tools and update CommonLib sources to latest
python run.py build   # copy installed games, generate, import
python run.py all     # setup + build
```

### How it works

All binaries end up in a single Ghidra project at
`ghidraprojects/BethesdaGhidraScripts/`, organized into `/<game>/<version>/`
folders.

For Skyrim, the address library must match the executable's exact build;
offsets differ between builds, so another build's library is never substituted.

### Installed games

The game folder is read from `HKLM\SOFTWARE\...\Bethesda Softworks\<game>`,
`Installed Path`, falling back to Windows' `Uninstall\Steam App <id>` entry. The
executable is copied to the folder for its version unless that folder already
has the same build. Unsupported versions are reported and skipped. Versions you
don't have installed are not downloaded.

After an import, a `Ghidra (Bethesda)` shortcut to `ghidraRun.bat` is put on the
desktop.

### Skyrim version rules

- A folder accepts only its own minor version: `v1.5` takes 1.5.x, `v1.6`
  takes 1.6.x, `v1.7` takes 1.7.x, `vr` takes 1.4.15. Anything else, including
  a future 1.8, is rejected.
- A new 1.7 build works once you copy its `versionlib-1-7-N-0.bin` (Address
  Library for SKSE Plugins) into `addresslibrary/sse/`.
- With no executable in a folder, the script is generated for 1.5.97,
  1.6.1170, the newest bundled 1.7 build, or 1.4.15.
- `--runtime KEY=BUILD` generates for another build and adds the build to the
  file name, e.g. `CommonLibImport_v1_6_1179.py`.
- Generated scripts refuse to run on a program whose version differs.
- Executables in the old `exes/skyrim/se` and `exes/skyrim/ae` folders are
  moved to the folder matching their version.

### Requirements

- **Windows 10 or 11**, x64
- **Python 3.14** (64-bit, final release)
- **Git**
- **Visual Studio Build Tools** with the "Desktop development with C++" workload
  (MSVC x64 compiler and Windows SDK), used to build JPype and parse the headers

The first run creates `.venv` and downloads the tools below into `tools/`,
checking each tool download's SHA-256 (`toolchain.lock.json`). Python packages
are pinned to exact versions (`requirements.lock`, without hashes) or installed
from the verified Ghidra download:

| Component | Version |
|---|---|
| Ghidra (with PyGhidra 3.1.0) | 12.1.4 |
| Eclipse Temurin JDK | 25.0.5.1 |
| LLVM/Clang | 23.1.7 |
| JPype1 (built from the source in Ghidra) | 1.5.2 |
| capstone / numpy | 5.0.9 / 2.5.4 |
| Steamless | 3.1.0.5 |

### Using tools you already have

Point any of these at an existing install to use it instead of the download:

| Variable | Folder or file |
|---|---|
| `BGS_GHIDRA_DIR` | Ghidra install folder (the one with `ghidraRun.bat`) |
| `BGS_JDK_DIR` | JDK folder (the one with `bin\java.exe`) |
| `BGS_LLVM_DIR` | LLVM folder (the one with `bin\clang.exe`) |
| `BGS_PYTHON` | `python.exe` (not the one in `.venv`), 3.12 or later |

Versions other than the pinned ones are unsupported and may not work. These
installs are never renamed, edited or replaced. Set the variables for every run,
for example with `setx`; setup reports each one in use.

Run other scripts with `.venv`'s Python (`.venv\Scripts\python.exe`). JPype
1.8.x is not used: PyGhidra 3.1.0 pins 1.5.2.

Ghidra 12.2 is deliberately not used: a
[memory leak in auto-analysis](https://github.com/NationalSecurityAgency/ghidra/issues/10053)
makes it run out of heap on the Skyrim executable. A
project created by 12.2 cannot be opened by 12.1.4; delete it and rebuild.

---

## Supported games

| Game           | Folder              | Address library    | CommonLib                                         |
|----------------|---------------------|--------------------|---------------------------------------------------|
| Skyrim 1.5     | `exes/skyrim/v1.5`  | exact build (`1-5-97-0` bundled) | `powerof3/CommonLibSSE` `dev`       |
| Skyrim 1.6     | `exes/skyrim/v1.6`  | exact build (`1-6-1170-0` bundled; others from `skyrimae.relib`) | `powerof3/CommonLibSSE` `dev-1.6.1170` |
| Skyrim 1.7     | `exes/skyrim/v1.7`  | exact build (`1-7-99-0`, `1-7-104-0` bundled) | `powerof3/CommonLibSSE` `dev` |
| Skyrim VR      | `exes/skyrim/vr`    | `1-4-15-0` (csv)   | `powerof3/CommonLibSSE`                           |
| Fallout 4 OG   | `exes/f4/og`        | `1-10-163-0`       | `libxse/commonlibf4`                              |
| Fallout 4 NG   | `exes/f4/ng`        | `1-10-984-0`       | `libxse/commonlibf4`                              |
| Fallout 4 AE   | `exes/f4/ae`, `exes/f4/221` | `1-11-191-0` / `1-11-221-0` | `libxse/commonlibf4` (+ 1.11.221 PDB publics) |
| Fallout 4 VR   | `exes/f4/vr`        | `1-2-72-0` (csv)   | `libxse/commonlibf4`                              |
| Starfield      | `exes/starfield/sf` | `1-16-236-0` / `1-16-242-0` / `1-16-244-0` (V5, auto) | `Starfield-Reverse-Engineering/CommonLibSF`       |
| Fallout NV     | `exes/fnv/og`       | n/a — xNVSE hardcoded VAs | `xNVSE/NVSE` (x86) + optional `refs/fnv_names.csv` |

You don't need all of them. The script detects which executables are present
and only generates and runs what's needed.

Skyrim VR shares the ID namespace of 1.5, so the `dev` branch headers
generate a VR-targeting script that resolves those IDs against the VR address library.  The VR address library ships as a CSV
(community-maintained) rather than meh321's binary format.

CommonLibF4's IDs sit in the NG/AE namespace (1.10.984 / 1.11.191), so those
two versions get full type + function symbol coverage from the address
library alone.  F4 OG (1.10.163) and F4 VR (1.2.72) use disjoint ID
namespaces that CommonLibF4 does not reference; the address library can't
transfer names directly because looking up an AE-namespace ID against the
OG or VR DB only finds coincidental low-ID matches at wrong addresses.

To get function names onto OG and VR anyway, the F4 pipeline runs a
cross-version byte-signature port (`scripts/commonlibf4/run_bytesig_port.py`)
after script generation.  Anchored at AE (or NG when AE is absent), it scans
each AE-named function's first 32 bytes for an exact, unique match in the
OG/VR binary; unmatched names get a 48-byte masked retry that wildcards
rel32 and rip-relative operands so cross-build jump targets stop confusing
the match.  Matched (name, target_rva) pairs are merged back into the
generated `CommonLibImport_F4_OG.py` / `_VR.py` scripts so they apply
function names alongside the types when the script runs.

The byte-sig port only runs when both AE (or NG) and the target binary are
present in `exes/f4/`; without them, OG/VR fall back to types-only coverage.

Starfield uses the `Starfield-Reverse-Engineering/CommonLibSF` headers and
meh321's **V5** address-library binary format (flat `uint32[id]` array
indexed by ID -- much simpler than the V1/V2 delta encoding SSE/F4 use).
Function-name coverage on Starfield is currently bounded by what
CommonLibSF's `IDs.h` / `IDs_RTTI.h` / `IDs_NiRTTI.h` / `IDs_VTABLE.h`
manifests cover plus the vtable-walk pass that names virtual function
implementations from RTTI labels -- ~2,933 named functions on a fresh
Starfield 1.16.236.0 import, versus 299 from auto-analysis alone.

The SF pipeline reads the FileVersion resource from `Starfield.exe`
(SteamStub scrambles `VS_FIXEDFILEINFO`, but the string table is
untouched) and loads the matching `versionlib-X-Y-Z-W.bin` from
`addresslibrary/starfield/`.  1.16.236, 1.16.242 and 1.16.244 ship pre-bundled;
to support a future SF patch, drop the new bin into that directory and
the loader picks it up automatically.  Mismatched builds fail loud
(listing what IS available) instead of silently mis-naming functions.
CommonLibSF's ID manifests are authored against 1.16.236, but meh321's
append-only ID convention keeps those resolutions stable across the
1.16.x line -- only ID-namespace-changing patches (1.15 → 1.16 was one)
break compatibility.

**Auto-generated shift maps for non-1.16.236 builds.**  After a successful
SF import, `run.py` invokes
`scripts/commonlibsf/sf_shift_check.py`, which:

1. Reads the detected PE version against the canonical 1.16.236 anchor.
2. Dumps the freshly-imported binary's per-class vtable layouts via a
   small pyghidra script (`scripts/commonlibsf/dump_vtable_layouts.py`,
   in-process — no MCP, ~30 seconds for a full SF binary).
3. Diffs the dump against the committed 1.16.236 reference layout at
   `scripts/commonlibsf/refs/sf_1-16-236-0_vtables.csv.gz` and writes
   `refs/shift_sf.json` when the target diverges.
4. Tells the user to re-run `python run.py build` so
   `parse_commonlib_types.py` picks up the shift map on the next pass
   and emits vtable structs whose slot names line up with the target
   binary's layout.

If you're on a build that doesn't have a pre-shipped shift map (e.g.
1.16.242 / 1.16.244 today), please share the dumped
`scripts/commonlibsf/refs/sf_<version>_vtables.csv.gz` in a GitHub
issue so the next release can ship a pre-built shift map for everyone
else on that version.

Fallout NV uses `xNVSE/NVSE` as its symbol/type source. FNV 1.4.0.525 is
frozen so the hardcoded virtual addresses baked into xNVSE headers
(`DEFINE_MEMBER_FN`, typed-constant addresses, casted fn-pointer
constants) are stable -- the scanner converts them to RVAs by subtracting
the standard 0x00400000 image base. Type extraction runs the same libclang
AST + record-layout pipeline as the other versions; xNVSE's game types
live at global scope (no `RE::` namespace) so they land under category
`/xNVSE/` rather than `/CommonLibSSE/RE/`. Names that xNVSE doesn't expose
can be added by dropping a CSV into `scripts/commonlibnvse/refs/fnv_names.csv`
(see `fnv_names.csv.example` for the format).

For any other MSVC-built game we don't have a CommonLib for, menu option 6
still runs the generic RTTI-driven vtable pipeline
(`scripts/core/run_vtable_pipeline.py`) against an existing Ghidra project.
It walks COL/TypeDescriptor pairs that Ghidra's own analyzer found, derives
vtable struct layouts, and renames the virtual function bodies they point
to -- conservatively, only if the function's name is still Ghidra's
`FUN_*`/`thunk_FUN_*` placeholder. Works on both x64 and x86 binaries.

---

## What gets imported

Each binary receives:

- All enums, structs, and classes from CommonLib headers with exact field
  offsets and sizes (parsed via clang `-ast-dump` and `-fdump-record-layouts`)
- Primary and secondary vtable structs for multi-inheritance hierarchies
- Virtual function names from vtable address walks
- Function signatures built from CommonLib type descriptors
- Address-library symbols (function labels, RTTI, vtable pointers)
- Fallback symbols from PDB (`SkyrimSE.pdb`) and IDA scripts where available
- `Source:` plate comments on named functions showing which symbol table
  provided the name

### Accuracy

Every emitted struct field and signature parameter uses the **exact** type from
the source. Anything that can't be pinned to an exact type is left as `void *`
rather than guessed. In practice ~99.75% of struct fields are fully typed.

Figures below were measured by the upstream project on older toolchain and
CommonLib versions.

| | F4 AE | Skyrim 1.6 | Skyrim 1.5 |
| --- | --- | --- | --- |
| Struct fields | 24,216 | 34,243 | 34,231 |
| Fully typed | 99.76% | 99.75% | 99.75% |
| Vtable structs | 1,292 | 2,023 | 2,024 |

---

## Enrichment drivers (beyond CommonLib import)

CommonLib import gets you exact types where CommonLib has coverage. On top of
that, the repo ships **binary-derived enrichment drivers** that recover names
and types straight from the analyzed binary — valuable where CommonLib is thin
(newer builds, Starfield, FNV) or absent. They run against any analyzed Ghidra
project via `scripts/discover_combined.py` (multi-program sequencer) or
`scripts/apply_enrichment_to_user_project.py` (one driver, one program), and
only touch `FUN_*`/undefined slots — never imported or user-set names.

| Driver | What it recovers |
|---|---|
| `string_anchored_rename` | Names `FUN_*` from self-identifying debug/log strings the function references |
| `ctor_mine` / `ctor_apply` | Mines constructors for field names + embedded-object types, applies them to the struct |
| `globals_harvest` / `globals_apply` | Types global singletons by the class whose methods consume them |
| `settings_harvest` | Names + types game-setting value fields (`fXxx`/`bXxx`/`iXxx`) |
| `console_harvest` / `console_harvest_sf` | Names console-command handlers (`Cmd_*`) — table-based, plus Starfield's code-based registration |

---

## Advanced usage

### Running pipeline scripts directly

The `run.py` menu is the recommended interface. If you need to run individual
pipeline steps (e.g. regenerating only one game, or importing a single target):

```bash
# Generate import scripts only (requires clang)
python scripts/commonlibsse/parse_commonlib_types.py   # Skyrim v1.5/v1.6/v1.7/VR
python scripts/commonlibsse/parse_commonlib_types.py --runtime v1.6=1.6.1179  # GOG
python scripts/commonlibf4/parse_commonlib_types.py    # Fallout 4 AE

# Run headless Ghidra import (requires generated scripts + Ghidra)
python scripts/run_headless.py                # all targets
python scripts/run_headless.py skyrim         # all skyrim versions
python scripts/run_headless.py skyrim v1.6    # specific target
python scripts/run_headless.py f4 ae
```

### Symbol priority

Symbols are applied in priority order. Higher-priority sources take precedence:

1. `RELOCATION_ID` / `REL::ID` macros (CommonLib)
2. `Offsets_RTTI.h`, `Offsets_NiRTTI.h`, `Offsets_VTABLE.h` labels
3. `RE::Offset::` namespace IDs
4. CommonLib `src/*.cpp` cross-references
5. Rename DB (`skyrimae.rename`) -- Skyrim v1.6 / v1.7
6. PDB public symbols (`SkyrimSE.pdb`) -- Skyrim 1.5.97 only
7. IDA names (`IDAImportNames_1.11.191.0.py`) -- Fallout 4 AE

### Project layout

```
.
├── run.py                           Interactive launcher / menu
├── extern/                          CommonLib submodules (auto-updated)
├── addresslibrary/                  Address library .bin files
├── extras/                          Fallback symbol sources (PDB, IDA)
├── exes/                            Game executables (you provide these)
├── scripts/                         Pipeline source code
│   ├── run_headless.py              Headless Ghidra runner
│   ├── core/                        Shared: clang parser, script emitter
│   ├── commonlibsse/                Skyrim pipeline
│   └── commonlibf4/                 Fallout 4 AE pipeline
├── ghidrascripts/                   Generated import scripts (output)
├── ghidraprojects/                  Ghidra project (output)
└── tools/                           Ghidra, Steamless, LLVM (auto-downloaded)
```

---
