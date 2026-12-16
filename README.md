# tpshell-static-unpacker

A 100% offline, zero-hardcoding static unpacker, dynamic `*Base.dll` cryptographic table lifter, and update-analysis toolkit for **Tencent ACE / TPShell64** (`.std`) protected 64-bit Windows PE executables.

Reconstructs clean, standalone runnable PE64 binaries and completely removes the `*Base.dll` packer runtime without ever executing target code.

- **Zero hardcoded build constants or RVAs.** Every build-varying primitive — `64/32/16/8-arm` unchaffing + affine-XOR block decoders, `WWWT` LZMA1 header transforms, `tp_hash64` export hash parameters, section descriptor magics, Blob #2 TLV size encoding, per-build `.text` XOR keys, OEP (`WinMainCRTStartup`), original TLS directory, and `.reloc` — is recovered dynamically from the packed executable and its companion `*Base.dll`.
- **100% static & deterministic.** Never executes `*Base.dll` or target code on the host OS. Produces clean, unhooked `.text` (free of runtime inline hooks), restores all original IAT slots (eliminating all low-VA shellcode trampolines), and strips every `.std` packer section.
- **Built-in maintenance toolkit.** Includes `inspect` (`scan`), `extract-profile`, `diff-builds`, and `verify` subcommands so future game patches and packer updates can be triaged in minutes.

---

## Architecture

```text
  stock Target.exe + companion *Base.dll (on disk, unmodified)
         │
         ▼
  [1] Dynamic Base DLL Lifter (src/base_scanner.py)
      • Locates executable VM/mutated section (.tvm0 or renamed .std)
      • Scans .text RVA switch tables & lifts 64/32/16/8-arm block decoders via Capstone
      • Locates LzmaUncompress -> unique caller -> lifts WWWT header XOR/ADD constants
      • Scans native .text for tp_hash64 (FNV-1 << 32 | BKDR) parameters
      • Optional portable JSON CryptoProfile export / import
         │
         ▼
  [2] Metadata & Section Unpacker (src/tpshell_crypto.py)
      • Locates .std[N] metadata section & decodes original IMAGE_SECTION_HEADER records
      • Parses Blob #2 TLV container (structural bit-by-bit solver for rotated size keys)
      • flag == 0: preserves raw sections verbatim (.rdata, pristine .data, .rsrc, .tvm0)
      • flag == 1: decodes WWWT headers & decompresses LZMA1 sections (.pdata, .reloc, ...)
      • flag == 2: unpacks chunked WWWT LZMA1 OR solves (K0, STEP) from trailing alignment
        padding and decrypts linear-counter XOR64 code sections (supports multi-section flag=2)
         │
         ▼
  [3] Import & PE64 Rebuilder (src/import_rebuilder.py, src/pe_rebuilder.py)
      • Decodes Blob #1 (WWWT -> cascading block decoder) into all original IAT records
      • Resolves 100% of APIs via tp_hash64 against local/System32 PE export tables + ordinals
      • Rebuilds IMAGE_IMPORT_DESCRIPTOR[] / ILT / Hint-Name in-place in wiped .rdata tail
        (with automatic .idata2 fallback if tight slack overflows)
      • Recovers true OEP via LoadConfig.SecurityCookie + strict __scrt_common_main_seh check
      • Restores original IMAGE_TLS_DIRECTORY64 (Blob #2 Tag 36) and DD[5] BASERELOC
      • Preserves target FileAlignment (0x200 / 0x1000) & embedded .tvm0 / DD[3] EXCEPTION
      • Strips .std packer sections & DD[4] SECURITY, updates DEBUG raw offsets & PE CheckSum
         │
         ▼
  Target_unpacked.exe (standalone PE64, zero *Base.dll dependency)
```

---

## Supported & Verified Targets

Tested end-to-end across four real-world TPShell64-protected PE64 binaries (including isolated loader/boot validation at preferred base and forced ASLR relocation, with zero `*Base.dll` present):

| Game / Binary | Companion DLL | Code Mode | Sections (Orig / Stripped) | Rebuilt Imports (In-Place) | True OEP (Dynamic) | `.reloc` / ASLR | FileAlign |
|---|---|---|---:|---:|---|---|---|
| **Arena Breakout: Infinite** (`UAGame.exe`) | `UAGameBase.dll` | Linear XOR64 | 10 kept / 3 stripped | **57 DLLs / 1,553** (100%) | `0x03259AE8` | 6,446 blks (`1.79M` entries) | `0x200` |
| **Arena Breakout: Infinite** (`GameLoader.exe`) | `GameLoaderBase.dll` | 22× `0x20000` WWWT | 6 kept / 1 stripped | **20 DLLs / 660** (100%) | `0x000E28B8` | None (matches stock) | `0x200` |
| **Delta Force** (`DeltaForceClient-Win64-Shipping.exe`) | `DeltaForceClient-Win64-ShippingBase.dll` | Linear XOR64 | 8 kept / 3 stripped | **65 DLLs / 1,812** (100%) | `0x15706920` | None (matches stock) | `0x200` |
| **VALORANT China** (`VALORANT-Win64-Shipping.exe`) | `VALORANT-Win64-ShippingBase.dll` | Multi-sec XOR64 (`.text` + `.rodata`) | 11 kept / 3 stripped | **42 DLLs / 1,013** (100%) | `0x09C55D90` | 7,192 blks (`2.05M` entries) | `0x1000` |

Any other Unreal Engine or native x64 PE protected by TPShell64 following the same container layout unpacks automatically without per-game configuration.

---

## Project Layout

| Path | Responsibility |
|---|---|
| `tpshell_unpacker.py` | Unified CLI entry point (`unpack`, `inspect`/`scan`, `extract-profile`, `diff-builds`, `verify`) |
| `src/base_scanner.py` | Dynamic `*Base.dll` scanner (mutated x64 tracer, `64/32/16/8-arm` decoders, `WWWT`, `tp_hash64`, JSON profiles) |
| `src/tpshell_crypto.py` | `tp_hash64`, `WWWT` LZMA1 codec, cascading block decoder, section descriptors, structural Blob #2 TLV solver, `.text` decryptor |
| `src/import_rebuilder.py` | Blob #1 decoder, on-disk PE export hash resolver (API-sets & forwarders), in-place / `.idata2` Import Directory builder |
| `src/pe_rebuilder.py` | Metadata section locator, strict MSVC OEP finder, TLS/BASERELOC restoration, clean PE64 assembly & RFC1071 CheckSum |
| `src/diagnostics.py` | Packed PE triage (`inspect`), profile/DLL/PE build differ (`diff-builds`), and full unpacked PE integrity verifier (`verify`) |
| `tests/test_crypto_primitives.py` | Standalone unit test suite (runs without proprietary game binaries) |
| `docs/HOW_WE_REVERSED_TPSHELL64.md` | Complete step-by-step reverse engineering write-up of all 6 TPShell64 protection layers |
| `docs/MULTI_GAME_DIFFERENCES.md` | Side-by-side architectural matrix across Arena Breakout: Infinite, Delta Force, and VALORANT China |
| `docs/FUTURE_UPDATES_GUIDE.md` | Maintenance playbook and diagnostic workflow for future game patches and packer updates |

---

## Setup

Requires Python 3.10+.

```bash
pip install -r requirements.txt
```

(`numpy` is optional but strongly recommended — it accelerates large `.text` XOR decryption and PE checksum computation from ~15s to under 5s.)

Run the standalone unit tests to verify the installation:

```bash
python -m unittest discover -s tests -v
```

---

## Usage

### 1. Unpack a Protected Executable

Automatically discovers the companion `*Base.dll` from the packed Import Directory, lifts its cryptographic profile, unpacks all sections, rebuilds imports in-place, restores OEP/TLS/relocations, strips `.std`, and runs post-build verification:

```bash
python tpshell_unpacker.py unpack \
  -i "<GameDir>/UAGame.exe" \
  -o "output/UAGame_unpacked.exe" \
  -r "output/UAGame_manifest.json"
```

Useful options:
- `--base-dll <path>` — specify the companion `*Base.dll` explicitly if it lives outside the executable's directory.
- `--profile <file.json>` — reuse a previously extracted JSON crypto profile instead of re-scanning `*Base.dll`.
- `--dump-profile <file.json>` — save the dynamically lifted crypto profile to JSON.
- `--dll-dir <dir>` — add extra directories (repeatable) when resolving game-local DLL exports via `tp_hash64`.
- `--no-self-check` — skip post-unpack verification.

*(Passing `-i` / `-o` directly without the `unpack` subcommand also dispatches to `unpack`.)*

### 2. Triage / Inspect a Packed Binary (`inspect` / `scan`)

Inspects a packed PE and its companion `*Base.dll` without writing any files, reporting every recovered constant and pinpointing the exact failing stage/RVA if a future update changed a pattern:

```bash
python tpshell_unpacker.py inspect "<GameDir>/UAGame.exe" --deep
```

### 3. Extract a Portable `*Base.dll` Crypto Profile

```bash
python tpshell_unpacker.py extract-profile "<GameDir>/UAGameBase.dll" -o "profiles/uagame.json"
```

### 4. Diff Two Builds (`diff-builds`)

Auto-dispatches based on file type (`.json` vs `.json` profiles, `.dll` vs `.dll` `*Base.dll` builds, or `.exe` vs `.exe` PEs):

```bash
python tpshell_unpacker.py diff-builds "old/UAGameBase.dll" "new/UAGameBase.dll"
python tpshell_unpacker.py diff-builds "profiles/old.json" "profiles/new.json"
python tpshell_unpacker.py diff-builds "old/UAGame_unpacked.exe" "new/UAGame_unpacked.exe"
```

### 5. Independently Verify an Unpacked Executable

Validates PE headers, `CheckSum`, alignment, zero `.std` / `*Base.dll` references, relocation bounds and `.idata`/IAT non-overlap, OEP disassembly, TLS callbacks, on-disk export resolution, and Win32 `LoadLibraryExW` image mapping:

```bash
python tpshell_unpacker.py verify "output/UAGame_unpacked.exe" --game-dir "<GameDir>"
```

---

## Documentation

- [**How We Reversed TPShell64**](docs/HOW_WE_REVERSED_TPSHELL64.md) — Complete layer-by-layer reverse engineering breakdown (`WWWT` LZMA1, `std::minstd_rand(1)` chaff & affine-XOR block decoders, `.text` linear-counter XOR, Blob #1 & `tp_hash64`, Blob #2 TLV, dynamic OEP/TLS/reloc recovery, and anchor stability table).
- [**Multi-Game Differences**](docs/MULTI_GAME_DIFFERENCES.md) — Architectural matrix comparing *Arena Breakout: Infinite* (`UAGame` & `GameLoader`), *Delta Force*, and *VALORANT China*.
- [**Future Updates & Maintenance Guide**](docs/FUTURE_UPDATES_GUIDE.md) — Practical triage workflow and diagnostic playbooks for handling game patches and packer updates.

---

## Legal & Research Notice

This project is provided strictly for educational, interoperability, static analysis, and defensive binary-research purposes. Do not use it to violate software terms of service or applicable law.

## Credits

- Author: [lguilhermee](https://github.com/lguilhermee) ([reversingthread.info](https://reversingthread.info))

## License

MIT License — see [LICENSE](LICENSE).
