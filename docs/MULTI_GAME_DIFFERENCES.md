# Multi-Game TPShell64 Architectural Comparison

Tencent deploys the same **TPShell64** (`.std`) outer packer across multiple major Unreal Engine titles, launchers, and regional builds. Although all four targets we analyzed share the same underlying cryptographic primitives, each title exercises a meaningfully different combination of PE features, section layouts, alignment rules, and packer options.

An unpacker written against only a single game will silently misparse or corrupt the others. This document compares all four real-world targets side by side and explains how a single unified unpacker handles every variation cleanly without per-game special-casing or hardcoded offsets.

---

## 1. Analyzed Targets

| Short Name | Executable | Companion Runtime DLL | Role / Engine |
|---|---|---|---|
| **UAGame** | `UAGame.exe` | `UAGameBase.dll` | *Arena Breakout: Infinite* client (UE4) |
| **GameLoader** | `GameLoader.exe` | `GameLoaderBase.dll` | *Arena Breakout: Infinite* native launcher |
| **Delta Force** | `DeltaForceClient-Win64-Shipping.exe` | `DeltaForceClient-Win64-ShippingBase.dll` | *Delta Force* Steam client (UE4/UE5) |
| **VALORANT** | `VALORANT-Win64-Shipping.exe` | `VALORANT-Win64-ShippingBase.dll` | *VALORANT China* client (UE4/UE5, Tencent/ACE) |

---

## 2. Full Side-by-Side Comparison Matrix

| Property | `UAGame.exe` | `GameLoader.exe` | `DeltaForceClient-Win64-Shipping.exe` | `VALORANT-Win64-Shipping.exe` |
|---|---:|---:|---:|---:|
| **EXE On-Disk Size** | 192.26 MB (`201,597,424` B) | 14.51 MB (`15,215,088` B) | 504.35 MB (`528,844,192` B) | 227.72 MB (`238,783,104` B) |
| **Base DLL Size** | 34.13 MB (`35,787,664` B) | 27.09 MB (`28,410,256` B) | 89.07 MB (`93,398,416` B) | 37.97 MB (`39,815,056` B) |
| **Base DLL VM Section** | `.tvm0` (`0x7B0000`, 26.9 MB) | **`.std`** (`0x770000`, 20.1 MB) | `.tvm0` (`0x780000`, 82.0 MB) | `.tvm0` (`0x7F0000`, 30.6 MB) |
| **FileAlignment / SecAlignment** | `0x200` / `0x1000` | `0x200` / `0x1000` | `0x200` / `0x1000` | **`0x1000`** / `0x1000` |
| **DllCharacteristics** | `0x8120` | `0x8120` | `0x8120` | **`0xC120`** (`GUARD_CF`) |
| **Packed Sections Total** | 13 (`10 orig + 3 packer`) | 7 (`6 orig + 1 packer`) | 11 (`8 orig + 3 packer`) | 14 (`11 orig + 3 packer`) |
| **Metadata `.std` Section** | `Sec[10]` (`0x0D014000`) | `Sec[6]` (`0x00E86000`) | `Sec[8]` (`0x202AB000`) | `Sec[11]` (`0x0F293000`) |
| **Extra Packer Sections** | `Sec[11]` scratch, `Sec[12]` RSDS | None | `Sec[9]` scratch, `Sec[10]` RSDS | `Sec[12]` scratch, `Sec[13]` RSDS |
| **Packed EntryPoint RVA** | `0x0D03FBC3` | `0x00E98BEB` | `0x202DDB7C` | `0x0F2B0B01` |
| **Raw OEP Signature Hits** | 1 (`0x03259AE8`) | 1 (`0x000E28B8`) | **2** (`0x0269A880`, **`0x15706920`**) | **2** (`0x089B3A80`, **`0x09C55D90`**) |
| **Verified True OEP RVA** | `0x03259AE8` | `0x000E28B8` | `0x15706920` | `0x09C55D90` |
| **`__scrt_common_main_seh` RVA** | `0x03259974` | `0x000E2744` | `0x157067AC` | `0x09C55C1C` |
| **`flag == 2` Protected Sections** | 1 (`.text`, XOR64) | 1 (`.text`, 22 × `0x20000` WWWT) | 1 (`.text`, XOR64) | **2 (`.text` + `.rodata`, XOR64)** |
| **`.text` XOR `K0`** | `0xF326CE2CB26E69D0` | N/A (WWWT chunks) | `0x6029216AF9D40FA0` | `0xE1B704DC029BB5CE` (`.rodata`: `0xD2F33BB3FD0175CE`) |
| **`.text` XOR `STEP`** | `0x3E0B3947FB859D6C` | N/A (WWWT chunks) | `0x49275683DD194B84` | `0x3068A84FE653525A` (shared by both) |
| **`flag == 1` WWWT Sections** | 5 (`.pdata`, `.msvcjmc`, `.rodata`, `_RDATA`, `.reloc`) | 1 (`_RDATA`) | 3 (`.detourc`, `.detourd`, `_RDATA`) | 5 (`.pdata`, `.didat`, `.msvcjmc`, `_RDATA`, `.reloc`) |
| **`flag == 0` Raw Sections** | 4 (`.rdata`, `.data`, `.rsrc`, `.tvm0`) | 4 (`.rdata`, `.data`, `.pdata`, `.rsrc`) | 4 (`.rdata`, `.data`, `.pdata`, `.rsrc`) | 4 (`.rdata`, `.data`, `.rsrc`, `.tvm0`) |
| **Embedded `.tvm0` in EXE?** | **Yes** (`Sec[9]`, 6 stubs) | No | No | **Yes** (`Sec[10]`, 7 stubs) |
| **`DD[3]` (`EXCEPTION`) Target** | **Inside `.tvm0`** (`0x0C9FD000:0x615FC0`) | Raw `.pdata` (`0x0037B000:0x1C23C`) | Raw `.pdata` (`0x1F385000:0xEE4784`) | **Inside `.tvm0`** (`0x0EC0C000:0x685194`) |
| **`.reloc` (`DD[5]`)** | Yes (`0x0C307000:0x379558`, 6,446 blks) | No (`0:0`) | **No (`0:0`, stripped)** | Yes (`0x0E411000:0x3F9F70`, 7,192 blks) |
| **TLS Hooked by Packer?** | Yes -> restored `0x0A238280` (2 CBs) | **No** (intact `0x0031D080`) | Yes -> restored `0x1C92D600` (2 CBs) | Yes -> restored `0x0C7A6000` (2 CBs) |
| **Blob #1 Imports (100% Static)** | **57 DLLs / 1,553** (`1,490` named, `63` ord) | **20 DLLs / 660** (`646` named, `14` ord) | **65 DLLs / 1,812** (`1,753` named, `59` ord) | **42 DLLs / 1,013** (`969` named, `44` ord) |
| **Rebuilt `.idata` vs `.rdata` Tail** | `0x11948 <= 0x1196E` (38 B slack) | `0x4567` (no EXPORT dir) | `0x14FFB <= 0x15020` (**37 B slack**) | `0x7B46 <= 0x7B60` (**26 B slack**) |
| **`DD[13]` (`DELAY_IMPORT`)** | Intact (`23` DLLs, `0x0AEB30F0`) | None | Intact (`18` DLLs, `0x1D77E6E0`) | Intact (`14` DLLs, `0x0D25A8A0` + `.didat`) |
| **Blob #2 Location & TLV Tags** | EXE `meta+0x2BC14`, 7 tags (`0,1,2,35,36,40,41`) | **In `GameLoaderBase.dll`**, 4 tags (`0,1,2,35`) | EXE `meta+0x32BCD`, **8 tags** (`0,1,2,35,36,40,41,42`) | EXE `meta+0x1DB52`, 7 tags (`0,1,2,35,36,40,41`) |
| **Blob #2 Tag 35 (Base IAT)** | `66×0x400` -> 17 DLLs / 450 | `59×0x400` -> 16 DLLs / 403 | `67×0x400` -> 17 DLLs / 459 | **`66×0x400 + 1×0x100`** -> 17 DLLs / 455 |
| **`jk98` Pre-Authenticode Footer** | Yes (`0x50` B) | Yes (`0x50` B) | **No** (PKCS#7 starts immediately) | Yes (`0x50` B) |

---

## 3. What Is Shared Across All 4 Builds

Running the dynamic `*Base.dll` scanner across all four companion DLLs (with zero hardcoded RVAs) proved that every current TPShell64 build across these four titles shares identical core container cryptography — even though the code RVAs inside each `*Base.dll` differ completely:

- **Section Descriptor Prefix & Inner Container Magic:** `0x7AF3A8F5` and `(0x3BA3EF34, 0x8A3BBAAF)` on 4/4 executables.
- **`WWWT` LZMA1 Header Constants:** `props = (^0x6E, +0xC7)` (deriving magic `F8 57 57 57 54`), `uncomp = (^0x8A0568C1, +0x387C84A4)`, `comp = (^0x91B06540, +0xBE306FC0)` on 4/4 `*Base.dll`s.
- **Affine-XOR Unchaffing Block Decoders (`64-arm`, `32-arm`, `16-arm`, `8-arm`):** Identical `(src_off, ops)` arm tables on 4/4 `*Base.dll`s, while the `.text` jump-table RVAs sit at completely different addresses in every DLL:

| Base DLL | `LzmaUncompress` | `WWWT` Stub | `tp_hash64` | 64-arm JT | 32-arm JT | 16-arm JT | 8-arm JT |
|---|---|---|---|---|---|---|---|
| `UAGameBase.dll` | `0x48BAE0` | `0x15B900` | `0x28A858` | `0x15ECE8` | `0x160AD8` | `0x1619C4` | `0x162134` |
| `GameLoaderBase.dll` | `0x45BD30` | `0x1575E0` | `0x25C588` | `0x159998` | `0x15B788` | `0x15C674` | `0x15CDE4` |
| `DeltaForce...Base.dll` | `0x4B0740` | `0x15CED0` | `0x1393F8` | `0x1601D8` | `0x161A18` | `0x162604` | `0x162BD4` |
| `VALORANT...Base.dll` | `0x4BE5A0` | `0x15DCE0` | `0x2C08F8` | `0x161BE8` | `0x1639D8` | `0x1648C4` | `0x165034` |

- **`tp_hash64` Dual Hash:** `FNV-1` (`0x811C9DC5`, prime `0x01000193`) `<< 32 | BKDR` (`0x83`) on 4/4 `*Base.dll`s.
- **Blob #2 TLV Header & Directory Constants:** `magic = (^0xBDCD2853, +0xDA640137)`, `count = (^0xECA953DC, +0xB6208BE5)`, `tag = raw - 0x7732FB8D`, `size = (^0xC9E70C3D, +0xF521095A)` on 4/4 builds, plus a byte-for-byte identical 258-byte Tag `0` config block.

Because `base_scanner.py` lifts the `WWWT` constants, `tp_hash64` parameters, and all four block decoders directly from whichever `*Base.dll` accompanies the target executable, the unpacker works **even if Tencent rotates those constants on a future game or patch** — no code changes required.

---

## 4. Deep Dive on the Eight Key Architectural Differences (and How One Unpacker Handles Them)

### 4.1 Code Section Transform Modes & Multi-Section `flag == 2`
TPShell64 does not assume a single `.text` transform across games:
- **Chunked `WWWT` LZMA1 (`GameLoader.exe`):** Small code sections (`0x2AF134` B) are compressed into `0x20000`-byte `WWWT` chunks (`raw_text[:5] == b"\xF8WWWT"`).
- **Single-section Linear-Counter XOR (`UAGame.exe`, `Delta Force`):** Large `.text` sections (`137.5 MB` and `362.7 MB`) are encrypted with per-build random `(K0, STEP)`.
- **Multi-section Linear-Counter XOR (`VALORANT`):** VALORANT marks **two** executable sections with `transform_flag == 2`: `Sec[0]` (`.text`, `VA=0x1000`) **and** `Sec[1]` (`.rodata`, `VA=0x0A0A7000`, `Chars=0x60000020`). Both lie on a single continuous RVA-page keystream (`STEP = 0x3068A84FE653525A`, `K0_rodata = (K0_text + 0xA0A6 * (STEP << 12)) mod 2^64`). In Blob #2 Tag `1`, the header field `num_sections` is `2` instead of `1`.

**Unified handling:** Instead of hardcoding section index `0` as `.text`, the unpacker loops over **every** section descriptor with `transform_flag == 2`, checks its leading 5 bytes for the derived `WWWT` magic (dispatching to chunked LZMA1 if present, else recovering `(K0, STEP)` independently from that section's own trailing zero padding, with a cross-section shared-`STEP` fallback if a secondary `flag == 2` section ever had zero padding too short to solve on its own).

### 4.2 Base DLL VM Section Naming (`.tvm0` vs. Renamed `.std`)
In `UAGameBase.dll`, `DeltaForceClient-Win64-ShippingBase.dll`, and `VALORANT-Win64-ShippingBase.dll`, TencentVM's section is named `.tvm0`. In `GameLoaderBase.dll`, all sections are masked as `.std`.

**Unified handling:** `find_vm_section()` never matches on section name. It selects the largest executable section (`Characteristics & IMAGE_SCN_MEM_EXECUTE`, `SizeOfRawData >= 0x100000`) after section `0`. This finds `.tvm0` on three DLLs and `.std` (`0x770000`) on `GameLoaderBase.dll` identically.

### 4.3 `FileAlignment` Differences (`0x200` vs. `0x1000`)
`UAGame.exe`, `GameLoader.exe`, and `DeltaForceClient-Win64-Shipping.exe` use standard `FileAlignment = 0x200`. `VALORANT-Win64-Shipping.exe` uses **`FileAlignment = 0x1000`** (4 KB raw section alignment), and sets `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0xC120`).

**Unified handling:** The PE64 rebuilder reads and preserves `pe.OPTIONAL_HEADER.FileAlignment` (`0x200` or `0x1000`) and `SectionAlignment` from the stock PE header rather than hardcoding `0x200`. All rebuilt raw offsets, raw sizes, `SizeOfHeaders`, and `IMAGE_DEBUG_DIRECTORY.PointerToRawData` updates respect the target binary's native `FileAlignment`.

### 4.4 Embedded `.tvm0` Inside the Game EXE & Augmented `DD[3]` (`EXCEPTION`)
- **`UAGame.exe` & `VALORANT`:** Both embed a build-time `.tvm0` section directly inside the game executable (`Sec[9]` in UAGame with 6 virtualized `.uasset` routines; `Sec[10]` in VALORANT with 7 virtualized routines). In both binaries, `DATA_DIRECTORY[EXCEPTION]` (`DD[3]`) does **not** point to `.pdata` — it points to an augmented `RUNTIME_FUNCTION` table inside `.tvm0` (`0x0C9FD000` in UAGame, `0x0EC0C000` in VALORANT) that replaces the original `.text` entries for those virtualized functions with their `.tvm0` unwind entries.
- **`GameLoader.exe` & `Delta Force`:** Neither embeds `.tvm0` in the EXE; `DD[3]` points directly to `.pdata` (which is already uncompressed `flag == 0` in both).

**Unified handling:** The unpacker keeps every original section described in `.std[N]+0x0000` (which automatically preserves `.tvm0` when present and strips only the trailing packer sections `Sec[meta_idx..end]`) and preserves `DD[3]` verbatim as long as it lies within the kept image bounds.

### 4.5 Presence vs. Absence of `.reloc` (`DD[5]`)
- **`UAGame.exe` & `VALORANT`:** Both have a `flag == 1` `WWWT`-compressed `.reloc` section (`6,446` blocks / `1,792,952` `DIR64` entries in UAGame; `7,192` blocks in VALORANT), while TPShell64 zeroed `DD[5]` in the packed header.
- **`GameLoader.exe` & `Delta Force`:** Neither binary has a `.reloc` section at all (`FileCharacteristics` has `IMAGE_FILE_RELOCS_STRIPPED` set; `DD[5] = 0:0`).

**Unified handling:** The unpacker searches the unpacked original sections for `.reloc`. Only when `.reloc` exists does it walk the relocation blocks, restore `DD[5] = (reloc_va, walked_size)`, clear `IMAGE_FILE_RELOCS_STRIPPED`, and enable `DYNAMIC_BASE`. When `.reloc` is absent, `DD[5]` remains `(0, 0)` and the original file flags are left untouched.

### 4.6 Strict OEP Disambiguation (Eliminating False-Positive Candidates)
Scanning `.text` for `sub rsp, 0x28; call <fn touching LoadConfig.SecurityCookie>; add rsp, 0x28; jmp <target>` produces:
- **1 candidate** on `UAGame.exe` (`0x03259AE8`) and `GameLoader.exe` (`0x000E28B8`).
- **2 candidates** on **Delta Force** (`0x0269A880` false positive vs. **`0x15706920`** true OEP) and **VALORANT** (`0x089B3A80` false positive vs. **`0x09C55D90`** true OEP), because both games contain an auxiliary wrapper that also calls `__security_init_cookie` before tail-jumping to an unrelated routine.

**Unified handling:** For every candidate, the OEP finder follows the `E9 <rel32>` jump target and verifies MSVC's canonical `__scrt_common_main_seh` prologue sequence within its first 48 bytes:
```asm
B9 01 00 00 00    mov  ecx, 1          ; __scrt_module_type::exe
E8 <rel32>        call __scrt_initialize_crt
84 C0             test al, al
```
That single check cleanly eliminates both false positives and yields **1 / 1 unique OEP on all four targets**.

### 4.7 Blob #2 Location, Extra TLV Tags, and Mixed-Block Tag 35 Streams
- **Location & TLS Hook:** On `UAGame`, `Delta Force`, and `VALORANT`, Blob #2 lives inside the EXE's metadata `.std` section right after the hijacked TLS stub, and **Tag `36`** supplies the 2 original TLS callback RVAs used to restore `DD[9]`. On `GameLoader.exe`, the packer did **not** hook TLS (`DD[9]` stays intact at `0x0031D080`), so there is no Blob #2 inside the EXE (it lives in `GameLoaderBase.dll` instead).
- **Extra Tags:** Delta Force adds **Tag `42`** (`0x15EFE` B) and uses an `SCS2`-prefixed Tag `2`, whereas UAGame and VALORANT carry 7 tags (`0, 1, 2, 35, 36, 40, 41`). Because the TLV parser decodes all `count` tags generically via `(tag, size)` and asserts `pos == len(buf)`, unknown tags like Tag `42` are preserved cleanly without crashing.
- **Mixed-Block Decoding (VALORANT Tag 35):** On UAGame, GameLoader, and Delta Force, Tag `35` (`*Base.dll`'s own IAT) is an exact multiple of `0x400` bytes (64-arm blocks only). On VALORANT, Tag `35`'s body is `0x10900` bytes = **`66 × 0x400` (64-arm) + `1 × 0x100` (16-arm)**. Implementing the exact cascading block dispatcher (`0x400 -> 0x200 -> 0x100 -> 0x80`, matching `*Base.dll`'s own `0x21A530` dispatcher) decodes VALORANT's Tag `35` cleanly (`17` DLLs / `455` imports).

### 4.8 Tight `.rdata` Tail Slack for In-Place `.idata` & Missing `jk98` Overlays
- **`.rdata` Tail Slack:** All four games wipe `.idata$2/$4/$6` at the tail of `.rdata`, and all four rebuilt Import Directories fit in-place — but the margins on Delta Force (`37 B` slack: `0x14FFB <= 0x15020`) and VALORANT (`26 B` slack: `0x7B46 <= 0x7B60`) are razor thin. The import rebuilder always verifies both `len(rebuilt_blob) <= available_bytes` and zero overlap with `.reloc`; if a future patch adds a few longer API names and overflows `.rdata` by even 1 byte, it automatically appends a clean read-only `.idata2` section instead of corrupting adjacent `.rdata` data.
- **Pre-Authenticode `jk98` Overlay:** `UAGame`, `GameLoader`, and `VALORANT` all have an 80-byte `jk98` footer between the last section and the PKCS#7 Authenticode signature, whereas **Delta Force** places PKCS#7 directly after `Sec[10]` with no `jk98` footer. Because the PE rebuilder reconstructs the output binary cleanly from the unpacked original sections and zeroes `DD[4]` (`SECURITY`), both layouts are handled identically with zero leftover overlay bytes.

---

## 5. Summary: Why One Unified Pipeline Works

Rather than branching on game names or build hashes, the unpacker drives every decision from structural facts present in the input binaries:

1. **Discover companion `*Base.dll`** from the packed EXE's single Import Descriptor (or `--base-dll`) and dynamically lift its `WWWT`, `tp_hash64`, and `64/32/16/8-arm` block decoder tables.
2. **Locate `.std[N]` metadata section** by its repeating `0x204`-byte section descriptor prefix, decode the original section headers, and strip `Sec[N..end]`.
3. **Unpack every section by its descriptor `transform_flag`** (`0` raw, `1` `WWWT` LZMA1, `2` `WWWT` chunked or linear-counter XOR64 — supporting 1, 2, or more `flag == 2` sections seamlessly).
4. **Decode Blob #1** with the cascading block decoder, resolve 100% of imports statically via `tp_hash64` + ordinals, and rebuild the Import Directory in-place in `.rdata` (with automatic `.idata2` fallback).
5. **Recover OEP, TLS, `.reloc`, `EXCEPTION`, and `FileAlignment` dynamically** from `LoadConfig`, Blob #2 Tag `36`, decoded `.reloc`, and the stock PE header.

Any new Unreal Engine or native x64 game packed with TPShell64 that follows this envelope will unpack out of the box.
