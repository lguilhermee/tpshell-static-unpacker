# Future Updates & Maintenance Field Guide

This guide is the practical playbook for keeping the TPShell64 unpacker working after game patches or major Tencent ACE / `TPShell64.dll` updates.

Because every build-varying value (block decoder tables, `WWWT` header constants, `tp_hash64` parameters, section descriptor magic, Blob #2 TLV size encoding, `.text` linear-XOR keys, OEP, TLS, and `.reloc`) is extracted dynamically at runtime, **routine game patches require zero code edits**. When Tencent does change a packer structure or obfuscation idiom, the built-in CLI toolkit pinpoints the exact failing layer and RVA in seconds.

---

## 1. Quick Triage Workflow After a Game Update

When a game updates, run these four commands before touching any source code:

### Step 1 — Run `inspect --deep` on the New Binary
`inspect` (alias `scan`) triages the packed PE and its companion `*Base.dll` without writing any output executable, reporting every dynamically recovered constant and flagging any broken pattern with its exact error and RVA:

```bash
python tpshell_unpacker.py inspect "<GameDir>\UAGame.exe" --deep
```

Useful flags:
- `--base-dll <path>` — explicitly pass the companion `*Base.dll` if it isn't in the same folder as the `.exe`.
- `--profile <file.json>` — test with a previously exported JSON crypto profile.
- `--deep` — also decrypts `flag == 2` code sections and tests dynamic OEP + TLS recovery.
- `--json <out.json>` / `--json-stdout` — machine-readable report for scripting or diffing.

If `inspect --deep` prints `Status: OK (all patterns valid)`, unpack directly:

```bash
python tpshell_unpacker.py unpack -i "<GameDir>\UAGame.exe" -o "output\UAGame_unpacked.exe" --dump-profile "profiles\uagame_new.json" -r "output\UAGame_manifest.json"
```

*(Backwards compatibility: omitting the `unpack` subcommand and passing `-i` / `-o` directly also dispatches to `unpack`.)*

### Step 2 — Extract & Archive the New `*Base.dll` Profile
Keep a small library of extracted JSON profiles from working builds so you can diff future updates in one command:

```bash
python tpshell_unpacker.py extract-profile "<GameDir>\UAGameBase.dll" -o "profiles\uagame_2026_12.json"
```

Useful flags:
- `-o / --output <file.json>` — write portable JSON profile.
- `--json-stdout` — print the full profile JSON directly to stdout.

### Step 3 — Diff Old vs. New Builds with `diff-builds`
`diff-builds` auto-dispatches based on file extensions:
- **`.json` vs `.json`** — compares two extracted crypto profiles (highlights changed `WWWT` constants, changed `tp_hash64` multipliers, any mutated `64/32/16/8-arm` decoder entry, changed Blob #2 TLV parameters, and RVA shifts).
- **`.dll` vs `.dll`** — scans both `*Base.dll` builds on the fly and diffs their lifted crypto profiles directly.
- **`.exe` vs `.exe`** — diffs two PE executables (section count/layout changes, header diffs, Data Directory diffs, added/removed DLLs and import counts).

```bash
# Diff two *Base.dll builds directly
python tpshell_unpacker.py diff-builds "old\UAGameBase.dll" "new\UAGameBase.dll"

# Diff two cached JSON profiles
python tpshell_unpacker.py diff-builds "profiles\uagame_old.json" "profiles\uagame_new.json" --json "diff_report.json"

# Diff two unpacked EXEs (e.g. before vs after a game patch)
python tpshell_unpacker.py diff-builds "old\UAGame_unpacked.exe" "new\UAGame_unpacked.exe"
```

### Step 4 — Verify the Unpacked Executable
`unpack` runs full post-build verification automatically (unless `--no-self-check` is passed). You can also run the standalone verifier against any unpacked PE at any time:

```bash
python tpshell_unpacker.py verify "output\UAGame_unpacked.exe" --game-dir "<GameDir>"
```

Useful flags:
- `--game-dir <dir>` — original game binary directory so game-local DLL exports are checked alongside `System32`.
- `--dll-dir <dir>` — additional DLL export search directory (repeatable).
- `--skip-exports` — skip on-disk DLL export table verification (useful when inspecting a binary on a machine without the full game installed).
- `--skip-load-library` — skip the Win32 `LoadLibraryExW` image-mapping check (e.g. on Linux/macOS).
- `--json <out.json>` / `--json-stdout` — save or print full verification metrics.

`verify` checks:
- `pefile` structural parse (`0` warnings) and RFC1071 PE `CheckSum`,
- `FileAlignment` / `SectionAlignment` consistency and zero remaining `.std` packer sections,
- cleared `DD[4]` (`SECURITY`) and zero remaining `*Base.dll` / `TPShell64` strings or imports,
- `.reloc` bounds (`0` OOB, `0` overlaps with `.idata` or IAT),
- OEP MSVC thunk disassembly (`sub rsp, 0x28; call; add rsp, 0x28; jmp`),
- TLS callback RVAs, on-disk export table resolution, and Windows `LoadLibraryExW` image mapping.

---

## 2. What Survives Automatically vs. What Could Break

| Change in a Future Update | Handled Automatically? | Why / How |
|---|---|---|
| Game patch (new `.text` code, new OEP, new TLS, new imports, new `.reloc`) | **Yes** | Every offset, key, OEP, TLS directory, and import is recovered dynamically from the input PE. |
| New random `.text` XOR `K0` / `STEP` | **Yes** | Solved mathematically from trailing alignment zero padding (`recover_text_xor_keys`). |
| Rotated `WWWT` header XOR/ADD constants or magic | **Yes** | `base_scanner.py` lifts `(props, uncomp, comp)` directly from `*Base.dll` and derives the 5-byte magic automatically. |
| Rotated `64/32/16/8-arm` block decoder offsets or affine-XOR chains | **Yes** | `base_scanner.py` scans `.text` jump tables and lifts every arm from mutated x64 automatically. |
| Rotated `SEC_DESC_MAGIC` (`0x7AF3A8F5`) or `BLOB_INNER_MAGIC` | **Yes** | Discovered dynamically from offset `0` of the metadata `.std` section and validated against decoded `IMAGE_SECTION_HEADER` invariants. |
| Rotated Blob #2 TLV constants (`tag_base`, `size_xor`, `size_add`) | **Yes** | `parse_blob2_tlv` includes a bit-by-bit structural solver anchored on Tag `0` (`0x102`), Tag `1`, Tag `36`, Tag `40` (`jk98`), Tag `41`, and the exact grand sum `pos == len(buf)`. |
| Renamed `*Base.dll` VM section (`.tvm0` -> `.std` / random name) | **Yes** | `find_vm_section()` selects by executable flag + size, never by section name. |
| Rebuilt `.idata` exceeds tight `.rdata` tail slack (26–38 B on VALORANT/DF) | **Yes** | Automatically falls back to appending a clean read-only `.idata2` section. |
| New opaque-jump idiom inside mutated x64 arms | **Needs small fix** | Update `MutatedCodeTracer.trace()` in `src/base_scanner.py`. |
| Block decoders or `WWWT` wrapper moved into TVM bytecode (virtualized) | **Needs fallback** | See Section 3.2 (devirtualize with `tvm-devirt` or extract via offline emulation). |
| New `.text` cipher (replacing linear-counter XOR) | **Needs analysis** | See Section 3.3 (IDA / Sogen WHP trace). |
| Missing DLL on host during `tp_hash64` import resolution | **Pass `--dll-dir`** | Point `--dll-dir` at the game's `Binaries\Win64` or `Engine\Binaries` folder. |

---

## 3. Diagnostic Playbook: Fixing Each Failure Mode

Below is the exact remediation workflow for every error message `inspect` or `unpack` can emit after a major TPShell64 update.

### 3.1 `base_scanner.py` Fails to Lift Block Decoders or `WWWT` Constants

**Symptoms:**
- `Incomplete block decoder scan in *Base.dll: found [...]-arm tables`
- `Could not locate LzmaUncompress anchor in *Base.dll .text`
- `Failed to extract WWWT constants from *Base.dll`

**How to fix in 5–10 minutes:**
1. **If `LzmaUncompress` anchor failed:** Open `*Base.dll` in IDA Pro, search `.text` for the LZMA SDK property check `cmp r8d, 5` (`41 83 F8 05`) or the string/constant `0x400` / `0x800` range-decoder init (`LzmaDec_DecodeToBuf`), locate `LzmaUncompress`, and add its new prologue signature to `_find_lzma_uncompress()` in `src/base_scanner.py`.
2. **If `WWWT` or block decoder arms stopped lifting:**
   - Jump to the single xref to `LzmaUncompress` inside `.tvm0` (or jump to the first entry of a `64`-entry `.text` RVA switch table).
   - Check whether the code is still **mutated x64** with a new opaque jump pattern (for example, `sub reg, imm` + `ror` or a stack-based `lea`/`push`/`ret` transfer). If so, extend `MutatedCodeTracer.trace()` in `src/base_scanner.py` to track that instruction idiom.
   - Check whether the block decoder arms switched registers (e.g., reading `[rdx + src_off]` instead of `[rcx + src_off]` or storing to `[r9]` instead of `[r8]`). Update `_lift_decoder_arm()` accordingly.

### 3.2 If Tencent Virtualizes the Block Decoders or `WWWT` Wrapper into TVM Bytecode

Right now, `WWWT` and the `64/32/16/8-arm` block decoders are mutated x64, while Blob #2's TLV parser is TVM-virtualized. If a future TPShell64 update moves the block decoders or `WWWT` wrapper into full TencentVM bytecode:

1. **Devirtualize statically with `tvm-devirt` (preferred):**
   - Identify the `.text` `E9 <rel32>; CC` thunk for the target routine (`WWWT` wrapper via `LzmaUncompress` xref, or the `0x400`/`0x200` dispatcher).
   - Run `tvm-devirt` against `*Base.dll` (passing `--vm-section .std` if the VM section is renamed) targeting that thunk RVA to recover lowered IR / clean x64.
   - Extract the lifted constants/arms into a JSON profile and pass it via `--profile <custom.json>` while updating the scanner.
2. **Or recover the tables via black-box emulation:**
   - Because each block decoder is a pure stateless function `decode(in_buf, out_buf)` taking 1024/512/256/128 bytes and producing 64/32/16/8 dwords, feeding a small set of chosen input blocks (all-zeros, single-bit flips, and incremental markers) into the decoder routine under Unicorn or Sogen WHP immediately reveals both `src_off` (via single-dword perturbation) and the exact affine-XOR map per output dword — without even needing to read the VM handlers.

### 3.3 If `.text` Encryption Changes (or Trailing Zero Padding Disappears)

**Symptoms:**
- `Trailing section padding does not follow linear XOR counter`
- `Not enough trailing alignment padding to recover .text XOR key`

**Diagnostic steps:**
1. **Check whether `VirtualSize == SizeOfRawData` (no zero padding):**  
   Inspect the last 64 bytes of the packed `.text` section. If the cipher is still linear-counter XOR64 but `VirtualSize` happened to land on a `0x200` (or `0x1000`) boundary, scan `.text` for 16+ byte runs of `0xCC` inter-function padding, XOR consecutive aligned qwords with `0xCCCCCCCCCCCCCCCC`, and check whether their difference mod `2^64` has a sharp modal peak — that peak is `STEP`.
2. **If the cipher itself changed (e.g., ChaCha20, AES-CTR, RC4, or per-page key table):**
   - Run the packed executable offline under **Sogen WHP** (never execute unknown anti-cheat binaries natively without isolation) and hook `NtProtectVirtualMemory`.
   - Watch the exact `RWX -> RW- -> R-X` transition sequence on `.text` (TPShell64 unpacks `.text` in shuffled page order immediately after decompressing the `WWWT` sections and right before restoring the PE section names at `+0x0`).
   - Stop right when the PE header returns to `R--` (before the runtime anti-cheat module loads and installs its `E8` inline hooks!) and dump the clean decrypted `.text`.
   - Diff the dumped `.text` against the packed on-disk `.text` to identify the new cipher structure, or break on the write instruction touching `.text` page 0 to pinpoint the new decryption routine inside `*Base.dll`.

*(Tip for Sogen WHP on ACE titles: enable elevated token emulation so `*Base.dll`'s `NtQueryInformationToken` check does not abort with error `1223`, and enable synthetic firmware/ACPI OEM scrubbing if running all the way past IAT resolution to OEP so `*Base.dll`'s anti-VM registry probe on `HARDWARE\ACPI\DSDT\MSFTVM` passes cleanly.)*

### 3.4 If `tp_hash64` Leaves Unresolved Imports

**Symptoms:**
- `Failed to resolve N / M imports via tp_hash64 export scan`

**Check in order:**
1. **Missing game-local DLL:** Most unresolved imports are simply a custom game DLL living in a sibling directory (e.g. `Engine\Binaries\ThirdParty\...`). Pass `--dll-dir "<path>"` (repeatable) pointing at the game's root or binaries folder.
2. **Windows API-set or forwarder mismatch:** If a new Windows SDK version introduces a new `api-ms-win-*` umbrella or forwards an API into a different host DLL, check which DLL exports that symbol on your host and add it to `_FORWARDER_FALLBACKS` or `_find_dll()` in `src/import_rebuilder.py`.
3. **Rotated hash constants:** Run `tpshell_unpacker.py extract-profile <*Base.dll>` and compare `fnv_init`, `fnv_prime`, and `bkdr_mul`. If `scan_tp_hash64()` failed because Tencent switched hash algorithms (e.g., FNV-1a or xxHash), search `*Base.dll` `.text` for the PEB `InLoadOrderModuleList` / Export Directory (`+0x88`) walker to read the new hash function directly.

### 3.5 If OEP or TLS Dynamic Recovery Fails

**Symptoms:**
- `Expected 1 unique MSVC OEP candidate ... found 0` (or `> 1`)
- `Could not find TLS callback VA array in .rdata`

**How to resolve:**
- **OEP (`0` candidates):** A future game compiled with Clang/LLVM, a newer MSVC CRT revision, or custom `/ENTRY:` may alter the 18-byte `WinMainCRTStartup` thunk or `__scrt_common_main_seh` prologue. Locate `LoadConfig.SecurityCookie` (`DD[10] + 0x58`), find all xrefs to `SecurityCookie` in unpacked `.text` (there are only a handful — `__security_init_cookie` is the one checking against `0x00002B992DDFA232`), and inspect its callers to update `find_msvc_oep_rva()` in `src/pe_rebuilder.py`.
- **OEP (`> 1` candidates):** Inspect the disassembly of each candidate's `jmp` target (printed in the error message) and tighten the `__scrt_common_main_seh` matcher.
- **TLS:** Check `inspect --deep` to confirm Blob #2 **Tag `36`** decoded valid `.text` callback RVAs. If the game has `0` original TLS callbacks (count `0`) or if Tencent changed Tag `36`'s tag number, inspect the Blob #2 tag list reported by `inspect` to locate the new tag ID containing the callback RVA array.

---

## 4. Reference CLI Cheat Sheet

```bash
# 1. Triage a new packed binary (fast check, no files written)
python tpshell_unpacker.py inspect "<GameDir>\Target.exe" --deep

# 2. Unpack statically and remove *Base.dll dependency
python tpshell_unpacker.py unpack -i "<GameDir>\Target.exe" -o "output\Target_unpacked.exe" -r "output\Target_manifest.json"

# 3. Unpack using an explicit *Base.dll or cached JSON profile
python tpshell_unpacker.py unpack -i "Target.exe" -o "Target_unpacked.exe" --base-dll "TargetBase.dll" --dump-profile "profile.json"
python tpshell_unpacker.py unpack -i "Target.exe" -o "Target_unpacked.exe" --profile "profile.json" --dll-dir "<GameDir>"

# 4. Extract a *Base.dll crypto profile for archival / diffing
python tpshell_unpacker.py extract-profile "<GameDir>\TargetBase.dll" -o "profiles\target_v1.json"

# 5. Diff two builds (profiles, *Base.dlls, or EXEs)
python tpshell_unpacker.py diff-builds "old\TargetBase.dll" "new\TargetBase.dll"
python tpshell_unpacker.py diff-builds "profiles\target_v1.json" "profiles\target_v2.json"
python tpshell_unpacker.py diff-builds "old\Target_unpacked.exe" "new\Target_unpacked.exe"

# 6. Independently verify an unpacked executable
python tpshell_unpacker.py verify "output\Target_unpacked.exe" --game-dir "<GameDir>"
```
