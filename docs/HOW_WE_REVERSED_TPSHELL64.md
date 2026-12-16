# How We Reversed TPShell64 (Tencent ACE Packer)

This document walks through the complete reverse engineering of Tencent's **TPShell64** (`.std`) outer packer as deployed on 64-bit Windows Unreal Engine titles such as *Arena Breakout: Infinite* (`UAGame.exe` / `GameLoader.exe`), *Delta Force* (`DeltaForceClient-Win64-Shipping.exe`), and *VALORANT China* (`VALORANT-Win64-Shipping.exe`).

Rather than presenting only the final constants, the goal here is to document **the exact investigative sequence**: what stood out in the initial PE triage, how disk-vs-memory diffs isolated every protection layer, how each cipher and container was broken, and how to re-locate every piece when a future game update rotates constants or alters the packer layout.

---

## 1. Starting Point & Initial PE Triage

Opening a packed binary such as `UAGame.exe` in a PE viewer immediately surfaces four telltale signatures of TPShell64:

1. **Every section is renamed to `.std`.**  
   In `UAGame.exe`, all 13 sections carry the literal name `.std` — ten original game sections followed by three packer-appended sections (`Sec[10..12]`). Even though the names are wiped, the `VirtualAddress`, `VirtualSize`, and `Characteristics` still betray the underlying MSVC x64 layout (an executable `.text` at `0x1000`, a large read-only `.rdata`, read-write `.data`, etc.).
2. **A single static import: `<Target>Base.dll` by ordinal `#1`.**  
   `DATA_DIRECTORY[IMPORT]` points deep inside the first appended `.std` section (`Sec[10]` at `0x0D03FB77` in `UAGame.exe`). There is only one `IMAGE_IMPORT_DESCRIPTOR`, importing ordinal `#1` from a companion DLL (`UAGameBase.dll`, `GameLoaderBase.dll`, `DeltaForceClient-Win64-ShippingBase.dll`, or `VALORANT-Win64-ShippingBase.dll` — internally built as `TPShell64.dll` with export name `NewDllEntry`). `DATA_DIRECTORY[IAT]` and `DATA_DIRECTORY[BASERELOC]` are both zeroed (`0, 0`).
3. **A two-instruction, 10-byte EntryPoint stub.**  
   `AddressOfEntryPoint` points inside `.std[N]` right after the single import descriptor:
   ```asm
   sub  rsp, 0x28
   call qword ptr [rip - 0x66]    ; calls <Target>Base.dll@1 (never returns)
   ```
   No arguments are passed in `rcx`/`rdx`/`r8`/`r9`. The companion DLL locates the host executable during `DllMain` via `PEB->ImageBaseAddress`, unpacks the host in-place inside `@1`, restores the initial thread stack frame (`[rsp] == kernel32!BaseThreadInitThunk + 0x17`), and tail-jumps directly to the real `WinMainCRTStartup`.
4. **A hijacked `IMAGE_TLS_DIRECTORY64` stub (on large game clients).**  
   `DATA_DIRECTORY[TLS]` points immediately after the 10-byte entry point stub (`0x0D03FBCD` in `UAGame.exe`), with a single callback array entry pointing to a 15-byte trampoline:
   ```asm
   ff 25 01 00 00 00   jmp qword ptr [rip + 1]   ; reads inline qword at +7
   c3                  ret                        ; initial on-disk target (safe no-op)
   dq <target_va>                                 ; disk: points to the `ret` above
                                                  ; runtime: patched to *Base.dll TLS dispatcher
   ```
   Before unpacking completes, Windows calls this TLS callback during process startup and immediately hits `ret`. Once `*Base.dll` finishes unpacking, it patches the inline qword to point into its own TLS dispatcher inside `*Base.dll`, which forwards future `DLL_THREAD_ATTACH`/`DETACH` notifications to the game's original TLS callbacks (and simultaneously monitors injected threads).

Checking the raw file tail also reveals a small pre-Authenticode footer on most builds (`UAGame.exe`, `GameLoader.exe`, `VALORANT-Win64-Shipping.exe`): an 80-byte (`0x50`) integrity block starting with ASCII `"jk98"` (`6A 6B 39 38`), a 32-bit timestamp, `0x89ABCDEF`, `0x00000040`, and a 64-byte digest, followed immediately by the standard PKCS#7 Authenticode certificate (`DATA_DIRECTORY[SECURITY]`).

---

## 2. Establishing Ground Truth: Disk vs. Runtime Image & Offline Emulation

Before reversing the 27–82 MB virtualized `*Base.dll` blindly, the fastest way to map what TPShell64 actually transforms is to diff the stock on-disk PE against a clean unpacked image (captured either from live memory or via an offline Windows Hypervisor Platform emulator such as Sogen WHP).

Running a page-by-page diff on `UAGame.exe` (`218,632,192` bytes mapped, 13 sections) immediately partitions the entire executable into four clean buckets:

| Section Bucket | `UAGame.exe` Sections | Disk vs. Unpacked Diff | Packing Mechanism |
|---|---|---|---|
| **Encrypted Code** | `Sec[0]` (`.text`) | 33,569 / 33,569 pages differ; entropy drops `7.996 -> 6.696` | 64-bit page-indexed linear-counter XOR |
| **Compressed Data/Tables** | `Sec[3,4,5,6,8]` (`.pdata`, `.msvcjmc`, `.rodata`, `_RDATA`, `.reloc`) | All begin with `F8 57 57 57 54` (`\xF8WWWT`) on disk | `WWWT` 16-byte header + raw LZMA1 stream |
| **Plaintext / Kept Verbatim** | `Sec[1,2,7,9]` (`.rdata`, `.data`, `.rsrc`, `.tvm0`) | `.rsrc` & `.tvm0`: **0 bytes differ**; `.rdata`: only 4 IAT pages change; `.data`: pristine static initializers on disk | Unpacked verbatim (except `.rdata` IAT / `.idata`) |
| **Packer Envelope** | `Sec[10,11,12]` (`.std`) | Metadata descriptors, Blob #1, EP/TLS stub, Blob #2, zero scratch, relocated `RSDS` | **Strip completely** |

Three critical discoveries came out of this ground-truth diff — and all three explain why **pure-static unpacking is strictly cleaner than dumping live memory**:

### 2.1 `.tvm0` Inside the Game EXE Must Be Kept
At first glance, seeing a 9.5 MB `.tvm0` section (`Sec[9]`, `0x0C681000..0x0D014000`) inside `UAGame.exe` (and `Sec[10]`, `0x0E80B000..0x0F293000` in `VALORANT-Win64-Shipping.exe`) might tempt you to strip it as anti-cheat bloat. Diffing and cross-referencing proved the opposite:
- **0 bytes differ** between stock disk and runtime across all 2,451 pages of `UAGame.exe`'s `.tvm0`, and it contains **0 references** to `UAGameBase.dll` or `.std`.
- Exactly **6 `.text` functions** in `UAGame.exe` (7 in VALORANT) are build-time virtualized into `.tvm0` via `E9 <rel32>; CC...` stubs. In `UAGame.exe`, those 6 routines are called directly by the Unreal Engine `.uasset`/`.umap` loader (checking package magic `0x9E2A83C1` and custom encrypted package tags) to decrypt game asset headers.
- Even more importantly, `DATA_DIRECTORY[EXCEPTION]` points into `.tvm0` (`0x0C9FD000`, size `0x615FC0`, 531,792 entries), which is an augmented copy of `.pdata` where those 6 `.text` entries are swapped for their `.tvm0` unwind records (whose `UNWIND_INFO` lives at the tail of `.tvm0`). Stripping `.tvm0` or blindly repointing `DD[3]` to `.pdata` breaks both `.uasset` loading and SEH unwinding for those functions.

### 2.2 Live Dumps Are Dirty: 4 Inline `.text` Hooks and 1,123 IAT Trampolines
Comparing our statically decrypted `.text` (and a pre-ACE offline Sogen WHP snapshot stopped right after `UAGameBase.dll` restores PE headers) against a live in-lobby memory dump revealed two layers of runtime contamination that live dumpers inherit:
1. **4 runtime 5-byte `E8` inline hooks in `.text`:** Out of `17,187,264` qwords in `UAGame.exe`'s 137.5 MB `.text`, `17,187,258` matched bit-for-bit. The **only 4 differences** in the entire code section were 5-byte `E8 <rel32>` CALL detours installed after unpacking (`0x0181CF34`, `0x01924668`, `0x01E13798`, `0x022FEC34`) jumping out to external shellcode pages at `0x100000000..0x100003000`. Decrypting `.text` directly from disk recovers 100% clean, unhooked function prologues automatically.
2. **1,123 of 1,553 IAT slots are redirected to low-VA shellcode trampolines:** In the live dump, only 430 of `UAGame.exe`'s 1,553 IAT slots (`0x08322000..0x08325250`, 57 DLL groups) point directly to `0x7FFE*` DLLs (mostly `api-ms-win-crt-*`, `MSVCP140`, and forwarded APIs). The other **1,123 slots (72.3%)** point to dynamically allocated low-VA memory outside any PE module (`0x1D5200C1..0x1D5D58F1`):
   ```asm
   ; Stage 1 (pointed to by IAT slot):
     ff 25 09 00 00 00       jmp qword ptr [rip + 9]   ; -> Stage 2
     <9 random junk bytes>
     dq <stage2_va>

   ; Stage 2 (0x50 bytes):
     mov [rsp+0x20], r9  ; mov [rsp+0x18], r8 ; mov [rsp+0x10], rdx ; mov [rsp+0x08], rcx
     sub rsp, 0x28
     lea rdx, [rsp+0x20]
     mov dword ptr [rdx], 0x952F1CD4                   ; encoded slot tag
     mov rcx, [rsp+0x28]                               ; return address / caller check
     call qword ptr [rip + 0x1A]                       ; -> *Base.dll TVM resolver
     add rsp, 0x28
     ; restore r9, r8, rdx, rcx
     push rax                                          ; RAX = real target API VA
     ret
   ```
   A live memory dump cannot resolve those 1,123 slots with standard module-export scanners without executing or devirtualizing every trampoline.

### 2.3 Original `.idata$2/$4/$6` in `.rdata` Is Randomly Wiped — Not Encrypted
On disk, TPShell64 leaves the original IAT slots (`.idata$5`, `0x08322000..0x08325250`) holding their original `IMAGE_THUNK_DATA64` values (Hint/Name RVAs `0x0AED23B8..0x0AEE0640` and ordinal flags `0x800000000000xxxx`). Naturally, our first hypothesis was that `.idata$2` (descriptors), `.idata$4` (ILT), and `.idata$6` (Hint/Name strings) at the tail of `.rdata` (`0x0AECECDC..0x0AEE0648`) were encrypted in-place.

Four quick statistical and physical tests disproved that hypothesis completely:
- **Zero-boundary preservation with uniform random bodies:** The 20-byte null descriptor (`.idata$3`), all 57 null ILT terminators, and all 1,489 string `\0` terminators remained `0x00`, while every non-zero byte followed a flat uniform distribution (`256/256` distinct byte values at `hint[0]`, `hint[1]`, `str[0]`, `str[1]`; `5` zero bytes in 1,140 B of `.idata$2` vs. 4.5 expected by pure chance).
- **Duplicate ordinals hold uncorrelated garbage:** Slots in `.idata$5` with identical ordinal `0x8000000000000003` corresponded to completely unrelated 64-bit random values in `.idata$4` (`0x3BB90FB4A27A7C4F`, `0x93E60978A58B3D20`, `0xE43677DA2F588A6D`).
- **Length contradiction:** In `GameLoader.exe`, `IAT[0]` (`0x36549A`) resolves to `advapi32.dll!LookupPrivilegeValueW` (21 characters + 2-byte hint + NUL = 24 bytes), yet `IAT[1]` (`0x3654AA`) starts only **16 bytes** later.
- **Unmodified at runtime:** `.rdata[0x0AECECDC..0x0AEE0648]` has 0 byte differences between stock disk and live memory.

That ruled out `.rdata` as a source of import names and focused our attention squarely on the metadata section `.std[N]` — specifically the two compressed `WWWT` blobs (`Blob #1` and `Blob #2`) and the `N × 0x204` table at `.std[N]+0x0000`.

---

## 3. Cracking Each Protection Layer Step-by-Step

### Layer 1: `.text` Qword Linear-Counter XOR (and Chunked `WWWT` Mode)

TPShell64 protects `flag == 2` code sections in one of two modes:

1. **Chunked `WWWT` LZMA1** (used on smaller executables like `GameLoader.exe`): `.text` begins directly with the 5-byte `WWWT` magic (`F8 57 57 57 54`) and is split into fixed-stride (`0x20000` = 128 KB) LZMA1 chunks. Decompressing each chunk at stride `0x20000` and concatenating recovers `.text` bit-for-bit (`22` chunks in `GameLoader.exe`, 0 diffs vs. live dump).
2. **64-bit Page-Indexed Linear-Counter XOR** (used on large 100–350 MB UE4/UE5 binaries like `UAGame.exe`, `DeltaForce`, and `VALORANT`): Every 8-byte aligned qword at 4 KB page index `p` and qword-within-page index `q` (`0..511`) is XORed with a 64-bit linear counter:
   ```python
   page_step = (STEP << 12) & 0xFFFFFFFFFFFFFFFF
   key(p, q) = (K0 + p * page_step + q * STEP) & 0xFFFFFFFFFFFFFFFF
   plain[p, q] = enc[p, q] ^ key(p, q)
   ```
   Notice that `page_step = STEP * 0x1000 (mod 2^64)`, which is equivalent to `key(rva_page, q) = (base_seed + (rva_page + q) * STEP) mod 2^64`.

**Why we don't even need `*Base.dll` to recover `K0` and `STEP`:**  
TPShell64 encrypts `.text` in-place across its **full `SizeOfRawData`**, including the file-alignment zero padding between `VirtualSize` and `SizeOfRawData`. Every aligned qword in `[align_up(VirtualSize, 8) .. SizeOfRawData)` has plaintext `0x0000000000000000`, so its ciphertext **is** the raw keystream `key(last_page, q)`.

Taking consecutive ciphertext qwords `c[0], c[1], ..., c[k]` inside the last 4 KB page:
1. Every consecutive difference `(c[i+1] - c[i]) mod 2^64` is identically **`STEP`**. (In `UAGame.exe`, `0x08320CB8..0x08320E00` provides 41 aligned padding qwords — **40/40 unanimous votes** for `STEP = 0x3E0B3947FB859D6C`.)
2. Back-computing from the first sampled padding qword at `(last_page_idx, q_idx0)` immediately recovers `K0`:
   ```python
   K0 = (c[0] - last_page_idx * ((STEP << 12) & MASK64) - q_idx0 * STEP) & MASK64
   ```
3. As a built-in zero-false-positive sanity check, decrypting the partial boundary qword overlapping `VirtualSize` must produce `0x00` for all trailing bytes `[VirtualSize .. align_up(VirtualSize, 8))`.

**Multi-section `flag == 2` discovery (VALORANT China):**  
In `VALORANT-Win64-Shipping.exe`, *two* executable sections carry `transform_flag == 2`: `Sec[0]` (`.text`, `VA=0x00001000`) and `Sec[1]` (`.rodata`, `VA=0x0A0A7000`, `VSize=0x790`, `RawSize=0x1000`). Both have trailing zero padding, so running the exact same key recovery independently on each section recovers:
- `.text`: `K0 = 0xE1B704DC029BB5CE`, `STEP = 0x3068A84FE653525A`
- `.rodata`: `K0 = 0xD2F33BB3FD0175CE`, `STEP = 0x3068A84FE653525A`

Checking the math confirms `0xD2F33BB3FD0175CE == (0xE1B704DC029BB5CE + 0xA0A6 * (STEP << 12)) mod 2^64` — both sections share a single continuous RVA-page keystream.

*(Fallback note: if a future build ever had `VirtualSize == SizeOfRawData` with fewer than 16 bytes of trailing zero padding, the exact same difference trick works on any long run of `0xCC` int3 inter-function padding inside `.text` by XORing candidate ciphertext qwords with `0xCCCCCCCCCCCCCCCC` and taking the mode of consecutive differences.)*

---

### Layer 2: The `WWWT` (`F8 57 57 57 54`) LZMA1 Container

Every compressed section (`flag == 1`) and both `.std[N]` metadata blobs begin with the 5-byte signature `F8 57 57 57 54` (`\xF8WWWT`), followed by 11 more header bytes and high-entropy data at `+0x10`.

To decode the 16-byte header without guessing:
1. We scanned `UAGameBase.dll`'s native `.text` for standard compression libraries and immediately found the LZMA SDK's `LzmaUncompress` wrapper at `RVA 0x48BAE0` (identifiable by its standard x64 stack frame `48 83 EC 68 48 8B 84 24 A0 00 00 00 48 89 44 24 40 48 8D 44 24 50` and nearby `LzmaProps_Decode` `cmp r8d, 5`).
2. Scanning `.tvm0` for `E8 <rel32>` calls targeting `0x48BAE0` returned **one unique caller** (`RVA 0x146E883`), entered via a `.text` jump stub at `0x15B900`.
3. Crucially, the caller body (`0x146E4D5..0x146E883`) was **not** bytecode-virtualized inside TencentVM — it was plain x64 code split by opaque indirect jump trampolines (`movabs reg, imm64; add reg, imm32; jmp reg` and `lea reg, [rip+disp]; lea reg, [reg+disp]; jmp reg`).
4. Folding those opaque jumps revealed the exact 16-byte header decoding right before `call LzmaUncompress`:

```python
# Header bytes [0..4]: 5-byte LZMA1 properties
#   F8 57 57 57 54  -->  5D 00 00 00 01  (lc=3, lp=0, pb=2, dict=16 MB)
props       = bytes(((hdr[i] ^ 0x6E) + 0xC7) & 0xFF for i in range(5))
# Header bytes [5..7]: flags/padding (0x00/0x01, 0x00, 0x00)
u_raw, c_raw = struct.unpack_from("<II", hdr, 8)
uncomp_size = ((u_raw ^ 0x8A0568C1) + 0x387C84A4) & 0xFFFFFFFF
comp_size   = ((c_raw ^ 0x91B06540) + 0xBE306FC0) & 0xFFFFFFFF

# Payload at +0x10..+0x10+comp_size is a raw LZMA1 stream (standard FORMAT_ALONE):
lzma_alone  = props + struct.pack("<Q", uncomp_size) + blob[16 : 16 + comp_size]
plain       = lzma.decompress(lzma_alone, format=lzma.FORMAT_ALONE)
```

Notice why the magic bytes are `F8 57 57 57 54` in the first place: it isn't an arbitrary ASCII tag — it is literally the standard 5-byte LZMA1 property header (`5D 00 00 00 01` for `lc=3, lp=0, pb=2, dict=16 MB`) passed through the inverse transform `((p - 0xC7) & 0xFF) ^ 0x6E`! That gives our dynamic `*Base.dll` scanner a self-deriving magic check: once it lifts `(props_xor, props_add)` from any `*Base.dll`, it computes the expected 5-byte magic automatically.

Decompressing all five `flag == 1` sections of `UAGame.exe` (`.pdata`, `.msvcjmc`, `.rodata`, `_RDATA`, `.reloc`) produced **0 differing bytes** against the live memory dump across every single byte.

---

### Layer 3: `std::minstd_rand(1)` Chaff & Affine-XOR Block Decoders (`64/32/16/8-arm`)

Decompressing Blob #1 (`0xD015428 -> 0x39400` bytes in `UAGame.exe`) and inspecting the `10 × 0x204`-byte section descriptor records at `.std[10]+0x0000` initially looked like opaque encrypted data — until one recurring 32-bit dword jumped off the hex dump: **`0x0000BC8F` (`48271`)**, followed a few dwords later by `0x0AE257E2`, `0x4CF91F46`, `0x7220517D`, `0x7BE5F8F1`.

`48271` is the multiplier of C++11's **`std::minstd_rand`** Lehmer PRNG (`x_{n+1} = (48271 * x_n) mod 2147483647`, seeded with `1`).

Checking the chaff positions across both `UAGame.exe` and `GameLoader.exe` revealed that TPShell64 packs metadata into fixed power-of-two blocks (`1024 B -> 256 B`, `512 B -> 128 B`, `256 B -> 64 B`, `128 B -> 32 B`) where **75% of every block is chaff/padding** and the remaining 25% of real dwords are scattered across fixed per-index offsets and each transformed by a short chain of 32-bit `xor`/`add`/`sub` operations.

Even better, when we searched `*Base.dll` for the decoder routines, we discovered a huge structural gift:
- In every `*Base.dll` (`UAGameBase`, `GameLoaderBase`, `DeltaForceBase`, `VALORANTBase`), the block decoders (`0x15E240` 64-arm, `0x160590` 32-arm, `0x161730` 16-arm, `0x161FE0` 8-arm in `UAGameBase.dll`) are compiled as **switch statements whose contiguous 32-bit RVA jump tables sit directly in native `.text`** (`64`, `32`, `16`, and `8` entries respectively)!
- Every entry in those jump tables points into the VM section (`.tvm0`, or renamed `.std` in `GameLoaderBase.dll`), and just like the `WWWT` decoder, **every arm is mutated x64 — NOT bytecode-virtualized**.
- Each decoder arm reduces to a clean linear slice once opaque jumps are folded:
  ```asm
  mov  eax, dword ptr [rcx + <src_off>]   ; read real dword at fixed scattered offset
  xor  eax, <imm1>                        ; 2 to 4 affine-XOR ops (xor / add / sub)
  add  eax, <imm2>
  xor  eax, <imm3>
  mov  dword ptr [r8], eax                ; write sequential output dword
  ```
  (Each block size actually has *two* jump tables in `.text`: the decoder reads `[rcx + src_off]` and writes `[r8]`, while the inverse encoder reads `[rcx]` and writes `[r8 + dst_off]`. Checking arm 0 disambiguates decoder from encoder instantly.)

This allowed us to build a zero-hardcoding Capstone lifter (`base_scanner.py`) that scans any `*Base.dll` in `< 0.5 s`, locates all four jump tables (`64/32/16/8-arm`), folds the mutated x64 arms, and extracts the exact `(src_off, ops)` table with zero hardcoded RVAs and zero reliance on `tvm-devirt`.

---

### Layer 4: Section Descriptors (`0x204` B) & Blob #2 TLV Container

With the 32-arm (`512 -> 128` B) block decoder lifted, `.std[N]+0x0000` opened up immediately.

#### Section Descriptor Table
At offset `0` of the metadata `.std` section sit `N` contiguous `0x204`-byte records (one for each original PE section before the packer sections):
- `+0x000..+0x004`: Constant 4-byte prefix `0x7AF3A8F5` (encoded block size `0x200`).
- `+0x004..+0x204`: `0x200`-byte block decoded via the **32-arm decoder** into `0x80` plaintext bytes:

| Decoded Offset | Size | Field |
|---|---:|---|
| `+0x00` | 4 | `payload_len` (`0x44`) |
| `+0x04..+0x0C` | 8 | Inner container magic: `0x3BA3EF34`, `0x8A3BBAAF` |
| `+0x0C..+0x14` | 8 | Encoded descriptor index / metadata |
| `+0x14..+0x3C` | 40 | **Verbatim original `IMAGE_SECTION_HEADER`** (`Name[8]`, `VirtualSize`, `VirtualAddress`, `SizeOfRawData`, `PointerToRawData`, ..., `Characteristics`) |
| `+0x3C` | 4 | **`transform_flag`**: `0` = raw verbatim, `1` = `WWWT` LZMA1 compressed, `2` = encrypted/chunked code section |
| `+0x40..+0x48` | 8 | Encoded unpack metadata |

Every single original section name, uncompressed `SizeOfRawData`, `PointerToRawData`, `Characteristics`, and transform mode is recovered directly from these records.

#### Blob #2 TLV Container (and the Cross-Game `BLOB2_SIZE` Fix)
Immediately after the hijacked TLS callback stub in `.std[N]` sits **Blob #2**, a `WWWT` LZMA1-compressed TLV directory (in `GameLoader.exe`, which has no hijacked TLS hook, Blob #2 is embedded inside `GameLoaderBase.dll` instead). Unlike `WWWT` and the block decoders, the Blob #2 TLV parser (`0x15D5E0` in `UAGameBase.dll`) **is** TencentVM-virtualized.

Devirtualizing `0x15D5E0` exposed its header and directory layout:
```python
u0, u1 = struct.unpack_from("<II", buf, 0)
magic  = ((u0 ^ 0xBDCD2853) + 0xDA640137) & 0xFFFFFFFF   # must == 0
count  = ((u1 ^ 0xECA953DC) + 0xB6208BE5) & 0xFFFFFFFF   # 7 (UA/VAL), 8 (DF), 4 (GL)

pos = 8 + count * 8
for i in range(count):
    k_raw, s_raw = struct.unpack_from("<II", buf, 8 + i * 8)
    tag  = (k_raw - 0x7732FB8D) & 0xFFFFFFFF
    size = ((s_raw ^ 0xC9E70C3D) + 0xF521095A) & 0xFFFFFFFF
    payload = buf[pos : pos + size]
    pos += size
assert pos == len(buf)
```

**An instructive bug we caught during multi-game expansion:**  
When we first solved the TLV size formula against only *two* games (`UAGame` and `GameLoader`), a Z3 fit produced an under-constrained constant pair (`0xFEE70E38`, `0xC2210B55`) that happened to sum to the exact length on both ABInfinite binaries because of limited bit variation in their TLV sizes. The moment we tested **Delta Force** (`+0xBF8` error) and **VALORANT** (`+0x7F0` error), our `assert pos == len(buf)` check immediately caught it. Re-solving across all four games' TLV entries (and cross-checking against devirtualized `0x15D5E0`) nailed down the unique true constants **`BLOB2_SIZE_XOR = 0xC9E70C3D`** and **`BLOB2_SIZE_ADD = 0xF521095A`**, which match `pos == len(buf)` to the exact byte on all 4/4 games.

Key TLV tags inside Blob #2:
- **Tag `0`**: Shared `0x102`-byte TPShell64 config block (byte-for-byte identical across all 4 games).
- **Tag `1`**: Multi-section `flag == 2` page/chunk map (`num_sections`, followed by `{va, raw_size, chunk_size}` per section, then `total_entries` and the shuffled page/chunk list).
- **Tag `2`**: Encrypted runtime metadata (`16B IV + len + body`, or `SCS2`-prefixed in Delta Force).
- **Tag `35`**: `*Base.dll`'s own packed IAT table (decoded using the same 64-arm + cascading 16-arm block decoders).
- **Tag `36`**: **Original TLS callback RVAs** (`{ uint32_t count; uint32_t rva[count]; }`). This is what lets us locate and restore the game's original `IMAGE_TLS_DIRECTORY64` in `.rdata`.
- **Tag `40` / `41` / `42`**: `jk98` section digests (`Tag 40`), trailer flags (`Tag 41`), and game-specific extra metadata (`Tag 42` in Delta Force).

---

### Layer 5: Real Import Table (Blob #1), `tp_hash64`, and In-Place `.idata` Rebuilding

With the 64-arm (`1024 -> 256` B) block decoder lifted, decompressing Blob #1 and decoding its `N × 0x400`-byte chunks yields a crystal-clear binary structure containing every single import of the original executable:

```text
+0x00 : uint32_t total_len
+0x04 : uint32_t magic[2]          = { 0x3BA3EF34, 0x8A3BBAAF }
+0x0C : uint32_t n_dlls            <-- UTF-16LE string offsets are relative to +0x0C!
+0x10 : uint32_t n_imports
+0x14 : uint32_t iat_rva[n_imports]
Part B: TpImportRecord records[n_imports]   (32 bytes each)
Part C: DllEntry       dlls[n_dlls]         (8 bytes each: { str_off, str_chars })
Tail  : UTF-16LE DLL name strings ("ADVAPI32.dll", ..., "pdh.dll")
```

Each 32-byte `TpImportRecord` holds:
```c
struct TpImportRecord {
    uint64_t api_hash;       // +0x00: tp_hash64(api_name) or tp_hash64(rev_hex(ord) + "#")
    uint32_t ordinal;        // +0x08: 0 = import by name; non-zero = exact PE ordinal
    uint32_t iat_rva;        // +0x0C: exact target FirstThunk slot RVA in .rdata
    uint64_t dll_hash;       // +0x10: tp_hash64(dll_name.lower())
    uint32_t dll_str_off;    // +0x18: byte offset from Blob1+0x0C to UTF-16LE DLL name
    uint32_t dll_str_chars;  // +0x1C: wchar count including NUL
};
```

#### Recovering `tp_hash64`
The DLL names are plaintext UTF-16LE, while each named API is represented only by its 64-bit `api_hash`. Locating the hash routine inside `*Base.dll` was straightforward: it lives in **plain native `.text`** (`0x139770` / inlined at `0x28A858` in `UAGameBase.dll`), immediately recognizable by a `shl r64, 0x20` flanked by two 32-bit `imul` loops:

```python
def tp_hash64(name: str) -> int:
    raw = name.encode("ascii")
    h_fnv = 0x811C9DC5
    h_bkdr = 0
    for c in raw:
        sc = c if c < 128 else c - 256                      # signed char (movsx)
        h_fnv  = (((h_fnv * 0x01000193) & 0xFFFFFFFF) ^ sc) & 0xFFFFFFFF  # FNV-1 (mul BEFORE xor)
        h_bkdr = ((h_bkdr * 0x83) + sc) & 0xFFFFFFFF                      # BKDR (mult 131)
    return (h_fnv << 32) | h_bkdr
```

Two subtle details make `tp_hash64` 100% exact:
1. It uses **FNV-1** (multiply *before* XOR), not FNV-1a, with signed `char` extension (`movsx`).
2. Ordinal imports carry their plaintext `ordinal` at `+0x08`, and their `api_hash` is computed over the reversed uppercase hex string plus `"#"` (`f"{ordinal:X}"[::-1] + "#"`), which gives a free integrity cross-check on every ordinal import.

Hashing the export tables of the game's local DLLs and Windows `System32` (with API-set mapping for `api-ms-win-crt-* -> ucrtbase.dll` and standard umbrella forwarder fallbacks like `kernel32 -> kernelbase/ntdll` and `ole32 -> combase`) resolves **100.0% of all imports statically** across all four games (`1,553/1,553` UAGame, `660/660` GameLoader, `1,812/1,812` Delta Force, `1,013/1,013` VALORANT — zero unresolved).

For `UAGame.exe`, we independently cross-validated all 1,553 statically resolved imports against an offline Sogen WHP run that executed `UAGameBase.dll` all the way to OEP and invoked every single trampoline stub up to `push rax; ret`: **1,553 / 1,553 matched with 0 true mismatches** (1,399 exact name matches, 69 same-VA COMDAT aliases, 63 ordinals, and 22 PE forwarder chains).

#### In-Place `.idata` Reconstruction (Without Breaking 1.79M Relocations)
Because TPShell64 wiped the original `.idata$2/$4/$6` region at the tail of `.rdata` (and zero relocations touch it), we locate that exact dead zone dynamically by taking `min(HintNameRVA)` from the intact stock IAT slots in `.rdata` and walking back by `sizeof(ILT) + sizeof(Descriptors) + optional_4B_pad` to verify the intact 20-byte null descriptor.

Whenever the rebuilt descriptors + ILTs + ASCII DLL names + 2-byte-aligned `IMAGE_IMPORT_BY_NAME` table fits inside that wiped region **and** has zero overlap with `.reloc`, we write it cleanly **in-place** (zero-padding the remaining tail bytes) and never add an extra PE section. If a game has extremely tight slack (e.g., Delta Force has 37 B slack, VALORANT has 26 B slack) and a future patch pushes the rebuilt table over by a few bytes, the builder automatically falls back to appending a clean read-only `.idata2` section.

---

### Layer 6: Dynamic OEP, Original TLS, `.reloc`, and Anti-Tamper Stripping

With all sections unpacked and imports rebuilt, four PE header fields remain to sever `*Base.dll` completely:

1. **True OEP (`AddressOfEntryPoint`) — Zero Hardcoding:**  
   The true OEP is not stored in plaintext in `.std[N]`. Instead, we anchor on the intact `IMAGE_LOAD_CONFIG_DIRECTORY64` (`DD[10]`), whose `+0x58` field points to `__security_cookie`. Scanning unpacked `.text` for MSVC x64's canonical 18-byte CRT startup thunk:
   ```asm
   48 83 EC 28        sub rsp, 0x28
   E8 <rel32>         call __security_init_cookie    ; references LoadConfig.SecurityCookie
   48 83 C4 28        add rsp, 0x28
   E9 <rel32>         jmp  __scrt_common_main_seh
   ```
   and verifying **both** that the `call` target loads/stores `LoadConfig.SecurityCookie` via RIP-relative addressing **and** that the `jmp` target begins with `__scrt_common_main_seh`'s signature (`B9 01 00 00 00 E8 <rel32> 84 C0` — `mov ecx, 1; call __scrt_initialize_crt; test al, al`) uniquely identifies **1 / 1** true OEP on every tested game (`UAGame`: `0x03259AE8`, `GameLoader`: `0x000E28B8`, `Delta Force`: `0x15706920`, `VALORANT`: `0x09C55D90`). Without that second `__scrt_common_main_seh` check, Delta Force and VALORANT each yield one false-positive wrapper that also calls `__security_init_cookie`.

2. **Original `IMAGE_TLS_DIRECTORY64` (`DD[9]`):**  
   - If the packed PE's `DD[9]` already points inside the kept sections (e.g., `GameLoader.exe` at `0x0031D080`), keep it verbatim.
   - If `DD[9]` was hijacked into `.std[N]`, read the original callback RVAs from Blob #2 **Tag `36`** (e.g. `[0x03258E6C, 0x03259538]`), search `.rdata` for the null-terminated 64-bit VA array `[ImageBase + cb0, ImageBase + cb1, 0]`, and then search `.rdata` for a pointer to that array at `+0x18` (`AddressOfCallBacks`). That uniquely recovers the original, untouched `IMAGE_TLS_DIRECTORY64` (`0x0A238280` in `UAGame.exe`, `0x1C92D600` in Delta Force, `0x0C7A6000` in VALORANT) — already covered by `.reloc`!

3. **Base Relocations (`DD[5]`):**  
   If the decoded section table includes `.reloc`, walk its `IMAGE_BASE_RELOCATION` blocks to compute the exact valid directory size, restore `DD[5] = (reloc_va, walked_size)`, clear `IMAGE_FILE_RELOCS_STRIPPED`, and ensure `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` is set. If the original executable had no `.reloc` (like `GameLoader.exe` or `DeltaForce`), leave `DD[5] = (0, 0)`.

4. **Stripping Packer Sections & Anti-Tamper Envelope:**  
   - Drop all appended `.std` sections (`Sec[N..end]`) and recompute `NumberOfSections`, `SizeOfImage`, `SizeOfCode`, `SizeOfInitializedData`, and `OptionalHeader.CheckSum`.
   - Zero `DD[4]` (`SECURITY` — Authenticode signature is invalidated by unpacking) and strip the `jk98` + PKCS#7 file overlay.
   - Zero `DD[6]` (`DEBUG`) if it resided inside a stripped `.std` section; if it resides inside a kept section (like `GameLoader.exe`'s `.rdata`), update each `IMAGE_DEBUG_DIRECTORY.PointerToRawData` to the rebuilt file offset.
   - Keep `DD[3]` (`EXCEPTION`) pointing to `.tvm0` whenever the target embeds `.tvm0`.
   - Preserve the binary's original `FileAlignment` (`0x200` on ABI/DeltaForce, `0x1000` on VALORANT).

Auditing the unpacked game binaries confirmed **zero** remaining strings, imports, TLS callbacks, or pointers referencing `*Base.dll`, and zero self-integrity checks inside game code requiring binary patches. Booting `UAGame_unpacked.exe` in an isolated Sogen WHP environment where `UAGameBase.dll` does not exist — both at preferred base `0x140000000` and forced-relocated at `0x100000000` — resolved all 1,553 imports natively through the Windows loader, executed both original UE4 TLS callbacks, passed CRT init, and entered UE4 `WinMain` cleanly.

---

## 4. How to Find Everything Again in Future Updates

When Tencent ships a new TPShell64 build, almost everything in the unpacker adapts automatically without manual reversing. The table below summarizes what each layer is anchored on, how stable that anchor is, and what to look for if a future update breaks it:

| Layer / Component | Stable Structural Anchor | Likely to Change on Update? | How to Re-Locate Manually in Minutes |
|---|---|---|---|
| **Metadata `.std` section** | First section after game sections whose first 4 bytes repeat at stride `0x204` (`N >= 3` times) and precede a `WWWT` blob | Prefix magic (`0x7AF3A8F5`) could rotate | Check the section containing `AddressOfEntryPoint`; offset `0x0000` is the descriptor table (`stride 0x204`) |
| **Block decoders (`64/32/16/8-arm`)** | Contiguous 4-byte-aligned RVA arrays of length `64, 32, 16, 8` in `*Base.dll` `.text` pointing into `.tvm0`/`.std` with span `< 0x40000` | RVAs move every build; arm offsets/ops could rotate | Auto-lifted by `base_scanner.py`. If opaque jump idiom changes, inspect arm 0 in IDA/Capstone to update `MutatedCodeTracer` |
| **`WWWT` LZMA1 header cipher** | Native `LzmaUncompress` (`48 83 EC 68 ...`) in `*Base.dll` `.text` -> unique `E8` caller in `.tvm0`/`.std` | RVAs move; XOR/ADD constants could rotate | Auto-lifted by `base_scanner.py`. Follow the single xref to `LzmaUncompress` and read the `xor`/`add` ops on `[hdr+0..4]`, `[hdr+8]`, `[hdr+0xC]` |
| **`tp_hash64` API hash** | Native `.text` function with `shl r64, 0x20` flanked by `imul; xor` (FNV-1) and `imul; add` (BKDR) | Very stable (unchanged across all 4 games/years) | Auto-lifted by `base_scanner.py`. Search `*Base.dll` `.text` for `0x01000193` or `shl r64, 0x20` near two `imul` loops |
| **`.text` XOR `K0` / `STEP`** | Trailing zero padding `[align8(VirtualSize) .. SizeOfRawData)` of each `flag == 2` section | New random `K0`/`STEP` **every single build** | Automatically solved mathematically from padding qword differences (or `0xCC` padding fallback if `VSize == RawSize`) |
| **Blob #2 TLV constants** | TVM-virtualized parser (`0x15D5E0`-equivalent) in `*Base.dll`; verified by `assert pos == len(blob2)` | Medium risk (constants are inside TVM bytecode) | If `pos != len(blob2)` triggers, devirtualize the Blob #2 parser or solve `(XOR, ADD)` across the TLV directory entries using Z3 + known Tag `0` (`0x102`) & Tag `36` (`0x0C`) sizes |
| **True OEP** | `DD[10]` `LoadConfig.SecurityCookie` -> 18-byte `WinMainCRTStartup` -> `__scrt_common_main_seh` (`mov ecx, 1; call; test al, al`) | Moves every game patch (always recovered dynamically) | If a future game uses a non-MSVC CRT (e.g., Clang/custom startup), locate the `call __security_init_cookie` caller or capture RIP at OEP in Sogen WHP |
| **Original TLS Directory** | Blob #2 Tag `36` callback RVAs -> `.rdata` VA array -> `IMAGE_TLS_DIRECTORY64` | Moves every game patch (always recovered dynamically) | Search `.rdata` for the callback array from Tag `36`, then xref the array VA at `+0x18` of a 40-byte struct |

See [MULTI_GAME_DIFFERENCES.md](MULTI_GAME_DIFFERENCES.md) for the full cross-game matrix across *Arena Breakout: Infinite*, *Delta Force*, and *VALORANT China*, and [FUTURE_UPDATES_GUIDE.md](FUTURE_UPDATES_GUIDE.md) for the exact CLI workflow (`inspect`, `extract-profile`, `diff-builds`, `verify`) when triaging a newly updated game binary.
