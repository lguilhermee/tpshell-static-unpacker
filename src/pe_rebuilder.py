"""PE64 reconstruction, dynamic OEP/TLS/BASERELOC recovery, and clean binary assembly."""

from __future__ import annotations

import hashlib
import os
import struct
import time
from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Sequence, Set, Tuple

import pefile

from .base_scanner import (
    CryptoProfile,
    discover_companion_base_dll,
    scan_base_dll,
)
from .import_rebuilder import (
    ExportHashResolver,
    RebuiltImportLayout,
    build_import_directory,
    decode_blob1_imports,
    group_imports_by_iat,
)
from .tpshell_crypto import (
    Blob2Metadata,
    OriginalSectionDescriptor,
    decode_section_descriptors,
    decompress_wwwt,
    parse_blob2_tlv,
    parse_wwwt_header,
    unpack_code_section,
)

DD_EXPORT = 0
DD_IMPORT = 1
DD_RESOURCE = 2
DD_EXCEPTION = 3
DD_SECURITY = 4
DD_BASERELOC = 5
DD_DEBUG = 6
DD_TLS = 9
DD_LOAD_CONFIG = 10
DD_IAT = 12
DD_DELAY_IMPORT = 13

IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 1. Dynamic Packer Metadata Section Locator
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PackerSectionLayout:
    section_index: int
    section_va: int
    descriptors: Tuple[OriginalSectionDescriptor, ...]
    sec_desc_magic: int
    inner_magic: Tuple[int, int]
    blob1_offset: int
    blob2_offset: Optional[int]


def locate_packer_metadata_section(
    pe: pefile.PE,
    profile: CryptoProfile,
) -> PackerSectionLayout:
    """Locate the ``.std[N]`` packer metadata section holding section descriptors and WWWT blobs.

    Checks the section containing ``AddressOfEntryPoint`` first (fast path),
    then scans all remaining sections if needed.
    """
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    wwwt_magic = profile.wwwt.magic

    order: List[int] = []
    for idx, sec in enumerate(pe.sections):
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if sec.VirtualAddress <= ep_rva < sec.VirtualAddress + span:
            order.append(idx)
    for idx in range(len(pe.sections)):
        if idx not in order:
            order.append(idx)

    last_err: Optional[Exception] = None
    for idx in order:
        sec = pe.sections[idx]
        data = sec.get_data()
        if len(data) < 0x208:
            continue
        try:
            descs, after_descs, sec_magic, inner_magic = decode_section_descriptors(
                data, profile
            )
        except Exception as exc:
            last_err = exc
            continue

        # Verify section descriptors align with the packed PE's own section VAs
        if len(descs) > idx:
            continue
        if any(pe.sections[d.index].VirtualAddress != d.virtual_address for d in descs):
            continue

        blob1_off = data.find(wwwt_magic, after_descs)
        if blob1_off == -1:
            raise ValueError(
                f"Section [{idx}] decoded {len(descs)} TPShell64 descriptors "
                f"but no Blob #1 WWWT magic ({wwwt_magic.hex()}) followed"
            )
        b1_hdr = parse_wwwt_header(data, profile.wwwt, blob1_off)
        blob2_off = data.find(wwwt_magic, b1_hdr.end_offset)
        return PackerSectionLayout(
            section_index=idx,
            section_va=sec.VirtualAddress,
            descriptors=tuple(descs),
            sec_desc_magic=sec_magic,
            inner_magic=inner_magic,
            blob1_offset=blob1_off,
            blob2_offset=blob2_off if blob2_off != -1 else None,
        )

    raise ValueError(
        f"No TPShell64 metadata section found in input PE (last error: {last_err})"
    )


# ---------------------------------------------------------------------------
# 2. Dynamic Relocation Table Parser (DD[5] Size + Overlap Audit)
# ---------------------------------------------------------------------------
def parse_relocation_table(reloc_bytes: bytes) -> Tuple[int, int, int, Set[int]]:
    """Walk base relocation blocks and return ``(valid_size, block_count, entry_count, target_rvas)``."""
    off = 0
    blocks = 0
    entries = 0
    rvas: Set[int] = set()
    n = len(reloc_bytes)
    while off + 8 <= n:
        page_rva, blk_sz = struct.unpack_from("<II", reloc_bytes, off)
        if blk_sz == 0:
            break
        if blk_sz < 8 or off + blk_sz > n:
            raise ValueError(
                f"Malformed relocation block at offset 0x{off:X}: "
                f"page=0x{page_rva:08X}, size=0x{blk_sz:X}"
            )
        blocks += 1
        for e_off in range(off + 8, off + blk_sz, 2):
            ent = struct.unpack_from("<H", reloc_bytes, e_off)[0]
            typ = ent >> 12
            if typ != 0:
                entries += 1
                rvas.add(page_rva + (ent & 0xFFF))
        off += blk_sz
    return off, blocks, entries, rvas


# ---------------------------------------------------------------------------
# 3. Dynamic Strict MSVC x64 OEP Finder (Zero Hardcoding)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class OepDiscoveryResult:
    oep_rva: int
    security_init_cookie_rva: int
    common_main_seh_rva: int
    security_cookie_rva: int
    raw_candidates: Tuple[Tuple[int, int, int], ...]
    disambiguated: bool


def find_msvc_oep_rva(
    text_bytes: bytes,
    text_va: int,
    rdata_bytes: bytes,
    rdata_va: int,
    load_config_rva: int,
    image_base: int,
) -> OepDiscoveryResult:
    """Uniquely recover true OEP (``WinMainCRTStartup`` / ``mainCRTStartup``).

    1. Reads ``IMAGE_LOAD_CONFIG_DIRECTORY64.SecurityCookie`` (``+0x58``).
    2. Scans unpacked ``.text`` for canonical 18-byte MSVC x64 CRT thunks:
         ``sub rsp, 0x28; call __security_init_cookie; add rsp, 0x28; jmp <target>``
       whose ``call`` target loads/stores ``SecurityCookie`` via RIP-relative ``mov``.
    3. Disambiguates collisions (seen on Delta Force and VALORANT, where a second
       helper thunk also matches step 2) by verifying the ``jmp`` target opens with
       MSVC's ``__scrt_common_main_seh`` CRT initialization sequence:
         ``mov ecx, 1 (B9 01 00 00 00); call __scrt_initialize_crt (E8 rel32); test al, al (84 C0)``.
    """
    if not load_config_rva:
        raise RuntimeError("PE has no LOAD_CONFIG directory; cannot locate SecurityCookie")
    lc_off = load_config_rva - rdata_va
    if lc_off < 0 or lc_off + 0x60 > len(rdata_bytes):
        raise RuntimeError(f"LOAD_CONFIG RVA 0x{load_config_rva:08X} outside .rdata")
    cookie_va = struct.unpack_from("<Q", rdata_bytes, lc_off + 0x58)[0]
    cookie_rva = cookie_va - image_base

    raw_candidates: List[Tuple[int, int, int]] = []
    pos = 0
    pat = b"\x48\x83\xEC\x28\xE8"
    while True:
        idx = text_bytes.find(pat, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx + 18 > len(text_bytes):
            break
        if text_bytes[idx + 9 : idx + 14] != b"\x48\x83\xC4\x28\xE9":
            continue
        call_disp = struct.unpack_from("<i", text_bytes, idx + 5)[0]
        oep_rva = text_va + idx
        init_cookie_rva = oep_rva + 9 + call_disp
        ic_off = init_cookie_rva - text_va
        if not (0 <= ic_off <= len(text_bytes) - 64):
            continue
        ic = text_bytes[ic_off : ic_off + 64]
        for k in range(len(ic) - 7):
            if ic[k] == 0x48 and ic[k + 1] in (0x8B, 0x89) and (ic[k + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", ic, k + 3)[0]
                if init_cookie_rva + k + 7 + disp == cookie_rva:
                    jmp_disp = struct.unpack_from("<i", text_bytes, idx + 14)[0]
                    jmp_rva = oep_rva + 18 + jmp_disp
                    raw_candidates.append((oep_rva, init_cookie_rva, jmp_rva))
                    break

    if not raw_candidates:
        raise RuntimeError(
            f"No MSVC CRT OEP candidates referencing SecurityCookie 0x{cookie_rva:08X} found in .text"
        )

    strict: List[Tuple[int, int, int]] = []
    for oep_rva, ic_rva, jmp_rva in raw_candidates:
        joff = jmp_rva - text_va
        if 0 <= joff <= len(text_bytes) - 48:
            win = text_bytes[joff : joff + 48]
            m = win.find(b"\xB9\x01\x00\x00\x00\xE8")
            if m != -1 and m + 12 <= len(win) and win[m + 10 : m + 12] == b"\x84\xC0":
                strict.append((oep_rva, ic_rva, jmp_rva))

    if len(strict) == 1:
        oep_rva, ic_rva, jmp_rva = strict[0]
        return OepDiscoveryResult(
            oep_rva=oep_rva,
            security_init_cookie_rva=ic_rva,
            common_main_seh_rva=jmp_rva,
            security_cookie_rva=cookie_rva,
            raw_candidates=tuple(raw_candidates),
            disambiguated=len(raw_candidates) > 1,
        )

    if len(strict) == 0 and len(raw_candidates) == 1:
        oep_rva, ic_rva, jmp_rva = raw_candidates[0]
        return OepDiscoveryResult(
            oep_rva=oep_rva,
            security_init_cookie_rva=ic_rva,
            common_main_seh_rva=jmp_rva,
            security_cookie_rva=cookie_rva,
            raw_candidates=tuple(raw_candidates),
            disambiguated=False,
        )

    raise RuntimeError(
        f"Ambiguous MSVC OEP candidates for SecurityCookie 0x{cookie_rva:08X}: "
        f"raw={[(hex(a), hex(c)) for a, _, c in raw_candidates]}, "
        f"strict={[(hex(a), hex(c)) for a, _, c in strict]}"
    )


# ---------------------------------------------------------------------------
# 4. Dynamic Original IMAGE_TLS_DIRECTORY64 Finder
# ---------------------------------------------------------------------------
def resolve_original_tls_directory(
    current_tls_rva: int,
    current_tls_size: int,
    kept_max_rva: int,
    rdata_bytes: bytes,
    rdata_va: int,
    image_base: int,
    blob2: Optional[Blob2Metadata],
) -> Tuple[int, int, str]:
    """Restore ``DATA_DIRECTORY[TLS]`` dynamically."""
    if current_tls_rva == 0 or current_tls_size == 0:
        return 0, 0, "none"

    if current_tls_rva < kept_max_rva:
        return current_tls_rva, current_tls_size, "kept_intact"

    if blob2 is None or not blob2.tls_callback_rvas:
        raise RuntimeError(
            f"TLS directory 0x{current_tls_rva:08X} lies in stripped packer section, "
            "but Blob #2 Tag 36 TLS callback RVAs were not found"
        )

    cb_pat = (
        b"".join(struct.pack("<Q", image_base + r) for r in blob2.tls_callback_rvas)
        + struct.pack("<Q", 0)
    )
    arr_off = rdata_bytes.find(cb_pat)
    if arr_off == -1:
        raise RuntimeError(
            f"Could not find TLS callback VA array for {[hex(r) for r in blob2.tls_callback_rvas]} in .rdata"
        )
    cb_arr_va = image_base + rdata_va + arr_off
    target = struct.pack("<Q", cb_arr_va)

    hits: List[int] = []
    pos = 0
    while True:
        idx = rdata_bytes.find(target, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx >= 24 and (idx % 8 == 0):
            dir_off = idx - 24
            start_va, end_va, idx_va, cbs_va, _, _ = struct.unpack_from(
                "<QQQQII", rdata_bytes, dir_off
            )
            if (
                cbs_va == cb_arr_va
                and image_base <= start_va <= end_va < image_base + kept_max_rva
                and image_base <= idx_va < image_base + kept_max_rva
            ):
                hits.append(rdata_va + dir_off)

    if len(hits) != 1:
        raise RuntimeError(
            f"Expected 1 IMAGE_TLS_DIRECTORY64 referencing 0x{cb_arr_va:X}, "
            f"found {[hex(h) for h in hits]}"
        )
    return hits[0], 0x28, "recovered_via_blob2_tag36"


# ---------------------------------------------------------------------------
# 5. Clean PE64 Assembly (Preserving Target FileAlignment + CheckSum)
# ---------------------------------------------------------------------------
@dataclass
class SectionData:
    name_bytes: bytes
    name: str
    virtual_size: int
    virtual_address: int
    characteristics: int
    data: bytes
    transform_flag: int


def compute_pe_checksum(data: bytes, checksum_offset: int) -> int:
    """Compute standard PE CheckSum (RFC1071 16-bit fold skipping CheckSum field + file length)."""
    try:
        import numpy as np

        buf = memoryview(data)
        n = len(data)
        if n & 1:
            arr = np.frombuffer(bytes(data) + b"\x00", dtype="<u2")
        else:
            arr = np.frombuffer(buf, dtype="<u2")
        c_idx = checksum_offset >> 1
        total = int(arr.sum(dtype=np.uint64)) - int(arr[c_idx]) - int(arr[c_idx + 1])
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (total + n) & 0xFFFFFFFF
    except ImportError:
        pe_tmp = pefile.PE(data=data, fast_load=True)
        csum = pe_tmp.generate_checksum()
        pe_tmp.close()
        return csum


def build_clean_pe64(
    src_file_bytes: bytes,
    sections: Sequence[SectionData],
    oep_rva: int,
    data_directories: Dict[int, Tuple[int, int]],
    enable_dynamic_base: bool,
    file_align: Optional[int] = None,
) -> Tuple[bytes, int, int, int]:
    """Assemble a clean PE64 image preserving target ``FileAlignment`` with valid CheckSum."""
    e_lfanew = struct.unpack_from("<I", src_file_bytes, 0x3C)[0]
    coff_off = e_lfanew + 4
    opt_off = e_lfanew + 24
    opt_size = struct.unpack_from("<H", src_file_bytes, coff_off + 16)[0]
    sec_table_off = opt_off + opt_size

    sec_align = struct.unpack_from("<I", src_file_bytes, opt_off + 32)[0]
    src_file_align = struct.unpack_from("<I", src_file_bytes, opt_off + 36)[0]
    chosen_file_align = file_align if file_align else (src_file_align or 0x200)
    orig_size_of_headers = struct.unpack_from("<I", src_file_bytes, opt_off + 60)[0]
    num_sec = len(sections)

    needed_headers = align_up(sec_table_off + num_sec * 40, chosen_file_align)
    size_of_headers = align_up(max(needed_headers, orig_size_of_headers), chosen_file_align)

    hdr_buf = bytearray(size_of_headers)
    hdr_buf[:sec_table_off] = src_file_bytes[:sec_table_off]

    # COFF FileHeader updates
    struct.pack_into("<H", hdr_buf, coff_off + 2, num_sec)
    file_chars = struct.unpack_from("<H", hdr_buf, coff_off + 18)[0]
    if enable_dynamic_base:
        file_chars &= ~IMAGE_FILE_RELOCS_STRIPPED
    struct.pack_into("<H", hdr_buf, coff_off + 18, file_chars)

    # OptionalHeader fields
    size_of_code = sum(
        align_up(len(s.data), chosen_file_align)
        for s in sections
        if s.characteristics & 0x20
    )
    size_of_init = sum(
        align_up(len(s.data), chosen_file_align)
        for s in sections
        if s.characteristics & 0x40
    )
    size_of_uninit = sum(
        align_up(max(0, s.virtual_size - len(s.data)), chosen_file_align)
        for s in sections
        if s.characteristics & 0x80
    )
    last_sec = sections[-1]
    size_of_image = align_up(
        last_sec.virtual_address + max(last_sec.virtual_size, len(last_sec.data)),
        sec_align,
    )

    dll_chars = struct.unpack_from("<H", hdr_buf, opt_off + 70)[0]
    if enable_dynamic_base:
        dll_chars |= IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE

    struct.pack_into("<I", hdr_buf, opt_off + 4, size_of_code)
    struct.pack_into("<I", hdr_buf, opt_off + 8, size_of_init)
    struct.pack_into("<I", hdr_buf, opt_off + 12, size_of_uninit)
    struct.pack_into("<I", hdr_buf, opt_off + 16, oep_rva)
    struct.pack_into("<I", hdr_buf, opt_off + 20, sections[0].virtual_address)
    struct.pack_into("<I", hdr_buf, opt_off + 36, chosen_file_align)
    struct.pack_into("<I", hdr_buf, opt_off + 56, size_of_image)
    struct.pack_into("<I", hdr_buf, opt_off + 60, size_of_headers)
    struct.pack_into("<I", hdr_buf, opt_off + 64, 0)  # CheckSum computed after assembly
    struct.pack_into("<H", hdr_buf, opt_off + 70, dll_chars)
    struct.pack_into("<I", hdr_buf, opt_off + 108, 16)

    # Data Directories (16 x 8 bytes at opt_off + 112)
    dd_base = opt_off + 112
    hdr_buf[dd_base : dd_base + 128] = b"\x00" * 128
    for dd_idx, (rva, sz) in data_directories.items():
        if 0 <= dd_idx < 16:
            struct.pack_into("<II", hdr_buf, dd_base + dd_idx * 8, rva, sz)

    cur_raw = size_of_headers
    sec_blobs: List[bytearray] = []
    sec_layout: List[Tuple[int, int, int]] = []

    for i, s in enumerate(sections):
        nm = s.name_bytes[:8].ljust(8, b"\x00")
        raw_sz = align_up(len(s.data), chosen_file_align) if len(s.data) > 0 else 0
        raw_ptr = cur_raw if raw_sz > 0 else 0
        sh_off = sec_table_off + i * 40
        hdr_buf[sh_off : sh_off + 8] = nm
        struct.pack_into(
            "<IIIIIIHHI",
            hdr_buf,
            sh_off + 8,
            s.virtual_size,
            s.virtual_address,
            raw_sz,
            raw_ptr,
            0,
            0,
            0,
            0,
            s.characteristics,
        )
        sec_layout.append((s.virtual_address, raw_ptr, raw_sz))
        if raw_sz > 0:
            blob = bytearray(raw_sz)
            blob[: len(s.data)] = s.data
            sec_blobs.append(blob)
            cur_raw += raw_sz
        else:
            sec_blobs.append(bytearray())

    # Fix IMAGE_DEBUG_DIRECTORY.PointerToRawData when DEBUG is retained inside kept sections
    dbg_rva, dbg_sz = data_directories.get(DD_DEBUG, (0, 0))
    if dbg_rva and dbg_sz:

        def _rva_to_raw(rva: int) -> int:
            for va, rptr, rsz in sec_layout:
                if va <= rva < va + rsz:
                    return rptr + (rva - va)
            return 0

        for idx_s, (va, _, rsz) in enumerate(sec_layout):
            if va <= dbg_rva < va + rsz:
                base_off = dbg_rva - va
                for d_off in range(0, dbg_sz, 28):
                    if base_off + d_off + 28 > len(sec_blobs[idx_s]):
                        break
                    addr_raw = struct.unpack_from(
                        "<I", sec_blobs[idx_s], base_off + d_off + 20
                    )[0]
                    new_ptr = _rva_to_raw(addr_raw) if addr_raw else 0
                    struct.pack_into(
                        "<I", sec_blobs[idx_s], base_off + d_off + 24, new_ptr
                    )
                break

    full = bytearray(cur_raw)
    full[:size_of_headers] = hdr_buf
    pos = size_of_headers
    for b in sec_blobs:
        if b:
            full[pos : pos + len(b)] = b
            pos += len(b)

    csum_off = opt_off + 64
    struct.pack_into("<I", full, csum_off, 0)
    checksum = compute_pe_checksum(full, csum_off)
    struct.pack_into("<I", full, csum_off, checksum)

    return bytes(full), checksum, size_of_image, chosen_file_align


# ---------------------------------------------------------------------------
# 6. End-to-End Static Unpack Orchestrator
# ---------------------------------------------------------------------------
def default_dll_search_dirs(packed_path: str) -> List[str]:
    """Derive default DLL search directories from the target PE location + System32."""
    dirs: List[str] = []
    pe_dir = os.path.dirname(os.path.abspath(packed_path))
    if os.path.isdir(pe_dir):
        dirs.append(pe_dir)
        # Walk up to check sibling Engine/Binaries and game root (covers UE4/UE5 ThirdParty/Plugins)
        cur = pe_dir
        for depth in range(4):
            cand = os.path.join(cur, "Engine", "Binaries")
            if os.path.isdir(cand) and cand not in dirs:
                dirs.append(cand)
            if depth == 2 and os.path.isdir(cur) and cur not in dirs:
                # e.g. <Game>/DeltaForce or <Game>/ShooterGame (contains Plugins/Binaries)
                plugins_dir = os.path.join(cur, "Plugins")
                if os.path.isdir(plugins_dir) and plugins_dir not in dirs:
                    dirs.append(plugins_dir)
                binaries_dir = os.path.join(cur, "Binaries")
                if os.path.isdir(binaries_dir) and binaries_dir not in dirs:
                    dirs.append(binaries_dir)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    if os.path.isdir(sys32):
        dirs.append(sys32)
    return dirs


def resolve_crypto_profile(
    packed_path: str,
    pe: Optional[pefile.PE] = None,
    base_dll_path: Optional[str] = None,
    profile_path: Optional[str] = None,
    verbose: bool = True,
) -> Tuple[CryptoProfile, Optional[str], List[str]]:
    """Resolve the active ``CryptoProfile`` either from ``--profile`` JSON or live ``*Base.dll`` scan."""
    resolved_dll, imported_names = discover_companion_base_dll(
        packed_path, pe=pe, explicit_base_dll=base_dll_path
    )
    if profile_path:
        prof = CryptoProfile.load_json(profile_path)
        if verbose:
            print(f"[tpshell] Loaded crypto profile from {os.path.abspath(profile_path)}")
        return prof, resolved_dll, imported_names

    if resolved_dll is None:
        raise FileNotFoundError(
            f"Could not locate companion *Base.dll for {packed_path!r} "
            f"(packed imports: {imported_names}). Pass --base-dll <path> or --profile <json>."
        )

    t_scan = time.perf_counter()
    prof = scan_base_dll(resolved_dll)
    if verbose:
        dec_summary = ", ".join(
            f"{k}-arm@0x{v.jt_rva:X}"
            for k, v in sorted(prof.block_decoders.items(), reverse=True)
        )
        print(
            f"[tpshell] Scanned {prof.dll_name} (vm={prof.vm_section_name}) in "
            f"{time.perf_counter() - t_scan:.2f}s: "
            f"WWWT magic={prof.wwwt.magic.hex()}, "
            f"decoders=[{dec_summary}], "
            f"hash64@0x{prof.hash64.rva:X}"
        )
    return prof, resolved_dll, imported_names


def unpack_pe_bytes(
    file_bytes: bytes,
    search_dirs: Sequence[str],
    profile: CryptoProfile,
    companion_dll_names: Optional[Sequence[str]] = None,
    verbose: bool = True,
) -> Tuple[bytes, dict, CryptoProfile]:
    """Unpack a TPShell64-protected PE64 image 100% statically using ``profile``."""
    t0 = time.perf_counter()
    pe = pefile.PE(data=file_bytes, fast_load=True)
    try:
        image_base = pe.OPTIONAL_HEADER.ImageBase
        sec_align = pe.OPTIONAL_HEADER.SectionAlignment
        file_align = pe.OPTIONAL_HEADER.FileAlignment
        orig_num_sections = pe.FILE_HEADER.NumberOfSections

        # Capture packed import DLL names for post-unpack hygiene reporting
        packed_imports: List[str] = list(companion_dll_names or [])
        if not packed_imports:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                packed_imports.append(entry.dll.decode("ascii", errors="replace"))

        # Step 1: Locate metadata `.std[N]` section and decode original section headers
        packer_sec = locate_packer_metadata_section(pe, profile)
        std_data = pe.sections[packer_sec.section_index].get_data()
        descs = packer_sec.descriptors
        if len(descs) > packer_sec.section_index:
            raise RuntimeError(
                f"Decoded {len(descs)} section descriptors, exceeding packer section index {packer_sec.section_index}"
            )

        enriched_profile = replace(
            profile,
            sec_desc_magic=packer_sec.sec_desc_magic,
            blob_inner_magic=packer_sec.inner_magic,
        )

        if verbose:
            print(
                f"[tpshell] Metadata section [{packer_sec.section_index}] "
                f"@ RVA 0x{packer_sec.section_va:08X}: {len(descs)} original sections "
                f"(stripping {orig_num_sections - len(descs)} packer sections, "
                f"FileAlignment=0x{file_align:X})"
            )

        # Step 2: Parse optional Blob #2 TLV (present in UAGame/DF/VALORANT; absent in GameLoader EXE)
        blob2: Optional[Blob2Metadata] = None
        if packer_sec.blob2_offset is not None:
            b2_raw, b2_hdr = decompress_wwwt(
                std_data, enriched_profile.wwwt, packer_sec.blob2_offset
            )
            blob2 = parse_blob2_tlv(b2_raw, tlv_params=enriched_profile.blob2_tlv)
            enriched_profile = replace(enriched_profile, blob2_tlv=blob2.tlv_params)
            if verbose:
                print(
                    f"[tpshell] Parsed Blob #2 TLV @ +0x{packer_sec.blob2_offset:X} "
                    f"(0x{b2_hdr.comp_size:X} -> 0x{b2_hdr.uncomp_size:X} B, "
                    f"tags={sorted(blob2.entries.keys())}, "
                    f"tlv_source={blob2.tlv_params.source})"
                )

        # Step 3: Unpack every original section according to its transform flag
        unpacked_sections: List[SectionData] = []
        code_unpack_infos: List[dict] = []
        section_reports: List[dict] = []
        first_xor_anchor: Optional[Tuple[int, int, int]] = None

        for d in descs:
            stock_sec = pe.sections[d.index]
            if stock_sec.VirtualAddress != d.virtual_address:
                raise RuntimeError(
                    f"Section [{d.index}] VA mismatch: stock=0x{stock_sec.VirtualAddress:08X} "
                    f"vs desc=0x{d.virtual_address:08X}"
                )
            stock_raw = stock_sec.get_data()

            if d.transform_flag == 0:
                sec_bytes = stock_raw
                action = "raw_verbatim"
            elif d.transform_flag == 1:
                plain, hdr = decompress_wwwt(stock_raw, enriched_profile.wwwt, 0)
                if len(plain) < d.virtual_size:
                    raise RuntimeError(
                        f"Decompressed section {d.name!r} smaller than VirtualSize "
                        f"(0x{len(plain):X} < 0x{d.virtual_size:X})"
                    )
                sec_bytes = plain
                action = f"wwwt_lzma1 (0x{hdr.comp_size:X} -> 0x{len(plain):X})"
            elif d.transform_flag == 2:
                sec_bytes, info = unpack_code_section(
                    stock_raw,
                    d.virtual_size,
                    d.size_of_raw_data,
                    wwwt=enriched_profile.wwwt,
                    section_va=d.virtual_address,
                    text_map=blob2.text_map if blob2 else None,
                    fallback_key_anchor=first_xor_anchor,
                )
                info["section"] = d.name
                info["va"] = f"0x{d.virtual_address:08X}"
                code_unpack_infos.append(info)
                if info["mode"] == "page_linear_xor64" and first_xor_anchor is None:
                    first_xor_anchor = (
                        d.virtual_address,
                        int(info["k0"], 16),
                        int(info["step"], 16),
                    )
                action = info["mode"]
            else:
                raise ValueError(
                    f"Unknown TPShell64 transform flag {d.transform_flag} on section {d.name!r}"
                )

            unpacked_sections.append(
                SectionData(
                    name_bytes=d.name_bytes,
                    name=d.name,
                    virtual_size=d.virtual_size,
                    virtual_address=d.virtual_address,
                    characteristics=d.characteristics,
                    data=sec_bytes,
                    transform_flag=d.transform_flag,
                )
            )
            section_reports.append(
                {
                    "index": d.index,
                    "name": d.name,
                    "virtual_address": f"0x{d.virtual_address:08X}",
                    "virtual_size": f"0x{d.virtual_size:08X}",
                    "unpacked_raw_size": f"0x{len(sec_bytes):08X}",
                    "characteristics": f"0x{d.characteristics:08X}",
                    "transform_flag": d.transform_flag,
                    "action": action,
                }
            )
            if verbose:
                print(
                    f"  Sec[{d.index:2d}] {d.name:8s} VA=0x{d.virtual_address:08X} "
                    f"VSize=0x{d.virtual_size:08X} -> {action}"
                )

        # Locate `.text`, `.rdata`, and optional `.reloc`
        text_sec = next(
            (s for s in unpacked_sections if s.name == ".text"), unpacked_sections[0]
        )
        rdata_idx = next(
            (i for i, s in enumerate(unpacked_sections) if s.name == ".rdata"),
            1,
        )
        rdata_sec = unpacked_sections[rdata_idx]

        reloc_sec = next((s for s in unpacked_sections if s.name == ".reloc"), None)
        reloc_dir_rva = 0
        reloc_dir_size = 0
        reloc_blocks = 0
        reloc_entries = 0
        reloc_rvas: Set[int] = set()
        if reloc_sec is not None:
            reloc_dir_size, reloc_blocks, reloc_entries, reloc_rvas = parse_relocation_table(
                reloc_sec.data
            )
            reloc_dir_rva = reloc_sec.virtual_address
            if verbose:
                print(
                    f"[tpshell] Restored .reloc @ 0x{reloc_dir_rva:08X}: "
                    f"size=0x{reloc_dir_size:X} ({reloc_blocks:,} blocks, {reloc_entries:,} entries)"
                )

        # Step 4: Decode Blob #1 imports & resolve 100% of APIs via dynamically scanned tp_hash64
        _, raw_imports, blob1_meta = decode_blob1_imports(
            std_data,
            packer_sec.blob1_offset,
            enriched_profile,
            expected_inner_magic=packer_sec.inner_magic,
        )
        resolver = ExportHashResolver(search_dirs, enriched_profile.hash64)
        resolved_imports = resolver.resolve_all(raw_imports)
        groups = group_imports_by_iat(
            resolved_imports, rdata_sec.data, rdata_sec.virtual_address
        )

        # Verify zero relocations overlap the IAT range itself
        iat_start = groups[0].first_thunk_rva
        iat_end = groups[-1].first_thunk_rva + (len(groups[-1].entries) + 1) * 8
        for r in reloc_rvas:
            if iat_start <= r < iat_end:
                raise RuntimeError(f"Relocation RVA 0x{r:08X} overlaps IAT range!")

        kept_max_rva = align_up(
            unpacked_sections[-1].virtual_address
            + max(unpacked_sections[-1].virtual_size, len(unpacked_sections[-1].data)),
            sec_align,
        )

        # Step 5: Rebuild clean Import Directory (in-place in wiped `.idata`, or appended `.idata2`)
        exp_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[DD_EXPORT]
        exp_end_rva = (exp_dd.VirtualAddress + exp_dd.Size) if exp_dd.VirtualAddress else 0
        import_layout: RebuiltImportLayout = build_import_directory(
            groups=groups,
            rdata_bytes=rdata_sec.data,
            rdata_va=rdata_sec.virtual_address,
            rdata_vsize=rdata_sec.virtual_size,
            fallback_section_rva=kept_max_rva,
            reloc_rvas=reloc_rvas,
            export_end_rva=exp_end_rva,
        )

        rdata_mut = bytearray(rdata_sec.data)
        if import_layout.placement == "in_place_rdata":
            rel_off = import_layout.import_dir_rva - rdata_sec.virtual_address
            rdata_mut[rel_off : rel_off + len(import_layout.data_blob)] = import_layout.data_blob
        else:
            unpacked_sections.append(
                SectionData(
                    name_bytes=b".idata2\x00",
                    name=".idata2",
                    virtual_size=len(import_layout.data_blob),
                    virtual_address=import_layout.import_dir_rva,
                    characteristics=0x40000040,
                    data=import_layout.data_blob,
                    transform_flag=0,
                )
            )
            kept_max_rva = align_up(
                import_layout.import_dir_rva + len(import_layout.data_blob), sec_align
            )

        for slot_rva, thunk_qword in import_layout.iat_writes:
            slot_off = slot_rva - rdata_sec.virtual_address
            struct.pack_into("<Q", rdata_mut, slot_off, thunk_qword)

        rdata_sec.data = bytes(rdata_mut)

        if verbose:
            print(
                f"[tpshell] Rebuilt Import Directory ({import_layout.placement}): "
                f"{len(import_layout.groups)} DLLs / {len(resolved_imports)} imports "
                f"@ RVA 0x{import_layout.import_dir_rva:08X} "
                f"({import_layout.total_bytes:,}/{import_layout.available_bytes:,} B), "
                f"IAT @ 0x{import_layout.iat_rva:08X} (size 0x{import_layout.iat_size:X})"
            )

        # Step 6: Recover true OEP dynamically with strict __scrt_common_main_seh disambiguation
        lc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[DD_LOAD_CONFIG]
        oep_res = find_msvc_oep_rva(
            text_bytes=text_sec.data,
            text_va=text_sec.virtual_address,
            rdata_bytes=rdata_sec.data,
            rdata_va=rdata_sec.virtual_address,
            load_config_rva=lc_dd.VirtualAddress,
            image_base=image_base,
        )
        oep_rva = oep_res.oep_rva
        if verbose:
            disamb = (
                f" [disambiguated from {len(oep_res.raw_candidates)} candidates]"
                if oep_res.disambiguated
                else ""
            )
            print(
                f"[tpshell] Recovered true OEP @ RVA 0x{oep_rva:08X}{disamb} "
                f"(__security_init_cookie=0x{oep_res.security_init_cookie_rva:08X}, "
                f"__scrt_common_main_seh=0x{oep_res.common_main_seh_rva:08X}, "
                f"SecurityCookie=0x{oep_res.security_cookie_rva:08X})"
            )

        # Step 7: Recover original TLS Directory dynamically
        stock_tls = pe.OPTIONAL_HEADER.DATA_DIRECTORY[DD_TLS]
        tls_rva, tls_size, tls_source = resolve_original_tls_directory(
            current_tls_rva=stock_tls.VirtualAddress,
            current_tls_size=stock_tls.Size,
            kept_max_rva=kept_max_rva,
            rdata_bytes=rdata_sec.data,
            rdata_va=rdata_sec.virtual_address,
            image_base=image_base,
            blob2=blob2,
        )
        if verbose:
            print(
                f"[tpshell] Restored TLS Directory @ RVA 0x{tls_rva:08X} "
                f"(size 0x{tls_size:X}, mode={tls_source})"
            )

        # Step 8: Assemble final 16 Data Directories
        # Preserves EXPORT, RESOURCE, EXCEPTION (including .tvm0 when present), LOAD_CONFIG, DELAY_IMPORT;
        # restores IMPORT, IAT, TLS, BASERELOC; strips SECURITY and out-of-image DEBUG.
        final_dds: Dict[int, Tuple[int, int]] = {}
        for i in range(16):
            dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[i]
            final_dds[i] = (dd.VirtualAddress, dd.Size)

        final_dds[DD_IMPORT] = (import_layout.import_dir_rva, import_layout.import_dir_size)
        final_dds[DD_IAT] = (import_layout.iat_rva, import_layout.iat_size)
        final_dds[DD_TLS] = (tls_rva, tls_size)
        final_dds[DD_BASERELOC] = (reloc_dir_rva, reloc_dir_size)
        final_dds[DD_SECURITY] = (0, 0)

        dbg_rva, _ = final_dds[DD_DEBUG]
        if dbg_rva >= kept_max_rva:
            final_dds[DD_DEBUG] = (0, 0)

        for dd_idx, (rva, sz) in final_dds.items():
            if rva and (rva >= kept_max_rva or rva + sz > kept_max_rva):
                raise RuntimeError(
                    f"Data Directory [{dd_idx}] (0x{rva:08X}+0x{sz:X}) exceeds kept image 0x{kept_max_rva:08X}"
                )

        # Step 9: Build clean PE64 preserving target FileAlignment + CheckSum + ASLR flags
        out_bytes, checksum, size_of_image, used_file_align = build_clean_pe64(
            src_file_bytes=file_bytes,
            sections=unpacked_sections,
            oep_rva=oep_rva,
            data_directories=final_dds,
            enable_dynamic_base=(reloc_dir_rva != 0 and reloc_dir_size > 0),
            file_align=file_align,
        )

        elapsed = time.perf_counter() - t0
        report = {
            "status": "ok",
            "elapsed_sec": round(elapsed, 3),
            "input_sha256": sha256_bytes(file_bytes),
            "input_size": len(file_bytes),
            "output_sha256": sha256_bytes(out_bytes),
            "output_size": len(out_bytes),
            "image_base": f"0x{image_base:X}",
            "file_alignment": f"0x{used_file_align:X}",
            "section_alignment": f"0x{sec_align:X}",
            "size_of_image": f"0x{size_of_image:08X}",
            "number_of_sections": len(unpacked_sections),
            "stripped_packer_sections": orig_num_sections - len(descs),
            "packed_base_dll_imports": packed_imports,
            "profile_source": {
                "dll_name": enriched_profile.dll_name,
                "dll_sha256": enriched_profile.dll_sha256,
                "vm_section": enriched_profile.vm_section_name,
                "wwwt_magic": enriched_profile.wwwt.magic.hex(),
                "sec_desc_magic": f"0x{packer_sec.sec_desc_magic:08X}",
                "inner_magic": [f"0x{m:08X}" for m in packer_sec.inner_magic],
                "decoders": sorted(enriched_profile.block_decoders.keys(), reverse=True),
            },
            "oep_rva": f"0x{oep_rva:08X}",
            "oep_va": f"0x{image_base + oep_rva:X}",
            "oep_security_init_cookie_rva": f"0x{oep_res.security_init_cookie_rva:08X}",
            "oep_common_main_seh_rva": f"0x{oep_res.common_main_seh_rva:08X}",
            "oep_security_cookie_rva": f"0x{oep_res.security_cookie_rva:08X}",
            "oep_raw_candidates": [f"0x{c[0]:08X}" for c in oep_res.raw_candidates],
            "pe_checksum": f"0x{checksum:08X}",
            "dynamic_base_enabled": reloc_dir_rva != 0 and reloc_dir_size > 0,
            "text_unpack": code_unpack_infos[0] if len(code_unpack_infos) == 1 else code_unpack_infos,
            "code_sections_unpacked": code_unpack_infos,
            "blob1_meta": blob1_meta,
            "blob2_present": blob2 is not None,
            "blob2_tags": sorted(blob2.entries.keys()) if blob2 else [],
            "imports": {
                "placement": import_layout.placement,
                "import_dir_rva": f"0x{import_layout.import_dir_rva:08X}",
                "import_dir_size": f"0x{import_layout.import_dir_size:X}",
                "iat_rva": f"0x{import_layout.iat_rva:08X}",
                "iat_size": f"0x{import_layout.iat_size:X}",
                "dll_count": len(import_layout.groups),
                "import_count": len(resolved_imports),
                "named_count": sum(1 for r in resolved_imports if not r.by_ordinal),
                "ordinal_count": sum(1 for r in resolved_imports if r.by_ordinal),
                "rebuilt_bytes": import_layout.total_bytes,
                "available_bytes": import_layout.available_bytes,
                "dlls": [g.dll_name for g in import_layout.groups],
            },
            "tls": {
                "rva": f"0x{tls_rva:08X}",
                "size": f"0x{tls_size:X}",
                "source": tls_source,
                "blob2_callback_rvas": (
                    [f"0x{r:08X}" for r in blob2.tls_callback_rvas] if blob2 else []
                ),
            },
            "relocations": {
                "rva": f"0x{reloc_dir_rva:08X}",
                "size": f"0x{reloc_dir_size:X}",
                "blocks": reloc_blocks,
                "entries": reloc_entries,
            },
            "data_directories": {
                str(k): {"rva": f"0x{v[0]:08X}", "size": f"0x{v[1]:08X}"}
                for k, v in final_dds.items()
                if v[0] or v[1]
            },
            "sections": section_reports,
        }
        if verbose:
            print(
                f"[tpshell] Done in {elapsed:.2f}s -> {len(out_bytes):,} B, "
                f"Sections={len(unpacked_sections)}, SizeOfImage=0x{size_of_image:08X}, "
                f"OEP=0x{oep_rva:08X}, CheckSum=0x{checksum:08X}"
            )
        return out_bytes, report, enriched_profile
    finally:
        pe.close()


def unpack_pe_file(
    packed_path: str,
    output_path: str,
    dll_dirs: Optional[Sequence[str]] = None,
    base_dll_path: Optional[str] = None,
    profile_path: Optional[str] = None,
    dump_profile_path: Optional[str] = None,
    verbose: bool = True,
) -> dict:
    """Read a packed PE file from disk, dynamically scan ``*Base.dll``, unpack, and write atomically."""
    with open(packed_path, "rb") as f:
        raw = f.read()

    pe_probe = pefile.PE(data=raw, fast_load=True)
    try:
        profile, resolved_dll, imported_names = resolve_crypto_profile(
            packed_path=packed_path,
            pe=pe_probe,
            base_dll_path=base_dll_path,
            profile_path=profile_path,
            verbose=verbose,
        )
    finally:
        pe_probe.close()

    dirs = list(dll_dirs) if dll_dirs else default_dll_search_dirs(packed_path)
    out_bytes, report, enriched_profile = unpack_pe_bytes(
        raw,
        search_dirs=dirs,
        profile=profile,
        companion_dll_names=imported_names,
        verbose=verbose,
    )

    if dump_profile_path:
        enriched_profile.save_json(dump_profile_path)
        if verbose:
            print(f"[tpshell] Saved crypto profile -> {os.path.abspath(dump_profile_path)}")

    out_abs = os.path.abspath(output_path)
    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    tmp_path = out_abs + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(out_bytes)
    os.replace(tmp_path, out_abs)

    report["input_path"] = os.path.abspath(packed_path)
    report["output_path"] = out_abs
    report["base_dll_path"] = resolved_dll
    return report
