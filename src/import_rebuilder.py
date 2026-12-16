"""Blob #1 import table decoder, export hash resolver, and Import Directory builder."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

import pefile

from .base_scanner import CryptoProfile, Hash64Params
from .tpshell_crypto import (
    decode_mixed_block_stream,
    decompress_wwwt,
    tp_hash64,
)

IMAGE_ORDINAL_FLAG64 = 1 << 63


@dataclass(frozen=True)
class RawImportRecord:
    index: int
    iat_rva: int
    dll_name: str
    dll_hash: int
    api_hash: int
    ordinal: int  # 0 => named import; non-zero => import by ordinal


@dataclass(frozen=True)
class ResolvedImport:
    index: int
    iat_rva: int
    dll_name: str
    by_ordinal: bool
    ordinal: int
    api_name: Optional[str]
    api_hash: int
    hint: int  # export hint (0 if ordinal or unavailable)


@dataclass(frozen=True)
class ImportGroup:
    dll_name: str
    first_thunk_rva: int
    entries: Tuple[ResolvedImport, ...]


@dataclass(frozen=True)
class RebuiltImportLayout:
    import_dir_rva: int
    import_dir_size: int
    iat_rva: int
    iat_size: int
    placement: str  # "in_place_rdata" or "appended_section"
    total_bytes: int
    available_bytes: int
    groups: Tuple[ImportGroup, ...]
    data_blob: bytes
    iat_writes: Tuple[Tuple[int, int], ...]


# ---------------------------------------------------------------------------
# 1. Decode Blob #1 (WWWT -> mixed block decoder -> raw TpImportRecords)
# ---------------------------------------------------------------------------
def decode_blob1_imports(
    std_data: bytes,
    blob1_offset: int,
    profile: CryptoProfile,
    expected_inner_magic: Optional[Tuple[int, int]] = None,
) -> Tuple[List[str], List[RawImportRecord], dict]:
    """Decompress and decode Blob #1 from the metadata section into raw DLL + import records."""
    b1_lzma, wwwt_hdr = decompress_wwwt(std_data, profile.wwwt, blob1_offset)
    dec = decode_mixed_block_stream(b1_lzma, profile.block_decoders)

    if len(dec) < 0x14:
        raise ValueError("Decoded Blob #1 too small")
    total_len, m0, m1, n_dlls, n_imports = struct.unpack_from("<5I", dec, 0)
    inner = expected_inner_magic or profile.blob_inner_magic
    if inner is not None and (m0, m1) != inner:
        raise ValueError(
            f"Blob #1 inner magic mismatch: got (0x{m0:08X}, 0x{m1:08X}), "
            f"expected (0x{inner[0]:08X}, 0x{inner[1]:08X})"
        )
    part_b_off = 0x14 + n_imports * 4
    part_c_off = part_b_off + n_imports * 32
    if part_c_off + n_dlls * 8 > len(dec):
        raise ValueError(
            f"Blob #1 truncated: need 0x{part_c_off + n_dlls * 8:X}, have 0x{len(dec):X}"
        )

    def read_utf16(rel_off: int, n_chars: int) -> str:
        abs_off = 0x0C + rel_off
        raw = dec[abs_off : abs_off + n_chars * 2]
        return raw.decode("utf-16le").rstrip("\x00")

    dll_list: List[str] = []
    for i in range(n_dlls):
        so, sc = struct.unpack_from("<II", dec, part_c_off + i * 8)
        dll_list.append(read_utf16(so, sc))

    part_a_rvas = struct.unpack_from(f"<{n_imports}I", dec, 0x14)

    records: List[RawImportRecord] = []
    dll_hash_ok = 0
    ord_hash_ok = 0
    ord_count = 0
    h_params = profile.hash64

    for i in range(n_imports):
        api_h, ordinal, iat_rva, dll_h, dll_off, dll_len = struct.unpack_from(
            "<QIIQII", dec, part_b_off + i * 32
        )
        if iat_rva != part_a_rvas[i]:
            raise ValueError(
                f"Blob #1 IAT RVA mismatch at index {i}: "
                f"PartA=0x{part_a_rvas[i]:08X} vs PartB=0x{iat_rva:08X}"
            )
        dll_name = read_utf16(dll_off, dll_len)
        if tp_hash64(dll_name.lower(), h_params) == dll_h:
            dll_hash_ok += 1
        if ordinal != 0:
            ord_count += 1
            # TPShell64 hashes ordinals as reversed uppercase hex + "#"
            if tp_hash64(f"{ordinal:X}"[::-1] + "#", h_params) == api_h:
                ord_hash_ok += 1
        records.append(
            RawImportRecord(
                index=i,
                iat_rva=iat_rva,
                dll_name=dll_name,
                dll_hash=dll_h,
                api_hash=api_h,
                ordinal=ordinal,
            )
        )

    meta = {
        "wwwt_offset": hex(blob1_offset),
        "wwwt_comp_size": wwwt_hdr.comp_size,
        "wwwt_uncomp_size": wwwt_hdr.uncomp_size,
        "decoded_total_len": total_len,
        "inner_magic": [f"0x{m0:08X}", f"0x{m1:08X}"],
        "n_dlls": n_dlls,
        "n_imports": n_imports,
        "n_ordinals": ord_count,
        "dll_hash_verified": dll_hash_ok,
        "ord_hash_verified": ord_hash_ok,
    }
    return dll_list, records, meta


# ---------------------------------------------------------------------------
# 2. Export-Table Hash Resolver (System32 + Game Binaries + API-Set fallback)
# ---------------------------------------------------------------------------
_FORWARDER_FALLBACKS: Dict[str, Tuple[str, ...]] = {
    "kernel32.dll": ("kernelbase.dll", "ntdll.dll"),
    "advapi32.dll": ("sechost.dll", "kernelbase.dll", "ntdll.dll"),
    "ole32.dll": ("combase.dll",),
    "user32.dll": ("win32u.dll", "ntdll.dll"),
    "ws2_32.dll": ("mswsock.dll",),
}


class ExportHashResolver:
    """Resolve TPShell64 ``tp_hash64`` export hashes against PE export tables on disk."""

    def __init__(self, search_dirs: Sequence[str], hash_params: Hash64Params) -> None:
        self._hash_params = hash_params
        self._dll_index: Dict[str, str] = {}
        self._export_cache: Dict[
            str, Tuple[Dict[int, Tuple[str, int]], Dict[int, str]]
        ] = {}

        for root in search_dirs:
            if not root or not os.path.isdir(root):
                continue
            norm = os.path.normcase(os.path.abspath(root))
            is_system = norm.endswith("\\system32") or norm.endswith("\\syswow64")
            if is_system:
                for sub in (root, os.path.join(root, "downlevel")):
                    if not os.path.isdir(sub):
                        continue
                    try:
                        for fn in os.listdir(sub):
                            if fn.lower().endswith((".dll", ".drv")):
                                self._dll_index.setdefault(
                                    fn.lower(), os.path.join(sub, fn)
                                )
                    except OSError:
                        continue
            else:
                for cur_root, _, files in os.walk(root):
                    for fn in files:
                        if fn.lower().endswith((".dll", ".drv")):
                            self._dll_index.setdefault(
                                fn.lower(), os.path.join(cur_root, fn)
                            )

    def find_dll(self, dll_name: str) -> Optional[str]:
        kl = dll_name.lower()
        if kl in self._dll_index:
            return self._dll_index[kl]
        if kl.startswith("api-ms-win-crt-"):
            return self._dll_index.get("ucrtbase.dll")
        if kl.startswith("api-ms-win-core-"):
            return self._dll_index.get("kernelbase.dll") or self._dll_index.get("kernel32.dll")
        return None

    def _load_exports(
        self, dll_name: str
    ) -> Tuple[Dict[int, Tuple[str, int]], Dict[int, str]]:
        kl = dll_name.lower()
        if kl in self._export_cache:
            return self._export_cache[kl]

        by_hash: Dict[int, Tuple[str, int]] = {}
        by_ord: Dict[int, str] = {}

        candidate_paths: List[str] = []
        primary = self.find_dll(dll_name)
        if primary:
            candidate_paths.append(primary)
        if kl.startswith("api-ms-win-crt-"):
            ucrt = self._dll_index.get("ucrtbase.dll")
            if ucrt and ucrt not in candidate_paths:
                candidate_paths.append(ucrt)
        for fb in _FORWARDER_FALLBACKS.get(kl, ()):
            p = self._dll_index.get(fb)
            if p and p not in candidate_paths:
                candidate_paths.append(p)

        for idx_p, path in enumerate(candidate_paths):
            try:
                pe = pefile.PE(path, fast_load=True)
                pe.parse_data_directories(
                    directories=[
                        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]
                    ]
                )
                exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                if exp_dir is not None:
                    name_idx = 0
                    for sym in exp_dir.symbols:
                        if sym.name:
                            sname = sym.name.decode("latin1")
                            h = tp_hash64(sname, self._hash_params)
                            hint = name_idx if idx_p == 0 else 0
                            by_hash.setdefault(h, (sname, hint))
                            if idx_p == 0:
                                by_ord.setdefault(sym.ordinal, sname)
                            name_idx += 1
                pe.close()
            except Exception:
                continue

        self._export_cache[kl] = (by_hash, by_ord)
        return by_hash, by_ord

    def resolve_all(self, records: Sequence[RawImportRecord]) -> List[ResolvedImport]:
        """Resolve every Blob #1 import record to an exact ``(dll, name|ordinal)``."""
        resolved: List[ResolvedImport] = []
        unresolved: List[RawImportRecord] = []

        for rec in records:
            by_hash, _ = self._load_exports(rec.dll_name)
            if rec.ordinal != 0:
                resolved.append(
                    ResolvedImport(
                        index=rec.index,
                        iat_rva=rec.iat_rva,
                        dll_name=rec.dll_name,
                        by_ordinal=True,
                        ordinal=rec.ordinal,
                        api_name=None,
                        api_hash=rec.api_hash,
                        hint=0,
                    )
                )
            else:
                hit = by_hash.get(rec.api_hash)
                if hit is None:
                    unresolved.append(rec)
                else:
                    sname, hint = hit
                    resolved.append(
                        ResolvedImport(
                            index=rec.index,
                            iat_rva=rec.iat_rva,
                            dll_name=rec.dll_name,
                            by_ordinal=False,
                            ordinal=0,
                            api_name=sname,
                            api_hash=rec.api_hash,
                            hint=hint & 0xFFFF,
                        )
                    )

        if unresolved:
            sample = ", ".join(
                f"{r.dll_name}@0x{r.iat_rva:08X} (hash=0x{r.api_hash:016X})"
                for r in unresolved[:10]
            )
            raise RuntimeError(
                f"Failed to resolve {len(unresolved)} / {len(records)} imports via "
                f"tp_hash64 export scan. Sample: {sample}"
            )
        return resolved


# ---------------------------------------------------------------------------
# 3. Group IAT Slots & Rebuild Clean Import Directory (In-Place or Appended)
# ---------------------------------------------------------------------------
def group_imports_by_iat(
    resolved: Sequence[ResolvedImport], rdata_bytes: bytes, rdata_va: int
) -> List[ImportGroup]:
    """Group imports into exact contiguous IAT runs matching null-terminated arrays in ``.rdata``."""
    ordered = sorted(resolved, key=lambda r: r.iat_rva)
    groups: List[ImportGroup] = []
    cur: List[ResolvedImport] = []

    for imp in ordered:
        if not cur:
            cur = [imp]
            continue
        prev = cur[-1]
        if (
            imp.iat_rva == prev.iat_rva + 8
            and imp.dll_name.lower() == prev.dll_name.lower()
        ):
            cur.append(imp)
        elif imp.iat_rva <= prev.iat_rva:
            raise ValueError(
                f"Overlapping/duplicate IAT slot RVA 0x{imp.iat_rva:08X} "
                f"({prev.dll_name} vs {imp.dll_name})"
            )
        else:
            groups.append(
                ImportGroup(
                    dll_name=cur[0].dll_name,
                    first_thunk_rva=cur[0].iat_rva,
                    entries=tuple(cur),
                )
            )
            cur = [imp]
    if cur:
        groups.append(
            ImportGroup(
                dll_name=cur[0].dll_name,
                first_thunk_rva=cur[0].iat_rva,
                entries=tuple(cur),
            )
        )

    for g in groups:
        term_rva = g.first_thunk_rva + len(g.entries) * 8
        term_off = term_rva - rdata_va
        if term_off < 0 or term_off + 8 > len(rdata_bytes):
            raise ValueError(
                f"IAT terminator RVA 0x{term_rva:08X} for {g.dll_name} outside .rdata"
            )
        term_val = struct.unpack_from("<Q", rdata_bytes, term_off)[0]
        if term_val != 0:
            raise ValueError(
                f"Expected null IAT terminator at 0x{term_rva:08X} for {g.dll_name}, "
                f"got 0x{term_val:016X}"
            )
    return groups


def locate_wiped_idata_region(
    groups: Sequence[ImportGroup],
    rdata_bytes: bytes,
    rdata_va: int,
    rdata_vsize: int,
    export_end_rva: int = 0,
) -> Optional[Tuple[int, int]]:
    """Locate the original wiped ``.idata$2/$3/$4/$6`` region at the tail of ``.rdata``."""
    hn_rvas: List[int] = []
    for g in groups:
        for imp in g.entries:
            off = imp.iat_rva - rdata_va
            val = struct.unpack_from("<Q", rdata_bytes, off)[0]
            if val != 0 and (val & IMAGE_ORDINAL_FLAG64) == 0:
                hn_rvas.append(val)
    if not hn_rvas:
        return None

    min_hn_rva = min(hn_rvas)
    rdata_end = rdata_va + rdata_vsize
    if not (rdata_va <= min_hn_rva < rdata_end) or max(hn_rvas) >= rdata_end:
        return None

    sz_ilt = sum((len(g.entries) + 1) * 8 for g in groups)
    ilt_start = min_hn_rva - sz_ilt
    if ilt_start < rdata_va:
        return None

    n_groups = len(groups)
    # Candidate descriptor start offsets:
    # 1. Immediately before ILT with 4-byte or 0-byte alignment padding
    # 2. Immediately after DD[0] EXPORT directory (handles extra null padding between .idata$3 and .idata$4, e.g. VALORANT)
    candidates: List[int] = []
    for pad in (4, 0, 8, 12, 16, 20):
        ds = ilt_start - pad - (n_groups + 1) * 20
        if ds >= rdata_va and ds not in candidates:
            candidates.append(ds)
    if export_end_rva:
        for align_pad in (0, 4, 8):
            ds = ((export_end_rva + align_pad + 3) & ~3)
            if rdata_va <= ds < ilt_start and ds not in candidates:
                candidates.append(ds)

    for desc_start in candidates:
        term_off = (desc_start + n_groups * 20) - rdata_va
        ilt_off = ilt_start - rdata_va
        if term_off < 20 or term_off + 20 > len(rdata_bytes) or term_off + 20 > ilt_off:
            continue
        # The 20-byte null IMAGE_IMPORT_DESCRIPTOR must be all zeros, preceded by wiped non-zero descriptor bytes
        if all(b == 0 for b in rdata_bytes[term_off : term_off + 20]):
            if any(b != 0 for b in rdata_bytes[term_off - 20 : term_off]):
                return desc_start, rdata_end - desc_start
    return None


def _pack_import_table(
    groups: Sequence[ImportGroup], base_rva: int
) -> Tuple[bytes, int, List[Tuple[int, int]]]:
    """Serialize IMAGE_IMPORT_DESCRIPTOR[], ILTs, DLL ASCII names, and Hint/Name entries."""
    n_groups = len(groups)
    desc_size = (n_groups + 1) * 20
    ilt_rel = desc_size
    if (base_rva + ilt_rel) % 8 != 0:
        ilt_rel += 8 - ((base_rva + ilt_rel) % 8)

    ilt_offsets: List[int] = []
    cur = ilt_rel
    for g in groups:
        ilt_offsets.append(cur)
        cur += (len(g.entries) + 1) * 8

    # Deduplicate DLL name strings if multiple IAT groups share the same DLL
    dll_name_map: Dict[str, int] = {}
    dll_name_offsets: List[int] = []
    dll_blobs: List[Tuple[int, bytes]] = []
    for g in groups:
        key = g.dll_name
        if key not in dll_name_map:
            b = g.dll_name.encode("ascii") + b"\x00"
            dll_name_map[key] = cur
            dll_blobs.append((cur, b))
            cur += len(b)
        dll_name_offsets.append(dll_name_map[key])

    if (base_rva + cur) & 1:
        cur += 1

    ibn_rva_map: Dict[Tuple[int, str], int] = {}
    ibn_blobs: List[bytes] = []
    ibn_start = cur

    group_thunks: List[List[int]] = []
    iat_writes: List[Tuple[int, int]] = []

    for g in groups:
        thunks: List[int] = []
        for imp in g.entries:
            if imp.by_ordinal:
                thunk_val = IMAGE_ORDINAL_FLAG64 | (imp.ordinal & 0xFFFF)
            else:
                assert imp.api_name is not None
                key = (imp.hint, imp.api_name)
                if key not in ibn_rva_map:
                    entry = struct.pack("<H", imp.hint) + imp.api_name.encode("ascii") + b"\x00"
                    if len(entry) & 1:
                        entry += b"\x00"
                    ibn_rva_map[key] = base_rva + cur
                    ibn_blobs.append(entry)
                    cur += len(entry)
                thunk_val = ibn_rva_map[key]
            thunks.append(thunk_val)
            iat_writes.append((imp.iat_rva, thunk_val))
        iat_writes.append((g.first_thunk_rva + len(g.entries) * 8, 0))
        group_thunks.append(thunks)

    total_len = cur
    buf = bytearray(total_len)

    for gi, g in enumerate(groups):
        oft_rva = base_rva + ilt_offsets[gi]
        name_rva = base_rva + dll_name_offsets[gi]
        ft_rva = g.first_thunk_rva
        struct.pack_into("<IIIII", buf, gi * 20, oft_rva, 0, 0, name_rva, ft_rva)

    for gi, thunks in enumerate(group_thunks):
        off = ilt_offsets[gi]
        for ti, tv in enumerate(thunks):
            struct.pack_into("<Q", buf, off + ti * 8, tv)
        struct.pack_into("<Q", buf, off + len(thunks) * 8, 0)

    for off, b in dll_blobs:
        buf[off : off + len(b)] = b

    pos = ibn_start
    for b in ibn_blobs:
        buf[pos : pos + len(b)] = b
        pos += len(b)

    return bytes(buf), desc_size, iat_writes


def build_import_directory(
    groups: Sequence[ImportGroup],
    rdata_bytes: bytes,
    rdata_va: int,
    rdata_vsize: int,
    fallback_section_rva: int,
    reloc_rvas: Optional[set] = None,
    export_end_rva: int = 0,
) -> RebuiltImportLayout:
    """Build a clean PE64 Import Directory, preferring in-place placement in wiped ``.idata``."""
    iat_start = groups[0].first_thunk_rva
    iat_end = groups[-1].first_thunk_rva + (len(groups[-1].entries) + 1) * 8
    iat_size = iat_end - iat_start

    wiped = locate_wiped_idata_region(
        groups, rdata_bytes, rdata_va, rdata_vsize, export_end_rva=export_end_rva
    )
    if wiped is not None:
        desc_start, avail = wiped
        reloc_conflict = False
        if reloc_rvas:
            for r in reloc_rvas:
                if desc_start <= r < desc_start + avail:
                    reloc_conflict = True
                    break
        if not reloc_conflict:
            blob, desc_size, iat_writes = _pack_import_table(groups, desc_start)
            if len(blob) <= avail:
                padded = blob + b"\x00" * (avail - len(blob))
                return RebuiltImportLayout(
                    import_dir_rva=desc_start,
                    import_dir_size=desc_size,
                    iat_rva=iat_start,
                    iat_size=iat_size,
                    placement="in_place_rdata",
                    total_bytes=len(blob),
                    available_bytes=avail,
                    groups=tuple(groups),
                    data_blob=padded,
                    iat_writes=tuple(iat_writes),
                )

    blob, desc_size, iat_writes = _pack_import_table(groups, fallback_section_rva)
    return RebuiltImportLayout(
        import_dir_rva=fallback_section_rva,
        import_dir_size=desc_size,
        iat_rva=iat_start,
        iat_size=iat_size,
        placement="appended_section",
        total_bytes=len(blob),
        available_bytes=len(blob),
        groups=tuple(groups),
        data_blob=blob,
        iat_writes=tuple(iat_writes),
    )
