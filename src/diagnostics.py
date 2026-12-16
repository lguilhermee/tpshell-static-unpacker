"""Diagnostic, profile-diffing, and integrity-verification toolkit for TPShell64 PEs.

Designed to turn future game-update maintenance into a 5-minute workflow:
  - ``inspect_packed_pe``: fast triage of a packed PE + companion ``*Base.dll``,
    reporting exact failure stage and RVA if any pattern rotated.
  - ``diff_profiles`` / ``diff_pe_binaries``: pinpoints changed jump-table arms,
    WWWT or ``tp_hash64`` constants, new Blob #2 TLV tags, new transform flags,
    section layout deltas, and OEP/import changes.
  - ``verify_unpacked_pe``: full integrity check on an unpacked executable
    (PE headers, CheckSum, section alignment, zero ``*Base.dll`` refs, reloc
    bounds & ``.idata``/IAT overlap check, on-disk DLL export check, Capstone
    OEP sanity, and Windows ``LoadLibraryExW`` image mapping).
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import struct
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import capstone
import pefile

from .base_scanner import (
    CryptoProfile,
    discover_companion_base_dll,
    scan_base_dll,
)
from .import_rebuilder import ExportHashResolver, decode_blob1_imports
from .pe_rebuilder import (
    DD_BASERELOC,
    DD_DEBUG,
    DD_DELAY_IMPORT,
    DD_EXCEPTION,
    DD_EXPORT,
    DD_IAT,
    DD_IMPORT,
    DD_LOAD_CONFIG,
    DD_RESOURCE,
    DD_SECURITY,
    DD_TLS,
    compute_pe_checksum,
    default_dll_search_dirs,
    find_msvc_oep_rva,
    locate_packer_metadata_section,
    parse_relocation_table,
    resolve_original_tls_directory,
)
from .tpshell_crypto import (
    decompress_wwwt,
    parse_blob2_tlv,
    unpack_code_section,
)

DD_NAMES = {
    0: "EXPORT",
    1: "IMPORT",
    2: "RESOURCE",
    3: "EXCEPTION",
    4: "SECURITY",
    5: "BASERELOC",
    6: "DEBUG",
    7: "ARCHITECTURE",
    8: "GLOBALPTR",
    9: "TLS",
    10: "LOAD_CONFIG",
    11: "BOUND_IMPORT",
    12: "IAT",
    13: "DELAY_IMPORT",
    14: "COM_DESCRIPTOR",
    15: "RESERVED",
}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 1. Inspect / Triage Packed TPShell64 Binary
# ---------------------------------------------------------------------------
def inspect_packed_pe(
    exe_path: str,
    base_dll_path: Optional[str] = None,
    profile_path: Optional[str] = None,
    deep: bool = False,
) -> Dict[str, Any]:
    """Triage a packed PE64 executable and its companion ``*Base.dll``.

    Collects structured diagnostics stage by stage so that if a game patch breaks
    any assumption (e.g. rotated WWWT constants, new section transform flag, new
    Blob #2 TLV tag, OEP collision), the exact broken stage and RVA are flagged
    immediately instead of aborting silently.
    """
    abs_exe = os.path.abspath(exe_path)
    issues: List[Dict[str, str]] = []
    report: Dict[str, Any] = {
        "target": abs_exe,
        "file_size": os.path.getsize(abs_exe),
        "sha256": _sha256_file(abs_exe),
        "ok": True,
        "issues": issues,
    }

    pe = pefile.PE(abs_exe, fast_load=True)
    try:
        oh = pe.OPTIONAL_HEADER
        fh = pe.FILE_HEADER
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        imp_dlls = [
            e.dll.decode("ascii", errors="replace")
            for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []
        ]
        packed_secs = [
            {
                "index": i,
                "name": s.Name.rstrip(b"\x00").decode("ascii", errors="replace"),
                "va": f"0x{s.VirtualAddress:08X}",
                "vsize": f"0x{s.Misc_VirtualSize:08X}",
                "raw_size": f"0x{s.SizeOfRawData:08X}",
                "chars": f"0x{s.Characteristics:08X}",
            }
            for i, s in enumerate(pe.sections)
        ]
        report["pe_header"] = {
            "image_base": f"0x{oh.ImageBase:X}",
            "entry_point_rva": f"0x{oh.AddressOfEntryPoint:08X}",
            "file_alignment": f"0x{oh.FileAlignment:X}",
            "section_alignment": f"0x{oh.SectionAlignment:X}",
            "size_of_image": f"0x{oh.SizeOfImage:08X}",
            "file_characteristics": f"0x{fh.Characteristics:04X}",
            "dll_characteristics": f"0x{oh.DllCharacteristics:04X}",
            "num_sections": len(pe.sections),
            "packed_imports": imp_dlls,
            "data_directories": {
                DD_NAMES.get(i, str(i)): {
                    "rva": f"0x{oh.DATA_DIRECTORY[i].VirtualAddress:08X}",
                    "size": f"0x{oh.DATA_DIRECTORY[i].Size:08X}",
                }
                for i in range(16)
                if oh.DATA_DIRECTORY[i].VirtualAddress or oh.DATA_DIRECTORY[i].Size
            },
            "packed_sections": packed_secs,
        }

        # Stage 1: Companion *Base.dll / profile extraction
        resolved_dll, _ = discover_companion_base_dll(
            abs_exe, pe=pe, explicit_base_dll=base_dll_path
        )
        report["companion_base_dll"] = resolved_dll

        profile: Optional[CryptoProfile] = None
        if profile_path:
            try:
                profile = CryptoProfile.load_json(profile_path)
            except Exception as exc:
                issues.append({"stage": "load_profile", "error": str(exc)})
        elif resolved_dll:
            try:
                profile = scan_base_dll(resolved_dll)
            except Exception as exc:
                issues.append(
                    {"stage": "scan_base_dll", "target": resolved_dll, "error": str(exc)}
                )
        else:
            issues.append(
                {
                    "stage": "discover_base_dll",
                    "error": f"No companion *Base.dll found (imports={imp_dlls}). Pass --base-dll or --profile.",
                }
            )

        if profile is None:
            report["ok"] = False
            return report

        report["crypto_profile"] = {
            "dll_name": profile.dll_name,
            "vm_section": profile.vm_section_name,
            "wwwt": {
                "magic": profile.wwwt.magic.hex(),
                "props_xor": f"0x{profile.wwwt.props_xor:02X}",
                "props_add": f"0x{profile.wwwt.props_add:02X}",
                "uncomp_xor": f"0x{profile.wwwt.uncomp_xor:08X}",
                "uncomp_add": f"0x{profile.wwwt.uncomp_add:08X}",
                "comp_xor": f"0x{profile.wwwt.comp_xor:08X}",
                "comp_add": f"0x{profile.wwwt.comp_add:08X}",
                "stub_rva": f"0x{profile.wwwt.wwwt_stub_rva:08X}",
                "lzma_rva": f"0x{profile.wwwt.lzma_uncompress_rva:08X}",
            },
            "tp_hash64": {
                "rva": f"0x{profile.hash64.rva:08X}",
                "fnv_init": f"0x{profile.hash64.fnv_init:08X}",
                "fnv_prime": f"0x{profile.hash64.fnv_prime:08X}",
                "bkdr_mul": f"0x{profile.hash64.bkdr_mul:X}",
            },
            "block_decoders": {
                f"{k}-arm": f"0x{v.jt_rva:08X}"
                for k, v in sorted(profile.block_decoders.items(), reverse=True)
            },
        }

        # Stage 2: Metadata `.std[N]` section & original section table
        try:
            packer_sec = locate_packer_metadata_section(pe, profile)
        except Exception as exc:
            issues.append(
                {
                    "stage": "locate_metadata_section",
                    "rva": f"0x{oh.AddressOfEntryPoint:08X}",
                    "error": str(exc),
                }
            )
            report["ok"] = False
            return report

        std_data = pe.sections[packer_sec.section_index].get_data()
        report["metadata_section"] = {
            "index": packer_sec.section_index,
            "va": f"0x{packer_sec.section_va:08X}",
            "sec_desc_magic": f"0x{packer_sec.sec_desc_magic:08X}",
            "inner_magic": [f"0x{m:08X}" for m in packer_sec.inner_magic],
            "original_section_count": len(packer_sec.descriptors),
            "packer_section_count": len(pe.sections) - len(packer_sec.descriptors),
            "blob1_offset": f"0x{packer_sec.blob1_offset:X}",
            "blob2_offset": (
                f"0x{packer_sec.blob2_offset:X}"
                if packer_sec.blob2_offset is not None
                else None
            ),
            "original_sections": [
                {
                    "index": d.index,
                    "name": d.name,
                    "va": f"0x{d.virtual_address:08X}",
                    "vsize": f"0x{d.virtual_size:08X}",
                    "raw_size": f"0x{d.size_of_raw_data:08X}",
                    "chars": f"0x{d.characteristics:08X}",
                    "transform_flag": d.transform_flag,
                }
                for d in packer_sec.descriptors
            ],
        }

        # Stage 3: Blob #1 summary
        try:
            b1_dlls, _, b1_meta = decode_blob1_imports(
                std_data,
                packer_sec.blob1_offset,
                profile,
                expected_inner_magic=packer_sec.inner_magic,
            )
            report["blob1"] = {
                **b1_meta,
                "dlls": b1_dlls,
            }
        except Exception as exc:
            issues.append(
                {
                    "stage": "decode_blob1",
                    "rva": f"0x{packer_sec.section_va + packer_sec.blob1_offset:08X}",
                    "error": str(exc),
                }
            )

        # Stage 4: Blob #2 TLV summary
        blob2 = None
        if packer_sec.blob2_offset is not None:
            try:
                b2_raw, b2_hdr = decompress_wwwt(
                    std_data, profile.wwwt, packer_sec.blob2_offset
                )
                blob2 = parse_blob2_tlv(b2_raw, tlv_params=profile.blob2_tlv)
                report["blob2"] = {
                    "comp_size": b2_hdr.comp_size,
                    "uncomp_size": b2_hdr.uncomp_size,
                    "tlv_source": blob2.tlv_params.source,
                    "tag_base": f"0x{blob2.tlv_params.tag_base:08X}",
                    "size_xor": f"0x{blob2.tlv_params.size_xor:08X}",
                    "size_add": f"0x{blob2.tlv_params.size_add:08X}",
                    "tags": {
                        str(t): f"0x{e.size:X}" for t, e in sorted(blob2.entries.items())
                    },
                    "tls_callback_rvas": [f"0x{r:08X}" for r in blob2.tls_callback_rvas],
                    "text_map_sections": (
                        [
                            {
                                "va": f"0x{s.va:08X}",
                                "raw_size": f"0x{s.raw_size:08X}",
                                "chunk_size": f"0x{s.chunk_size:X}",
                            }
                            for s in blob2.text_map.sections
                        ]
                        if blob2.text_map
                        else []
                    ),
                }
            except Exception as exc:
                issues.append(
                    {
                        "stage": "parse_blob2",
                        "rva": f"0x{packer_sec.section_va + packer_sec.blob2_offset:08X}",
                        "error": str(exc),
                    }
                )
        else:
            report["blob2"] = {"present_in_exe": False}

        # Stage 5: Optional deep check (decrypt flag=2 sections -> OEP + TLS + reloc check)
        if deep:
            code_checks: List[dict] = []
            text_bytes: Optional[bytes] = None
            text_va = 0
            first_anchor = None
            for d in packer_sec.descriptors:
                if d.transform_flag == 2:
                    try:
                        raw = pe.sections[d.index].get_data()
                        plain, info = unpack_code_section(
                            raw,
                            d.virtual_size,
                            d.size_of_raw_data,
                            wwwt=profile.wwwt,
                            section_va=d.virtual_address,
                            text_map=blob2.text_map if blob2 else None,
                            fallback_key_anchor=first_anchor,
                        )
                        info["section"] = d.name
                        info["va"] = f"0x{d.virtual_address:08X}"
                        code_checks.append(info)
                        if info["mode"] == "page_linear_xor64" and first_anchor is None:
                            first_anchor = (
                                d.virtual_address,
                                int(info["k0"], 16),
                                int(info["step"], 16),
                            )
                        if d.name == ".text" or text_bytes is None:
                            text_bytes = plain
                            text_va = d.virtual_address
                    except Exception as exc:
                        issues.append(
                            {
                                "stage": f"unpack_code:{d.name}",
                                "rva": f"0x{d.virtual_address:08X}",
                                "error": str(exc),
                            }
                        )
            report["code_sections"] = code_checks

            rdata_d = next(
                (d for d in packer_sec.descriptors if d.name == ".rdata"),
                packer_sec.descriptors[1],
            )
            rdata_bytes = pe.sections[rdata_d.index].get_data()

            if text_bytes is not None:
                try:
                    lc_dd = oh.DATA_DIRECTORY[DD_LOAD_CONFIG]
                    oep_res = find_msvc_oep_rva(
                        text_bytes=text_bytes,
                        text_va=text_va,
                        rdata_bytes=rdata_bytes,
                        rdata_va=rdata_d.virtual_address,
                        load_config_rva=lc_dd.VirtualAddress,
                        image_base=oh.ImageBase,
                    )
                    report["oep"] = {
                        "oep_rva": f"0x{oep_res.oep_rva:08X}",
                        "security_init_cookie_rva": f"0x{oep_res.security_init_cookie_rva:08X}",
                        "common_main_seh_rva": f"0x{oep_res.common_main_seh_rva:08X}",
                        "security_cookie_rva": f"0x{oep_res.security_cookie_rva:08X}",
                        "raw_candidates": [f"0x{c[0]:08X}" for c in oep_res.raw_candidates],
                        "disambiguated": oep_res.disambiguated,
                    }
                except Exception as exc:
                    issues.append({"stage": "find_oep", "error": str(exc)})

            try:
                last_d = packer_sec.descriptors[-1]
                kept_max = (
                    (last_d.virtual_address + max(last_d.virtual_size, last_d.size_of_raw_data) + oh.SectionAlignment - 1)
                    & ~(oh.SectionAlignment - 1)
                )
                tls_dd = oh.DATA_DIRECTORY[DD_TLS]
                tls_rva, tls_sz, tls_src = resolve_original_tls_directory(
                    current_tls_rva=tls_dd.VirtualAddress,
                    current_tls_size=tls_dd.Size,
                    kept_max_rva=kept_max,
                    rdata_bytes=rdata_bytes,
                    rdata_va=rdata_d.virtual_address,
                    image_base=oh.ImageBase,
                    blob2=blob2,
                )
                report["tls"] = {
                    "rva": f"0x{tls_rva:08X}",
                    "size": f"0x{tls_sz:X}",
                    "source": tls_src,
                }
            except Exception as exc:
                issues.append({"stage": "resolve_tls", "error": str(exc)})

        report["ok"] = len(issues) == 0
        return report
    finally:
        pe.close()


# ---------------------------------------------------------------------------
# 2. Diff Two Profiles or Two PEs (Update / Stock-vs-Unpacked Triage)
# ---------------------------------------------------------------------------
def diff_profiles(prof_a: CryptoProfile, prof_b: CryptoProfile) -> Dict[str, Any]:
    """Compare two ``CryptoProfile`` instances and report every crypto or RVA change."""
    changes: Dict[str, Any] = {
        "a": {"dll_name": prof_a.dll_name, "sha256": prof_a.dll_sha256, "vm_section": prof_a.vm_section_name},
        "b": {"dll_name": prof_b.dll_name, "sha256": prof_b.dll_sha256, "vm_section": prof_b.vm_section_name},
        "crypto_identical": True,
        "wwwt_diffs": {},
        "hash64_diffs": {},
        "decoder_diffs": {},
        "blob2_tlv_diffs": {},
        "rva_shifts": {},
    }

    for k in ("props_xor", "props_add", "uncomp_xor", "uncomp_add", "comp_xor", "comp_add"):
        va = getattr(prof_a.wwwt, k)
        vb = getattr(prof_b.wwwt, k)
        if va != vb:
            changes["wwwt_diffs"][k] = {"a": hex(va), "b": hex(vb)}
            changes["crypto_identical"] = False
    if prof_a.wwwt.magic != prof_b.wwwt.magic:
        changes["wwwt_diffs"]["magic"] = {
            "a": prof_a.wwwt.magic.hex(),
            "b": prof_b.wwwt.magic.hex(),
        }
        changes["crypto_identical"] = False

    for k in ("fnv_init", "fnv_prime", "bkdr_mul"):
        va = getattr(prof_a.hash64, k)
        vb = getattr(prof_b.hash64, k)
        if va != vb:
            changes["hash64_diffs"][k] = {"a": hex(va), "b": hex(vb)}
            changes["crypto_identical"] = False

    all_arms = sorted(
        set(prof_a.block_decoders.keys()) | set(prof_b.block_decoders.keys()),
        reverse=True,
    )
    for k in all_arms:
        da = prof_a.block_decoders.get(k)
        db = prof_b.block_decoders.get(k)
        if da is None or db is None:
            changes["decoder_diffs"][f"{k}-arm"] = {
                "status": "missing_in_a" if da is None else "missing_in_b"
            }
            changes["crypto_identical"] = False
            continue
        changed_arms = []
        for idx, (arm_a, arm_b) in enumerate(zip(da.arms, db.arms)):
            if arm_a != arm_b:
                changed_arms.append(idx)
        if changed_arms:
            changes["decoder_diffs"][f"{k}-arm"] = {
                "changed_arm_count": len(changed_arms),
                "changed_indices": changed_arms[:16],
            }
            changes["crypto_identical"] = False
        if da.jt_rva != db.jt_rva:
            changes["rva_shifts"][f"{k}-arm_jt"] = {
                "a": f"0x{da.jt_rva:08X}",
                "b": f"0x{db.jt_rva:08X}",
            }

    if prof_a.wwwt.wwwt_stub_rva != prof_b.wwwt.wwwt_stub_rva:
        changes["rva_shifts"]["wwwt_stub"] = {
            "a": f"0x{prof_a.wwwt.wwwt_stub_rva:08X}",
            "b": f"0x{prof_b.wwwt.wwwt_stub_rva:08X}",
        }
    if prof_a.wwwt.lzma_uncompress_rva != prof_b.wwwt.lzma_uncompress_rva:
        changes["rva_shifts"]["lzma_uncompress"] = {
            "a": f"0x{prof_a.wwwt.lzma_uncompress_rva:08X}",
            "b": f"0x{prof_b.wwwt.lzma_uncompress_rva:08X}",
        }
    if prof_a.hash64.rva != prof_b.hash64.rva:
        changes["rva_shifts"]["tp_hash64"] = {
            "a": f"0x{prof_a.hash64.rva:08X}",
            "b": f"0x{prof_b.hash64.rva:08X}",
        }

    if prof_a.blob2_tlv and prof_b.blob2_tlv:
        for k in ("tag_base", "size_xor", "size_add"):
            va = getattr(prof_a.blob2_tlv, k)
            vb = getattr(prof_b.blob2_tlv, k)
            if va != vb:
                changes["blob2_tlv_diffs"][k] = {"a": hex(va), "b": hex(vb)}
                changes["crypto_identical"] = False

    return changes


def diff_pe_binaries(path_a: str, path_b: str) -> Dict[str, Any]:
    """Compare two PE binaries (e.g. stock vs unpacked, or build N vs build N+1)."""

    def _summarize_pe(path: str) -> Dict[str, Any]:
        pe = pefile.PE(path, fast_load=True)
        try:
            oh = pe.OPTIONAL_HEADER
            fh = pe.FILE_HEADER
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            imp_map: Dict[str, int] = {}
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                dname = entry.dll.decode("ascii", errors="replace")
                imp_map[dname] = imp_map.get(dname, 0) + len(entry.imports)
            secs = [
                {
                    "name": s.Name.rstrip(b"\x00").decode("ascii", errors="replace"),
                    "va": f"0x{s.VirtualAddress:08X}",
                    "vsize": f"0x{s.Misc_VirtualSize:08X}",
                    "raw_size": f"0x{s.SizeOfRawData:08X}",
                    "chars": f"0x{s.Characteristics:08X}",
                }
                for s in pe.sections
            ]
            dds = {
                DD_NAMES.get(i, str(i)): (
                    f"0x{oh.DATA_DIRECTORY[i].VirtualAddress:08X}",
                    f"0x{oh.DATA_DIRECTORY[i].Size:08X}",
                )
                for i in range(16)
                if oh.DATA_DIRECTORY[i].VirtualAddress or oh.DATA_DIRECTORY[i].Size
            }
            return {
                "path": os.path.abspath(path),
                "file_size": os.path.getsize(path),
                "entry_point": f"0x{oh.AddressOfEntryPoint:08X}",
                "size_of_image": f"0x{oh.SizeOfImage:08X}",
                "file_alignment": f"0x{oh.FileAlignment:X}",
                "file_characteristics": f"0x{fh.Characteristics:04X}",
                "dll_characteristics": f"0x{oh.DllCharacteristics:04X}",
                "sections": secs,
                "data_directories": dds,
                "imports": imp_map,
            }
        finally:
            pe.close()

    sa = _summarize_pe(path_a)
    sb = _summarize_pe(path_b)

    header_diffs: Dict[str, Any] = {}
    for k in (
        "file_size",
        "entry_point",
        "size_of_image",
        "file_alignment",
        "file_characteristics",
        "dll_characteristics",
    ):
        if sa[k] != sb[k]:
            header_diffs[k] = {"a": sa[k], "b": sb[k]}

    dd_diffs: Dict[str, Any] = {}
    for k in sorted(set(sa["data_directories"]) | set(sb["data_directories"])):
        va = sa["data_directories"].get(k)
        vb = sb["data_directories"].get(k)
        if va != vb:
            dd_diffs[k] = {"a": va, "b": vb}

    imp_a = sa["imports"]
    imp_b = sb["imports"]
    dlls_added = sorted(set(imp_b) - set(imp_a))
    dlls_removed = sorted(set(imp_a) - set(imp_b))
    dlls_changed = {
        d: {"a": imp_a[d], "b": imp_b[d]}
        for d in sorted(set(imp_a) & set(imp_b))
        if imp_a[d] != imp_b[d]
    }

    return {
        "mode": "pe_diff",
        "a": sa["path"],
        "b": sb["path"],
        "header_diffs": header_diffs,
        "section_count": {"a": len(sa["sections"]), "b": len(sb["sections"])},
        "sections_a": sa["sections"],
        "sections_b": sb["sections"],
        "data_directory_diffs": dd_diffs,
        "imports_diff": {
            "total_a": sum(imp_a.values()),
            "total_b": sum(imp_b.values()),
            "dll_count_a": len(imp_a),
            "dll_count_b": len(imp_b),
            "added_dlls": dlls_added,
            "removed_dlls": dlls_removed,
            "changed_counts": dlls_changed,
        },
    }


def diff_targets(path_a: str, path_b: str) -> Dict[str, Any]:
    """Auto-dispatch diff between two JSON profiles, two ``*Base.dll``s, or two PE binaries."""
    ext_a = os.path.splitext(path_a)[1].lower()
    ext_b = os.path.splitext(path_b)[1].lower()

    if ext_a == ".json" and ext_b == ".json":
        res = diff_profiles(CryptoProfile.load_json(path_a), CryptoProfile.load_json(path_b))
        res["mode"] = "profile_json_diff"
        return res

    if ext_a == ".dll" and ext_b == ".dll":
        res = diff_profiles(scan_base_dll(path_a), scan_base_dll(path_b))
        res["mode"] = "base_dll_diff"
        return res

    return diff_pe_binaries(path_a, path_b)


# ---------------------------------------------------------------------------
# 3. Fast Integrity Verifier for Unpacked PEs
# ---------------------------------------------------------------------------
def _test_load_library_ex(pe_path: str) -> Tuple[bool, int]:
    """Call Win32 ``LoadLibraryExW(..., DONT_RESOLVE_DLL_REFERENCES)`` if running on Windows."""
    if os.name != "nt":
        return True, 0
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LoadLibraryExW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    kernel32.LoadLibraryExW.restype = ctypes.c_void_p
    kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
    kernel32.FreeLibrary.restype = ctypes.c_int

    DONT_RESOLVE_DLL_REFERENCES = 0x00000001
    h = kernel32.LoadLibraryExW(os.path.abspath(pe_path), None, DONT_RESOLVE_DLL_REFERENCES)
    if not h:
        return False, ctypes.get_last_error()
    kernel32.FreeLibrary(h)
    return True, 0


def _check_exports_on_disk(
    pe: pefile.PE, search_dirs: Sequence[str]
) -> Dict[str, Any]:
    """Verify every rebuilt import DLL and named/ordinal export resolves against on-disk DLLs."""
    # Build DLL lookup (same rules as ExportHashResolver, without requiring a CryptoProfile)
    dll_index: Dict[str, str] = {}
    for root in search_dirs:
        if not root or not os.path.isdir(root):
            continue
        norm = os.path.normcase(os.path.abspath(root))
        if norm.endswith("\\system32") or norm.endswith("\\syswow64"):
            for sub in (root, os.path.join(root, "downlevel")):
                if not os.path.isdir(sub):
                    continue
                try:
                    for fn in os.listdir(sub):
                        if fn.lower().endswith((".dll", ".drv")):
                            dll_index.setdefault(fn.lower(), os.path.join(sub, fn))
                except OSError:
                    continue
        else:
            for cur_root, _, files in os.walk(root):
                for fn in files:
                    if fn.lower().endswith((".dll", ".drv")):
                        dll_index.setdefault(fn.lower(), os.path.join(cur_root, fn))

    fallbacks = {
        "kernel32.dll": ("kernelbase.dll", "ntdll.dll"),
        "advapi32.dll": ("sechost.dll", "kernelbase.dll", "ntdll.dll"),
        "ole32.dll": ("combase.dll",),
        "user32.dll": ("win32u.dll", "ntdll.dll"),
        "ws2_32.dll": ("mswsock.dll",),
    }

    export_cache: Dict[str, Tuple[Set[str], Set[int], bool]] = {}

    def _get_exports(dll_name: str) -> Tuple[Set[str], Set[int], bool]:
        kl = dll_name.lower()
        if kl in export_cache:
            return export_cache[kl]
        paths: List[str] = []
        p = dll_index.get(kl)
        if not p and kl.startswith("api-ms-win-crt-"):
            p = dll_index.get("ucrtbase.dll")
        if not p and kl.startswith("api-ms-win-core-"):
            p = dll_index.get("kernelbase.dll") or dll_index.get("kernel32.dll")
        if p:
            paths.append(p)
        if kl.startswith("api-ms-win-crt-"):
            u = dll_index.get("ucrtbase.dll")
            if u and u not in paths:
                paths.append(u)
        for fb in fallbacks.get(kl, ()):
            fp = dll_index.get(fb)
            if fp and fp not in paths:
                paths.append(fp)

        names: Set[str] = set()
        ords: Set[int] = set()
        for cp in paths:
            try:
                dpe = pefile.PE(cp, fast_load=True)
                dpe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
                )
                exp = getattr(dpe, "DIRECTORY_ENTRY_EXPORT", None)
                if exp is not None:
                    for sym in exp.symbols:
                        ords.add(sym.ordinal)
                        if sym.name:
                            names.add(sym.name.decode("latin1"))
                dpe.close()
            except Exception:
                continue
        found_dll = len(paths) > 0
        export_cache[kl] = (names, ords, found_dll)
        return names, ords, found_dll

    missing_dlls: List[str] = []
    missing_imports: List[str] = []
    total = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dname = entry.dll.decode("ascii", errors="replace")
        names, ords, found = _get_exports(dname)
        if not found:
            missing_dlls.append(dname)
        for imp in entry.imports:
            total += 1
            if not found:
                continue
            if imp.import_by_ordinal:
                if imp.ordinal not in ords:
                    missing_imports.append(f"{dname}!#{imp.ordinal}")
            else:
                sname = imp.name.decode("latin1") if imp.name else ""
                if sname not in names:
                    missing_imports.append(f"{dname}!{sname}")

    return {
        "total_checked": total,
        "missing_dlls": missing_dlls,
        "missing_imports": missing_imports[:20],
        "missing_import_count": len(missing_imports),
        "all_resolved": len(missing_dlls) == 0 and len(missing_imports) == 0,
    }


def verify_unpacked_pe(
    output_path: str,
    dll_dirs: Optional[Sequence[str]] = None,
    forbidden_dll_names: Optional[Sequence[str]] = None,
    check_exports: bool = True,
    check_load_library: bool = True,
) -> Dict[str, Any]:
    """Run comprehensive structural, cryptographic, relocation, OEP, and loader checks."""
    abs_out = os.path.abspath(output_path)
    with open(abs_out, "rb") as f:
        raw = f.read()

    pe = pefile.PE(data=raw, fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
        oh = pe.OPTIONAL_HEADER
        raw_warnings = list(pe.get_warnings())
        # Filter benign pefile large-image heuristic warnings on >256 MiB UE4/UE5 binaries
        # (pefile flags any section VirtualSize > 256 MiB or VirtualAddress > 0x10000000).
        benign_large_pe_markers = (
            "VirtualSize is extremely large > 256MiB",
            "VirtualAddress is beyond 0x10000000",
        )
        warnings = [
            w for w in raw_warnings if not any(m in w for m in benign_large_pe_markers)
        ]
        ignored_large_pe_warnings = [
            w for w in raw_warnings if any(m in w for m in benign_large_pe_markers)
        ]

        # 1. CheckSum & section alignment
        csum_off = pe.DOS_HEADER.e_lfanew + 24 + 64
        expected_csum = compute_pe_checksum(raw, csum_off)
        checksum_ok = expected_csum == oh.CheckSum

        sec_names = [
            s.Name.rstrip(b"\x00").decode("ascii", errors="replace") for s in pe.sections
        ]
        no_std_sections = not any(n.lower().startswith(".std") for n in sec_names)

        fa = oh.FileAlignment
        sa = oh.SectionAlignment
        align_ok = all(
            (s.VirtualAddress % sa == 0)
            and (s.PointerToRawData % fa == 0)
            and (s.SizeOfRawData % fa == 0)
            for s in pe.sections
        )

        security_cleared = (
            oh.DATA_DIRECTORY[DD_SECURITY].VirtualAddress == 0
            and oh.DATA_DIRECTORY[DD_SECURITY].Size == 0
        )

        # 2. Imports & zero *Base.dll references
        imp_dlls: List[str] = []
        imp_count = 0
        ord_count = 0
        named_count = 0
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            imp_dlls.append(entry.dll.decode("ascii", errors="replace"))
            for imp in entry.imports:
                imp_count += 1
                if imp.import_by_ordinal:
                    ord_count += 1
                else:
                    named_count += 1

        delay_dlls: List[str] = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
            delay_dlls.append(entry.dll.decode("ascii", errors="replace"))

        base_tokens = {
            "UAGameBase.dll",
            "GameLoaderBase.dll",
            "DeltaForceClient-Win64-ShippingBase.dll",
            "VALORANT-Win64-ShippingBase.dll",
            "TPShell64",
        }
        if forbidden_dll_names:
            base_tokens.update(forbidden_dll_names)

        # Legitimate Windows system DLLs ending in "base.dll" must never be flagged as packer DLLs
        windows_base_dlls = {
            "kernelbase.dll",
            "ucrtbase.dll",
            "combase.dll",
            "winmmbase.dll",
            "cryptbase.dll",
            "appxbase.dll",
            "cfgmgr32base.dll",
            "netapi32base.dll",
        }
        forbidden_lower = {tok.lower() for tok in base_tokens} | {"tpshell64.dll"}

        forbidden_hits: Dict[str, int] = {}
        for tok in sorted(base_tokens):
            b_ascii = tok.encode("ascii", errors="ignore")
            b_utf16 = tok.encode("utf-16le", errors="ignore")
            cnt = raw.count(b_ascii) + raw.count(b_utf16)
            if cnt > 0:
                forbidden_hits[tok] = cnt

        zero_packer_imports = not any(
            (d.lower() in forbidden_lower)
            or (
                d.lower().endswith("base.dll")
                and d.lower() not in windows_base_dlls
                and not d.lower().startswith("api-ms-win-")
            )
            for d in imp_dlls + delay_dlls
        )
        zero_packer_strings = len(forbidden_hits) == 0

        # 3. Relocations: bounds + zero overlap with IMPORT directory & IAT
        reloc_blocks = 0
        reloc_entries = 0
        reloc_oob = 0
        reloc_idata_overlap = 0
        reloc_iat_overlap = 0
        reloc_dd = oh.DATA_DIRECTORY[DD_BASERELOC]
        imp_dd = oh.DATA_DIRECTORY[DD_IMPORT]
        iat_dd = oh.DATA_DIRECTORY[DD_IAT]
        if reloc_dd.VirtualAddress and reloc_dd.Size:
            reloc_data = pe.get_data(reloc_dd.VirtualAddress, reloc_dd.Size)
            _, reloc_blocks, reloc_entries, reloc_rvas = parse_relocation_table(reloc_data)
            for r in reloc_rvas:
                if r >= oh.SizeOfImage:
                    reloc_oob += 1
                if (
                    imp_dd.VirtualAddress
                    and imp_dd.VirtualAddress <= r < imp_dd.VirtualAddress + imp_dd.Size
                ):
                    reloc_idata_overlap += 1
                if (
                    iat_dd.VirtualAddress
                    and iat_dd.VirtualAddress <= r < iat_dd.VirtualAddress + iat_dd.Size
                ):
                    reloc_iat_overlap += 1
        reloc_ok = (reloc_oob == 0) and (reloc_idata_overlap == 0) and (reloc_iat_overlap == 0)

        # 4. OEP Capstone disassembly sanity
        oep_rva = oh.AddressOfEntryPoint
        oep_bytes = pe.get_data(oep_rva, 24)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        oep_insns = [
            f"0x{ins.address:X}: {ins.mnemonic} {ins.op_str}".strip()
            for ins in list(md.disasm(oep_bytes, oh.ImageBase + oep_rva))[:6]
        ]
        oep_ok = (
            len(oep_insns) >= 4
            and "sub rsp, 0x28" in oep_insns[0]
            and "call " in oep_insns[1]
            and "add rsp, 0x28" in oep_insns[2]
            and "jmp " in oep_insns[3]
        )

        # 5. TLS callback check
        tls_callbacks: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
            tls = pe.DIRECTORY_ENTRY_TLS.struct
            if tls.AddressOfCallBacks:
                cb_rva = tls.AddressOfCallBacks - oh.ImageBase
                for i in range(16):
                    q = struct.unpack_from("<Q", pe.get_data(cb_rva + i * 8, 8), 0)[0]
                    if q == 0:
                        break
                    tls_callbacks.append(f"0x{q - oh.ImageBase:08X}")

        # 6. Optional on-disk export resolution check
        export_check: Optional[Dict[str, Any]] = None
        if check_exports and dll_dirs:
            export_check = _check_exports_on_disk(pe, dll_dirs)

        # 7. Optional Win32 LoadLibraryExW check
        load_ok, load_err = (True, 0)
        if check_load_library:
            load_ok, load_err = _test_load_library_ex(abs_out)

        passed = (
            checksum_ok
            and align_ok
            and no_std_sections
            and security_cleared
            and zero_packer_imports
            and zero_packer_strings
            and reloc_ok
            and oep_ok
            and load_ok
            and imp_count > 0
            and len(warnings) == 0
            and (export_check["all_resolved"] if export_check is not None else True)
        )

        return {
            "passed": passed,
            "path": abs_out,
            "file_size": len(raw),
            "pefile_warnings": warnings,
            "pefile_large_image_notices": ignored_large_pe_warnings,
            "checksum_valid": checksum_ok,
            "checksum": f"0x{oh.CheckSum:08X}",
            "file_alignment": f"0x{fa:X}",
            "section_alignment": f"0x{sa:X}",
            "alignment_ok": align_ok,
            "security_cleared": security_cleared,
            "sections": sec_names,
            "no_std_sections": no_std_sections,
            "parsed_dll_count": len(imp_dlls),
            "parsed_import_count": imp_count,
            "parsed_named_count": named_count,
            "parsed_ordinal_count": ord_count,
            "zero_packer_imports": zero_packer_imports,
            "zero_packer_strings": zero_packer_strings,
            "forbidden_string_hits": forbidden_hits,
            "relocations": {
                "blocks": reloc_blocks,
                "entries": reloc_entries,
                "oob": reloc_oob,
                "idata_overlap": reloc_idata_overlap,
                "iat_overlap": reloc_iat_overlap,
                "ok": reloc_ok,
            },
            "oep": {
                "rva": f"0x{oep_rva:08X}",
                "disasm": oep_insns,
                "msvc_thunk_ok": oep_ok,
            },
            "tls_callbacks_rva": tls_callbacks,
            "load_library_ex": {"ok": load_ok, "win32_error": load_err},
            "export_resolution": export_check,
        }
    finally:
        pe.close()
