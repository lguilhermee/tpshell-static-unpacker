#!/usr/bin/env python3
"""Universal pure-static ACE / TPShell64 unpacker and update-analysis toolkit.

Supports unpacking any TPShell64-protected PE64 executable (including Arena
Breakout: Infinite ``UAGame.exe`` / ``GameLoader.exe``, Delta Force
``DeltaForceClient-Win64-Shipping.exe``, and VALORANT China
``VALORANT-Win64-Shipping.exe``) offline with zero execution of ``*Base.dll``
and zero hardcoded build constants or RVAs.

Subcommands:
  unpack           Unpack a TPShell64-protected PE64 and strip ``*Base.dll``
  inspect          Triage a packed PE + companion ``*Base.dll`` (alias: ``scan``)
  extract-profile  Dynamically scan a ``*Base.dll`` and dump its crypto profile
  diff-builds      Compare two profiles, two ``*Base.dll``s, or two PEs
  verify           Run integrity, relocation, OEP, export, and loader checks

Backwards compatibility:
  Passing ``--input`` / ``-i`` without a subcommand dispatches to ``unpack``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from src.base_scanner import scan_base_dll
from src.diagnostics import (
    diff_targets,
    inspect_packed_pe,
    verify_unpacked_pe,
)
from src.pe_rebuilder import (
    default_dll_search_dirs,
    unpack_pe_file,
)

SUBCOMMANDS = {"unpack", "inspect", "scan", "extract-profile", "diff-builds", "verify"}


def _write_json(path: str, obj: Any) -> str:
    abs_p = os.path.abspath(path)
    parent = os.path.dirname(abs_p)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    return abs_p


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------
def cmd_unpack(args: argparse.Namespace) -> int:
    verbose = not args.quiet

    search_dirs: List[str] = list(args.dll_dir)
    for d in default_dll_search_dirs(args.input):
        if d not in search_dirs:
            search_dirs.append(d)

    report = unpack_pe_file(
        packed_path=args.input,
        output_path=args.output,
        dll_dirs=search_dirs,
        base_dll_path=args.base_dll or None,
        profile_path=args.profile or None,
        dump_profile_path=args.dump_profile or None,
        verbose=verbose,
    )

    if not args.no_self_check:
        check = verify_unpacked_pe(
            output_path=args.output,
            dll_dirs=search_dirs,
            forbidden_dll_names=report.get("packed_base_dll_imports"),
            check_exports=True,
            check_load_library=True,
        )
        expected_imp = report["imports"]["import_count"]
        expected_dlls = report["imports"]["dll_count"]
        imports_ok = (
            check["parsed_import_count"] == expected_imp
            and check["parsed_dll_count"] == expected_dlls
        )
        check["imports_match_report"] = imports_ok
        check["passed"] = bool(check["passed"] and imports_ok)
        report["self_check"] = check

        if verbose:
            status = "PASS" if check["passed"] else "FAIL"
            rel = check["relocations"]
            print(
                f"[verify] {status}: checksum={check['checksum_valid']} ({check['checksum']}), "
                f"align={check['alignment_ok']} (FA={check['file_alignment']}), "
                f"sections={check['sections']}, "
                f"imports={check['parsed_dll_count']} DLLs / {check['parsed_import_count']} slots, "
                f"relocs={rel['entries']:,} ({rel['blocks']:,} blks, oob={rel['oob']}, overlap={rel['idata_overlap'] + rel['iat_overlap']}), "
                f"tls_cbs={check['tls_callbacks_rva']}, "
                f"oep_ok={check['oep']['msvc_thunk_ok']}, "
                f"loadlib={check['load_library_ex']['ok']}, "
                f"packer_refs={check['forbidden_string_hits']}, "
                f"warnings={len(check['pefile_warnings'])}"
            )
        if not check["passed"]:
            if args.report:
                _write_json(args.report, report)
            print("[tpshell] ERROR: Post-unpack verification failed!", file=sys.stderr)
            return 2

    if args.report:
        rep_abs = _write_json(args.report, report)
        if verbose:
            print(f"[tpshell] Wrote manifest -> {rep_abs}")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    res = inspect_packed_pe(
        exe_path=args.input,
        base_dll_path=args.base_dll or None,
        profile_path=args.profile or None,
        deep=args.deep,
    )
    if args.json:
        _write_json(args.json, res)

    if args.json_stdout:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    pe_h = res["pe_header"]
    print(f"=== TPShell64 Inspect: {os.path.basename(res['target'])} ===")
    print(
        f"  Size={res['file_size']:,} B  SHA256={res['sha256'][:16]}...  "
        f"ImageBase={pe_h['image_base']}  EP={pe_h['entry_point_rva']}  "
        f"FA={pe_h['file_alignment']}  SA={pe_h['section_alignment']}"
    )
    print(f"  Packed imports : {pe_h['packed_imports']}")
    print(f"  Companion DLL  : {res.get('companion_base_dll') or '(not found)'}")

    cp = res.get("crypto_profile")
    if cp:
        w = cp["wwwt"]
        h = cp["tp_hash64"]
        print(
            f"  Base DLL scan  : {cp['dll_name']} (vm={cp['vm_section']})  "
            f"WWWT magic={w['magic']} props=(^{w['props_xor']},+{w['props_add']}) "
            f"uncomp=(^{w['uncomp_xor']},+{w['uncomp_add']}) "
            f"comp=(^{w['comp_xor']},+{w['comp_add']})"
        )
        print(
            f"  tp_hash64      : @{h['rva']} init={h['fnv_init']} prime={h['fnv_prime']} bkdr={h['bkdr_mul']}"
        )
        print(f"  Block decoders : {cp['block_decoders']}")

    ms = res.get("metadata_section")
    if ms:
        print(
            f"  Metadata .std  : Sec[{ms['index']}] @{ms['va']}  "
            f"sec_magic={ms['sec_desc_magic']} inner={ms['inner_magic']}  "
            f"orig={ms['original_section_count']} stripped={ms['packer_section_count']}"
        )
        for s in ms["original_sections"]:
            print(
                f"    [{s['index']:2d}] {s['name']:10s} VA={s['va']} VSize={s['vsize']} "
                f"Raw={s['raw_size']} Chars={s['chars']} flag={s['transform_flag']}"
            )

    b1 = res.get("blob1")
    if b1:
        print(
            f"  Blob #1        : @{b1['wwwt_offset']} ({b1['wwwt_comp_size']:,} -> {b1['wwwt_uncomp_size']:,} B)  "
            f"{b1['n_dlls']} DLLs / {b1['n_imports']} imports ({b1['n_ordinals']} ord, "
            f"dll_hash={b1['dll_hash_verified']}/{b1['n_imports']}, "
            f"ord_hash={b1['ord_hash_verified']}/{b1['n_ordinals']})"
        )

    b2 = res.get("blob2")
    if b2:
        if b2.get("present_in_exe") is False:
            print("  Blob #2        : not embedded in EXE (stored in companion *Base.dll)")
        else:
            print(
                f"  Blob #2        : {b2['comp_size']:,} -> {b2['uncomp_size']:,} B  "
                f"tags={b2['tags']}  tls_cbs={b2['tls_callback_rvas']}  "
                f"tlv=({b2['tlv_source']}, tag_base={b2['tag_base']}, "
                f"size=^{b2['size_xor']}+{b2['size_add']})"
            )

    if "code_sections" in res:
        for cs in res["code_sections"]:
            print(f"  Code section   : {cs['section']} @{cs['va']} -> {cs['mode']} ({cs})")
    if "oep" in res:
        o = res["oep"]
        print(
            f"  OEP (dynamic)  : {o['oep_rva']} (__security_init_cookie={o['security_init_cookie_rva']}, "
            f"__scrt_common_main_seh={o['common_main_seh_rva']}, raw={o['raw_candidates']})"
        )
    if "tls" in res:
        t = res["tls"]
        print(f"  TLS (dynamic)  : {t['rva']} (size {t['size']}, mode={t['source']})")

    if res["issues"]:
        print("\n  [!] ISSUES DETECTED:")
        for iss in res["issues"]:
            print(f"      - {iss}")
        return 1
    print("\n  Status: OK (all patterns valid)")
    return 0


def cmd_extract_profile(args: argparse.Namespace) -> int:
    prof = scan_base_dll(args.base_dll)
    if args.output:
        prof.save_json(args.output)
        print(f"[extract-profile] Wrote profile -> {os.path.abspath(args.output)}")

    if args.json_stdout:
        print(json.dumps(prof.to_dict(), indent=2))
        return 0

    w = prof.wwwt
    h = prof.hash64
    print(f"=== Crypto Profile: {prof.dll_name} ===")
    print(f"  SHA-256    : {prof.dll_sha256}")
    print(f"  File size  : {prof.file_size:,} B  Timestamp=0x{prof.timestamp:08X}")
    print(f"  VM section : {prof.vm_section_name} @ 0x{prof.vm_section_va:08X} (size 0x{prof.vm_section_size:X})")
    print(
        f"  WWWT       : stub=0x{w.wwwt_stub_rva:08X} lzma=0x{w.lzma_uncompress_rva:08X} "
        f"magic={w.magic.hex()} props=(^0x{w.props_xor:02X}, +0x{w.props_add:02X}) "
        f"uncomp=(^0x{w.uncomp_xor:08X}, +0x{w.uncomp_add:08X}) "
        f"comp=(^0x{w.comp_xor:08X}, +0x{w.comp_add:08X})"
    )
    print(
        f"  tp_hash64  : @0x{h.rva:08X} ({h.location}) "
        f"fnv_init=0x{h.fnv_init:08X} fnv_prime=0x{h.fnv_prime:08X} bkdr_mul=0x{h.bkdr_mul:X}"
    )
    print("  Decoders   :")
    for k, spec in sorted(prof.block_decoders.items(), reverse=True):
        print(
            f"    {k:2d}-arm ({spec.in_block_bytes:4d} -> {spec.out_block_bytes:3d} B) "
            f"jump_table=0x{spec.jt_rva:08X}"
        )
    return 0


def cmd_diff_builds(args: argparse.Namespace) -> int:
    diff = diff_targets(args.target_a, args.target_b)
    if args.json:
        _write_json(args.json, diff)
    if args.json_stdout:
        print(json.dumps(diff, indent=2))
        return 0

    mode = diff["mode"]
    print(f"=== TPShell64 Diff ({mode}) ===")
    if mode in ("profile_json_diff", "base_dll_diff"):
        print(f"  A: {diff['a']['dll_name']} (vm={diff['a']['vm_section']}, sha={diff['a']['sha256'][:16]}...)")
        print(f"  B: {diff['b']['dll_name']} (vm={diff['b']['vm_section']}, sha={diff['b']['sha256'][:16]}...)")
        print(f"  Crypto identical: {diff['crypto_identical']}")
        if diff["wwwt_diffs"]:
            print(f"  WWWT diffs     : {diff['wwwt_diffs']}")
        if diff["hash64_diffs"]:
            print(f"  tp_hash64 diffs: {diff['hash64_diffs']}")
        if diff["decoder_diffs"]:
            print(f"  Decoder diffs  : {diff['decoder_diffs']}")
        if diff["blob2_tlv_diffs"]:
            print(f"  Blob2 TLV diffs: {diff['blob2_tlv_diffs']}")
        if diff["rva_shifts"]:
            print("  RVA shifts     :")
            for k, v in diff["rva_shifts"].items():
                print(f"    {k:18s}: {v['a']} -> {v['b']}")
    else:
        print(f"  A: {diff['a']}")
        print(f"  B: {diff['b']}")
        print(f"  Sections: {diff['section_count']['a']} -> {diff['section_count']['b']}")
        if diff["header_diffs"]:
            print("  Header changes:")
            for k, v in diff["header_diffs"].items():
                print(f"    {k:22s}: {v['a']} -> {v['b']}")
        if diff["data_directory_diffs"]:
            print("  Data Directory changes:")
            for k, v in diff["data_directory_diffs"].items():
                print(f"    {k:16s}: {v['a']} -> {v['b']}")
        imp = diff["imports_diff"]
        print(
            f"  Imports : {imp['dll_count_a']} DLLs / {imp['total_a']} slots -> "
            f"{imp['dll_count_b']} DLLs / {imp['total_b']} slots "
            f"(+{len(imp['added_dlls'])} DLLs, -{len(imp['removed_dlls'])} DLLs)"
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    search_dirs: List[str] = list(args.dll_dir)
    if args.game_dir:
        search_dirs.append(args.game_dir)
    for d in default_dll_search_dirs(args.game_dir or args.input):
        if d not in search_dirs:
            search_dirs.append(d)

    res = verify_unpacked_pe(
        output_path=args.input,
        dll_dirs=search_dirs,
        check_exports=not args.skip_exports,
        check_load_library=not args.skip_load_library,
    )
    if args.json:
        _write_json(args.json, res)
    if args.json_stdout:
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1

    status = "PASS" if res["passed"] else "FAIL"
    print(f"=== Verify Unpacked PE [{status}]: {os.path.basename(res['path'])} ===")
    print(f"  Size            : {res['file_size']:,} B")
    print(f"  CheckSum        : {res['checksum']} (valid={res['checksum_valid']})")
    print(f"  Alignment       : FA={res['file_alignment']} SA={res['section_alignment']} (ok={res['alignment_ok']})")
    print(f"  Sections ({len(res['sections']):2d})   : {res['sections']} (no_std={res['no_std_sections']})")
    print(f"  SECURITY clear  : {res['security_cleared']}")
    print(
        f"  Imports         : {res['parsed_dll_count']} DLLs / {res['parsed_import_count']} slots "
        f"({res['parsed_named_count']} named, {res['parsed_ordinal_count']} ord)"
    )
    print(
        f"  Packer clean    : zero_imports={res['zero_packer_imports']} "
        f"zero_strings={res['zero_packer_strings']} hits={res['forbidden_string_hits']}"
    )
    rel = res["relocations"]
    print(
        f"  Relocations     : {rel['entries']:,} entries / {rel['blocks']:,} blocks "
        f"(oob={rel['oob']}, idata_overlap={rel['idata_overlap']}, iat_overlap={rel['iat_overlap']}, ok={rel['ok']})"
    )
    oep = res["oep"]
    print(f"  OEP             : {oep['rva']} (msvc_thunk_ok={oep['msvc_thunk_ok']})")
    for line in oep["disasm"][:4]:
        print(f"                    {line}")
    print(f"  TLS callbacks   : {res['tls_callbacks_rva']}")
    print(f"  LoadLibraryExW  : ok={res['load_library_ex']['ok']} (err={res['load_library_ex']['win32_error']})")
    if res["export_resolution"] is not None:
        ex = res["export_resolution"]
        print(
            f"  Export check    : all_resolved={ex['all_resolved']} "
            f"(checked={ex['total_checked']}, missing_dlls={ex['missing_dlls']}, "
            f"missing_imports={ex['missing_import_count']})"
        )
    print(f"  pefile warnings : {len(res['pefile_warnings'])}")
    return 0 if res["passed"] else 1


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="tpshell_unpacker.py",
        description="Universal pure-static ACE / TPShell64 unpacker and analysis toolkit.",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    # unpack
    p_unp = sub.add_parser(
        "unpack",
        help="Unpack a TPShell64 PE64 executable statically and remove *Base.dll",
    )
    p_unp.add_argument("--input", "-i", required=True, help="Path to packed PE64 executable")
    p_unp.add_argument("--output", "-o", required=True, help="Output path for unpacked PE64")
    p_unp.add_argument(
        "--base-dll",
        default="",
        help="Explicit path to companion *Base.dll (auto-detected from packed Import Directory by default)",
    )
    p_unp.add_argument(
        "--profile",
        default="",
        help="Load pre-extracted crypto profile JSON instead of scanning *Base.dll",
    )
    p_unp.add_argument(
        "--dump-profile",
        default="",
        help="Save the dynamically extracted crypto profile to a JSON file",
    )
    p_unp.add_argument(
        "--dll-dir",
        action="append",
        default=[],
        help="Additional directory to search for DLL export tables (repeatable)",
    )
    p_unp.add_argument(
        "--report",
        "-r",
        default="",
        help="Optional JSON path for the unpack manifest & verification report",
    )
    p_unp.add_argument(
        "--no-self-check",
        action="store_true",
        help="Skip post-build integrity & loader verification",
    )
    p_unp.add_argument("--quiet", "-q", action="store_true", help="Suppress progress logs")
    p_unp.set_defaults(func=cmd_unpack)

    # inspect / scan
    p_ins = sub.add_parser(
        "inspect",
        aliases=["scan"],
        help="Triage a packed PE + companion *Base.dll and diagnose any broken patterns",
    )
    p_ins.add_argument("input", help="Path to packed PE64 executable")
    p_ins.add_argument("--base-dll", default="", help="Explicit companion *Base.dll path")
    p_ins.add_argument("--profile", default="", help="Use cached crypto profile JSON")
    p_ins.add_argument(
        "--deep",
        action="store_true",
        help="Also decrypt flag=2 code sections and test dynamic OEP + TLS recovery",
    )
    p_ins.add_argument("--json", default="", help="Write full inspection JSON to file")
    p_ins.add_argument("--json-stdout", action="store_true", help="Print JSON instead of summary")
    p_ins.set_defaults(func=cmd_inspect)

    # extract-profile
    p_ext = sub.add_parser(
        "extract-profile",
        help="Dynamically scan a *Base.dll and print/save its crypto profile JSON",
    )
    p_ext.add_argument("base_dll", help="Path to companion *Base.dll")
    p_ext.add_argument("--output", "-o", default="", help="Optional JSON output file")
    p_ext.add_argument("--json-stdout", action="store_true", help="Print JSON to stdout")
    p_ext.set_defaults(func=cmd_extract_profile)

    # diff-builds
    p_dif = sub.add_parser(
        "diff-builds",
        help="Compare two crypto profiles (.json), two *Base.dlls (.dll), or two PEs (.exe)",
    )
    p_dif.add_argument("target_a", help="Baseline profile JSON, *Base.dll, or PE executable")
    p_dif.add_argument("target_b", help="Updated profile JSON, *Base.dll, or PE executable")
    p_dif.add_argument("--json", default="", help="Optional JSON output file")
    p_dif.add_argument("--json-stdout", action="store_true", help="Print JSON to stdout")
    p_dif.set_defaults(func=cmd_diff_builds)

    # verify
    p_ver = sub.add_parser(
        "verify",
        help="Run structural, CheckSum, relocation, export, OEP, and loader checks on an unpacked PE",
    )
    p_ver.add_argument("input", help="Path to unpacked PE64 executable")
    p_ver.add_argument(
        "--game-dir",
        default="",
        help="Optional original game binary directory (to locate game-local DLL exports)",
    )
    p_ver.add_argument(
        "--dll-dir",
        action="append",
        default=[],
        help="Additional DLL export search directory (repeatable)",
    )
    p_ver.add_argument(
        "--skip-exports",
        action="store_true",
        help="Skip on-disk DLL export table verification",
    )
    p_ver.add_argument(
        "--skip-load-library",
        action="store_true",
        help="Skip Win32 LoadLibraryExW image mapping check",
    )
    p_ver.add_argument("--json", default="", help="Optional JSON output file")
    p_ver.add_argument("--json-stdout", action="store_true", help="Print JSON to stdout")
    p_ver.set_defaults(func=cmd_verify)

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Backwards-compatible invocation: `tpshell_unpacker.py -i <in> -o <out>` -> `unpack`
    if raw_argv and raw_argv[0] not in SUBCOMMANDS and raw_argv[0] not in ("-h", "--help"):
        if any(tok in ("-i", "--input") for tok in raw_argv):
            raw_argv = ["unpack"] + raw_argv

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
