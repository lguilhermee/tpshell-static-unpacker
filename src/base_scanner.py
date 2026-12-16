"""Dynamic scanner for TPShell64 companion ``*Base.dll`` binaries.

Locates and extracts all build-specific cryptographic primitives directly from
the companion ``*Base.dll`` image without relying on hardcoded RVAs or constant
tables:

  1. Block decoders (64-arm ``1024->256``, 32-arm ``512->128``, 16-arm ``256->64``,
     and 8-arm ``128->32``) via switch-table discovery in ``.text`` and linear
     mutated-x64 arm lifting inside the executable VM section (``.tvm0`` or
     renamed ``.std``).
  2. WWWT LZMA1 container header decode constants (``props_xor``, ``props_add``,
     ``uncomp_xor``, ``uncomp_add``, ``comp_xor``, ``comp_add``, and the derived
     5-byte encoded magic for standard ``5D 00 00 00 01`` LZMA1 properties).
  3. Dual 64-bit export hash ``tp_hash64`` parameters (``fnv_init``,
     ``fnv_prime``, ``bkdr_mul``) directly from native ``.text``.

Profiles can be exported to and imported from portable JSON so builds can be
cached, audited, or diffed across game updates.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import capstone
import pefile

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

PROFILE_SCHEMA_VERSION = 1

OpSpec = Tuple[str, int]
ArmSpec = Tuple[int, Tuple[OpSpec, ...]]


@dataclass(frozen=True)
class WwwtParams:
    props_xor: int
    props_add: int
    uncomp_xor: int
    uncomp_add: int
    comp_xor: int
    comp_add: int
    magic: bytes
    lzma_uncompress_rva: int = 0
    wwwt_stub_rva: int = 0
    wwwt_body_rva: int = 0
    wwwt_lzma_call_rva: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "props_xor": self.props_xor,
            "props_add": self.props_add,
            "uncomp_xor": self.uncomp_xor,
            "uncomp_add": self.uncomp_add,
            "comp_xor": self.comp_xor,
            "comp_add": self.comp_add,
            "magic_hex": self.magic.hex(),
            "lzma_uncompress_rva": self.lzma_uncompress_rva,
            "wwwt_stub_rva": self.wwwt_stub_rva,
            "wwwt_body_rva": self.wwwt_body_rva,
            "wwwt_lzma_call_rva": self.wwwt_lzma_call_rva,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WwwtParams":
        props_xor = int(data["props_xor"]) & 0xFF
        props_add = int(data["props_add"]) & 0xFF
        if "magic_hex" in data:
            magic = bytes.fromhex(data["magic_hex"])
        else:
            magic = derive_wwwt_magic(props_xor, props_add)
        return cls(
            props_xor=props_xor,
            props_add=props_add,
            uncomp_xor=int(data["uncomp_xor"]) & MASK32,
            uncomp_add=int(data["uncomp_add"]) & MASK32,
            comp_xor=int(data["comp_xor"]) & MASK32,
            comp_add=int(data["comp_add"]) & MASK32,
            magic=magic,
            lzma_uncompress_rva=int(data.get("lzma_uncompress_rva", 0)),
            wwwt_stub_rva=int(data.get("wwwt_stub_rva", 0)),
            wwwt_body_rva=int(data.get("wwwt_body_rva", 0)),
            wwwt_lzma_call_rva=int(data.get("wwwt_lzma_call_rva", 0)),
        )


@dataclass(frozen=True)
class Hash64Params:
    fnv_init: int
    fnv_prime: int
    bkdr_mul: int
    rva: int = 0
    location: str = "native_.text"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fnv_init": self.fnv_init,
            "fnv_prime": self.fnv_prime,
            "bkdr_mul": self.bkdr_mul,
            "rva": self.rva,
            "location": self.location,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Hash64Params":
        return cls(
            fnv_init=int(data["fnv_init"]) & MASK32,
            fnv_prime=int(data["fnv_prime"]) & MASK32,
            bkdr_mul=int(data["bkdr_mul"]) & MASK32,
            rva=int(data.get("rva", 0)),
            location=str(data.get("location", "native_.text")),
        )


@dataclass(frozen=True)
class BlockDecoderSpec:
    arm_count: int
    in_block_bytes: int
    out_block_bytes: int
    arms: Tuple[ArmSpec, ...]
    jt_rva: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "arm_count": self.arm_count,
            "in_block_bytes": self.in_block_bytes,
            "out_block_bytes": self.out_block_bytes,
            "jt_rva": self.jt_rva,
            "arms": [
                {"src_off": off, "ops": [[op, imm] for op, imm in op_list]}
                for off, op_list in self.arms
            ],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BlockDecoderSpec":
        arms = tuple(
            (
                int(a["src_off"]),
                tuple((str(op), int(imm) & MASK32) for op, imm in a["ops"]),
            )
            for a in data["arms"]
        )
        arm_count = int(data.get("arm_count", len(arms)))
        return cls(
            arm_count=arm_count,
            in_block_bytes=int(data.get("in_block_bytes", arm_count * 16)),
            out_block_bytes=int(data.get("out_block_bytes", arm_count * 4)),
            arms=arms,
            jt_rva=int(data.get("jt_rva", 0)),
        )


@dataclass(frozen=True)
class Blob2TlvParams:
    magic_xor: int
    magic_add: int
    count_xor: int
    count_add: int
    tag_base: int
    size_xor: int
    size_add: int
    source: str = "structural_solver"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "magic_xor": self.magic_xor,
            "magic_add": self.magic_add,
            "count_xor": self.count_xor,
            "count_add": self.count_add,
            "tag_base": self.tag_base,
            "size_xor": self.size_xor,
            "size_add": self.size_add,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Blob2TlvParams":
        return cls(
            magic_xor=int(data["magic_xor"]) & MASK32,
            magic_add=int(data["magic_add"]) & MASK32,
            count_xor=int(data["count_xor"]) & MASK32,
            count_add=int(data["count_add"]) & MASK32,
            tag_base=int(data["tag_base"]) & MASK32,
            size_xor=int(data["size_xor"]) & MASK32,
            size_add=int(data["size_add"]) & MASK32,
            source=str(data.get("source", "profile")),
        )


@dataclass(frozen=True)
class CryptoProfile:
    """Complete dynamically extracted TPShell64 cryptographic profile."""

    dll_name: str
    dll_sha256: str
    file_size: int
    timestamp: int
    vm_section_name: str
    vm_section_va: int
    vm_section_size: int
    wwwt: WwwtParams
    hash64: Hash64Params
    block_decoders: Dict[int, BlockDecoderSpec]  # keyed by arm count (64, 32, 16, 8)
    blob2_tlv: Optional[Blob2TlvParams] = None
    sec_desc_magic: Optional[int] = None
    blob_inner_magic: Optional[Tuple[int, int]] = None
    schema_version: int = PROFILE_SCHEMA_VERSION
    extra: Dict[str, Any] = field(default_factory=dict)

    def decoder_for_input_size(self, in_block_bytes: int) -> Optional[BlockDecoderSpec]:
        for spec in self.block_decoders.values():
            if spec.in_block_bytes == in_block_bytes:
                return spec
        return None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "schema_version": self.schema_version,
            "dll_name": self.dll_name,
            "dll_sha256": self.dll_sha256,
            "file_size": self.file_size,
            "timestamp": self.timestamp,
            "vm_section": {
                "name": self.vm_section_name,
                "va": self.vm_section_va,
                "size": self.vm_section_size,
            },
            "wwwt": self.wwwt.to_dict(),
            "tp_hash64": self.hash64.to_dict(),
            "block_decoders": {
                str(k): v.to_dict()
                for k, v in sorted(self.block_decoders.items(), reverse=True)
            },
        }
        if self.blob2_tlv is not None:
            out["blob2_tlv"] = self.blob2_tlv.to_dict()
        if self.sec_desc_magic is not None:
            out["sec_desc_magic"] = self.sec_desc_magic
        if self.blob_inner_magic is not None:
            out["blob_inner_magic"] = list(self.blob_inner_magic)
        if self.extra:
            out["extra"] = dict(self.extra)
        return out

    def save_json(self, path: str) -> None:
        abs_path = os.path.abspath(path)
        parent = os.path.dirname(abs_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(abs_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CryptoProfile":
        vm = data.get("vm_section", {})
        decs: Dict[int, BlockDecoderSpec] = {}
        for k, v in data["block_decoders"].items():
            arm_cnt = int(k)
            decs[arm_cnt] = BlockDecoderSpec.from_dict(v)
        blob2_tlv = (
            Blob2TlvParams.from_dict(data["blob2_tlv"])
            if data.get("blob2_tlv")
            else None
        )
        inner_raw = data.get("blob_inner_magic")
        inner = (
            (int(inner_raw[0]) & MASK32, int(inner_raw[1]) & MASK32)
            if inner_raw and len(inner_raw) == 2
            else None
        )
        sec_magic = (
            int(data["sec_desc_magic"]) & MASK32
            if data.get("sec_desc_magic") is not None
            else None
        )
        return cls(
            dll_name=str(data.get("dll_name", "")),
            dll_sha256=str(data.get("dll_sha256", data.get("sha256", ""))),
            file_size=int(data.get("file_size", 0)),
            timestamp=int(data.get("timestamp", 0)),
            vm_section_name=str(vm.get("name", "")),
            vm_section_va=int(vm.get("va", 0)),
            vm_section_size=int(vm.get("size", 0)),
            wwwt=WwwtParams.from_dict(data["wwwt"]),
            hash64=Hash64Params.from_dict(data["tp_hash64"]),
            block_decoders=decs,
            blob2_tlv=blob2_tlv,
            sec_desc_magic=sec_magic,
            blob_inner_magic=inner,
            schema_version=int(data.get("schema_version", PROFILE_SCHEMA_VERSION)),
            extra=dict(data.get("extra", {})),
        )

    @classmethod
    def load_json(cls, path: str) -> "CryptoProfile":
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_dict(json.load(f))


def derive_wwwt_magic(props_xor: int, props_add: int) -> bytes:
    """Derive the 5-byte encoded WWWT magic for standard LZMA1 props ``5D 00 00 00 01``."""
    std_props = b"\x5D\x00\x00\x00\x01"
    return bytes((((p - props_add) & 0xFF) ^ props_xor) for p in std_props)


# ---------------------------------------------------------------------------
# Companion *Base.dll discovery from packed PE Import Directory
# ---------------------------------------------------------------------------
def discover_companion_base_dll(
    packed_exe_path: str,
    pe: Optional[pefile.PE] = None,
    explicit_base_dll: Optional[str] = None,
) -> Tuple[Optional[str], List[str]]:
    """Locate the companion ``*Base.dll`` imported by a TPShell64-packed executable.

    Returns ``(resolved_dll_path_or_None, imported_dll_names)``.
    If ``explicit_base_dll`` is given, validates its existence directly.
    Otherwise inspects the packed PE's Import Directory (which under TPShell64
    contains only the companion ``*Base.dll``) and resolves it next to the target.
    """
    imported_names: List[str] = []
    close_pe = False
    if pe is None and os.path.isfile(packed_exe_path):
        pe = pefile.PE(packed_exe_path, fast_load=True)
        close_pe = True
    try:
        if pe is not None:
            if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
                )
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                imported_names.append(entry.dll.decode("ascii", errors="replace"))
    finally:
        if close_pe and pe is not None:
            pe.close()

    if explicit_base_dll:
        abs_p = os.path.abspath(explicit_base_dll)
        if not os.path.isfile(abs_p):
            raise FileNotFoundError(f"Specified --base-dll not found: {abs_p}")
        return abs_p, imported_names

    exe_dir = os.path.dirname(os.path.abspath(packed_exe_path))

    # Prefer imported DLLs matching *Base.dll or single-import packer stubs
    prioritized: List[str] = []
    for name in imported_names:
        if name.lower().endswith("base.dll"):
            prioritized.append(name)
    for name in imported_names:
        if name not in prioritized:
            prioritized.append(name)

    for dll_name in prioritized:
        cand = os.path.join(exe_dir, dll_name)
        if os.path.isfile(cand):
            return cand, imported_names

    # Conventional stem fallback: <stem>Base.dll next to <stem>.exe
    stem, _ = os.path.splitext(os.path.basename(packed_exe_path))
    fallback = os.path.join(exe_dir, f"{stem}Base.dll")
    if os.path.isfile(fallback):
        return fallback, imported_names

    return None, imported_names


# ---------------------------------------------------------------------------
# Mutated x64 linear tracer for .tvm0 / .std code blocks
# ---------------------------------------------------------------------------
class MutatedCodeTracer:
    """Follows TVM mutated x64 blocks without executing guest code.

    Resolves opaque register-based indirect jumps such as
    ``movabs r, imm; add r, imm; jmp r`` and ``lea r, [rip+disp]; lea r, [r+off]; jmp r``.
    """

    def __init__(self, vm_data: bytes, vm_va: int, image_base: int) -> None:
        self.vm_data = vm_data
        self.vm_va = vm_va
        self.vm_end = vm_va + len(vm_data)
        self.image_base = image_base
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def _disasm_one(self, rva: int) -> Optional[capstone.CsInsn]:
        off = rva - self.vm_va
        if off < 0 or off >= len(self.vm_data):
            return None
        for ins in self.md.disasm(self.vm_data[off : off + 20], self.image_base + rva, count=1):
            return ins
        return None

    def trace(
        self,
        start_rva: int,
        max_steps: int = 200,
        stop_at_rva: Optional[int] = None,
        fallthrough_jcc: bool = True,
        stop_on_call: bool = False,
    ) -> List[Tuple[int, str, str, bool]]:
        """Trace linear mutated instructions, returning ``(rva, mnemonic, op_str, is_scaffolding)``."""
        cur = start_rva
        reg_vals: Dict[str, int] = {}
        visited = set()
        out: List[Tuple[int, str, str, bool]] = []

        for _ in range(max_steps):
            if cur in visited:
                break
            if stop_at_rva is not None and cur == stop_at_rva:
                break
            visited.add(cur)
            ins = self._disasm_one(cur)
            if ins is None:
                break
            mn, ops = ins.mnemonic, ins.op_str
            parts = [p.strip() for p in ops.split(",")]
            is_scaff = False

            if mn == "movabs" and len(parts) == 2 and parts[1].startswith("0x"):
                reg_vals[parts[0]] = int(parts[1], 16)
                is_scaff = True
            elif mn == "lea" and len(parts) == 2:
                dst, src = parts
                if src.startswith("[rip"):
                    inner = src[4:-1].strip().replace(" ", "")
                    disp = int(inner, 16) if inner else 0
                    reg_vals[dst] = (self.image_base + cur + ins.size + disp) & MASK64
                    is_scaff = True
                elif src.startswith("[") and src.endswith("]"):
                    inner = src[1:-1].strip()
                    for sign, sep in ((1, " + "), (-1, " - ")):
                        if sep in inner:
                            r, d = inner.split(sep, 1)
                            if r in reg_vals and d.startswith("0x"):
                                reg_vals[dst] = (reg_vals[r] + sign * int(d, 16)) & MASK64
                                is_scaff = True
                            break
            elif mn in ("add", "sub") and len(parts) == 2 and parts[0] in reg_vals:
                try:
                    imm = int(parts[1], 16)
                    reg_vals[parts[0]] = (
                        reg_vals[parts[0]] + (imm if mn == "add" else -imm)
                    ) & MASK64
                    is_scaff = True
                except ValueError:
                    pass
            elif mn == "jmp":
                if ops.startswith("0x"):
                    out.append((cur, mn, ops, True))
                    cur = int(ops, 16) - self.image_base
                    continue
                if ops in reg_vals:
                    out.append((cur, mn, ops, True))
                    cur = reg_vals.pop(ops) - self.image_base
                    continue
                out.append((cur, mn, ops, False))
                break
            elif mn in ("pushfq", "popfq", "nop"):
                is_scaff = True
            elif mn == "ret":
                out.append((cur, mn, ops, False))
                break
            elif mn == "call":
                out.append((cur, mn, ops, False))
                if stop_on_call:
                    break
            elif mn.startswith("j"):
                out.append((cur, mn, ops, False))
                if not fallthrough_jcc:
                    break
                cur += ins.size
                continue

            out.append((cur, mn, ops, is_scaff))
            cur += ins.size
        return out


# ---------------------------------------------------------------------------
# 1. VM / Mutated Code Section Locator
# ---------------------------------------------------------------------------
def find_vm_section(pe: pefile.PE) -> pefile.SectionStructure:
    """Locate the executable VM / mutated-code section (``.tvm0`` or renamed ``.std``)."""
    candidates = [
        s
        for s in pe.sections[1:]
        if (s.Characteristics & 0x20000000) and s.SizeOfRawData >= 0x100000
    ]
    if not candidates:
        raise RuntimeError("Could not locate executable VM/mutated section in *Base.dll")
    return max(candidates, key=lambda s: s.SizeOfRawData)


# ---------------------------------------------------------------------------
# 2. Switch-Table Block Decoder Scanner (64 / 32 / 16 / 8 arms)
# ---------------------------------------------------------------------------
def _lift_decoder_arm(tracer: MutatedCodeTracer, arm_rva: int) -> Optional[ArmSpec]:
    """Lift one switch-arm of an unchaffing + affine-XOR block decoder."""
    insns = tracer.trace(arm_rva, max_steps=160, fallthrough_jcc=True, stop_on_call=True)
    src_off: Optional[int] = None
    val_reg: Optional[str] = None
    ops: List[OpSpec] = []
    is_decoder = False

    for _, mn, op_str, is_scaff in insns:
        if is_scaff or mn in ("push", "pop", "test", "je", "jz"):
            continue
        parts = [p.strip() for p in op_str.split(",")]
        if mn == "mov" and len(parts) == 2:
            dst, src = parts
            if src_off is None and src.startswith("dword ptr [rcx"):
                inner = src[len("dword ptr [rcx") : -1].strip().replace(" ", "")
                src_off = int(inner, 16) if inner else 0
                val_reg = dst
                continue
            if src_off is not None and dst == "dword ptr [r8]" and src == val_reg:
                is_decoder = True
                break
            if dst.startswith("dword ptr [r8"):
                # Encoder arms store to [r8 + disp]; reject them so we never mix encode/decode tables.
                return None
        if src_off is not None and val_reg is not None and len(parts) == 2 and parts[0] == val_reg:
            if mn in ("xor", "add", "sub"):
                try:
                    imm = int(parts[1], 16) & MASK32
                except ValueError:
                    continue
                if mn == "xor":
                    ops.append(("Xor", imm))
                elif mn == "add":
                    ops.append(("Add", imm))
                elif mn == "sub":
                    ops.append(("Add", (-imm) & MASK32))

    if is_decoder and src_off is not None and ops:
        return (src_off, tuple(ops))
    return None


def scan_block_decoders(
    pe: pefile.PE, tracer: MutatedCodeTracer
) -> Dict[int, BlockDecoderSpec]:
    """Scan ``.text`` for contiguous RVA switch tables pointing into the VM section and lift arms."""
    text_s = pe.sections[0]
    td = text_s.get_data()
    tva = text_s.VirtualAddress
    vm_lo = tracer.vm_va
    vm_hi = tracer.vm_end

    dwords = struct.unpack_from(f"<{len(td) // 4}I", td, 0)
    n = len(dwords)
    decoders: Dict[int, BlockDecoderSpec] = {}

    i = 0
    while i < n:
        if vm_lo <= dwords[i] < vm_hi:
            j = i
            while j < n and vm_lo <= dwords[j] < vm_hi:
                j += 1
            length = j - i
            if length in (64, 32, 16, 8, 4) and length not in decoders:
                vals = dwords[i:j]
                if max(vals) - min(vals) < 0x40000:
                    first = _lift_decoder_arm(tracer, vals[0])
                    if first is not None:
                        arms: List[ArmSpec] = [first]
                        ok = True
                        for arm_rva in vals[1:]:
                            res = _lift_decoder_arm(tracer, arm_rva)
                            if res is None:
                                ok = False
                                break
                            arms.append(res)
                        if ok:
                            decoders[length] = BlockDecoderSpec(
                                arm_count=length,
                                in_block_bytes=length * 16,
                                out_block_bytes=length * 4,
                                arms=tuple(arms),
                                jt_rva=tva + i * 4,
                            )
            i = j
        else:
            i += 1

    if 64 not in decoders or 32 not in decoders:
        found = sorted(decoders.keys())
        raise RuntimeError(
            f"Incomplete block decoder scan in *Base.dll: found {found}-arm tables, "
            "expected at least 64-arm and 32-arm"
        )
    return decoders


# ---------------------------------------------------------------------------
# 3. WWWT LZMA1 Header Decode Constants Scanner
# ---------------------------------------------------------------------------
def _find_lzma_uncompress(pe: pefile.PE) -> int:
    """Locate native ``LzmaUncompress`` inside ``*Base.dll`` ``.text``."""
    text_s = pe.sections[0]
    td = text_s.get_data()
    tva = text_s.VirtualAddress

    # Primary structural match: standard LZMA SDK x64 wrapper prologue
    # sub rsp, 68h; mov rax, [rsp+a0h]; mov [rsp+40h], rax; lea rax, [rsp+50h]
    sig1 = bytes.fromhex("4883ec68488b8424a00000004889442440488d442450")
    off = td.find(sig1)
    if off != -1:
        return tva + off

    # Fallback: locate LzmaProps_Decode (`cmp r8d, 5; jb ...`) and walk back to `sub rsp, 68h`
    sig2 = bytes.fromhex("4183f8050f82")
    off2 = td.find(sig2)
    if off2 != -1:
        win = td[max(0, off2 - 0x80) : off2]
        sub_off = win.rfind(b"\x48\x83\xEC\x68")
        if sub_off != -1:
            return tva + max(0, off2 - 0x80) + sub_off

    raise RuntimeError("Could not locate LzmaUncompress anchor in *Base.dll .text")


def scan_wwwt_constants(pe: pefile.PE, tracer: MutatedCodeTracer) -> WwwtParams:
    """Locate the WWWT LZMA1 wrapper via ``LzmaUncompress`` and lift its XOR/ADD constants."""
    text_s = pe.sections[0]
    td = text_s.get_data()
    tva = text_s.VirtualAddress
    vd = tracer.vm_data
    vva = tracer.vm_va

    lzma_rva = _find_lzma_uncompress(pe)

    callers: List[int] = []
    idx = 0
    while True:
        idx = vd.find(b"\xE8", idx)
        if idx == -1 or idx + 5 > len(vd):
            break
        rel = struct.unpack_from("<i", vd, idx + 1)[0]
        if vva + idx + 5 + rel == lzma_rva:
            callers.append(vva + idx)
        idx += 1
    if not callers:
        raise RuntimeError(
            f"No E8 caller of LzmaUncompress (0x{lzma_rva:X}) found in VM section"
        )

    last_err: Optional[Exception] = None
    for caller_rva in callers:
        # Find the closest .text `E9 <rel32>; CC` thunk targeting just below caller_rva
        best_stub: Optional[Tuple[int, int]] = None
        best_dist = 1 << 30
        idx = 0
        while True:
            idx = td.find(b"\xE9", idx)
            if idx == -1 or idx + 5 > len(td):
                break
            rel = struct.unpack_from("<i", td, idx + 1)[0]
            tgt = tva + idx + 5 + rel
            if (
                caller_rva - 0x2000 <= tgt < caller_rva
                and idx + 5 < len(td)
                and td[idx + 5] == 0xCC
            ):
                dist = caller_rva - tgt
                if dist < best_dist:
                    best_dist = dist
                    best_stub = (tva + idx, tgt)
            idx += 1
        if best_stub is None:
            continue

        stub_rva, body_rva = best_stub
        insns = tracer.trace(
            body_rva, max_steps=1000, stop_at_rva=caller_rva, fallthrough_jcc=True
        )

        uncomp_ops: List[OpSpec] = []
        comp_ops: List[OpSpec] = []
        props_ops: List[OpSpec] = []
        active_slot: Optional[Tuple[str, str]] = None

        for _, mn, op_str, is_scaff in insns:
            if is_scaff:
                continue
            parts = [p.strip() for p in op_str.split(",")]
            if mn == "mov" and len(parts) == 2:
                dst, src = parts
                if src.startswith("dword ptr [") and src.endswith("+ 8]") and not uncomp_ops:
                    active_slot = ("uncomp", dst)
                    continue
                if src.startswith("dword ptr [") and src.endswith("+ 0xc]") and not comp_ops:
                    active_slot = ("comp", dst)
                    continue
                if active_slot is not None and dst.startswith(
                    ("qword ptr", "dword ptr", "byte ptr")
                ):
                    active_slot = None
                    continue
            elif mn == "movzx" and len(parts) == 2:
                dst, src = parts
                if src.startswith("byte ptr [") and not props_ops:
                    low8 = {
                        "eax": "al",
                        "ebx": "bl",
                        "ecx": "cl",
                        "edx": "dl",
                        "esi": "sil",
                        "edi": "dil",
                        "r8d": "r8b",
                        "r9d": "r9b",
                    }.get(dst, dst)
                    active_slot = ("props", low8)
                    continue
            elif mn in ("xor", "add", "sub") and len(parts) == 2 and active_slot is not None:
                kind, target_reg = active_slot
                if parts[0] == target_reg:
                    try:
                        imm = int(parts[1], 16)
                    except ValueError:
                        continue
                    if kind == "props":
                        imm &= 0xFF
                        if mn == "xor":
                            props_ops.append(("Xor", imm))
                        elif mn == "add":
                            props_ops.append(("Add", imm))
                        elif mn == "sub":
                            props_ops.append(("Add", (-imm) & 0xFF))
                    else:
                        imm &= MASK32
                        op_pair = (
                            ("Xor", imm)
                            if mn == "xor"
                            else ("Add", imm if mn == "add" else (-imm) & MASK32)
                        )
                        if kind == "uncomp":
                            uncomp_ops.append(op_pair)
                        elif kind == "comp":
                            comp_ops.append(op_pair)

        def _pair(op_list: Sequence[OpSpec], bits: int) -> Tuple[int, int]:
            mask = (1 << bits) - 1
            xv = next((v for op, v in op_list if op == "Xor"), None)
            av = next((v for op, v in op_list if op == "Add"), None)
            if xv is None or av is None:
                raise RuntimeError(f"Incomplete WWWT op chain: {op_list}")
            return xv & mask, av & mask

        try:
            props_xor, props_add = _pair(props_ops, 8)
            uncomp_xor, uncomp_add = _pair(uncomp_ops, 32)
            comp_xor, comp_add = _pair(comp_ops, 32)
            return WwwtParams(
                props_xor=props_xor,
                props_add=props_add,
                uncomp_xor=uncomp_xor,
                uncomp_add=uncomp_add,
                comp_xor=comp_xor,
                comp_add=comp_add,
                magic=derive_wwwt_magic(props_xor, props_add),
                lzma_uncompress_rva=lzma_rva,
                wwwt_stub_rva=stub_rva,
                wwwt_body_rva=body_rva,
                wwwt_lzma_call_rva=caller_rva,
            )
        except Exception as exc:
            last_err = exc
            continue

    raise RuntimeError(
        f"Failed to extract WWWT constants from *Base.dll (callers={[hex(c) for c in callers]}): {last_err}"
    )


# ---------------------------------------------------------------------------
# 4. Dual 64-bit Hash (`tp_hash64`) Scanner
# ---------------------------------------------------------------------------
def scan_tp_hash64(pe: pefile.PE, tracer: MutatedCodeTracer) -> Hash64Params:
    """Locate ``tp_hash64`` (`(FNV1_32 << 32) | BKDR_32`) in native ``.text``."""
    text_s = pe.sections[0]
    td = text_s.get_data()
    tva = text_s.VirtualAddress
    ib = pe.OPTIONAL_HEADER.ImageBase
    md = tracer.md

    # Pattern: `shl r64, 0x20` (`48/49 C1 E0..E7 20`) flanked by FNV1 + BKDR loops
    for k in range(len(td) - 4):
        if (
            td[k] in (0x48, 0x49)
            and td[k + 1] == 0xC1
            and (td[k + 2] & 0xF8) == 0xE0
            and td[k + 3] == 0x20
        ):
            lo = max(0, k - 0x60)
            hi = min(len(td), k + 0x60)
            if b"\x69" not in td[lo:hi]:
                continue
            insns = list(md.disasm(td[lo:hi], ib + tva + lo))
            fnv_prime: Optional[int] = None
            fnv_reg: Optional[str] = None
            bkdr_mul: Optional[int] = None
            for idx_i, ins in enumerate(insns):
                if ins.mnemonic == "imul":
                    parts = [p.strip() for p in ins.op_str.split(",")]
                    if len(parts) == 3 and parts[0] == parts[1] and parts[2].startswith("0x"):
                        imm = int(parts[2], 16) & MASK32
                        nxt = insns[idx_i + 1 : idx_i + 5]
                        if any(
                            n.mnemonic == "xor" and n.op_str.startswith(parts[0] + ",")
                            for n in nxt
                        ):
                            fnv_prime = imm
                            fnv_reg = parts[0]
                        elif any(
                            n.mnemonic == "add" and n.op_str.startswith(parts[0] + ",")
                            for n in nxt
                        ):
                            bkdr_mul = imm
            if fnv_prime is not None and bkdr_mul is not None and fnv_reg is not None:
                fnv_init: Optional[int] = None
                for ins in insns:
                    if ins.mnemonic == "mov":
                        parts = [p.strip() for p in ins.op_str.split(",")]
                        if len(parts) == 2 and parts[0] == fnv_reg and parts[1].startswith("0x"):
                            val = int(parts[1], 16) & MASK32
                            if val > 0x10000:
                                fnv_init = val
                                break
                if fnv_init is not None:
                    return Hash64Params(
                        fnv_init=fnv_init,
                        fnv_prime=fnv_prime,
                        bkdr_mul=bkdr_mul,
                        rva=tva + k,
                        location="native_.text",
                    )

    raise RuntimeError("Could not locate tp_hash64 dual-hash routine in *Base.dll .text")


# ---------------------------------------------------------------------------
# 5. End-to-End *Base.dll Scan Entrypoint
# ---------------------------------------------------------------------------
def scan_base_dll(dll_path: str) -> CryptoProfile:
    """Scan any TPShell64 companion ``*Base.dll`` and return its extracted ``CryptoProfile``."""
    abs_path = os.path.abspath(dll_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Base DLL not found: {abs_path}")

    h = hashlib.sha256()
    with open(abs_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    dll_sha = h.hexdigest()

    pe = pefile.PE(abs_path, fast_load=True)
    try:
        vm_s = find_vm_section(pe)
        vm_name = vm_s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
        tracer = MutatedCodeTracer(
            vm_s.get_data(), vm_s.VirtualAddress, pe.OPTIONAL_HEADER.ImageBase
        )
        decoders = scan_block_decoders(pe, tracer)
        wwwt = scan_wwwt_constants(pe, tracer)
        hash64 = scan_tp_hash64(pe, tracer)

        return CryptoProfile(
            dll_name=os.path.basename(abs_path),
            dll_sha256=dll_sha,
            file_size=os.path.getsize(abs_path),
            timestamp=pe.FILE_HEADER.TimeDateStamp,
            vm_section_name=vm_name,
            vm_section_va=vm_s.VirtualAddress,
            vm_section_size=vm_s.Misc_VirtualSize,
            wwwt=wwwt,
            hash64=hash64,
            block_decoders=decoders,
        )
    finally:
        pe.close()
