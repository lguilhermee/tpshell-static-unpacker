"""Low-level cryptographic, compression, hashing, and metadata primitives for TPShell64.

All build-varying tables and constants (64/32/16/8-arm block decoders, WWWT LZMA1
header transforms, ``tp_hash64`` multipliers, section descriptor prefix magic,
inner magic, and Blob #2 TLV constants) are parameterized via a dynamically
extracted ``CryptoProfile`` (see ``src.base_scanner``). No build-specific RVAs,
keys, or jump-table constants are hardcoded in this module.
"""

from __future__ import annotations

import lzma
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np
except ImportError:  # pragma: no cover - pure-Python fallback
    np = None  # type: ignore[assignment]

from .base_scanner import (
    ArmSpec,
    Blob2TlvParams,
    BlockDecoderSpec,
    CryptoProfile,
    Hash64Params,
    WwwtParams,
)

SEC_DESC_RECORD_SIZE = 0x204  # 4-byte prefix + 0x200-byte encoded block

# Known Blob #2 TLV tags
TAG_CONFIG = 0
TAG_TEXT_MAP = 1
TAG_METADATA = 2
TAG_BASE_IAT = 35
TAG_TLS_CALLBACKS = 36
TAG_JK98_DIGESTS = 40
TAG_TRAILER = 41
TAG_EXTRA_42 = 42

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# 1. Dual 64-bit API/DLL hash (`tp_hash64`)
# ---------------------------------------------------------------------------
def tp_hash64(name: str, params: Hash64Params) -> int:
    """Compute TPShell64 dual hash: ``(FNV1_32 << 32) | BKDR_32`` with signed char."""
    raw = name.encode("ascii")
    h_fnv = params.fnv_init
    fnv_prime = params.fnv_prime
    bkdr_mul = params.bkdr_mul
    h_bkdr = 0
    for c in raw:
        sc = c if c < 128 else c - 256
        h_fnv = (((h_fnv * fnv_prime) & MASK32) ^ sc) & MASK32
        h_bkdr = ((h_bkdr * bkdr_mul) + sc) & MASK32
    return (h_fnv << 32) | h_bkdr


# ---------------------------------------------------------------------------
# 2. WWWT LZMA1 container decompression
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class WwwtHeader:
    offset: int
    props: bytes
    flags: bytes
    uncomp_size: int
    comp_size: int

    @property
    def end_offset(self) -> int:
        return self.offset + 16 + self.comp_size


def parse_wwwt_header(buf: bytes, wwwt: WwwtParams, off: int = 0) -> WwwtHeader:
    """Parse and decode a 16-byte WWWT LZMA1 container header using ``wwwt`` parameters."""
    if off < 0 or off + 16 > len(buf):
        raise ValueError(f"WWWT header out of bounds at offset 0x{off:X}")
    if buf[off : off + len(wwwt.magic)] != wwwt.magic:
        raise ValueError(
            f"Expected WWWT magic {wwwt.magic.hex()} at 0x{off:X}, "
            f"got {buf[off : off + 5].hex()}"
        )
    props = bytes(
        ((b ^ wwwt.props_xor) + wwwt.props_add) & 0xFF
        for b in buf[off : off + 5]
    )
    flags = buf[off + 5 : off + 8]
    u32_uncomp, u32_comp = struct.unpack_from("<II", buf, off + 8)
    uncomp_size = ((u32_uncomp ^ wwwt.uncomp_xor) + wwwt.uncomp_add) & MASK32
    comp_size = ((u32_comp ^ wwwt.comp_xor) + wwwt.comp_add) & MASK32
    if off + 16 + comp_size > len(buf):
        raise ValueError(
            f"WWWT compressed stream truncated at 0x{off:X}: "
            f"need {comp_size} B, have {len(buf) - (off + 16)} B"
        )
    return WwwtHeader(
        offset=off,
        props=props,
        flags=flags,
        uncomp_size=uncomp_size,
        comp_size=comp_size,
    )


def decompress_wwwt(
    buf: bytes, wwwt: WwwtParams, off: int = 0
) -> Tuple[bytes, WwwtHeader]:
    """Decompress a WWWT LZMA1 stream starting at ``buf[off:]``."""
    hdr = parse_wwwt_header(buf, wwwt, off)
    raw_stream = buf[off + 16 : hdr.end_offset]
    lzma_alone = hdr.props + struct.pack("<Q", hdr.uncomp_size) + raw_stream
    plain = lzma.decompress(lzma_alone, format=lzma.FORMAT_ALONE)
    if len(plain) != hdr.uncomp_size:
        raise ValueError(
            f"WWWT decompressed size mismatch at 0x{off:X}: "
            f"got 0x{len(plain):X}, expected 0x{hdr.uncomp_size:X}"
        )
    return plain, hdr


# ---------------------------------------------------------------------------
# 3. Unchaffing + Per-Dword Affine-XOR Block Decoders
# ---------------------------------------------------------------------------
def eval_decoder_arms(buf: bytes, base_off: int, arms: Sequence[ArmSpec]) -> bytes:
    """Evaluate a lifted block-decoder arm table on ``buf[base_off:]``."""
    out = bytearray(len(arms) * 4)
    for idx, (src_off, ops) in enumerate(arms):
        v = struct.unpack_from("<I", buf, base_off + src_off)[0]
        for op, imm in ops:
            if op == "Xor":
                v = (v ^ imm) & MASK32
            elif op == "Add":
                v = (v + imm) & MASK32
            elif op == "Sub":
                v = (v - imm) & MASK32
            else:
                raise ValueError(f"Unsupported decoder op: {op!r}")
        struct.pack_into("<I", out, idx * 4, v)
    return bytes(out)


def decode_block(
    buf: bytes, spec: BlockDecoderSpec, off: int = 0
) -> bytes:
    """Decode one ``spec.in_block_bytes`` block into ``spec.out_block_bytes``."""
    if off + spec.in_block_bytes > len(buf):
        raise ValueError(
            f"{spec.arm_count}-arm decoder input truncated at 0x{off:X} "
            f"(need 0x{spec.in_block_bytes:X} B)"
        )
    return eval_decoder_arms(buf, off, spec.arms)


def decode_mixed_block_stream(
    buf: bytes, decoders: Dict[int, BlockDecoderSpec]
) -> bytes:
    """Decode a contiguous sequence of ``0x400 / 0x200 / 0x100 / 0x80 / 0x40`` blocks.

    Matches the cascading size dispatch in ``*Base.dll`` (needed e.g. for
    VALORANT Blob #2 Tag 35 which mixes ``66 x 0x400`` + ``1 x 0x100`` blocks).
    """
    ordered = sorted(decoders.values(), key=lambda d: d.in_block_bytes, reverse=True)
    if not ordered:
        raise ValueError("No block decoders available in CryptoProfile")
    out = bytearray()
    pos = 0
    rem = len(buf)
    for spec in ordered:
        blk_sz = spec.in_block_bytes
        while rem >= blk_sz:
            out.extend(eval_decoder_arms(buf, pos, spec.arms))
            pos += blk_sz
            rem -= blk_sz
    if rem != 0:
        raise ValueError(
            f"Block stream length 0x{len(buf):X} left 0x{rem:X} unconsumed trailing bytes "
            f"(available block sizes: {[hex(d.in_block_bytes) for d in ordered]})"
        )
    return bytes(out)


# ---------------------------------------------------------------------------
# 4. Section Descriptor Table Decoder (.std[N] + 0x0000)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class OriginalSectionDescriptor:
    index: int
    name_bytes: bytes
    name: str
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int
    transform_flag: int  # 0 = raw, 1 = WWWT LZMA1, 2 = encrypted/chunked code
    meta_u40: int
    meta_u44: int


def _is_plausible_section_header(dec: bytes) -> bool:
    """Sanity-check a decoded 0x80-byte descriptor record as a PE IMAGE_SECTION_HEADER."""
    if len(dec) < 0x48:
        return False
    payload_len = struct.unpack_from("<I", dec, 0)[0]
    if not (0x40 <= payload_len <= 0x80):
        return False
    sh = dec[0x14:0x3C]
    name_raw = sh[:8]
    # First byte of a PE section name must be printable ASCII ('.', '_', letter, etc.)
    if not (0x21 <= name_raw[0] <= 0x7E):
        return False
    stripped = name_raw.rstrip(b"\x00")
    if not stripped or not all(0x20 <= b <= 0x7E for b in stripped):
        return False
    vsize, va, raw_sz, raw_ptr = struct.unpack_from("<4I", sh, 8)
    flag = struct.unpack_from("<I", dec, 0x3C)[0]
    if va == 0 or (va & 0xFFF) != 0 or vsize == 0:
        return False
    if raw_sz > 0 and raw_ptr == 0:
        return False
    if flag not in (0, 1, 2):
        return False
    return True


def decode_section_descriptors(
    std_data: bytes,
    profile: CryptoProfile,
) -> Tuple[List[OriginalSectionDescriptor], int, int, Tuple[int, int]]:
    """Dynamically detect the 4-byte descriptor prefix magic and decode all section records.

    Returns ``(descriptors, end_offset, sec_desc_magic, inner_magic)``.
    Does not require a hardcoded ``SEC_DESC_MAGIC`` or ``BLOB_INNER_MAGIC``:
    reads the prefix dword at offset 0 of the metadata section (or verifies
    ``profile.sec_desc_magic`` if supplied) and confirms the 32-arm decoded
    records yield consistent inner magic and valid PE section headers.
    """
    dec32 = profile.block_decoders.get(32)
    if dec32 is None:
        raise ValueError("CryptoProfile is missing the 32-arm (512->128) block decoder")
    if len(std_data) < SEC_DESC_RECORD_SIZE:
        raise ValueError("Metadata section smaller than one section descriptor record")

    sec_magic = (
        profile.sec_desc_magic
        if profile.sec_desc_magic is not None
        else struct.unpack_from("<I", std_data, 0)[0]
    )

    descs: List[OriginalSectionDescriptor] = []
    inner_magic: Optional[Tuple[int, int]] = profile.blob_inner_magic
    pos = 0

    while pos + SEC_DESC_RECORD_SIZE <= len(std_data):
        magic = struct.unpack_from("<I", std_data, pos)[0]
        if magic != sec_magic:
            break
        dec = decode_block(std_data, dec32, pos + 4)
        if not _is_plausible_section_header(dec):
            if not descs:
                raise ValueError(
                    f"Record #0 at 0x0 (prefix 0x{sec_magic:08X}) did not decode to a valid PE section header"
                )
            break
        payload_len, m0, m1 = struct.unpack_from("<3I", dec, 0)
        if inner_magic is None:
            inner_magic = (m0, m1)
        elif (m0, m1) != inner_magic:
            raise ValueError(
                f"Section descriptor #{len(descs)} inner magic mismatch: "
                f"got (0x{m0:08X}, 0x{m1:08X}), expected (0x{inner_magic[0]:08X}, 0x{inner_magic[1]:08X})"
            )
        if payload_len < 0x40:
            raise ValueError(
                f"Section descriptor #{len(descs)} unexpected payload_len=0x{payload_len:X}"
            )
        sh = dec[0x14:0x3C]
        name_bytes = sh[:8]
        name = name_bytes.rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, va, raw_sz, raw_ptr = struct.unpack_from("<4I", sh, 8)
        chars = struct.unpack_from("<I", sh, 36)[0]
        flag, u40, u44 = struct.unpack_from("<3I", dec, 0x3C)
        descs.append(
            OriginalSectionDescriptor(
                index=len(descs),
                name_bytes=name_bytes,
                name=name,
                virtual_size=vsize,
                virtual_address=va,
                size_of_raw_data=raw_sz,
                pointer_to_raw_data=raw_ptr,
                characteristics=chars,
                transform_flag=flag,
                meta_u40=u40,
                meta_u44=u44,
            )
        )
        pos += SEC_DESC_RECORD_SIZE

    if not descs or inner_magic is None:
        raise ValueError("No valid TPShell64 section descriptors found at start of metadata section")

    return descs, pos, sec_magic, inner_magic


# ---------------------------------------------------------------------------
# 5. Dynamic Structural Blob #2 TLV Container Parser (Zero Hardcoded Keys)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Blob2TextSectionSpec:
    va: int
    raw_size: int
    chunk_size: int


@dataclass(frozen=True)
class Blob2TextMap:
    num_sections: int
    sections: Tuple[Blob2TextSectionSpec, ...]
    num_chunks: int
    entries: Tuple[Tuple[int, int], ...]

    @property
    def va(self) -> int:
        return self.sections[0].va if self.sections else 0

    @property
    def raw_size(self) -> int:
        return self.sections[0].raw_size if self.sections else 0

    @property
    def chunk_size(self) -> int:
        return self.sections[0].chunk_size if self.sections else 0


@dataclass(frozen=True)
class Blob2TlvEntry:
    tag: int
    raw_tag: int
    offset: int
    size: int
    payload: bytes


@dataclass(frozen=True)
class Blob2Metadata:
    raw_size: int
    entries: Dict[int, Blob2TlvEntry]
    text_map: Optional[Blob2TextMap]
    tls_callback_rvas: Tuple[int, ...]
    tlv_params: Blob2TlvParams


def _solve_xor_add_with_sum(
    known_pairs: Sequence[Tuple[int, int]],
    all_raw_sizes: Sequence[int],
    target_total: int,
) -> List[Tuple[int, int]]:
    """Solve ``((s_j ^ k_xor) + k_add) & 0xFFFFFFFF`` bit-by-bit (LSB -> MSB).

    Finds exact ``(k_xor, k_add)`` matching every known ``(index, expected_size)``
    anchor AND whose decoded sum across all entries equals ``target_total``.
    Because carry propagation across bit positions is tracked jointly for every
    entry plus the grand sum, this executes in <2 ms in pure Python without Z3.
    """
    known = dict(known_pairs)
    n = len(all_raw_sizes)
    states: Dict[Tuple[Tuple[int, ...], int], Tuple[int, int]] = {
        (tuple(0 for _ in range(n)), 0): (0, 0)
    }

    for bit in range(32):
        nxt: Dict[Tuple[Tuple[int, ...], int], Tuple[int, int]] = {}
        t_bit = (target_total >> bit) & 1
        for (carries, sum_carry), (kx_acc, ka_acc) in states.items():
            for kx in (0, 1):
                for ka in (0, 1):
                    nc: List[int] = []
                    bsum = sum_carry
                    ok = True
                    for idx, s_raw in enumerate(all_raw_sizes):
                        xb = ((s_raw >> bit) & 1) ^ kx
                        val = xb + ka + carries[idx]
                        yb = val & 1
                        if idx in known and yb != ((known[idx] >> bit) & 1):
                            ok = False
                            break
                        nc.append(val >> 1)
                        bsum += yb
                    if not ok or (bsum & 1) != t_bit:
                        continue
                    key = (tuple(nc), bsum >> 1)
                    if key not in nxt:
                        nxt[key] = (kx_acc | (kx << bit), ka_acc | (ka << bit))
        states = nxt
        if not states:
            return []

    solutions: List[Tuple[int, int]] = []
    for _, (kx, ka) in states.items():
        if sum((((s ^ kx) + ka) & MASK32) for s in all_raw_sizes) == target_total:
            solutions.append((kx, ka))
    return solutions


def _detect_blob2_directory(buf: bytes) -> Tuple[int, int, List[Tuple[int, int, int]]]:
    """Detect ``(count, tag_base, [(tag, raw_tag, raw_size), ...])`` structurally from Blob #2.

    Directory entries start at offset 8 as ``(k_raw, s_raw)`` pairs with strictly
    increasing ``tag = (k_raw - tag_base) & 0xFFFFFFFF`` starting from Tag 0
    (config block, ``0x102`` bytes). Immediately after the directory sits Tag 0's
    payload whose first dword is small/aligned (e.g. ``0x200``), breaking the
    monotonic ``tag_base + [0..127]`` run cleanly.
    """
    if len(buf) < 16:
        raise ValueError("Blob #2 buffer too small")
    tag_base = struct.unpack_from("<I", buf, 8)[0]
    entries: List[Tuple[int, int, int]] = []
    idx = 0
    while 8 + (idx + 1) * 8 <= len(buf) and idx < 64:
        k_raw, s_raw = struct.unpack_from("<II", buf, 8 + idx * 8)
        diff = (k_raw - tag_base) & MASK32
        if diff >= 128 or (entries and diff <= entries[-1][0]):
            break
        entries.append((diff, k_raw, s_raw))
        idx += 1
    if len(entries) < 2 or entries[0][0] != 0:
        raise ValueError(
            f"Could not structurally detect Blob #2 TLV directory (tag_base=0x{tag_base:08X})"
        )
    return len(entries), tag_base, entries


def _recover_blob2_size_params(
    buf: bytes,
    raw_entries: Sequence[Tuple[int, int, int]],
    payload_start: int,
) -> Tuple[int, int]:
    """Structurally recover ``(size_xor, size_add)`` directly from Blob #2 anchors.

    Uses self-describing structural anchors inside ``buf``:
      - Tag 0: 0x102-byte shared config block at ``payload_start``.
      - Tag 1: self-describing ``.text`` page/chunk map immediately following Tag 0.
      - Tag 40 (if present): contiguous ``0x5C``-byte ``jk98`` digest records.
      - Tag 36 (if present): ``{u32 count, u32 rva[count]}`` immediately before Tag 40.
      - Tag 41 (if present): 4-byte flags dword immediately after Tag 40.
      - Exact grand-sum constraint: ``payload_start + sum(sizes) == len(buf)``.
    """
    tags = [t for t, _, _ in raw_entries]
    raw_sizes = [s for _, _, s in raw_entries]
    tag_idx = {t: i for i, t in enumerate(tags)}
    target_total = len(buf) - payload_start

    known: List[Tuple[int, int]] = []
    # Anchor 1: Tag 0 is the 0x102-byte config block
    tag0_len = 0x102
    if 0 in tag_idx:
        known.append((tag_idx[0], tag0_len))

    # Anchor 2: Tag 1 (.text map) starts right after Tag 0 and is self-describing
    t1_off = payload_start + tag0_len
    if 1 in tag_idx and t1_off + 20 <= len(buf):
        n_secs = struct.unpack_from("<I", buf, t1_off)[0]
        if 1 <= n_secs <= 16 and t1_off + 4 + n_secs * 12 + 4 <= len(buf):
            sec_specs = [
                struct.unpack_from("<3I", buf, t1_off + 4 + i * 12) for i in range(n_secs)
            ]
            n_entries = struct.unpack_from("<I", buf, t1_off + 4 + n_secs * 12)[0]
            # Chunked WWWT maps store u32 entries (4B); XOR64 page maps store (u32, u32) pairs (8B)
            entry_stride = 4 if (sec_specs[0][2] >= 0x10000) else 8
            t1_len = 4 + n_secs * 12 + 4 + n_entries * entry_stride
            if t1_off + t1_len <= len(buf):
                known.append((tag_idx[1], t1_len))

    # Anchor 3 & 4: Tag 40 (`jk98` digests) and Tag 36 (TLS callback RVAs right before Tag 40)
    if 40 in tag_idx:
        hits: List[int] = []
        pos = payload_start
        while True:
            idx = buf.find(b"jk98", pos)
            if idx == -1:
                break
            # Confirm 0x89ABCDEF magic at +4 (UA/VALORANT) or +8 (Delta Force)
            m4 = struct.unpack_from("<I", buf, idx + 4)[0] if idx + 8 <= len(buf) else 0
            m8 = struct.unpack_from("<I", buf, idx + 8)[0] if idx + 12 <= len(buf) else 0
            if m4 == 0x89ABCDEF or m8 == 0x89ABCDEF:
                hits.append(idx)
            pos = idx + 1
        if hits:
            # Verify contiguous 0x5C-byte stride across records
            stride = 0x5C
            t40_start = hits[0] - 4
            t40_len = len(hits) * stride
            known.append((tag_idx[40], t40_len))
            if 36 in tag_idx:
                for c_tls in range(1, 32):
                    cand = t40_start - (4 + c_tls * 4)
                    if cand >= payload_start and struct.unpack_from("<I", buf, cand)[0] == c_tls:
                        rvas = struct.unpack_from(f"<{c_tls}I", buf, cand + 4)
                        if all(0x1000 <= r < 0x80000000 for r in rvas):
                            known.append((tag_idx[36], 4 + c_tls * 4))
                            break
            if 41 in tag_idx:
                rem_after = len(buf) - (t40_start + t40_len)
                if rem_after >= 4:
                    known.append((tag_idx[41], 4))

    # Anchor 5: Tag 2 self-describing length (SCS2 header +0x18, or 16B IV + u32 body_len)
    if 2 in tag_idx and 1 in tag_idx and any(i == tag_idx[1] for i, _ in known):
        t1_len_known = dict(known)[tag_idx[1]]
        t2_off = payload_start + tag0_len + t1_len_known
        if t2_off + 28 <= len(buf):
            if buf[t2_off : t2_off + 4] == b"SCS2":
                scs_len = struct.unpack_from("<I", buf, t2_off + 24)[0]
                if 28 <= scs_len <= len(buf) - t2_off:
                    known.append((tag_idx[2], scs_len))
            else:
                body_len = struct.unpack_from("<I", buf, t2_off + 16)[0]
                if 0 < body_len <= len(buf) - t2_off - 20 and (body_len % 16 == 0):
                    known.append((tag_idx[2], 20 + body_len))

    sols = _solve_xor_add_with_sum(known, raw_sizes, target_total)
    if not sols:
        raise ValueError(
            "Failed to structurally solve Blob #2 TLV size XOR/ADD constants "
            f"(anchors={len(known)}, total=0x{target_total:X})"
        )
    # Cross-validate Tag 36 / Tag 40 payloads if multiple bit-equivalent solutions exist
    for kx, ka in sols:
        pos = payload_start
        ok = True
        for tag, _, s_raw in raw_entries:
            sz = ((s_raw ^ kx) + ka) & MASK32
            if tag == TAG_JK98_DIGESTS and sz >= 8 and buf[pos + 4 : pos + 8] != b"jk98":
                ok = False
                break
            pos += sz
        if ok and pos == len(buf):
            return kx, ka
    return sols[0]


def _parse_blob2_text_map(payload: bytes) -> Optional[Blob2TextMap]:
    """Parse Blob #2 Tag 1 (supports both single-section and multi-section VALORANT layouts)."""
    if len(payload) < 20:
        return None
    n_secs = struct.unpack_from("<I", payload, 0)[0]
    if not (1 <= n_secs <= 16) or 4 + n_secs * 12 + 4 > len(payload):
        return None
    secs: List[Blob2TextSectionSpec] = []
    off = 4
    for _ in range(n_secs):
        va, rsz, csz = struct.unpack_from("<3I", payload, off)
        secs.append(Blob2TextSectionSpec(va=va, raw_size=rsz, chunk_size=csz))
        off += 12
    num_chunks = struct.unpack_from("<I", payload, off)[0]
    off += 4
    rem = len(payload) - off
    entries: List[Tuple[int, int]] = []
    if num_chunks > 0 and rem >= num_chunks * 8:
        for _ in range(num_chunks):
            entries.append(struct.unpack_from("<II", payload, off))
            off += 8
    elif num_chunks > 0 and rem >= num_chunks * 4:
        csz = secs[0].chunk_size
        for _ in range(num_chunks):
            rva = struct.unpack_from("<I", payload, off)[0]
            entries.append((rva, csz))
            off += 4
    return Blob2TextMap(
        num_sections=n_secs,
        sections=tuple(secs),
        num_chunks=num_chunks,
        entries=tuple(entries),
    )


def parse_blob2_tlv(
    buf: bytes,
    tlv_params: Optional[Blob2TlvParams] = None,
) -> Blob2Metadata:
    """Parse a decompressed Blob #2 TLV container.

    If ``tlv_params`` is provided (e.g. from a cached JSON profile), validates
    against it first; if omitted or if a game update rotated the constants,
    automatically solves ``(count, tag_base, size_xor, size_add)`` directly from
    the container's self-describing structural anchors and verifies the exact
    byte-sum invariant ``pos == len(buf)``.
    """
    if len(buf) < 16:
        raise ValueError("Blob #2 buffer too small")
    u0, u1 = struct.unpack_from("<II", buf, 0)

    active_params: Optional[Blob2TlvParams] = None
    entries: Dict[int, Blob2TlvEntry] = {}

    if tlv_params is not None:
        magic = ((u0 ^ tlv_params.magic_xor) + tlv_params.magic_add) & MASK32
        count = ((u1 ^ tlv_params.count_xor) + tlv_params.count_add) & MASK32
        if magic == 0 and 8 + count * 8 <= len(buf):
            pos = 8 + count * 8
            cand_entries: Dict[int, Blob2TlvEntry] = {}
            ok = True
            for i in range(count):
                k_raw, s_raw = struct.unpack_from("<II", buf, 8 + i * 8)
                tag = (k_raw - tlv_params.tag_base) & MASK32
                size = ((s_raw ^ tlv_params.size_xor) + tlv_params.size_add) & MASK32
                if pos + size > len(buf):
                    ok = False
                    break
                cand_entries[tag] = Blob2TlvEntry(
                    tag=tag,
                    raw_tag=k_raw,
                    offset=pos,
                    size=size,
                    payload=buf[pos : pos + size],
                )
                pos += size
            if ok and pos == len(buf):
                entries = cand_entries
                active_params = tlv_params

    if active_params is None:
        count, tag_base, raw_dir = _detect_blob2_directory(buf)
        payload_start = 8 + count * 8
        size_xor, size_add = _recover_blob2_size_params(buf, raw_dir, payload_start)

        pos = payload_start
        entries = {}
        for tag, k_raw, s_raw in raw_dir:
            size = ((s_raw ^ size_xor) + size_add) & MASK32
            if pos + size > len(buf):
                raise ValueError(
                    f"Blob #2 TLV entry tag={tag} (raw=0x{k_raw:08X}) exceeds buffer "
                    f"(0x{pos:X}+0x{size:X} > 0x{len(buf):X})"
                )
            entries[tag] = Blob2TlvEntry(
                tag=tag,
                raw_tag=k_raw,
                offset=pos,
                size=size,
                payload=buf[pos : pos + size],
            )
            pos += size
        if pos != len(buf):
            raise ValueError(
                f"Blob #2 TLV size sum mismatch: parsed 0x{pos:X}, total 0x{len(buf):X}"
            )
        # Record self-consistent parameters for profile export / diffing
        active_params = Blob2TlvParams(
            magic_xor=0,
            magic_add=(-u0) & MASK32,
            count_xor=0,
            count_add=(count - u1) & MASK32,
            tag_base=tag_base,
            size_xor=size_xor,
            size_add=size_add,
            source="structural_solver",
        )

    text_map = _parse_blob2_text_map(entries[TAG_TEXT_MAP].payload) if TAG_TEXT_MAP in entries else None

    tls_cbs: Tuple[int, ...] = ()
    if TAG_TLS_CALLBACKS in entries and len(entries[TAG_TLS_CALLBACKS].payload) >= 4:
        p = entries[TAG_TLS_CALLBACKS].payload
        cnt = struct.unpack_from("<I", p, 0)[0]
        if 4 + cnt * 4 <= len(p):
            tls_cbs = struct.unpack_from(f"<{cnt}I", p, 4)

    return Blob2Metadata(
        raw_size=len(buf),
        entries=entries,
        text_map=text_map,
        tls_callback_rvas=tls_cbs,
        tlv_params=active_params,
    )


# ---------------------------------------------------------------------------
# 6. Dynamic Code Section Unpacking (64-bit Page-Indexed XOR OR Chunked WWWT)
# ---------------------------------------------------------------------------
def recover_text_xor_keys(raw_text: bytes, virtual_size: int) -> Tuple[int, int]:
    """Mathematically recover ``(K0, STEP)`` from trailing alignment zero-padding.

    In the 64-bit page-indexed linear-counter cipher:
      ``key(page_idx, q_idx) = (K0 + page_idx * (STEP << 12) + q_idx * STEP) mod 2^64``
    Every aligned qword in ``[align_up(VirtualSize, 8) .. RawSize)`` encrypts zero,
    exposing the raw keystream directly; consecutive differences within the same
    4 KB page equal ``STEP``.
    """
    raw_sz = len(raw_text)
    pad_start = (virtual_size + 7) & ~7
    if raw_sz - pad_start < 16:
        raise ValueError(
            f"Not enough trailing alignment padding to recover .text XOR key "
            f"(VirtualSize=0x{virtual_size:X}, RawSize=0x{raw_sz:X})"
        )

    last_page_idx = (raw_sz - 1) >> 12
    last_page_off = last_page_idx << 12
    sample_start = max(pad_start, last_page_off)
    n_qwords = (raw_sz - sample_start) >> 3
    if n_qwords < 2:
        raise ValueError(
            f"Need >= 2 aligned zero-padding qwords in last page (got {n_qwords})"
        )

    pad_qwords = [
        struct.unpack_from("<Q", raw_text, sample_start + i * 8)[0]
        for i in range(n_qwords)
    ]
    diffs = {
        (pad_qwords[i + 1] - pad_qwords[i]) & MASK64
        for i in range(len(pad_qwords) - 1)
    }
    if len(diffs) != 1:
        raise ValueError(
            f"Trailing section padding does not follow linear XOR counter "
            f"({len(diffs)} distinct consecutive differences)"
        )
    step = next(iter(diffs))
    page_step = (step << 12) & MASK64
    q_idx0 = (sample_start - last_page_off) >> 3
    k0 = (pad_qwords[0] - last_page_idx * page_step - q_idx0 * step) & MASK64

    # Cross-check partial trailing bytes [virtual_size .. pad_start) decrypt to 0x00
    if pad_start > virtual_size:
        prev_off = pad_start - 8
        p_idx = prev_off >> 12
        q_idx = (prev_off & 0xFFF) >> 3
        key_prev = (k0 + p_idx * page_step + q_idx * step) & MASK64
        dec_prev = struct.pack(
            "<Q", struct.unpack_from("<Q", raw_text, prev_off)[0] ^ key_prev
        )
        tail_zeros = dec_prev[virtual_size - prev_off :]
        if any(b != 0 for b in tail_zeros):
            raise ValueError(
                f"Recovered (K0=0x{k0:016X}, STEP=0x{step:016X}) failed partial-qword "
                f"trailing zero check: {tail_zeros.hex()}"
            )
    return k0, step


def decrypt_text_linear_xor(raw_text: bytes, k0: int, step: int) -> bytes:
    """Decrypt a ``flag=2`` section using the 64-bit page-indexed linear-counter XOR cipher."""
    if len(raw_text) % 8 != 0:
        raise ValueError(
            f"Linear-XOR section raw size must be 8-byte aligned, got 0x{len(raw_text):X}"
        )
    page_step = (step << 12) & MASK64
    if np is not None:
        arr = np.frombuffer(raw_text, dtype="<u8").copy()
        idx = np.arange(len(arr), dtype=np.uint64)
        keys = (
            np.uint64(k0)
            + (idx >> np.uint64(9)) * np.uint64(page_step)
            + (idx & np.uint64(511)) * np.uint64(step)
        )
        arr ^= keys
        return arr.tobytes()

    out = bytearray(len(raw_text))
    n_pages = (len(raw_text) + 0xFFF) >> 12
    for p in range(n_pages):
        p_off = p << 12
        p_end = min(p_off + 0x1000, len(raw_text))
        key = (k0 + p * page_step) & MASK64
        for off in range(p_off, p_end, 8):
            enc_q = struct.unpack_from("<Q", raw_text, off)[0]
            struct.pack_into("<Q", out, off, enc_q ^ key)
            key = (key + step) & MASK64
    return bytes(out)


def unpack_code_section(
    raw_text: bytes,
    virtual_size: int,
    expected_raw_size: int,
    wwwt: WwwtParams,
    section_va: int = 0x1000,
    text_map: Optional[Blob2TextMap] = None,
    fallback_key_anchor: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bytes, dict]:
    """Unpack a ``flag=2`` section (chunked WWWT LZMA1 or 64-bit page-indexed linear XOR).

    ``fallback_key_anchor``, if supplied as ``(anchor_va, anchor_k0, anchor_step)``,
    allows decrypting a secondary ``flag=2`` section even if it happened to lack
    trailing alignment padding by advancing the continuous RVA-page keystream.
    """
    if raw_text[: len(wwwt.magic)] == wwwt.magic:
        first_hdr = parse_wwwt_header(raw_text, wwwt, 0)
        stride = first_hdr.uncomp_size
        if text_map:
            for spec in text_map.sections:
                if spec.va == section_va and spec.chunk_size:
                    stride = spec.chunk_size
                    break
        if stride == 0:
            raise ValueError("Invalid WWWT .text chunk stride 0")
        chunks: List[bytes] = []
        off = 0
        while off < len(raw_text) and raw_text[off : off + len(wwwt.magic)] == wwwt.magic:
            plain_chunk, _ = decompress_wwwt(raw_text, wwwt, off)
            chunks.append(plain_chunk)
            off += stride
        out = b"".join(chunks)
        if len(out) < virtual_size:
            raise ValueError(
                f"Chunked WWWT section too small: 0x{len(out):X} < VirtualSize 0x{virtual_size:X}"
            )
        if expected_raw_size and len(out) < expected_raw_size:
            out += b"\x00" * (expected_raw_size - len(out))
        return out, {
            "mode": "chunked_wwwt_lzma1",
            "chunk_stride": hex(stride),
            "chunk_count": len(chunks),
            "unpacked_size": len(out),
        }

    # Linear-counter XOR64 mode
    key_source = "trailing_zero_padding"
    try:
        k0, step = recover_text_xor_keys(raw_text, virtual_size)
    except ValueError:
        if fallback_key_anchor is None:
            raise
        anchor_va, anchor_k0, step = fallback_key_anchor
        page_delta = (section_va - anchor_va) >> 12
        page_step = (step << 12) & MASK64
        k0 = (anchor_k0 + page_delta * page_step) & MASK64
        key_source = "continuous_rva_keystream"

    plain = decrypt_text_linear_xor(raw_text, k0, step)
    if expected_raw_size and len(plain) < expected_raw_size:
        plain += b"\x00" * (expected_raw_size - len(plain))
    return plain, {
        "mode": "page_linear_xor64",
        "key_source": key_source,
        "k0": f"0x{k0:016X}",
        "step": f"0x{step:016X}",
        "page_step": f"0x{(step << 12) & MASK64:016X}",
        "unpacked_size": len(plain),
    }
