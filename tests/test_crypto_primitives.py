#!/usr/bin/env python3
"""Standalone unit tests for TPShell64 cryptographic primitives, codecs, and CLI.

Runs completely offline without requiring any proprietary game executables or DLLs.
"""

from __future__ import annotations

import os
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from src.base_scanner import (
    Blob2TlvParams,
    BlockDecoderSpec,
    CryptoProfile,
    Hash64Params,
    WwwtParams,
    derive_wwwt_magic,
)
from src.tpshell_crypto import (
    MASK32,
    MASK64,
    TAG_CONFIG,
    TAG_JK98_DIGESTS,
    TAG_TEXT_MAP,
    TAG_TLS_CALLBACKS,
    TAG_TRAILER,
    decode_block,
    decode_mixed_block_stream,
    decompress_wwwt,
    decrypt_text_linear_xor,
    parse_blob2_tlv,
    parse_wwwt_header,
    recover_text_xor_keys,
    tp_hash64,
)


def _lzma1_encode_no_eopm(plain: bytes) -> bytes:
    """Encode ``plain`` into a raw LZMA1 stream (lc=3, lp=0, pb=2) with no EOPM.

    Matches LZMA SDK's ``LzmaCompress`` output format (exact uncompressed size,
    no end-of-payload marker), which liblzma's ``FORMAT_ALONE`` expects when a
    known uncompressed size is placed in the 13-byte header.
    """
    is_match = [[1024] * 4 for _ in range(12)]
    lit_probs = [[1024] * 0x300 for _ in range(8)]
    low = 0
    rng = 0xFFFFFFFF
    cache = 0
    cache_size = 1
    out = bytearray()

    def shift_low() -> None:
        nonlocal low, cache, cache_size
        if (low < 0xFF000000) or ((low >> 32) != 0):
            temp = cache
            while True:
                out.append((temp + (low >> 32)) & 0xFF)
                temp = 0xFF
                cache_size -= 1
                if cache_size == 0:
                    break
            cache = (low >> 24) & 0xFF
        cache_size += 1
        low = (low & 0xFFFFFF) << 8

    def enc_bit(probs: list[int], idx: int, bit: int) -> None:
        nonlocal low, rng
        prob = probs[idx]
        bound = (rng >> 11) * prob
        if bit == 0:
            rng = bound
            probs[idx] = prob + ((2048 - prob) >> 5)
        else:
            low += bound
            rng -= bound
            probs[idx] = prob - (prob >> 5)
        if rng < 0x01000000:
            rng <<= 8
            shift_low()

    state = 0
    prev = 0
    for pos, b in enumerate(plain):
        enc_bit(is_match[state], pos & 3, 0)
        lp = lit_probs[prev >> 5]
        sym = 1
        for shift in range(7, -1, -1):
            bit = (b >> shift) & 1
            enc_bit(lp, sym, bit)
            sym = (sym << 1) | bit
        state = 0 if state < 4 else (state - 3 if state < 10 else state - 6)
        prev = b

    for _ in range(5):
        shift_low()
    return bytes(out)


def _encode_wwwt(plain: bytes, params: WwwtParams) -> bytes:
    """Build a synthetic WWWT LZMA1 container matching ``params``."""
    props = b"\x5d\x00\x00\x00\x01"
    comp_stream = _lzma1_encode_no_eopm(plain)
    enc_props = bytes((((b - params.props_add) & 0xFF) ^ params.props_xor) for b in props)
    enc_uncomp = (((len(plain) - params.uncomp_add) & MASK32) ^ params.uncomp_xor) & MASK32
    enc_comp = (((len(comp_stream) - params.comp_add) & MASK32) ^ params.comp_xor) & MASK32
    return enc_props + b"\x00\x00\x00" + struct.pack("<II", enc_uncomp, enc_comp) + comp_stream


def _encode_block(plain_dwords: list[int], spec: BlockDecoderSpec) -> bytes:
    """Encode ``plain_dwords`` into an unchaffing + affine-XOR block matching ``spec``."""
    assert len(plain_dwords) == spec.arm_count
    # Fill chaff positions with deterministic non-zero noise
    buf = bytearray((i * 73 + 19) & 0xFF for i in range(spec.in_block_bytes))
    for v, (src_off, ops) in zip(plain_dwords, spec.arms):
        enc = v & MASK32
        for op, imm in reversed(ops):
            if op == "Xor":
                enc = (enc ^ imm) & MASK32
            elif op == "Add":
                enc = (enc - imm) & MASK32
            elif op == "Sub":
                enc = (enc + imm) & MASK32
            else:
                raise ValueError(op)
        struct.pack_into("<I", buf, src_off, enc)
    return bytes(buf)


def _make_synthetic_decoder(arm_count: int, seed: int) -> BlockDecoderSpec:
    """Create a synthetic ``arm_count`` block decoder with scattered offsets and ops."""
    arms = []
    for i in range(arm_count):
        # Scatter each dword into its own 16-byte lane (75% chaff, 25% payload)
        lane_off = ((i * 3 + seed) % 4) * 4
        src_off = i * 16 + lane_off
        k1 = (0x13579BDF * (i + 1) + seed) & MASK32
        k2 = (0x2468ACE1 * (i + 3) + seed * 7) & MASK32
        k3 = (0x9E3779B9 * (i + 5) ^ seed) & MASK32
        arms.append((src_off, (("Xor", k1), ("Add", k2), ("Xor", k3))))
    return BlockDecoderSpec(
        arm_count=arm_count,
        in_block_bytes=arm_count * 16,
        out_block_bytes=arm_count * 4,
        arms=tuple(arms),
        jt_rva=0x10000 + arm_count * 0x100,
    )


class TestTpHash64(unittest.TestCase):
    def setUp(self) -> None:
        self.params = Hash64Params(
            fnv_init=0x811C9DC5,
            fnv_prime=0x01000193,
            bkdr_mul=0x83,
        )

    def test_known_fnv1_bkdr_vectors(self) -> None:
        # Empty string -> FNV init in high 32 bits, BKDR 0 in low 32 bits
        self.assertEqual(tp_hash64("", self.params), 0x811C9DC5 << 32)

        # Single char 'A' (0x41): FNV-1 multiplies BEFORE xor
        exp_fnv = (((0x811C9DC5 * 0x01000193) & MASK32) ^ 0x41) & MASK32
        exp_bkdr = 0x41
        self.assertEqual(tp_hash64("A", self.params), (exp_fnv << 32) | exp_bkdr)

    def test_ordinal_hash_convention_and_case_sensitivity(self) -> None:
        h_lower = tp_hash64("kernel32.dll", self.params)
        h_upper = tp_hash64("KERNEL32.DLL", self.params)
        self.assertNotEqual(h_lower, h_upper)
        # Reversed uppercase hex + '#' ordinal encoding (e.g. ordinal 0x1A -> "A1#")
        h_ord = tp_hash64(f"{0x1A:X}"[::-1] + "#", self.params)
        self.assertEqual(h_ord, tp_hash64("A1#", self.params))


class TestWwwtCodec(unittest.TestCase):
    def test_wwwt_roundtrip_and_derived_magic(self) -> None:
        props_xor, props_add = 0x6E, 0xC7
        magic = derive_wwwt_magic(props_xor, props_add)
        self.assertEqual(magic, bytes.fromhex("f857575754"))

        params = WwwtParams(
            props_xor=props_xor,
            props_add=props_add,
            uncomp_xor=0x8A0568C1,
            uncomp_add=0x387C84A4,
            comp_xor=0x91B06540,
            comp_add=0xBE306FC0,
            magic=magic,
        )
        payload = b"TPShell64 synthetic LZMA1 test payload " * 64
        container = _encode_wwwt(payload, params)

        hdr = parse_wwwt_header(container, params, 0)
        self.assertEqual(hdr.props, b"\x5d\x00\x00\x00\x01")
        self.assertEqual(hdr.uncomp_size, len(payload))
        self.assertEqual(hdr.end_offset, len(container))

        plain, hdr2 = decompress_wwwt(container, params, 0)
        self.assertEqual(plain, payload)
        self.assertEqual(hdr2, hdr)

    def test_rotated_wwwt_constants_roundtrip(self) -> None:
        # Verify codec is fully parameterized and handles arbitrary rotated keys
        props_xor, props_add = 0x3A, 0x19
        magic = derive_wwwt_magic(props_xor, props_add)
        params = WwwtParams(
            props_xor=props_xor,
            props_add=props_add,
            uncomp_xor=0x11223344,
            uncomp_add=0x55667788,
            comp_xor=0xAABBCCDD,
            comp_add=0x13572468,
            magic=magic,
        )
        payload = bytes(range(256)) * 16
        container = b"\x00\x00\x00\x00" + _encode_wwwt(payload, params)
        plain, hdr = decompress_wwwt(container, params, 4)
        self.assertEqual(plain, payload)
        self.assertEqual(hdr.offset, 4)


class TestBlockDecoders(unittest.TestCase):
    def test_single_block_roundtrip(self) -> None:
        spec32 = _make_synthetic_decoder(32, seed=11)
        dwords = [(0xCAFE0000 + i * 0x101) & MASK32 for i in range(32)]
        encoded = _encode_block(dwords, spec32)
        self.assertEqual(len(encoded), 512)
        decoded = decode_block(encoded, spec32)
        self.assertEqual(decoded, struct.pack("<32I", *dwords))

    def test_cascading_mixed_block_stream(self) -> None:
        decoders = {
            64: _make_synthetic_decoder(64, seed=1),
            32: _make_synthetic_decoder(32, seed=2),
            16: _make_synthetic_decoder(16, seed=3),
            8: _make_synthetic_decoder(8, seed=4),
        }
        dw64 = [(0x10000000 + i) for i in range(64)]
        dw16 = [(0x20000000 + i) for i in range(16)]
        dw8 = [(0x30000000 + i) for i in range(8)]
        stream = (
            _encode_block(dw64, decoders[64])
            + _encode_block(dw16, decoders[16])
            + _encode_block(dw8, decoders[8])
        )
        decoded = decode_mixed_block_stream(stream, decoders)
        expected = struct.pack("<64I", *dw64) + struct.pack("<16I", *dw16) + struct.pack("<8I", *dw8)
        self.assertEqual(decoded, expected)


class TestLinearXorCodeSection(unittest.TestCase):
    def test_recover_keys_and_decrypt_roundtrip(self) -> None:
        # 2 full 4KB pages + partial 3rd page (VirtualSize leaves 0x14D bytes of trailing zero pad)
        virtual_size = 0x20B3
        raw_size = 0x2200
        plain = bytearray(raw_size)
        for i in range(virtual_size):
            plain[i] = (i * 37 + 0x55) & 0xFF
        plain_bytes = bytes(plain)

        k0 = 0xF326CE2CB26E69D0
        step = 0x3E0B3947FB859D6C
        # XOR cipher is involutive: encrypting == decrypting with the same (k0, step)
        encrypted = decrypt_text_linear_xor(plain_bytes, k0, step)
        self.assertNotEqual(encrypted, plain_bytes)

        rec_k0, rec_step = recover_text_xor_keys(encrypted, virtual_size)
        self.assertEqual(rec_k0, k0)
        self.assertEqual(rec_step, step)

        decrypted = decrypt_text_linear_xor(encrypted, rec_k0, rec_step)
        self.assertEqual(decrypted, plain_bytes)


class TestBlob2TlvStructuralSolver(unittest.TestCase):
    def _build_synthetic_blob2(
        self,
        magic_xor: int,
        magic_add: int,
        count_xor: int,
        count_add: int,
        tag_base: int,
        size_xor: int,
        size_add: int,
    ) -> bytes:
        # Tag 0: 0x102-byte config block
        p_tag0 = struct.pack("<I", 0x200) + bytes(0x102 - 4)
        # Tag 1: 1-section page map (chunk_size=0x1000 -> 8B entries, 3 entries)
        p_tag1 = struct.pack("<IIII", 1, 0x1000, 0x3000, 0x1000) + struct.pack("<I", 3)
        p_tag1 += struct.pack("<6I", 0x1000, 0x1000, 0x2000, 0x1000, 0x3000, 0x1000)
        # Tag 36: 2 TLS callback RVAs
        p_tag36 = struct.pack("<III", 2, 0x00112230, 0x00112290)
        # Tag 40: 2 contiguous 0x5C-byte jk98 digest records
        rec_jk = struct.pack("<I", 0x58) + b"jk98" + struct.pack("<I", 0x89ABCDEF) + bytes(0x5C - 12)
        p_tag40 = rec_jk * 2
        # Tag 41: 4-byte trailer flags
        p_tag41 = struct.pack("<I", 1)

        items = [
            (TAG_CONFIG, p_tag0),
            (TAG_TEXT_MAP, p_tag1),
            (TAG_TLS_CALLBACKS, p_tag36),
            (TAG_JK98_DIGESTS, p_tag40),
            (TAG_TRAILER, p_tag41),
        ]

        u0 = (((0 - magic_add) & MASK32) ^ magic_xor) & MASK32
        u1 = (((len(items) - count_add) & MASK32) ^ count_xor) & MASK32
        out = bytearray(struct.pack("<II", u0, u1))
        for tag, payload in items:
            k_raw = (tag_base + tag) & MASK32
            s_raw = (((len(payload) - size_add) & MASK32) ^ size_xor) & MASK32
            out.extend(struct.pack("<II", k_raw, s_raw))
        for _, payload in items:
            out.extend(payload)
        return bytes(out)

    def test_parse_blob2_with_structural_solver_no_hardcoded_keys(self) -> None:
        # Use completely arbitrary rotated constants and pass tlv_params=None
        buf = self._build_synthetic_blob2(
            magic_xor=0x12345678,
            magic_add=0x9ABCDEF0,
            count_xor=0x55AA33CC,
            count_add=0x77118822,
            tag_base=0x65432100,
            size_xor=0xC9E70C3D,
            size_add=0xF521095A,
        )
        meta = parse_blob2_tlv(buf, tlv_params=None)
        self.assertEqual(meta.tlv_params.source, "structural_solver")
        self.assertEqual(meta.tlv_params.tag_base, 0x65432100)
        self.assertEqual(sorted(meta.entries.keys()), [0, 1, 36, 40, 41])
        self.assertEqual(meta.entries[TAG_CONFIG].size, 0x102)
        self.assertEqual(meta.tls_callback_rvas, (0x00112230, 0x00112290))
        self.assertIsNotNone(meta.text_map)
        assert meta.text_map is not None
        self.assertEqual(meta.text_map.num_sections, 1)
        self.assertEqual(meta.text_map.num_chunks, 3)

    def test_profile_json_roundtrip(self) -> None:
        wwwt = WwwtParams(
            props_xor=0x6E,
            props_add=0xC7,
            uncomp_xor=0x8A0568C1,
            uncomp_add=0x387C84A4,
            comp_xor=0x91B06540,
            comp_add=0xBE306FC0,
            magic=derive_wwwt_magic(0x6E, 0xC7),
        )
        prof = CryptoProfile(
            dll_name="TestBase.dll",
            dll_sha256="0" * 64,
            file_size=123456,
            timestamp=0x69000000,
            vm_section_name=".tvm0",
            vm_section_va=0x700000,
            vm_section_size=0x100000,
            wwwt=wwwt,
            hash64=Hash64Params(0x811C9DC5, 0x01000193, 0x83, rva=0x20000),
            block_decoders={
                64: _make_synthetic_decoder(64, 1),
                32: _make_synthetic_decoder(32, 2),
            },
            blob2_tlv=Blob2TlvParams(0, 1, 2, 3, 0x7732FB8D, 0xC9E70C3D, 0xF521095A),
        )
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "profile.json")
            prof.save_json(p)
            loaded = CryptoProfile.load_json(p)
            self.assertEqual(loaded, prof)


class TestCliHelp(unittest.TestCase):
    def test_cli_help_and_subcommand_help(self) -> None:
        cli = os.path.join(REPO_ROOT, "tpshell_unpacker.py")
        for args in (
            ["--help"],
            ["unpack", "--help"],
            ["inspect", "--help"],
            ["extract-profile", "--help"],
            ["diff-builds", "--help"],
            ["verify", "--help"],
        ):
            proc = subprocess.run(
                [sys.executable, cli, *args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"CLI {args} failed: {proc.stderr}")
            self.assertIn("usage:", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()
