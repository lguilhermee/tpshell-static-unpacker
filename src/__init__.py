"""Universal pure-static ACE/TPShell64 unpacker and analysis toolkit."""

from .base_scanner import (
    Blob2TlvParams,
    BlockDecoderSpec,
    CryptoProfile,
    Hash64Params,
    WwwtParams,
    discover_companion_base_dll,
    scan_base_dll,
)
from .pe_rebuilder import unpack_pe_bytes, unpack_pe_file

__all__ = [
    "Blob2TlvParams",
    "BlockDecoderSpec",
    "CryptoProfile",
    "Hash64Params",
    "WwwtParams",
    "discover_companion_base_dll",
    "scan_base_dll",
    "unpack_pe_bytes",
    "unpack_pe_file",
]
