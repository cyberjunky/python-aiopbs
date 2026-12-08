"""Data blobs, dynamic indexes and the manifest, as PBS reads and writes them."""

from __future__ import annotations

import hashlib
import json
import os
import struct

import pytest

from aiopbs.exceptions import PBSDataError
from aiopbs.formats import (
    COMPRESSED_BLOB_MAGIC,
    DYNAMIC_INDEX_MAGIC,
    ENCRYPTED_BLOB_MAGIC,
    UNCOMPRESSED_BLOB_MAGIC,
    DynamicIndex,
    ManifestFile,
    build_manifest,
    decode_blob,
    encode_blob,
    index_csum,
    parse_manifest,
)


def test_compressible_data_is_compressed() -> None:
    data = b"home assistant " * 1000
    raw = encode_blob(data)
    assert raw[:8] == COMPRESSED_BLOB_MAGIC
    assert len(raw) < len(data)
    assert decode_blob(raw, expected_digest=hashlib.sha256(data).digest()) == data


def test_random_data_is_stored_as_is() -> None:
    data = os.urandom(10000)
    raw = encode_blob(data)
    assert raw[:8] == UNCOMPRESSED_BLOB_MAGIC
    assert raw[12:] == data
    assert decode_blob(raw) == data


def test_damaged_blob_is_refused() -> None:
    raw = bytearray(encode_blob(b"x" * 100))
    raw[-1] ^= 1
    with pytest.raises(PBSDataError, match="CRC"):
        decode_blob(bytes(raw))


def test_wrong_digest_is_refused() -> None:
    with pytest.raises(PBSDataError, match="digest"):
        decode_blob(encode_blob(b"data"), expected_digest=hashlib.sha256(b"other").digest())


def test_encrypted_blob_is_refused() -> None:
    with pytest.raises(PBSDataError, match="encrypted"):
        decode_blob(ENCRYPTED_BLOB_MAGIC + bytes(40))


def _didx(entries: list[tuple[int, bytes]]) -> bytes:
    header = DYNAMIC_INDEX_MAGIC + bytes(16) + struct.pack("<q", 0) + index_csum(entries)
    header += bytes(4096 - len(header))
    return header + b"".join(struct.pack("<Q", end) + digest for end, digest in entries)


def test_dynamic_index_round_trip() -> None:
    entries = [(100, b"\1" * 32), (350, b"\2" * 32)]
    index = DynamicIndex.parse(_didx(entries))
    assert index.size == 350
    assert index.chunks() == [(0, 100, b"\1" * 32), (100, 250, b"\2" * 32)]


def test_dynamic_index_checksum_is_checked() -> None:
    raw = bytearray(_didx([(100, b"\1" * 32)]))
    raw[-1] ^= 1
    with pytest.raises(PBSDataError, match="checksum"):
        DynamicIndex.parse(bytes(raw))


def test_manifest() -> None:
    raw = build_manifest(
        "host", "homeassistant", 1700000000, [ManifestFile("backup.tar.didx", 350, b"\3" * 32)], notes="Daily"
    )
    manifest = parse_manifest(raw)
    assert manifest == {
        "backup-type": "host",
        "backup-id": "homeassistant",
        "backup-time": 1700000000,
        "files": [{"filename": "backup.tar.didx", "crypt-mode": "none", "size": 350, "csum": "03" * 32}],
        "unprotected": {"notes": "Daily"},
        "signature": None,
    }
    json.dumps(manifest)
