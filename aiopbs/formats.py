"""The file formats of Proxmox Backup Server: data blobs, dynamic indexes and the manifest.

See https://pbs.proxmox.com/docs/file-formats.html. Every number is little-endian.
"""

from __future__ import annotations

import hashlib
import json
import struct
import threading
import uuid
import zlib
from dataclasses import dataclass, field
from typing import Any

import zstandard

from .exceptions import PBSDataError

# Data blob magics: (encrypted, compressed)
UNCOMPRESSED_BLOB_MAGIC = bytes([66, 171, 56, 7, 190, 131, 112, 161])
COMPRESSED_BLOB_MAGIC = bytes([49, 185, 88, 66, 111, 182, 163, 127])
ENCRYPTED_BLOB_MAGIC = bytes([123, 103, 133, 190, 34, 45, 76, 240])
ENCR_COMPR_BLOB_MAGIC = bytes([230, 89, 27, 191, 11, 191, 216, 11])
DYNAMIC_INDEX_MAGIC = bytes([28, 145, 78, 165, 25, 186, 179, 205])

BLOB_HEADER_SIZE = 12  # magic + crc32
INDEX_HEADER_SIZE = 4096
INDEX_ENTRY_SIZE = 40  # end offset (u64) + digest
MAX_BLOB_SIZE = 128 * 1024 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # the most the server takes in one chunk

MANIFEST_BLOB_NAME = "index.json.blob"

# zstd (de)compressor objects are not thread-safe, and chunks are encoded in executor threads:
# one of each per thread
_local = threading.local()


def _compressor() -> zstandard.ZstdCompressor:
    if (compressor := getattr(_local, "compressor", None)) is None:
        # Level 1, as the official client uses
        compressor = _local.compressor = zstandard.ZstdCompressor(level=1, write_content_size=True)
    return compressor


def _decompressor() -> zstandard.ZstdDecompressor:
    if (decompressor := getattr(_local, "decompressor", None)) is None:
        decompressor = _local.decompressor = zstandard.ZstdDecompressor()
    return decompressor


def encode_blob(data: bytes, *, compress: bool = True) -> bytes:
    """Wrap data in an unencrypted data blob, zstd-compressed when that makes it smaller."""
    if len(data) > MAX_BLOB_SIZE:
        raise ValueError(f"data blob too large ({len(data)} bytes)")
    magic, payload = UNCOMPRESSED_BLOB_MAGIC, data
    if compress:
        compressed = _compressor().compress(data)
        # The same rule as the server: compressed only when it is no larger
        if len(compressed) <= len(data):
            magic, payload = COMPRESSED_BLOB_MAGIC, compressed
    return magic + struct.pack("<I", zlib.crc32(payload)) + payload


def decode_blob(raw: bytes, *, expected_digest: bytes | None = None) -> bytes:
    """The data inside an unencrypted data blob, after checking its CRC (and SHA-256, if given)."""
    if len(raw) < BLOB_HEADER_SIZE:
        raise PBSDataError("data blob too short")
    magic = raw[:8]
    if magic in (ENCRYPTED_BLOB_MAGIC, ENCR_COMPR_BLOB_MAGIC):
        raise PBSDataError("data blob is encrypted; encrypted backups are not supported")
    if magic not in (UNCOMPRESSED_BLOB_MAGIC, COMPRESSED_BLOB_MAGIC):
        raise PBSDataError("not a data blob (unknown magic)")
    (crc,) = struct.unpack_from("<I", raw, 8)
    payload = raw[BLOB_HEADER_SIZE:]
    if zlib.crc32(payload) != crc:
        raise PBSDataError("data blob CRC mismatch")
    if magic == COMPRESSED_BLOB_MAGIC:
        try:
            data = _decompressor().decompress(payload, max_output_size=MAX_BLOB_SIZE)
        except zstandard.ZstdError as err:
            raise PBSDataError(f"data blob can't be decompressed: {err}") from err
    else:
        data = payload
    if expected_digest is not None and hashlib.sha256(data).digest() != expected_digest:
        raise PBSDataError("chunk digest mismatch")
    return data


@dataclass
class DynamicIndex:
    """A dynamic index (.didx): the chunks of an archive, each by its end offset and SHA-256 digest."""

    entries: list[tuple[int, bytes]] = field(default_factory=list)
    uuid: bytes = field(default_factory=lambda: uuid.uuid4().bytes)
    ctime: int = 0

    @property
    def size(self) -> int:
        """The archive's length in bytes."""
        return self.entries[-1][0] if self.entries else 0

    @property
    def csum(self) -> bytes:
        """SHA-256 over every (end offset, digest) pair, as the server and the manifest have it."""
        return index_csum(self.entries)

    def chunks(self) -> list[tuple[int, int, bytes]]:
        """(start, length, digest) for every chunk, in order."""
        result, start = [], 0
        for end, digest in self.entries:
            result.append((start, end - start, digest))
            start = end
        return result

    @classmethod
    def parse(cls, raw: bytes) -> DynamicIndex:
        if len(raw) < INDEX_HEADER_SIZE or raw[:8] != DYNAMIC_INDEX_MAGIC:
            raise PBSDataError("not a dynamic index")
        body = raw[INDEX_HEADER_SIZE:]
        if len(body) % INDEX_ENTRY_SIZE:
            raise PBSDataError("dynamic index has a broken entry list")
        index_uuid = raw[8:24]
        (ctime,) = struct.unpack_from("<q", raw, 24)
        stored_csum = raw[32:64]
        entries = [
            (struct.unpack_from("<Q", body, pos)[0], bytes(body[pos + 8 : pos + 40]))
            for pos in range(0, len(body), INDEX_ENTRY_SIZE)
        ]
        index = cls(entries=entries, uuid=index_uuid, ctime=ctime)
        if index.csum != stored_csum:
            raise PBSDataError("dynamic index checksum mismatch")
        previous = 0
        for end, _ in entries:
            if end <= previous:
                raise PBSDataError("dynamic index has offsets out of order")
            previous = end
        return index


def index_csum(entries: list[tuple[int, bytes]]) -> bytes:
    hasher = hashlib.sha256()
    for end, digest in entries:
        hasher.update(struct.pack("<Q", end))
        hasher.update(digest)
    return hasher.digest()


@dataclass
class ManifestFile:
    filename: str
    size: int
    csum: bytes
    crypt_mode: str = "none"

    def as_json(self) -> dict[str, Any]:
        return {"filename": self.filename, "crypt-mode": self.crypt_mode, "size": self.size, "csum": self.csum.hex()}


def build_manifest(
    backup_type: str,
    backup_id: str,
    backup_time: int,
    files: list[ManifestFile],
    *,
    notes: str | None = None,
) -> bytes:
    """The snapshot's manifest (index.json.blob): which files it holds, with their size and checksum.

    Notes are what PBS shows as the snapshot's comment (their first line) and notes.
    """
    unprotected: dict[str, Any] = {}
    if notes:
        unprotected["notes"] = notes
    manifest = {
        "backup-type": backup_type,
        "backup-id": backup_id,
        "backup-time": backup_time,
        "files": [f.as_json() for f in files],
        "unprotected": unprotected,
        "signature": None,
    }
    return encode_blob(json.dumps(manifest).encode())


def parse_manifest(raw: bytes) -> dict[str, Any]:
    """The manifest's JSON from its blob."""
    try:
        manifest = json.loads(decode_blob(raw))
    except ValueError as err:
        raise PBSDataError(f"manifest is not valid JSON: {err}") from err
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise PBSDataError("manifest has no file list")
    return manifest
