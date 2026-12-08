"""Cutting tar files where their members start, so unchanged members give the same chunks."""

from __future__ import annotations

import hashlib
import io
import os
import tarfile

from aiopbs.chunker import TarChunker

CHUNK = 64 * 1024
LARGE = 16 * 1024


def make_tar(members: list[tuple[str, bytes]]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def chunks_of(data: bytes, piece: int = 7919) -> list[bytes]:
    chunker = TarChunker(chunk_size=CHUNK, large_member=LARGE)
    out = []
    for pos in range(0, len(data), piece):
        out += chunker.feed(data[pos : pos + piece])
    return out + chunker.flush()


def digests(chunks: list[bytes]) -> set[bytes]:
    return {hashlib.sha256(c).digest() for c in chunks}


def test_chunks_are_the_stream() -> None:
    data = make_tar([("a.json", b"{}"), ("big.tar.gz", os.urandom(200_000)), ("c", os.urandom(5000))])
    chunks = chunks_of(data)
    assert b"".join(chunks) == data
    assert all(len(c) <= CHUNK for c in chunks)


def test_how_it_is_fed_does_not_matter() -> None:
    data = make_tar([("a", os.urandom(3000)), ("b", os.urandom(150_000))])
    assert chunks_of(data, 1) == chunks_of(data, 100_000) == chunks_of(data, len(data))


def test_unchanged_member_after_a_changed_one_gives_the_same_chunks() -> None:
    addon = os.urandom(300_000)
    first = make_tar([("backup.json", b"1"), ("homeassistant.tar.gz", os.urandom(100_000)), ("addon.tar.gz", addon)])
    second = make_tar([("backup.json", b"22"), ("homeassistant.tar.gz", os.urandom(123_457)), ("addon.tar.gz", addon)])
    addon_chunks = digests(chunks_of(make_tar([("addon.tar.gz", addon)]))[1:-1])  # without the header and tail
    assert addon_chunks
    assert addon_chunks <= digests(chunks_of(first))
    assert addon_chunks <= digests(chunks_of(second))


def test_large_member_starts_a_chunk_at_its_data() -> None:
    big = os.urandom(100_000)
    chunks = chunks_of(make_tar([("small", b"x" * 100), ("big", big)]))
    starts = [b"".join(chunks[:i]) for i in range(len(chunks))]
    joined = b"".join(chunks)
    assert joined.index(big) in {len(s) for s in starts}


def test_not_a_tar_is_cut_in_fixed_pieces() -> None:
    data = os.urandom(CHUNK * 3 + 10)
    chunks = chunks_of(data)
    assert [len(c) for c in chunks] == [CHUNK, CHUNK, CHUNK, 10]
    assert b"".join(chunks) == data


def test_empty_stream() -> None:
    assert chunks_of(b"") == []
