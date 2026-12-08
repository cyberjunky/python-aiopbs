"""Split a stream into chunks so that unchanged parts give the same chunks next time.

PBS stores every chunk once, by its SHA-256. How a stream is cut decides how much of the next
backup is already on the server. The official client cuts with a rolling hash; doing that in pure
Python is far too slow for backups of gigabytes. Most of what is backed up from Python is a tar
file, though, so :class:`TarChunker` cuts at the boundaries the tar file already has:

* Every large member (an add-on's archive in a Home Assistant backup, for example) starts a new
  chunk at its first data byte, and is split from there in fixed pieces. An unchanged member gives
  the same chunks wherever it sits in the tar, even when a member before it grew or shrank.
* Tar headers and small members are gathered into chunks between the large members.

When the stream is not a tar file, or after its end marker, it is cut in fixed pieces.
"""

from __future__ import annotations

from enum import Enum, auto

BLOCK = 512
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # what the official client aims for
DEFAULT_LARGE_MEMBER = 1024 * 1024


class _Mode(Enum):
    HEADER = auto()
    SMALL_DATA = auto()
    LARGE_DATA = auto()
    RAW = auto()


def _tar_size(header: bytes) -> int | None:
    """A tar member's data size from its header block, or None when the block is no valid header."""
    stored = header[148:156].replace(b"\0", b" ").strip()
    try:
        checksum = int(stored, 8)
    except ValueError:
        return None
    if checksum != sum(header[:148]) + 8 * 32 + sum(header[156:]):
        return None
    field = header[124:136]
    if field[0] & 0x80:  # base-256, for members of 8 GiB and more
        return int.from_bytes(bytes([field[0] & 0x7F]) + field[1:], "big")
    try:
        return int(field.replace(b"\0", b" ").strip() or b"0", 8)
    except ValueError:
        return None


class TarChunker:
    """Feed it bytes; it returns finished chunks. Call :meth:`flush` at the end for the last one."""

    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE, large_member: int = DEFAULT_LARGE_MEMBER) -> None:
        if chunk_size < BLOCK:
            raise ValueError("chunk_size too small")
        self._chunk_size = chunk_size
        self._large_member = large_member
        self._buf = bytearray()
        self._mode = _Mode.HEADER
        self._header = bytearray()
        self._remaining = 0  # data bytes (with padding) left in the current member

    def feed(self, data: bytes) -> list[bytes]:
        out: list[bytes] = []
        view = memoryview(data)
        while view:
            if self._mode is _Mode.HEADER:
                take = min(BLOCK - len(self._header), len(view))
                self._header += view[:take]
                view = view[take:]
                if len(self._header) == BLOCK:
                    self._start_member(bytes(self._header), out)
                    self._header.clear()
            elif self._mode is _Mode.RAW:
                view = self._fill(view, len(view), out)
            else:
                take = min(self._remaining, len(view))
                view = self._fill(view, take, out)
                self._remaining -= take
                if self._remaining == 0:
                    if self._mode is _Mode.LARGE_DATA:
                        self._emit(out)
                    self._mode = _Mode.HEADER
        return out

    def flush(self) -> list[bytes]:
        out: list[bytes] = []
        self._buf += self._header
        self._header.clear()
        self._emit(out)
        return out

    def _start_member(self, header: bytes, out: list[bytes]) -> None:
        size = _tar_size(header) if any(header) else None
        if size is None:
            # The end marker, or no tar at all: the rest in fixed pieces
            self._mode = _Mode.RAW
            self._fill(memoryview(header), BLOCK, out)
            return
        self._remaining = -(-size // BLOCK) * BLOCK
        self._buf += header
        if self._remaining >= self._large_member:
            self._emit(out)  # the gathered small members and this header
            self._mode = _Mode.LARGE_DATA
        else:
            self._mode = _Mode.SMALL_DATA if self._remaining else _Mode.HEADER
            if len(self._buf) >= self._chunk_size:
                self._emit(out)

    def _fill(self, view: memoryview, count: int, out: list[bytes]) -> memoryview:
        """Move count bytes from view into the buffer, emitting a chunk each time it is full."""
        while count:
            take = min(self._chunk_size - len(self._buf), count)
            self._buf += view[:take]
            view = view[take:]
            count -= take
            if len(self._buf) >= self._chunk_size:
                self._emit(out)
        return view

    def _emit(self, out: list[bytes]) -> None:
        if self._buf:
            out.append(bytes(self._buf))
            self._buf.clear()
