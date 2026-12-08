"""An asyncio client for Proxmox Backup Server: the REST API, and backing up and restoring streams."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
from collections import deque
from collections.abc import AsyncIterable, AsyncIterator, Callable
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Self
from urllib.parse import quote

import aiohttp

from .chunker import TarChunker
from .exceptions import (
    PBSCertificateError,
    PBSConnectionError,
    PBSDataError,
    PBSError,
)
from .formats import (
    MANIFEST_BLOB_NAME,
    DynamicIndex,
    ManifestFile,
    build_manifest,
    decode_blob,
    encode_blob,
    index_csum,
    parse_manifest,
)
from .h2conn import (
    USER_AGENT,
    H2Connection,
    _error_text,
    error_for_status,
    normalize_fingerprint,
)

DEFAULT_PORT = 8007
BACKUP_PROTOCOL = "proxmox-backup-protocol-v1"
READER_PROTOCOL = "proxmox-backup-reader-protocol-v1"
APPEND_BATCH = 128  # chunk digests per append request
HASH_INLINE_MAX = 64 * 1024  # smaller chunks are hashed on the event loop


@dataclass(frozen=True)
class SnapshotRef:
    """Which snapshot: its namespace, type (host, vm or ct), id and time (epoch seconds)."""

    backup_type: str
    backup_id: str
    backup_time: int
    ns: str = ""

    def params(self) -> dict[str, Any]:
        params: dict[str, Any] = {
            "backup-type": self.backup_type,
            "backup-id": self.backup_id,
            "backup-time": self.backup_time,
        }
        if self.ns:
            params["ns"] = self.ns
        return params


@dataclass(frozen=True)
class Snapshot(SnapshotRef):
    """A snapshot as the server lists it."""

    files: dict[str, int | None] = field(default_factory=dict, compare=False)
    size: int | None = field(default=None, compare=False)
    comment: str | None = field(default=None, compare=False)
    protected: bool = field(default=False, compare=False)
    owner: str | None = field(default=None, compare=False)

    @classmethod
    def from_api(cls, data: dict[str, Any], ns: str = "") -> Snapshot:
        files: dict[str, int | None] = {}
        for item in data.get("files") or []:
            if isinstance(item, dict):
                files[item["filename"]] = item.get("size")
            else:
                files[str(item)] = None
        return cls(
            backup_type=data["backup-type"],
            backup_id=data["backup-id"],
            backup_time=int(data["backup-time"]),
            ns=ns,
            files=files,
            size=data.get("size"),
            comment=data.get("comment"),
            protected=bool(data.get("protected", False)),
            owner=data.get("owner"),
        )

    @property
    def ref(self) -> SnapshotRef:
        return SnapshotRef(self.backup_type, self.backup_id, self.backup_time, self.ns)


@dataclass
class UploadStats:
    """What an upload sent: the archive's size and chunks, and how many were already on the server."""

    size: int = 0
    chunk_count: int = 0
    uploaded_chunks: int = 0
    uploaded_bytes: int = 0  # as sent, after compression
    reused_chunks: int = 0
    csum: bytes = b""


async def fetch_fingerprint(host: str, port: int = DEFAULT_PORT, timeout: float = 15.0) -> str:
    """The SHA-256 fingerprint of the server's certificate, as PBS's dashboard shows it ('ab:cd:...').

    The certificate is not checked: use this only to show the user what to compare.
    """
    context = _no_verify_context()
    try:
        async with asyncio.timeout(timeout):
            _, writer = await asyncio.open_connection(host, port, ssl=context)
    except (OSError, TimeoutError) as err:
        raise PBSConnectionError(f"can't connect to {host}:{port}: {err}") from err
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
    finally:
        writer.close()
    if not der:
        raise PBSConnectionError("the server sent no certificate")
    digest = hashlib.sha256(der).hexdigest()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def _no_verify_context() -> ssl.SSLContext:
    # No CA files are read for this context, so making it doesn't block
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class PBSClient:
    """A Proxmox Backup Server, reached with an API token.

    Give ``fingerprint`` for a server with a self-signed certificate (the default for PBS): the
    certificate is then trusted when its SHA-256 matches, as Proxmox VE does. Without it the
    certificate must be valid for ``ssl_context`` (or the system's CAs).
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        *,
        token_id: str,
        secret: str,
        port: int = DEFAULT_PORT,
        fingerprint: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._session = session
        self.host = host
        self.port = port
        self._token_id = token_id
        self._secret = secret
        self._fingerprint = normalize_fingerprint(fingerprint) if fingerprint else None
        self._ssl_context = ssl_context
        self._timeout = timeout
        host_part = f"[{host}]" if ":" in host else host
        self._base = f"https://{host_part}:{port}/api2/json"
        self._aiohttp_ssl: aiohttp.Fingerprint | ssl.SSLContext | bool
        if self._fingerprint:
            self._aiohttp_ssl = aiohttp.Fingerprint(bytes.fromhex(self._fingerprint))
        else:
            self._aiohttp_ssl = ssl_context if ssl_context is not None else True

    @property
    def authorization(self) -> str:
        return f"PBSAPIToken {self._token_id}:{quote(self._secret, safe='')}"

    # --- REST API -----------------------------------------------------------------------------

    async def _request(self, method: str, path: str, params: dict[str, Any] | None = None) -> bytes:
        try:
            async with (
                asyncio.timeout(self._timeout),
                self._session.request(
                    method,
                    f"{self._base}{path}",
                    params={k: str(v) for k, v in (params or {}).items()},
                    headers={"Authorization": self.authorization, "User-Agent": USER_AGENT},
                    ssl=self._aiohttp_ssl,
                ) as response,
            ):
                body = await response.read()
                status, reason = response.status, response.reason or ""
        except aiohttp.ServerFingerprintMismatch as err:
            raise PBSCertificateError("the server's certificate does not match the fingerprint") from err
        except aiohttp.ClientConnectorCertificateError as err:
            raise PBSCertificateError(str(err.certificate_error)) from err
        except aiohttp.ClientSSLError as err:
            raise PBSCertificateError(str(err)) from err
        except (aiohttp.ClientError, TimeoutError) as err:
            raise PBSConnectionError(f"can't reach {self.host}:{self.port}: {err or type(err).__name__}") from err
        if status >= 400:
            raise error_for_status(status, _error_text(body) or reason)
        return body

    async def _json(self, method: str, path: str, params: dict[str, Any] | None = None) -> Any:
        body = await self._request(method, path, params)
        try:
            return json.loads(body)["data"] if body else None
        except (ValueError, KeyError, TypeError) as err:
            raise PBSDataError(f"unexpected answer from {path}") from err

    async def version(self) -> dict[str, Any]:
        """The server's version; also a cheap check that the token works."""
        return await self._json("GET", "/version")

    async def privileges(self, path: str) -> set[str]:
        """The privileges the token has on an ACL path, such as '/datastore/backups'."""
        data = await self._json("GET", "/access/permissions", {"path": path}) or {}
        return {name for name, value in (data.get(path) or {}).items() if value}

    async def datastores(self) -> list[dict[str, Any]]:
        """The datastores the token may use, each with at least 'store'."""
        return await self._json("GET", "/admin/datastore") or []

    async def datastore_status(self, store: str) -> dict[str, Any]:
        """Size of the datastore: 'total', 'used' and 'avail' in bytes."""
        return await self._json("GET", f"/admin/datastore/{quote(store, safe='')}/status")

    async def namespaces(self, store: str) -> list[str]:
        """The datastore's namespaces the token can see; '' is the root."""
        data = await self._json("GET", f"/admin/datastore/{quote(store, safe='')}/namespace") or []
        return [item.get("ns", "") for item in data]

    async def snapshots(
        self, store: str, *, ns: str = "", backup_type: str | None = None, backup_id: str | None = None
    ) -> list[Snapshot]:
        """The snapshots in a namespace, optionally only those of one backup group."""
        params: dict[str, Any] = {}
        if ns:
            params["ns"] = ns
        if backup_type:
            params["backup-type"] = backup_type
        if backup_id:
            params["backup-id"] = backup_id
        data = await self._json("GET", f"/admin/datastore/{quote(store, safe='')}/snapshots", params) or []
        return sorted((Snapshot.from_api(item, ns) for item in data), key=lambda s: s.backup_time)

    async def download_file(self, store: str, snapshot: SnapshotRef, file_name: str) -> bytes:
        """A file of a snapshot as stored (a blob or an index), without decoding it."""
        return await self._request(
            "GET",
            f"/admin/datastore/{quote(store, safe='')}/download",
            {**snapshot.params(), "file-name": file_name},
        )

    async def read_blob(self, store: str, snapshot: SnapshotRef, file_name: str) -> bytes:
        """The contents of a blob file of a snapshot."""
        return decode_blob(await self.download_file(store, snapshot, file_name))

    async def forget_snapshot(self, store: str, snapshot: SnapshotRef) -> None:
        """Delete a snapshot. Its chunks are freed by the datastore's next garbage collection."""
        await self._request("DELETE", f"/admin/datastore/{quote(store, safe='')}/snapshots", snapshot.params())

    # --- Backup and restore -------------------------------------------------------------------

    async def _h2_ssl(self) -> ssl.SSLContext:
        if self._fingerprint:
            return _no_verify_context()
        if self._ssl_context is None:
            # Loading the system's CA files blocks: do it once, off the event loop
            self._ssl_context = await asyncio.get_running_loop().run_in_executor(None, ssl.create_default_context)
        return self._ssl_context

    async def _open(self, path: str, params: dict[str, Any], protocol: str) -> H2Connection:
        return await H2Connection.open(
            self.host,
            self.port,
            path,
            params,
            protocol,
            self.authorization,
            await self._h2_ssl(),
            self._fingerprint,
        )

    async def start_backup(self, store: str, snapshot: SnapshotRef) -> BackupSession:
        """Start a new snapshot. Use it as ``async with``; a session left without finish() is discarded.

        The snapshot's time must be later than the last snapshot of its group.
        """
        params = {"store": store, **snapshot.params()}
        conn = await self._open("/api2/json/backup", params, BACKUP_PROTOCOL)
        return BackupSession(conn, snapshot)

    async def start_reader(self, store: str, snapshot: SnapshotRef) -> ReaderSession:
        """Open a snapshot to read from. Use it as ``async with``."""
        params = {"store": store, **snapshot.params()}
        conn = await self._open("/api2/json/reader", params, READER_PROTOCOL)
        return ReaderSession(conn)


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class _Session:
    def __init__(self, conn: H2Connection) -> None:
        self._conn = conn

    async def close(self) -> None:
        await self._conn.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.close()


class BackupSession(_Session):
    """One snapshot being written: upload archives and blobs, then finish()."""

    def __init__(self, conn: H2Connection, snapshot: SnapshotRef) -> None:
        super().__init__(conn)
        self.snapshot = snapshot
        self._files: list[ManifestFile] = []

    async def upload_blob(self, name: str, data: bytes) -> None:
        """Store small data (at most 16 MiB) as a blob file; the name must end in .blob."""
        if not name.endswith(".blob") or name == MANIFEST_BLOB_NAME:
            raise ValueError(f"not a valid blob name: {name}")
        raw = encode_blob(data)
        await self._conn.request(
            "POST",
            "blob",
            {"file-name": name, "encoded-size": len(raw)},
            body=raw,
            content_type="application/octet-stream",
        )
        self._files.append(ManifestFile(name, len(raw), _sha256(raw)))

    async def _previous_chunks(self, name: str) -> set[bytes]:
        """The chunks of this archive in the group's last snapshot, which the server then needs no copy of."""
        try:
            raw = await self._conn.request("GET", "previous", {"archive-name": name})
            return {digest for _, digest in DynamicIndex.parse(raw).entries}
        except PBSConnectionError:
            raise
        except PBSError:
            return set()  # no previous snapshot, or it has no such archive

    async def upload_stream(
        self,
        name: str,
        stream: AsyncIterable[bytes],
        *,
        chunker: TarChunker | None = None,
        on_progress: Callable[[int], None] | None = None,
        concurrency: int = 4,
    ) -> UploadStats:
        """Store a stream as a dynamic index archive; the name must end in .didx.

        Chunks the server already has from the group's last snapshot are not sent again.
        on_progress gets the number of bytes of the stream done so far.
        """
        if not name.endswith(".didx"):
            raise ValueError(f"not a valid archive name: {name}")
        chunker = chunker or TarChunker()
        loop = asyncio.get_running_loop()
        conn = self._conn
        known = await self._previous_chunks(name)
        wid = await conn.json("POST", "dynamic_index", {"archive-name": name})

        stats = UploadStats()
        entries: list[tuple[int, bytes]] = []
        batch_digests: list[str] = []
        batch_offsets: list[int] = []
        pending: deque[tuple[int, int, bytes, asyncio.Task[None] | None]] = deque()
        offset = 0

        async def upload(digest: bytes, data: bytes) -> None:
            raw = await loop.run_in_executor(None, encode_blob, data)
            await conn.request(
                "POST",
                "dynamic_chunk",
                {"wid": wid, "digest": digest.hex(), "size": len(data), "encoded-size": len(raw)},
                body=raw,
                content_type="application/octet-stream",
            )
            stats.uploaded_chunks += 1
            stats.uploaded_bytes += len(raw)

        async def append() -> None:
            if batch_digests:
                await conn.put_json(
                    "dynamic_index", {"wid": wid, "digest-list": batch_digests, "offset-list": batch_offsets}
                )
                batch_digests.clear()
                batch_offsets.clear()

        async def settle(keep: int) -> None:
            # Appends go in order, each after its chunk is on the server
            while len(pending) > keep:
                start, size, digest, task = pending.popleft()
                if task is not None:
                    await task
                batch_digests.append(digest.hex())
                batch_offsets.append(start)
                entries.append((start + size, digest))
                if len(batch_digests) >= APPEND_BATCH:
                    await append()
                if on_progress:
                    on_progress(start + size)

        async def add(data: bytes) -> None:
            nonlocal offset
            if len(data) <= HASH_INLINE_MAX:
                digest = _sha256(data)
            else:
                digest = await loop.run_in_executor(None, _sha256, data)
            task = None
            if digest in known:
                stats.reused_chunks += 1
            else:
                known.add(digest)  # the same data again later in this stream is sent once
                task = asyncio.create_task(upload(digest, data))
            pending.append((offset, len(data), digest, task))
            offset += len(data)
            await settle(concurrency)

        try:
            async for data in stream:
                for chunk in chunker.feed(data):
                    await add(chunk)
            for chunk in chunker.flush():
                await add(chunk)
            await settle(0)
            await append()
        except BaseException:
            tasks = [task for *_, task in pending if task is not None]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        if not entries:
            raise PBSError("nothing to back up: the stream was empty")

        csum = index_csum(entries)
        await conn.json(
            "POST",
            "dynamic_close",
            {"wid": wid, "chunk-count": len(entries), "size": offset, "csum": csum.hex()},
        )
        self._files.append(ManifestFile(name, offset, csum))
        stats.size, stats.chunk_count, stats.csum = offset, len(entries), csum
        return stats

    async def finish(self, notes: str | None = None) -> None:
        """Write the manifest and commit the snapshot. Notes show as its comment in PBS."""
        if not self._files:
            raise PBSError("nothing was uploaded")
        manifest = build_manifest(
            self.snapshot.backup_type,
            self.snapshot.backup_id,
            self.snapshot.backup_time,
            self._files,
            notes=notes,
        )
        await self._conn.request(
            "POST",
            "blob",
            {"file-name": MANIFEST_BLOB_NAME, "encoded-size": len(manifest)},
            body=manifest,
            content_type="application/octet-stream",
        )
        await self._conn.request("POST", "finish")


class ReaderSession(_Session):
    """One snapshot being read: its manifest, blobs and archives, each checked against the manifest."""

    def __init__(self, conn: H2Connection) -> None:
        super().__init__(conn)
        self._manifest: dict[str, Any] | None = None

    async def manifest(self) -> dict[str, Any]:
        if self._manifest is None:
            raw = await self._conn.request("GET", "download", {"file-name": MANIFEST_BLOB_NAME})
            self._manifest = parse_manifest(raw)
        return self._manifest

    async def _file_info(self, name: str) -> dict[str, Any]:
        for item in (await self.manifest())["files"]:
            if item.get("filename") == name:
                if item.get("crypt-mode", "none") == "encrypt":
                    raise PBSDataError(f"{name} is encrypted; encrypted backups are not supported")
                return item
        raise PBSDataError(f"the snapshot has no file {name}")

    async def read_blob(self, name: str) -> bytes:
        info = await self._file_info(name)
        raw = await self._conn.request("GET", "download", {"file-name": name})
        if _sha256(raw).hex() != info["csum"]:
            raise PBSDataError(f"{name} does not match the manifest")
        return decode_blob(raw)

    async def index(self, name: str) -> DynamicIndex:
        info = await self._file_info(name)
        index = DynamicIndex.parse(await self._conn.request("GET", "download", {"file-name": name}))
        if index.csum.hex() != info["csum"] or index.size != info["size"]:
            raise PBSDataError(f"{name} does not match the manifest")
        return index

    async def iter_archive(self, name: str, *, concurrency: int = 4) -> AsyncIterator[bytes]:
        """The archive's data, chunk by chunk; every chunk is checked against its SHA-256."""
        index = await self.index(name)
        loop = asyncio.get_running_loop()
        conn = self._conn

        async def fetch(size: int, digest: bytes) -> bytes:
            raw = await conn.request("GET", "chunk", {"digest": digest.hex()})
            data = await loop.run_in_executor(None, lambda: decode_blob(raw, expected_digest=digest))
            if len(data) != size:
                raise PBSDataError("chunk has the wrong length")
            return data

        chunks = iter(index.chunks())
        pending: deque[asyncio.Task[bytes]] = deque()
        try:
            for _ in range(concurrency):
                if (item := next(chunks, None)) is None:
                    break
                pending.append(asyncio.create_task(fetch(item[1], item[2])))
            while pending:
                data = await pending.popleft()
                if (item := next(chunks, None)) is not None:
                    pending.append(asyncio.create_task(fetch(item[1], item[2])))
                yield data
        finally:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
