"""Against a real Proxmox Backup Server, when one is given in the environment; skipped otherwise.

    PBS_HOST=... PBS_PORT=8007 PBS_TOKEN_ID='user@pbs!token' PBS_SECRET=... PBS_STORE=... \
    PBS_FINGERPRINT=ab:cd:... pytest tests/test_live.py

The token needs DatastorePowerUser (or DatastoreBackup + Datastore.Prune) on the datastore. The test
writes and then forgets snapshots in the group host/aiopbs-test.
"""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
import time
from collections.abc import AsyncIterator

import aiohttp
import pytest

from aiopbs import PBSAuthenticationError, PBSClient, SnapshotRef, fetch_fingerprint

pytestmark = pytest.mark.skipif(not os.environ.get("PBS_HOST"), reason="no test server (PBS_HOST)")


def make_tar(members: list[tuple[str, bytes]]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


async def pieces(data: bytes, size: int = 1_000_003) -> AsyncIterator[bytes]:
    for pos in range(0, len(data), size):
        yield data[pos : pos + size]


@pytest.fixture
async def client() -> AsyncIterator[PBSClient]:
    async with aiohttp.ClientSession() as session:
        yield PBSClient(
            session,
            os.environ["PBS_HOST"],
            port=int(os.environ.get("PBS_PORT", "8007")),
            token_id=os.environ["PBS_TOKEN_ID"],
            secret=os.environ["PBS_SECRET"],
            fingerprint=os.environ.get("PBS_FINGERPRINT"),
        )


async def test_fingerprint() -> None:
    fingerprint = await fetch_fingerprint(os.environ["PBS_HOST"], int(os.environ.get("PBS_PORT", "8007")))
    if expected := os.environ.get("PBS_FINGERPRINT"):
        assert fingerprint == expected.lower()


async def test_back_up_restore_and_forget(client: PBSClient) -> None:
    store = os.environ["PBS_STORE"]
    addon = os.urandom(12_000_000)
    first = make_tar([("backup.json", b"{}"), ("homeassistant.tar.gz", os.urandom(9_000_000)), ("addon.tar.gz", addon)])
    second = make_tar(
        [("backup.json", b"{1}"), ("homeassistant.tar.gz", os.urandom(9_100_001)), ("addon.tar.gz", addon)]
    )
    now = int(time.time())
    snapshots = []
    for offset, data in enumerate((first, second)):
        snapshot = SnapshotRef("host", "aiopbs-test", now + offset)
        progress: list[int] = []
        async with await client.start_backup(store, snapshot) as session:
            await session.upload_blob("meta.json.blob", b'{"n": %d}' % offset)
            stats = await session.upload_stream("data.tar.didx", pieces(data), on_progress=progress.append)
            await session.finish(notes=f"aiopbs test {offset}")
        assert stats.size == len(data) == progress[-1]
        snapshots.append((snapshot, data, stats))
    # The unchanged add-on is not sent again
    assert snapshots[1][2].reused_chunks >= 2

    try:
        listed = await client.snapshots(store, backup_type="host", backup_id="aiopbs-test")
        assert {s.backup_time for s in listed} >= {now, now + 1}
        assert any(s.comment == "aiopbs test 1" for s in listed)
        for snapshot, data, _ in snapshots:
            async with await client.start_reader(store, snapshot) as reader:
                restored = hashlib.sha256()
                async for piece in reader.iter_archive("data.tar.didx"):
                    restored.update(piece)
                assert restored.digest() == hashlib.sha256(data).digest()
            assert await client.read_blob(store, snapshot, "meta.json.blob") == b'{"n": %d}' % (
                snapshot.backup_time - now
            )
    finally:
        for snapshot, _, _ in snapshots:
            await client.forget_snapshot(store, snapshot)
    assert not [
        s
        for s in await client.snapshots(store, backup_type="host", backup_id="aiopbs-test")
        if s.backup_time in (now, now + 1)
    ]


async def test_wrong_secret(client: PBSClient) -> None:
    client._secret = "wrong"
    with pytest.raises(PBSAuthenticationError):
        await client.version()
    with pytest.raises(PBSAuthenticationError):
        await client.start_backup(os.environ["PBS_STORE"], SnapshotRef("host", "aiopbs-test", int(time.time())))


async def test_privileges(client: PBSClient) -> None:
    privileges = await client.privileges(f"/datastore/{os.environ['PBS_STORE']}")
    assert {"Datastore.Backup", "Datastore.Prune"} <= privileges
