"""aiopbs: an asyncio client for Proxmox Backup Server.

Back up a stream (such as a tar file) to a PBS datastore with the server's own backup protocol,
chunked so that what is unchanged since the last backup is not sent or stored again, and read it
back, every chunk checked. Plus the REST calls to list, read and delete snapshots.
"""

from .chunker import TarChunker
from .client import (
    DEFAULT_PORT,
    BackupSession,
    PBSClient,
    ReaderSession,
    Snapshot,
    SnapshotRef,
    UploadStats,
    fetch_fingerprint,
)
from .exceptions import (
    PBSAuthenticationError,
    PBSCertificateError,
    PBSConnectionError,
    PBSDataError,
    PBSError,
    PBSNotFoundError,
    PBSPermissionError,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_PORT",
    "BackupSession",
    "PBSAuthenticationError",
    "PBSCertificateError",
    "PBSClient",
    "PBSConnectionError",
    "PBSDataError",
    "PBSError",
    "PBSNotFoundError",
    "PBSPermissionError",
    "ReaderSession",
    "Snapshot",
    "SnapshotRef",
    "TarChunker",
    "UploadStats",
    "fetch_fingerprint",
]
