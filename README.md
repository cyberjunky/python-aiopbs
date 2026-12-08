[![PyPI][pypi-shield]][pypi]
[![GitHub Release][releases-shield]][releases]
[![License][license-shield]](LICENSE)
![Project Maintenance][maintenance-shield]

[![Donate via PayPal](https://img.shields.io/badge/Donate-PayPal-blue.svg?style=for-the-badge&logo=paypal)](https://www.paypal.me/cyberjunkynl/)
[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-red.svg?style=for-the-badge&logo=github)](https://github.com/sponsors/cyberjunky)

# Python: aiopbs

An asyncio client for [Proxmox Backup Server](https://www.proxmox.com/en/products/proxmox-backup-server/overview).
It backs up a stream, such as a tar file, to a PBS datastore with the server's own backup protocol, and reads
it back. It needs no `proxmox-backup-client` binary, so it runs anywhere Python does. I built it for the
[Proxmox Backup Server integration](https://github.com/cyberjunky/home-assistant-proxmox-backup) for Home Assistant.

- **Backups are real PBS snapshots.** PBS verifies them, prunes and syncs them, and shows them in its web
  interface like any other backup. The **Download** button there gives the original file back.
- **What is unchanged is not sent again.** Each backup is cut into chunks. Chunks that the last snapshot of the
  same group already has are only referenced, not uploaded. Tar files are cut where their members start, so an
  unchanged member (an add-on's archive in a Home Assistant backup, say) gives the same chunks, even when a
  member before it changed size.
- **Every chunk is checked on the way back:** its SHA-256, and the index against the manifest.
- Plus the REST calls you need around it: version, datastores, namespaces, the token's privileges, datastore usage, list, read and
  forget snapshots.

## Installation

```bash
pip install aiopbs
```

## Usage

```python
import aiohttp
from aiopbs import PBSClient, SnapshotRef, fetch_fingerprint


async def stream(path):
    with open(path, "rb") as file:
        while data := file.read(1024 * 1024):
            yield data


async def main():
    async with aiohttp.ClientSession() as session:
        client = PBSClient(
            session,
            "pbs.local",
            token_id="backup@pbs!laptop",
            secret="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
            fingerprint=await fetch_fingerprint("pbs.local"),  # compare with PBS's dashboard first!
        )
        print(await client.version())

        # Back up
        snapshot = SnapshotRef("host", "laptop", backup_time=1767225600)
        async with await client.start_backup("backups", snapshot) as backup:
            await backup.upload_blob("info.json.blob", b'{"what": "home folder"}')
            stats = await backup.upload_stream("home.tar.didx", stream("home.tar"))
            await backup.finish(notes="Home folder")
        print(f"{stats.reused_chunks} of {stats.chunk_count} chunks were already on the server")

        # Restore
        async with await client.start_reader("backups", snapshot) as reader:
            with open("restored.tar", "wb") as out:
                async for data in reader.iter_archive("home.tar.didx"):
                    out.write(data)

        # List and forget
        for item in await client.snapshots("backups", backup_type="host", backup_id="laptop"):
            print(item.backup_time, item.comment, item.files)
        await client.forget_snapshot("backups", snapshot)
```

A snapshot's time must be later than the group's last one; PBS allows one backup per group at a time.

### The token

Make an API token in PBS (**Configuration → Access Control → API Token**) and give it, on the datastore
(**Datastore → Permissions**), the role **DatastorePowerUser**. That role lets it back up, read and forget its
own snapshots. **DatastoreBackup** is enough when you never forget snapshots from the client.

### The certificate

PBS makes itself a self-signed certificate. Pass its SHA-256 **fingerprint** (on PBS's **Dashboard → Show
Fingerprint**) and the client trusts that certificate and no other, as Proxmox VE does. `fetch_fingerprint()`
reads it from the server, but compare it with the dashboard before you trust it. Without a fingerprint the
certificate must be valid for the `ssl_context` you give, or for the system's CAs.

## Limits

- No encryption yet. Snapshots are stored as sent; PBS's client-side encryption (`crypt-mode: encrypt`) is not
  supported, for writing or reading.
- Archives are dynamic indexes (`.didx`) of a raw stream, not pxar file archives: PBS's file browser can't look
  inside them, and `proxmox-backup-client restore` expects pxar for a `.didx`. Download them from the web
  interface, or read them with this library.
- Fixed indexes (`.fidx`, VM disks) are not written.

## Development

```bash
uv venv --python 3.14
uv pip install -e '.[test]'
uv run pytest -q
uvx ruff check aiopbs tests
```

`tests/test_live.py` runs a backup, restore and forget against a real server when you give one in the
environment (see the file); without one it is skipped.

## 💖 Support This Project

If you find this library useful, please consider supporting its continued development:

[![Donate via PayPal](https://img.shields.io/badge/Donate-PayPal-blue.svg?style=for-the-badge&logo=paypal)](https://www.paypal.me/cyberjunkynl/)
[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-red.svg?style=for-the-badge&logo=github)](https://github.com/sponsors/cyberjunky)

## License

MIT, see [LICENSE](LICENSE). The protocol and formats follow Proxmox Backup Server's documentation and source.
Not affiliated with Proxmox Server Solutions GmbH.

---

[pypi-shield]: https://img.shields.io/pypi/v/aiopbs.svg?style=for-the-badge
[pypi]: https://pypi.org/project/aiopbs/
[releases-shield]: https://img.shields.io/github/release/cyberjunky/python-aiopbs.svg?style=for-the-badge
[releases]: https://github.com/cyberjunky/python-aiopbs/releases
[license-shield]: https://img.shields.io/github/license/cyberjunky/python-aiopbs.svg?style=for-the-badge
[maintenance-shield]: https://img.shields.io/badge/maintainer-cyberjunky-blue.svg?style=for-the-badge
