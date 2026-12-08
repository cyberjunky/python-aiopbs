# Changelog

## 0.1.0

- First version: back up a stream to Proxmox Backup Server as a dynamic index archive (chunked at tar member boundaries, chunks of the group's last snapshot reused), blobs and notes; read archives and blobs back, checked against their digests and the manifest; version, datastores, namespaces, datastore usage, list and forget snapshots; certificate pinning by fingerprint; API token authentication.
