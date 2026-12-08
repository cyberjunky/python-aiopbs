"""Errors raised by aiopbs."""

from __future__ import annotations


class PBSError(Exception):
    """Something went wrong talking to the Proxmox Backup Server."""


class PBSConnectionError(PBSError):
    """The server can't be reached, or the connection broke off."""


class PBSAuthenticationError(PBSError):
    """The server doesn't accept the API token (HTTP 401)."""


class PBSPermissionError(PBSError):
    """The token is accepted but lacks a privilege for this call (HTTP 403)."""


class PBSNotFoundError(PBSError):
    """The datastore, namespace, snapshot or file does not exist (HTTP 404)."""


class PBSCertificateError(PBSConnectionError):
    """The server's certificate is not trusted and doesn't match the expected fingerprint."""


class PBSDataError(PBSError):
    """Data read from the server is damaged or not in a format this library knows."""
