"""The backup and reader protocols: an HTTPS request upgraded to HTTP/2 on the same connection.

PBS answers ``GET /api2/json/backup`` (or ``/reader``) with ``101 Switching Protocols``; from then
on the TLS connection carries HTTP/2, on which the client sends its requests. This is not the usual
way to get HTTP/2 (ALPN), so no ordinary HTTP client can do it; this module drives the ``h2``
library over an asyncio connection instead.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode

import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.settings

from .exceptions import (
    PBSAuthenticationError,
    PBSCertificateError,
    PBSConnectionError,
    PBSError,
    PBSNotFoundError,
    PBSPermissionError,
)

USER_AGENT = "aiopbs"
# As large as HTTP/2 allows, as the official client sets them: chunks are megabytes each
MAX_WINDOW = 2**31 - 1
MAX_FRAME = 4 * 1024 * 1024
READ_SIZE = 256 * 1024
UPGRADE_TIMEOUT = 30.0
# One request (a chunk of up to 16 MiB) may take this long; a server that stops answering fails the backup
REQUEST_TIMEOUT = 300.0


def error_for_status(status: int, message: str) -> PBSError:
    message = message.strip() or f"HTTP {status}"
    if status == 401:
        return PBSAuthenticationError(message)
    if status == 403:
        return PBSPermissionError(message)
    if status == 404:
        return PBSNotFoundError(message)
    return PBSError(message)


def normalize_fingerprint(fingerprint: str) -> str:
    """Lower-case hex without separators, so 'AB:CD:..' and 'abcd..' compare equal."""
    return fingerprint.replace(":", "").replace(" ", "").strip().lower()


def check_fingerprint(writer: asyncio.StreamWriter, fingerprint: str) -> None:
    ssl_object = writer.get_extra_info("ssl_object")
    der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
    if not der or hashlib.sha256(der).hexdigest() != normalize_fingerprint(fingerprint):
        raise PBSCertificateError("the server's certificate does not match the fingerprint")


@dataclass
class _Stream:
    done: asyncio.Future[None]
    status: int = 0
    body: bytearray = field(default_factory=bytearray)


class H2Connection:
    """One upgraded connection, on which requests can run side by side."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        config = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        self._conn = h2.connection.H2Connection(config=config)
        self._streams: dict[int, _Stream] = {}
        self._window = asyncio.Event()
        self._error: Exception | None = None
        self._read_task: asyncio.Task[None] | None = None

    @classmethod
    async def open(
        cls,
        host: str,
        port: int,
        path: str,
        params: dict[str, Any],
        protocol: str,
        authorization: str,
        ssl_context: ssl.SSLContext,
        fingerprint: str | None,
    ) -> H2Connection:
        try:
            async with asyncio.timeout(UPGRADE_TIMEOUT):
                reader, writer = await asyncio.open_connection(host, port, ssl=ssl_context, limit=READ_SIZE * 4)
        except ssl.SSLCertVerificationError as err:
            raise PBSCertificateError(str(err)) from err
        except (OSError, TimeoutError) as err:
            raise PBSConnectionError(f"can't connect to {host}:{port}: {err}") from err
        try:
            if fingerprint:
                check_fingerprint(writer, fingerprint)
            async with asyncio.timeout(UPGRADE_TIMEOUT):
                await cls._upgrade(reader, writer, host, port, path, params, protocol, authorization)
            conn = cls(reader, writer)
            await conn._start()
        except BaseException:
            writer.close()
            raise
        return conn

    @staticmethod
    async def _upgrade(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        port: int,
        path: str,
        params: dict[str, Any],
        protocol: str,
        authorization: str,
    ) -> None:
        host_header = f"[{host}]" if ":" in host else host
        request = (
            f"GET {path}?{urlencode(params, quote_via=quote)} HTTP/1.1\r\n"
            f"Host: {host_header}:{port}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"Authorization: {authorization}\r\n"
            "Connection: upgrade\r\n"
            f"Upgrade: {protocol}\r\n"
            "\r\n"
        )
        writer.write(request.encode())
        try:
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as err:
            raise PBSConnectionError(f"protocol upgrade failed: {err}") from err
        lines = head.decode("latin-1").split("\r\n")
        try:
            status = int(lines[0].split(" ", 2)[1])
        except (IndexError, ValueError) as err:
            raise PBSConnectionError(f"unexpected answer to the protocol upgrade: {lines[0]!r}") from err
        if status == 101:
            return
        headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:] if line)}
        body = b""
        if (length := headers.get("content-length", "")).isdigit():
            try:
                body = await reader.readexactly(min(int(length), 65536))
            except (OSError, asyncio.IncompleteReadError):
                pass
        raise error_for_status(status, body.decode("utf-8", "replace") or lines[0])

    async def _start(self) -> None:
        self._conn.local_settings = h2.settings.Settings(
            client=True,
            initial_values={
                h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: MAX_WINDOW,
                h2.settings.SettingCodes.MAX_FRAME_SIZE: MAX_FRAME,
                h2.settings.SettingCodes.ENABLE_PUSH: 0,
            },
        )
        # Settings given at the start count as agreed, so h2 doesn't take the frame size over from them
        self._conn.max_inbound_frame_size = MAX_FRAME
        self._conn.initiate_connection()
        self._conn.increment_flow_control_window(MAX_WINDOW - 65535)
        await self._flush()
        self._read_task = asyncio.create_task(self._read_loop(), name="aiopbs-h2-reader")

    async def close(self) -> None:
        if self._read_task:
            self._read_task.cancel()
        if self._error is None:
            try:
                self._conn.close_connection()
                self._writer.write(self._conn.data_to_send())
            except (h2.exceptions.ProtocolError, OSError):
                pass
        self._fail(PBSConnectionError("connection closed"))
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass

    async def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        body: bytes | None = None,
        content_type: str = "application/x-www-form-urlencoded",
    ) -> bytes:
        """Send a request and return the response body; an error status raises."""
        if self._error:
            raise self._error
        full_path = "/" + path.strip("/")
        if params:
            full_path += "?" + urlencode(params, doseq=False, quote_via=quote)
        headers = [
            (":method", method),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", full_path),
            ("user-agent", USER_AGENT),
            ("content-type", content_type),
        ]
        stream_id = self._conn.get_next_available_stream_id()
        stream = _Stream(done=asyncio.get_running_loop().create_future())
        self._streams[stream_id] = stream
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                self._conn.send_headers(stream_id, headers, end_stream=body is None)
                await self._flush()
                if body is not None:
                    await self._send_body(stream_id, body)
                await stream.done
        except TimeoutError as err:
            raise PBSConnectionError(f"the server did not answer {method} {path} in time") from err
        finally:
            self._streams.pop(stream_id, None)
        if not 200 <= stream.status < 300:
            raise error_for_status(stream.status, _error_text(stream.body))
        return bytes(stream.body)

    async def json(self, method: str, path: str, params: dict[str, Any] | None = None) -> Any:
        """A request whose answer is PBS's JSON envelope; returns its 'data'."""
        raw = await self.request(method, path, params)
        return json.loads(raw)["data"] if raw else None

    async def put_json(self, path: str, data: dict[str, Any]) -> Any:
        raw = await self.request("PUT", path, body=json.dumps(data).encode(), content_type="application/json")
        return json.loads(raw)["data"] if raw else None

    async def _send_body(self, stream_id: int, body: bytes) -> None:
        view = memoryview(body)
        while view:
            if self._error:
                raise self._error
            size = min(self._conn.local_flow_control_window(stream_id), self._conn.max_outbound_frame_size, len(view))
            if size <= 0:
                self._window.clear()
                await self._window.wait()
                continue
            self._conn.send_data(stream_id, bytes(view[:size]))
            view = view[size:]
            await self._flush()
        self._conn.end_stream(stream_id)
        await self._flush()

    async def _flush(self) -> None:
        if data := self._conn.data_to_send():
            self._writer.write(data)
            try:
                await self._writer.drain()
            except (OSError, ConnectionError) as err:
                self._fail(PBSConnectionError(f"connection lost: {err}"))
                raise self._error from err  # type: ignore[misc]

    async def _read_loop(self) -> None:
        try:
            while True:
                data = await self._reader.read(READ_SIZE)
                if not data:
                    self._fail(PBSConnectionError("the server closed the connection"))
                    return
                for event in self._conn.receive_data(data):
                    self._handle(event)
                await self._flush()
        except asyncio.CancelledError:
            raise
        except (OSError, ssl.SSLError, h2.exceptions.ProtocolError, PBSConnectionError) as err:
            self._fail(err if isinstance(err, PBSConnectionError) else PBSConnectionError(f"connection lost: {err}"))

    def _handle(self, event: h2.events.Event) -> None:
        if isinstance(event, h2.events.ResponseReceived):
            if stream := self._streams.get(event.stream_id):
                stream.status = int(dict(event.headers).get(":status", "0"))
        elif isinstance(event, h2.events.DataReceived):
            if stream := self._streams.get(event.stream_id):
                stream.body += event.data
            try:
                self._conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            except h2.exceptions.StreamClosedError:
                pass
        elif isinstance(event, h2.events.StreamEnded):
            if (stream := self._streams.get(event.stream_id)) and not stream.done.done():
                stream.done.set_result(None)
        elif isinstance(event, h2.events.StreamReset):
            if (stream := self._streams.get(event.stream_id)) and not stream.done.done():
                stream.done.set_exception(PBSConnectionError(f"the server reset the request ({event.error_code!r})"))
        elif isinstance(event, (h2.events.WindowUpdated, h2.events.RemoteSettingsChanged)):
            self._window.set()
        elif isinstance(event, h2.events.ConnectionTerminated):
            self._fail(PBSConnectionError(f"the server ended the connection ({event.error_code!r})"))

    def _fail(self, error: Exception) -> None:
        if self._error is None:
            self._error = error
        self._window.set()
        for stream in self._streams.values():
            if not stream.done.done():
                stream.done.set_exception(self._error)


def _error_text(body: bytes) -> str:
    text = body.decode("utf-8", "replace")
    try:
        data = json.loads(text)
    except ValueError:
        return text
    if isinstance(data, dict) and data.get("message"):
        return str(data["message"])
    return text
