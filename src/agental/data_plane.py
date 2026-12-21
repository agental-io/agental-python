"""Direct and E2E-encrypted Enterprise data-plane client (#4107).

Uses stdlib ``ssl`` (TLS 1.3, including ``ssl.MemoryBIO`` over binary WebSocket frames for
opaque hub relays via ``_ws.connect`` / ``_ws.aconnect`` which refuse all redirects) and
``cryptography`` Ed25519 verification via ``org_sealing.verify_box_certificate_chain``.

Security invariant: ALWAYS fetches and verifies ``GET /v1/data-plane/attestation`` over the
exact TLS 1.3 session with NO Authorization header before sending any bearer token.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import socket
import ssl
import struct
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from websockets.exceptions import ConnectionClosed
from websockets.typing import Subprotocol

from . import _ws
from .errors import AgentalConnectionError, AgentalError, ApiError
from .models import ExecResult, SandboxE2ERelay
from .org_sealing import verify_box_certificate_chain
from .sealed import SealingError

E2E_GUEST_SUBPROTOCOL = "agental-e2e-guest.1"
_FRAME_HEADER_BYTES = 5
_MAX_FRAME_PAYLOAD = 64 << 10
_MAX_HEADER_BYTES = 64 * 1024
_HEX_RE = re.compile(rb"^[0-9a-fA-F]+$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_METHOD_RE = re.compile(r"^[A-Z]+$")

GUEST_FRAME_STDOUT = 1
GUEST_FRAME_STDERR = 2
GUEST_FRAME_STARTED = 3
GUEST_FRAME_EXIT = 4
GUEST_FRAME_ERROR = 5
GUEST_FRAME_HEARTBEAT = 6
GUEST_FRAME_LEAVING = 7
GUEST_FRAME_SKIP = 8


@dataclass
class GuestFrame:
    type: int
    payload: bytes


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _extract_ed25519_peer_sign_pub(der_cert: bytes | None) -> str:
    if not der_cert:
        raise SealingError("data plane: server presented no TLS certificate")
    cert = x509.load_der_x509_certificate(der_cert)
    pub = cert.public_key()
    if not isinstance(pub, Ed25519PublicKey):
        raise SealingError("data plane: TLS leaf certificate is not an Ed25519 key")
    raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if len(raw) != 32:
        raise SealingError(f"data plane: expected 32-byte Ed25519 leaf key, got {len(raw)}")
    return _b64u_encode(raw)


def verify_data_plane_attestation(
    att: Mapping[str, Any],
    *,
    box_id: str,
    org_id: str,
    tls_peer_sign_pub: str,
    roots: Sequence[str],
    lost_marks: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> None:
    """Verify ``GET /v1/data-plane/attestation`` against pinned org roots and the TLS 1.3 leaf key."""
    if not isinstance(att, Mapping):
        raise SealingError("data plane: missing attestation payload")
    if not org_id or org_id in ("agental", "test"):
        raise SealingError(f"data plane: invalid organization id {org_id!r} (refusing non-org group)")
    if att.get("boxId") != box_id:
        raise SealingError(f"data plane: attestation boxId {att.get('boxId')!r} does not match expected {box_id}")
    if att.get("orgId") != org_id:
        raise SealingError(f"data plane: attestation orgId {att.get('orgId')!r} does not match expected {org_id}")
    if att.get("identitySignPub") != tls_peer_sign_pub:
        raise SealingError("data plane: attestation identitySignPub does not match TLS leaf key")
    verify_box_certificate_chain(
        att.get("certificate"),  # type: ignore[arg-type]
        att.get("admittingKey"),  # type: ignore[arg-type]
        box=box_id,
        group=org_id,
        roots=roots,
        sign_pub=tls_peer_sign_pub,
        lost_marks=lost_marks,
        now=now,
    )


class GuestFrameDecoder:
    """Incremental decoder for guest binary frames (``type:u8 | len:u32be | payload <= 64 KiB``)."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def push(self, chunk: bytes) -> list[GuestFrame]:
        if chunk:
            self._buf.extend(chunk)
        frames: list[GuestFrame] = []
        off = 0
        while len(self._buf) - off >= _FRAME_HEADER_BYTES:
            frame_type = self._buf[off]
            length = struct.unpack_from(">I", self._buf, off + 1)[0]
            if length > _MAX_FRAME_PAYLOAD:
                raise AgentalError(f"Guest frame payload too large: {length} bytes")
            if len(self._buf) - off < _FRAME_HEADER_BYTES + length:
                break
            start = off + _FRAME_HEADER_BYTES
            frames.append(GuestFrame(type=frame_type, payload=bytes(self._buf[start : start + length])))
            off = start + length
        if off > 0:
            del self._buf[:off]
        return frames

    def finish(self) -> None:
        if self._buf:
            raise AgentalError(f"Truncated guest frame ({len(self._buf)} trailing byte(s))")


def decode_guest_frames(data: bytes) -> list[GuestFrame]:
    decoder = GuestFrameDecoder()
    frames = decoder.push(data)
    decoder.finish()
    return frames


def _validate_direct_endpoint(raw: str) -> tuple[str, int, str]:
    parsed = urlsplit(raw)
    if parsed.scheme != "https" or not parsed.hostname:
        raise AgentalError("Direct endpoint must use https://")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise AgentalError("Direct endpoint must not contain userinfo, query parameters, or fragment")
    if parsed.path not in ("", "/"):
        raise AgentalError("Direct endpoint must not contain a path")
    after_scheme = raw[len("https://") :]
    authority = after_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        raise AgentalError("Direct endpoint must not contain userinfo")
    port = parsed.port if parsed.port is not None else 443
    return parsed.hostname, port, parsed.netloc


def _validate_relay_url(raw: str) -> str:
    parsed = urlsplit(raw)
    is_loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "wss":
        scheme_len = len("wss://")
    elif parsed.scheme == "ws" and is_loopback:
        scheme_len = len("ws://")
    else:
        raise AgentalError("E2E relay URL must use wss://")
    after_scheme = raw[scheme_len:]
    authority = after_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        raise AgentalError("E2E relay URL must not contain userinfo")
    if parsed.path != "/e2e-guest" or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise AgentalError("E2E relay URL must end in /e2e-guest with no credentials, query, or fragment")
    return raw


def _parse_chunk_size(raw_line: bytes) -> int:
    size_bytes = raw_line.split(b";", 1)[0].strip()
    if not _HEX_RE.match(size_bytes):
        raise AgentalError(f"Invalid chunk size in data-plane response: {size_bytes!r}")
    return int(size_bytes, 16)


def _parse_content_length(raw: str) -> int:
    stripped = raw.strip()
    if not _DIGITS_RE.match(stripped):
        raise AgentalError(f"Invalid Content-Length: {raw}")
    return int(stripped, 10)


def _make_client_tls_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _is_chunked(value: str | None) -> bool:
    if not value:
        return False
    return "chunked" in (part.strip().lower() for part in value.split(","))


def _build_http_request(method: str, path: str, host: str, headers: Mapping[str, str], body: bytes | None = None) -> bytes:
    if not _METHOD_RE.match(method):
        raise AgentalError(f"Invalid HTTP method: {method}")
    if not path.startswith("/") or "\r" in path or "\n" in path or "\x00" in path or " " in path:
        raise AgentalError(f"Invalid HTTP request path: {path}")
    req_headers: dict[str, str] = {"Host": host, "Connection": "keep-alive", **headers}
    if body:
        req_headers["Content-Length"] = str(len(body))
    elif method not in ("GET", "HEAD", "DELETE"):
        req_headers["Content-Length"] = "0"
    lines = [f"{method} {path} HTTP/1.1"]
    for k, v in req_headers.items():
        if "\r" in k or "\n" in k or "\x00" in k or "\r" in v or "\n" in v or "\x00" in v:
            raise AgentalError(f"Invalid header character in {k}")
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    return head + (body if body else b"")


def _parse_http_head(raw: bytes) -> tuple[int, dict[str, str]]:
    lines = raw.decode("utf-8", errors="replace").split("\r\n")
    status_line = lines[0] if lines else ""
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
        raise AgentalError(f"Malformed HTTP response status line: {status_line}")
    status = int(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        colon = line.find(":")
        if colon <= 0:
            continue
        lk = line[:colon].strip().lower()
        sv = line[colon + 1 :].strip()
        headers[lk] = f"{headers[lk]}, {sv}" if lk in headers else sv
    return status, headers


def _raise_for_status(status: int, body: bytes) -> None:
    code = "data_plane_error"
    message = f"Data plane returned HTTP {status}"
    try:
        parsed = json.loads(body.decode("utf-8"))
        err = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(err, dict):
            if isinstance(err.get("code"), str):
                code = err["code"]
            if isinstance(err.get("message"), str):
                message = err["message"]
    except Exception:
        text = body.decode("utf-8", errors="replace").strip()
        if text:
            message = f"{message}: {text[:200]}"
    raise ApiError(status, code, message)


def _parse_guest_exit(payload: bytes) -> dict[str, Any]:
    """An exit frame's payload. One with no exit code in it is refused: read as 0, it would call a broken command a success."""
    text = payload.decode("utf-8", errors="replace")
    parsed = json.loads(text)
    exit_obj: dict[str, Any] = parsed if isinstance(parsed, dict) else {}
    code = exit_obj.get("code")
    if type(code) is not int or not 0 <= code <= 255:
        raise AgentalError(f"Guest exit frame has no valid exit code: {text[:200]}")
    return exit_obj


def _decode_exec_result(body: bytes) -> ExecResult:
    frames = decode_guest_frames(body)
    out_parts: list[bytes] = []
    err_parts: list[bytes] = []
    exit_obj: dict[str, Any] | None = None
    for f in frames:
        if f.type == GUEST_FRAME_STDOUT:
            out_parts.append(f.payload)
        elif f.type == GUEST_FRAME_STDERR:
            err_parts.append(f.payload)
        elif f.type == GUEST_FRAME_EXIT:
            exit_obj = _parse_guest_exit(f.payload)
        elif f.type == GUEST_FRAME_ERROR:
            err_obj = json.loads(f.payload.decode("utf-8"))
            raise ApiError(500, str(err_obj.get("code", "guest_error")), str(err_obj.get("message", "guest execution error")))
    if exit_obj is None:
        # The box ends its answer cleanly even when the sandbox stopped mid-command: only an exit frame says it ended.
        raise AgentalConnectionError("The stream ended before the command said what it exited with. It may still be running.")
    stderr = b"".join(err_parts).decode("utf-8", errors="replace")
    if exit_obj.get("timedOut") is True:
        stderr += "command timed out\n"
    return ExecResult(
        exit_code=exit_obj["code"],
        stdout=b"".join(out_parts).decode("utf-8", errors="replace"),
        stderr=stderr,
        truncated=exit_obj.get("truncated") is True,
    )


class _SyncStream:
    """Minimal byte stream adapter over a direct TLS socket or a MemoryBIO+WebSocket."""

    def __init__(self, *, tls_sock: ssl.SSLSocket | None = None, ws: Any = None, ssl_obj: ssl.SSLObject | None = None, incoming: ssl.MemoryBIO | None = None, outgoing: ssl.MemoryBIO | None = None) -> None:
        self._tls_sock = tls_sock
        self._ws = ws
        self._ssl_obj = ssl_obj
        self._incoming = incoming
        self._outgoing = outgoing
        self._buf = bytearray()
        self._eof = False
        self._lock = threading.Lock()

    def peer_cert_der(self) -> bytes | None:
        if self._tls_sock is not None:
            return self._tls_sock.getpeercert(binary_form=True)
        assert self._ssl_obj is not None
        return self._ssl_obj.getpeercert(binary_form=True)

    def _remaining(self, deadline: float) -> float:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise AgentalError("Data-plane response timed out")
        return rem

    def _ws_recv(self, deadline: float) -> Any:
        assert self._ws is not None and self._incoming is not None
        try:
            return self._ws.recv(timeout=self._remaining(deadline))
        except ConnectionClosed:
            self._incoming.write_eof()
            self._eof = True
            return b""

    def _flush_out(self) -> None:
        assert self._outgoing is not None and self._ws is not None
        data = self._outgoing.read()
        if data:
            try:
                self._ws.send(data)
            except ConnectionClosed as exc:
                self._eof = True
                raise AgentalError("E2E relay closed during send") from exc

    def _pump_in(self, deadline: float) -> bytes:
        assert self._ssl_obj is not None and self._incoming is not None and self._ws is not None
        while True:
            try:
                return self._ssl_obj.read(65536)
            except ssl.SSLWantReadError:
                raw = self._ws_recv(deadline)
                if self._eof:
                    return b""
                if isinstance(raw, str):
                    raise AgentalError("Unexpected text frame on encrypted E2E stream")
                if not raw:
                    self._incoming.write_eof()
                    self._eof = True
                    return b""
                self._incoming.write(raw)
                self._flush_out()
            except ssl.SSLEOFError:
                self._eof = True
                return b""

    def send_all(self, data: bytes, deadline: float) -> None:
        if self._tls_sock is not None:
            self._tls_sock.settimeout(self._remaining(deadline))
            self._tls_sock.sendall(data)
            return
        assert self._ssl_obj is not None and self._incoming is not None
        mv = memoryview(data)
        sent = 0
        while sent < len(data):
            try:
                n = self._ssl_obj.write(mv[sent:])
                sent += n
                self._flush_out()
            except ssl.SSLWantWriteError:
                self._flush_out()
            except ssl.SSLWantReadError:
                self._flush_out()
                raw = self._ws_recv(deadline)
                if self._eof:
                    raise AgentalError("E2E relay closed during send")
                if isinstance(raw, str):
                    raise AgentalError("Unexpected text frame on encrypted E2E stream")
                if not raw:
                    self._incoming.write_eof()
                    self._eof = True
                    raise AgentalError("E2E relay closed during send")
                self._incoming.write(raw)

    def _read_chunk(self, deadline: float) -> bytes:
        if self._tls_sock is not None:
            self._tls_sock.settimeout(self._remaining(deadline))
            chunk = self._tls_sock.recv(65536)
            if not chunk:
                self._eof = True
            return chunk
        return self._pump_in(deadline)

    def _ensure_until(self, marker: bytes, deadline: float, *, max_bytes: int | None = None) -> int:
        while True:
            idx = self._buf.find(marker)
            if idx != -1:
                if max_bytes is not None and idx > max_bytes:
                    raise AgentalError(f"Data-plane response headers exceed {max_bytes} bytes")
                return idx
            if max_bytes is not None and len(self._buf) > max_bytes:
                raise AgentalError(f"Data-plane response headers exceed {max_bytes} bytes")
            if self._eof:
                raise AgentalError("Data-plane TLS connection closed before response completed")
            chunk = self._read_chunk(deadline)
            if chunk:
                self._buf.extend(chunk)

    def _read_exact(self, n: int, deadline: float) -> bytes:
        while len(self._buf) < n:
            if self._eof:
                raise AgentalError("Data-plane TLS connection closed mid-response")
            chunk = self._read_chunk(deadline)
            if chunk:
                self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_chunk_trailers(self, deadline: float) -> None:
        total = 0
        while True:
            crlf = self._ensure_until(b"\r\n", deadline, max_bytes=max(0, _MAX_HEADER_BYTES - total))
            total += crlf + 2
            if total > _MAX_HEADER_BYTES:
                raise AgentalError(f"Data-plane chunked trailers exceed {_MAX_HEADER_BYTES} bytes")
            del self._buf[: crlf + 2]
            if crlf == 0:
                return

    def request(
        self,
        method: str,
        path: str,
        host: str,
        headers: Mapping[str, str],
        body: bytes | None = None,
        *,
        timeout: float = 60.0,
    ) -> tuple[int, dict[str, str], bytes]:
        deadline = time.monotonic() + timeout
        with self._lock:
            self.send_all(_build_http_request(method, path, host, headers, body), deadline)
            idx = self._ensure_until(b"\r\n\r\n", deadline, max_bytes=_MAX_HEADER_BYTES)
            head = bytes(self._buf[:idx])
            del self._buf[: idx + 4]
            status, resp_headers = _parse_http_head(head)
            if status in (204, 304) or method == "HEAD":
                return status, resp_headers, b""
            if _is_chunked(resp_headers.get("transfer-encoding")):
                parts: list[bytes] = []
                while True:
                    crlf = self._ensure_until(b"\r\n", deadline, max_bytes=_MAX_HEADER_BYTES)
                    size = _parse_chunk_size(bytes(self._buf[:crlf]))
                    del self._buf[: crlf + 2]
                    if size == 0:
                        self._read_chunk_trailers(deadline)
                        break
                    parts.append(self._read_exact(size, deadline))
                    sep = self._read_exact(2, deadline)
                    if sep != b"\r\n":
                        raise AgentalError("Malformed chunk separator CRLF")
                return status, resp_headers, b"".join(parts)
            cl = resp_headers.get("content-length")
            if cl is not None:
                length = _parse_content_length(cl)
                return status, resp_headers, (self._read_exact(length, deadline) if length > 0 else b"")
            while not self._eof:
                chunk = self._read_chunk(deadline)
                if chunk:
                    self._buf.extend(chunk)
            out = bytes(self._buf)
            self._buf.clear()
            return status, resp_headers, out

    def close(self) -> None:
        if self._tls_sock is not None:
            try:
                self._tls_sock.close()
            except OSError:
                pass
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass


class DataPlaneSession:
    """Verified synchronous TLS 1.3 session bound to an organization's root key."""

    def __init__(self, stream: _SyncStream, host: str, *, box_id: str, org_id: str, sandbox_id: str, token: str, transport: str) -> None:
        self._stream = stream
        self._host = host
        self._token = token
        self.box_id = box_id
        self.org_id = org_id
        self.sandbox_id = sandbox_id
        self.transport = transport

    def __repr__(self) -> str:
        return f"DataPlaneSession(box_id={self.box_id!r}, org_id={self.org_id!r}, sandbox_id={self.sandbox_id!r}, transport={self.transport!r})"

    def __enter__(self) -> DataPlaneSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @classmethod
    def _verify(
        cls,
        stream: _SyncStream,
        host: str,
        *,
        box_id: str,
        org_id: str,
        sandbox_id: str,
        token: str,
        org_roots: Sequence[str],
        lost_marks: Mapping[str, str] | None,
        transport: str,
        timeout: float,
        now: datetime | None,
    ) -> DataPlaneSession:
        try:
            peer_pub = _extract_ed25519_peer_sign_pub(stream.peer_cert_der())
            # Pre-auth attestation fetch: NEVER attach Authorization before verification passes.
            status, _headers, body = stream.request("GET", "/v1/data-plane/attestation", host, {}, timeout=timeout)
            if status != 200:
                raise SealingError(f"data plane: attestation endpoint returned HTTP {status}")
            att = json.loads(body.decode("utf-8"))
            verify_data_plane_attestation(
                att,
                box_id=box_id,
                org_id=org_id,
                tls_peer_sign_pub=peer_pub,
                roots=org_roots,
                lost_marks=lost_marks,
                now=now,
            )
            return cls(stream, host, box_id=box_id, org_id=org_id, sandbox_id=sandbox_id, token=token, transport=transport)
        except Exception:
            stream.close()
            raise

    @classmethod
    def connect_direct(
        cls,
        *,
        endpoint: str,
        box_id: str,
        org_id: str,
        sandbox_id: str,
        token: str,
        org_roots: Sequence[str],
        lost_marks: Mapping[str, str] | None = None,
        timeout: float = 15.0,
        now: datetime | None = None,
    ) -> DataPlaneSession:
        hostname, port, netloc = _validate_direct_endpoint(endpoint)
        deadline = time.monotonic() + timeout
        raw_sock = socket.create_connection((hostname, port), timeout=timeout)
        ctx = _make_client_tls_ctx()
        try:
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=f"{box_id}.box.agental.internal")
        except Exception:
            raw_sock.close()
            raise
        remaining = max(0.1, deadline - time.monotonic())
        return cls._verify(
            _SyncStream(tls_sock=tls_sock),
            netloc,
            box_id=box_id,
            org_id=org_id,
            sandbox_id=sandbox_id,
            token=token,
            org_roots=org_roots,
            lost_marks=lost_marks,
            transport="direct",
            timeout=remaining,
            now=now,
        )

    @classmethod
    def connect_via_hub(
        cls,
        *,
        relay: SandboxE2ERelay,
        box_id: str,
        org_id: str,
        sandbox_id: str,
        token: str,
        org_roots: Sequence[str],
        lost_marks: Mapping[str, str] | None = None,
        timeout: float = 15.0,
        now: datetime | None = None,
    ) -> DataPlaneSession:
        url = _validate_relay_url(relay.url)
        if relay.subprotocol and relay.subprotocol != E2E_GUEST_SUBPROTOCOL:
            raise AgentalError(f"Unexpected E2E relay subprotocol: {relay.subprotocol!r}")
        deadline = time.monotonic() + timeout
        ws = _ws.connect(url, subprotocols=[Subprotocol(E2E_GUEST_SUBPROTOCOL)], max_size=None, open_timeout=timeout, close_timeout=5.0)
        try:
            if ws.subprotocol != E2E_GUEST_SUBPROTOCOL:
                raise AgentalError(f"E2E relay negotiated unexpected subprotocol: {ws.subprotocol!r}")
            ws.send(json.dumps({"type": "auth", "ticket": relay.ticket}))
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AgentalError("E2E relay handshake timed out")
            try:
                ready_raw = ws.recv(timeout=rem)
            except ConnectionClosed as exc:
                raise AgentalError("E2E relay closed during handshake") from exc
            if not isinstance(ready_raw, str):
                raise AgentalError("E2E relay sent binary data before ready frame")
            ready_msg = json.loads(ready_raw)
            if not isinstance(ready_msg, dict) or ready_msg.get("type") != "ready":
                raise AgentalError("E2E relay refused handshake")

            ctx = _make_client_tls_ctx()
            incoming = ssl.MemoryBIO()
            outgoing = ssl.MemoryBIO()
            ssl_obj = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=f"{box_id}.box.agental.internal")
            while True:
                try:
                    ssl_obj.do_handshake()
                    out = outgoing.read()
                    if out:
                        ws.send(out)
                    break
                except ssl.SSLWantReadError:
                    out = outgoing.read()
                    if out:
                        ws.send(out)
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise AgentalError("E2E data-plane TLS 1.3 handshake timed out")
                    try:
                        raw = ws.recv(timeout=rem)
                    except ConnectionClosed as exc:
                        raise AgentalError("E2E relay closed during TLS 1.3 handshake") from exc
                    if not isinstance(raw, bytes) or not raw:
                        raise AgentalError("Unexpected frame during TLS 1.3 handshake")
                    incoming.write(raw)
        except Exception:
            ws.close()
            raise
        host = f"{box_id}.box.agental.internal"
        remaining = max(0.1, deadline - time.monotonic())
        return cls._verify(
            _SyncStream(ws=ws, ssl_obj=ssl_obj, incoming=incoming, outgoing=outgoing),
            host,
            box_id=box_id,
            org_id=org_id,
            sandbox_id=sandbox_id,
            token=token,
            org_roots=org_roots,
            lost_marks=lost_marks,
            transport="e2e",
            timeout=remaining,
            now=now,
        )

    def _auth_headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        out = {"Authorization": f"Bearer {self._token}"}
        if extra:
            out.update(extra)
        return out

    def exec(self, command: str | Sequence[str], *, env: Mapping[str, str] | None = None, timeout: float = 60.0) -> ExecResult:
        argv = ["sh", "-c", command] if isinstance(command, str) else list(command)
        payload: dict[str, Any] = {"command": argv, "timeoutMs": int(timeout * 1000)}
        if env:
            payload["env"] = dict(env)
        status, _headers, body = self._stream.request(
            "POST",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/exec",
            self._host,
            self._auth_headers({"Content-Type": "application/json"}),
            json.dumps(payload).encode("utf-8"),
            timeout=timeout + 15.0,
        )
        if status != 200:
            _raise_for_status(status, body)
        return _decode_exec_result(body)

    def read_file(self, path: str) -> bytes:
        status, _headers, body = self._stream.request(
            "GET",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/files?path={quote(path, safe='')}",
            self._host,
            self._auth_headers(),
        )
        if status != 200:
            _raise_for_status(status, body)
        return body

    def write_file(self, path: str, content: bytes | str) -> None:
        data = content.encode("utf-8") if isinstance(content, str) else content
        status, _headers, body = self._stream.request(
            "PUT",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/files?path={quote(path, safe='')}",
            self._host,
            self._auth_headers({"Content-Type": "application/octet-stream"}),
            data,
        )
        if status not in (200, 204):
            _raise_for_status(status, body)

    def delete_file(self, path: str) -> None:
        status, _headers, body = self._stream.request(
            "DELETE",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/files?path={quote(path, safe='')}",
            self._host,
            self._auth_headers(),
        )
        if status not in (200, 204):
            _raise_for_status(status, body)

    def list_folder(self, path: str = ".") -> Any:
        status, _headers, body = self._stream.request(
            "GET",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/folder?path={quote(path, safe='')}",
            self._host,
            self._auth_headers(),
        )
        if status != 200:
            _raise_for_status(status, body)
        return json.loads(body.decode("utf-8"))

    def close(self) -> None:
        self._stream.close()


class _AsyncStream:
    """Minimal async byte stream adapter over asyncio TLS or MemoryBIO+websockets."""

    def __init__(self, *, reader: asyncio.StreamReader | None = None, writer: asyncio.StreamWriter | None = None, ws: Any = None, ssl_obj: ssl.SSLObject | None = None, incoming: ssl.MemoryBIO | None = None, outgoing: ssl.MemoryBIO | None = None) -> None:
        self._reader = reader
        self._writer = writer
        self._ws = ws
        self._ssl_obj = ssl_obj
        self._incoming = incoming
        self._outgoing = outgoing
        self._buf = bytearray()
        self._eof = False
        self._lock = asyncio.Lock()

    def peer_cert_der(self) -> bytes | None:
        if self._writer is not None:
            ssl_obj = self._writer.get_extra_info("ssl_object")
            return ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
        assert self._ssl_obj is not None
        return self._ssl_obj.getpeercert(binary_form=True)

    def _remaining(self, deadline: float) -> float:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise AgentalError("Data-plane response timed out")
        return rem

    async def _ws_recv(self, deadline: float) -> Any:
        assert self._ws is not None and self._incoming is not None
        try:
            return await asyncio.wait_for(self._ws.recv(), timeout=self._remaining(deadline))
        except ConnectionClosed:
            self._incoming.write_eof()
            self._eof = True
            return b""

    async def _flush_out(self) -> None:
        assert self._outgoing is not None and self._ws is not None
        data = self._outgoing.read()
        if data:
            try:
                await self._ws.send(data)
            except ConnectionClosed as exc:
                self._eof = True
                raise AgentalError("E2E relay closed during send") from exc

    async def _read_chunk(self, deadline: float) -> bytes:
        if self._reader is not None:
            chunk = await asyncio.wait_for(self._reader.read(65536), timeout=self._remaining(deadline))
            if not chunk:
                self._eof = True
            return chunk
        assert self._ssl_obj is not None and self._incoming is not None and self._ws is not None
        while True:
            try:
                return self._ssl_obj.read(65536)
            except ssl.SSLWantReadError:
                raw = await self._ws_recv(deadline)
                if self._eof:
                    return b""
                if isinstance(raw, str):
                    raise AgentalError("Unexpected text frame on encrypted E2E stream")
                if not raw:
                    self._incoming.write_eof()
                    self._eof = True
                    return b""
                self._incoming.write(raw)
                await self._flush_out()
            except ssl.SSLEOFError:
                self._eof = True
                return b""

    async def _send_all(self, data: bytes, deadline: float) -> None:
        if self._writer is not None:
            self._writer.write(data)
            await asyncio.wait_for(self._writer.drain(), timeout=self._remaining(deadline))
            return
        assert self._ssl_obj is not None and self._incoming is not None and self._ws is not None
        mv = memoryview(data)
        sent = 0
        while sent < len(data):
            try:
                sent += self._ssl_obj.write(mv[sent:])
                await self._flush_out()
            except ssl.SSLWantWriteError:
                await self._flush_out()
            except ssl.SSLWantReadError:
                await self._flush_out()
                raw = await self._ws_recv(deadline)
                if self._eof:
                    raise AgentalError("E2E relay closed during send")
                if isinstance(raw, str):
                    raise AgentalError("Unexpected text frame on encrypted E2E stream")
                if not raw:
                    self._incoming.write_eof()
                    self._eof = True
                    raise AgentalError("E2E relay closed during send")
                self._incoming.write(raw)

    async def _ensure_until(self, marker: bytes, deadline: float, *, max_bytes: int | None = None) -> int:
        while True:
            idx = self._buf.find(marker)
            if idx != -1:
                if max_bytes is not None and idx > max_bytes:
                    raise AgentalError(f"Data-plane response headers exceed {max_bytes} bytes")
                return idx
            if max_bytes is not None and len(self._buf) > max_bytes:
                raise AgentalError(f"Data-plane response headers exceed {max_bytes} bytes")
            if self._eof:
                raise AgentalError("Data-plane TLS connection closed before response completed")
            chunk = await self._read_chunk(deadline)
            if chunk:
                self._buf.extend(chunk)

    async def _read_exact(self, n: int, deadline: float) -> bytes:
        while len(self._buf) < n:
            if self._eof:
                raise AgentalError("Data-plane TLS connection closed mid-response")
            chunk = await self._read_chunk(deadline)
            if chunk:
                self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def _read_chunk_trailers(self, deadline: float) -> None:
        total = 0
        while True:
            crlf = await self._ensure_until(b"\r\n", deadline, max_bytes=max(0, _MAX_HEADER_BYTES - total))
            total += crlf + 2
            if total > _MAX_HEADER_BYTES:
                raise AgentalError(f"Data-plane chunked trailers exceed {_MAX_HEADER_BYTES} bytes")
            del self._buf[: crlf + 2]
            if crlf == 0:
                return

    async def request(
        self,
        method: str,
        path: str,
        host: str,
        headers: Mapping[str, str],
        body: bytes | None = None,
        *,
        timeout: float = 60.0,
    ) -> tuple[int, dict[str, str], bytes]:
        deadline = time.monotonic() + timeout
        async with self._lock:
            await self._send_all(_build_http_request(method, path, host, headers, body), deadline)
            idx = await self._ensure_until(b"\r\n\r\n", deadline, max_bytes=_MAX_HEADER_BYTES)
            head = bytes(self._buf[:idx])
            del self._buf[: idx + 4]
            status, resp_headers = _parse_http_head(head)
            if status in (204, 304) or method == "HEAD":
                return status, resp_headers, b""
            if _is_chunked(resp_headers.get("transfer-encoding")):
                parts: list[bytes] = []
                while True:
                    crlf = await self._ensure_until(b"\r\n", deadline, max_bytes=_MAX_HEADER_BYTES)
                    size = _parse_chunk_size(bytes(self._buf[:crlf]))
                    del self._buf[: crlf + 2]
                    if size == 0:
                        await self._read_chunk_trailers(deadline)
                        break
                    parts.append(await self._read_exact(size, deadline))
                    sep = await self._read_exact(2, deadline)
                    if sep != b"\r\n":
                        raise AgentalError("Malformed chunk separator CRLF")
                return status, resp_headers, b"".join(parts)
            cl = resp_headers.get("content-length")
            if cl is not None:
                length = _parse_content_length(cl)
                return status, resp_headers, (await self._read_exact(length, deadline) if length > 0 else b"")
            while not self._eof:
                chunk = await self._read_chunk(deadline)
                if chunk:
                    self._buf.extend(chunk)
            out = bytes(self._buf)
            self._buf.clear()
            return status, resp_headers, out

    async def close(self) -> None:
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:
                pass
        if self._ws is not None:
            try:
                await self._ws.close()
            except Exception:
                pass


class AsyncDataPlaneSession:
    """Verified asynchronous TLS 1.3 session bound to an organization's root key."""

    def __init__(self, stream: _AsyncStream, host: str, *, box_id: str, org_id: str, sandbox_id: str, token: str, transport: str) -> None:
        self._stream = stream
        self._host = host
        self._token = token
        self.box_id = box_id
        self.org_id = org_id
        self.sandbox_id = sandbox_id
        self.transport = transport

    def __repr__(self) -> str:
        return f"AsyncDataPlaneSession(box_id={self.box_id!r}, org_id={self.org_id!r}, sandbox_id={self.sandbox_id!r}, transport={self.transport!r})"

    async def __aenter__(self) -> AsyncDataPlaneSession:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    @classmethod
    async def _verify(
        cls,
        stream: _AsyncStream,
        host: str,
        *,
        box_id: str,
        org_id: str,
        sandbox_id: str,
        token: str,
        org_roots: Sequence[str],
        lost_marks: Mapping[str, str] | None,
        transport: str,
        timeout: float,
        now: datetime | None,
    ) -> AsyncDataPlaneSession:
        try:
            peer_pub = _extract_ed25519_peer_sign_pub(stream.peer_cert_der())
            # Pre-auth attestation fetch: NEVER attach Authorization before verification passes.
            status, _headers, body = await stream.request("GET", "/v1/data-plane/attestation", host, {}, timeout=timeout)
            if status != 200:
                raise SealingError(f"data plane: attestation endpoint returned HTTP {status}")
            att = json.loads(body.decode("utf-8"))
            verify_data_plane_attestation(
                att,
                box_id=box_id,
                org_id=org_id,
                tls_peer_sign_pub=peer_pub,
                roots=org_roots,
                lost_marks=lost_marks,
                now=now,
            )
            return cls(stream, host, box_id=box_id, org_id=org_id, sandbox_id=sandbox_id, token=token, transport=transport)
        except Exception:
            await stream.close()
            raise

    @classmethod
    async def connect_direct(
        cls,
        *,
        endpoint: str,
        box_id: str,
        org_id: str,
        sandbox_id: str,
        token: str,
        org_roots: Sequence[str],
        lost_marks: Mapping[str, str] | None = None,
        timeout: float = 15.0,
        now: datetime | None = None,
    ) -> AsyncDataPlaneSession:
        hostname, port, netloc = _validate_direct_endpoint(endpoint)
        deadline = time.monotonic() + timeout
        ctx = _make_client_tls_ctx()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(hostname, port, ssl=ctx, server_hostname=f"{box_id}.box.agental.internal"),
            timeout=timeout,
        )
        remaining = max(0.1, deadline - time.monotonic())
        return await cls._verify(
            _AsyncStream(reader=reader, writer=writer),
            netloc,
            box_id=box_id,
            org_id=org_id,
            sandbox_id=sandbox_id,
            token=token,
            org_roots=org_roots,
            lost_marks=lost_marks,
            transport="direct",
            timeout=remaining,
            now=now,
        )

    @classmethod
    async def connect_via_hub(
        cls,
        *,
        relay: SandboxE2ERelay,
        box_id: str,
        org_id: str,
        sandbox_id: str,
        token: str,
        org_roots: Sequence[str],
        lost_marks: Mapping[str, str] | None = None,
        timeout: float = 15.0,
        now: datetime | None = None,
    ) -> AsyncDataPlaneSession:
        url = _validate_relay_url(relay.url)
        if relay.subprotocol and relay.subprotocol != E2E_GUEST_SUBPROTOCOL:
            raise AgentalError(f"Unexpected E2E relay subprotocol: {relay.subprotocol!r}")
        deadline = time.monotonic() + timeout
        ws = await _ws.aconnect(url, subprotocols=[Subprotocol(E2E_GUEST_SUBPROTOCOL)], max_size=None, open_timeout=timeout, close_timeout=5.0)
        try:
            if ws.subprotocol != E2E_GUEST_SUBPROTOCOL:
                raise AgentalError(f"E2E relay negotiated unexpected subprotocol: {ws.subprotocol!r}")
            await ws.send(json.dumps({"type": "auth", "ticket": relay.ticket}))
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AgentalError("E2E relay handshake timed out")
            try:
                ready_raw = await asyncio.wait_for(ws.recv(), timeout=rem)
            except ConnectionClosed as exc:
                raise AgentalError("E2E relay closed during handshake") from exc
            if not isinstance(ready_raw, str):
                raise AgentalError("E2E relay sent binary data before ready frame")
            ready_msg = json.loads(ready_raw)
            if not isinstance(ready_msg, dict) or ready_msg.get("type") != "ready":
                raise AgentalError("E2E relay refused handshake")

            ctx = _make_client_tls_ctx()
            incoming = ssl.MemoryBIO()
            outgoing = ssl.MemoryBIO()
            ssl_obj = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=f"{box_id}.box.agental.internal")
            while True:
                try:
                    ssl_obj.do_handshake()
                    out = outgoing.read()
                    if out:
                        await ws.send(out)
                    break
                except ssl.SSLWantReadError:
                    out = outgoing.read()
                    if out:
                        await ws.send(out)
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise AgentalError("E2E data-plane TLS 1.3 handshake timed out")
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=rem)
                    except ConnectionClosed as exc:
                        raise AgentalError("E2E relay closed during TLS 1.3 handshake") from exc
                    if not isinstance(raw, bytes) or not raw:
                        raise AgentalError("Unexpected frame during TLS 1.3 handshake")
                    incoming.write(raw)
        except Exception:
            await ws.close()
            raise
        host = f"{box_id}.box.agental.internal"
        remaining = max(0.1, deadline - time.monotonic())
        return await cls._verify(
            _AsyncStream(ws=ws, ssl_obj=ssl_obj, incoming=incoming, outgoing=outgoing),
            host,
            box_id=box_id,
            org_id=org_id,
            sandbox_id=sandbox_id,
            token=token,
            org_roots=org_roots,
            lost_marks=lost_marks,
            transport="e2e",
            timeout=remaining,
            now=now,
        )

    def _auth_headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        out = {"Authorization": f"Bearer {self._token}"}
        if extra:
            out.update(extra)
        return out

    async def exec(self, command: str | Sequence[str], *, env: Mapping[str, str] | None = None, timeout: float = 60.0) -> ExecResult:
        argv = ["sh", "-c", command] if isinstance(command, str) else list(command)
        payload: dict[str, Any] = {"command": argv, "timeoutMs": int(timeout * 1000)}
        if env:
            payload["env"] = dict(env)
        status, _headers, body = await self._stream.request(
            "POST",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/exec",
            self._host,
            self._auth_headers({"Content-Type": "application/json"}),
            json.dumps(payload).encode("utf-8"),
            timeout=timeout + 15.0,
        )
        if status != 200:
            _raise_for_status(status, body)
        return _decode_exec_result(body)

    async def read_file(self, path: str) -> bytes:
        status, _headers, body = await self._stream.request(
            "GET",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/files?path={quote(path, safe='')}",
            self._host,
            self._auth_headers(),
        )
        if status != 200:
            _raise_for_status(status, body)
        return body

    async def write_file(self, path: str, content: bytes | str) -> None:
        data = content.encode("utf-8") if isinstance(content, str) else content
        status, _headers, body = await self._stream.request(
            "PUT",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/files?path={quote(path, safe='')}",
            self._host,
            self._auth_headers({"Content-Type": "application/octet-stream"}),
            data,
        )
        if status not in (200, 204):
            _raise_for_status(status, body)

    async def delete_file(self, path: str) -> None:
        status, _headers, body = await self._stream.request(
            "DELETE",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/files?path={quote(path, safe='')}",
            self._host,
            self._auth_headers(),
        )
        if status not in (200, 204):
            _raise_for_status(status, body)

    async def list_folder(self, path: str = ".") -> Any:
        status, _headers, body = await self._stream.request(
            "GET",
            f"/dp/v1/sandboxes/{quote(self.sandbox_id, safe='')}/guest/v1/folder?path={quote(path, safe='')}",
            self._host,
            self._auth_headers(),
        )
        if status != 200:
            _raise_for_status(status, body)
        return json.loads(body.decode("utf-8"))

    async def close(self) -> None:
        await self._stream.close()


__all__ = [
    "AsyncDataPlaneSession",
    "DataPlaneSession",
    "E2E_GUEST_SUBPROTOCOL",
    "GUEST_FRAME_ERROR",
    "GUEST_FRAME_EXIT",
    "GUEST_FRAME_HEARTBEAT",
    "GUEST_FRAME_LEAVING",
    "GUEST_FRAME_SKIP",
    "GUEST_FRAME_STARTED",
    "GUEST_FRAME_STDERR",
    "GUEST_FRAME_STDOUT",
    "GuestFrame",
    "GuestFrameDecoder",
    "decode_guest_frames",
    "verify_data_plane_attestation",
]
