from __future__ import annotations

import asyncio
import base64
import json
import socket
import ssl
import struct
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID
from websockets.asyncio.server import serve as ws_serve
from websockets.typing import Subprotocol

from agental import (
    AsyncDataPlaneSession,
    DataPlaneSession,
    E2E_GUEST_SUBPROTOCOL,
    GUEST_FRAME_ERROR,
    GUEST_FRAME_EXIT,
    GUEST_FRAME_HEARTBEAT,
    GUEST_FRAME_STDERR,
    GUEST_FRAME_STDOUT,
    GuestFrameDecoder,
    SandboxE2ERelay,
    SealingError,
    admitting_key_id,
    admitting_key_message,
    certificate_message,
    decode_guest_frames,
    verify_data_plane_attestation,
)
from agental.data_plane import _decode_exec_result
from agental.errors import AgentalConnectionError, AgentalError, ApiError
from agental.sealed import ROOT_PUBLIC_KEYS


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _encode_frame(frame_type: int, payload: bytes | str) -> bytes:
    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    return struct.pack(">BI", frame_type, len(body)) + body


def _make_ed25519() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, _b64u(pub)


def _make_tls_cert(cn: str) -> tuple[str, str, str]:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .sign(priv, algorithm=None)
    )
    key_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return key_pem, cert_pem, _b64u(pub_raw)


def _make_att(box_id: str, org_id: str, sign_pub: str, org_priv: Ed25519PrivateKey, now: datetime) -> dict[str, Any]:
    adm_priv, adm_pub = _make_ed25519()
    adm_raw = adm_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    seal_raw = X25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    adm: dict[str, Any] = {
        "kid": admitting_key_id(adm_raw),
        "owner": org_id,
        "publicKey": adm_pub,
        "signature": "",
    }
    adm["signature"] = _b64u(org_priv.sign(admitting_key_message(adm).encode("utf-8")))
    fmt = lambda dt: dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    cert: dict[str, Any] = {
        "box": box_id,
        "identity": {"sign": sign_pub, "seal": _b64u(seal_raw)},
        "fleet": org_id,
        "admittedAt": fmt(now - timedelta(hours=1)),
        "issuedAt": fmt(now - timedelta(minutes=1)),
        "notAfter": fmt(now + timedelta(days=1)),
        "admittingKid": adm["kid"],
        "signature": "",
    }
    cert["signature"] = _b64u(adm_priv.sign(certificate_message(cert).encode("utf-8")))
    return {
        "boxId": box_id,
        "orgId": org_id,
        "identitySignPub": sign_pub,
        "certificate": cert,
        "admittingKey": adm,
    }


class _MockDataPlaneServer:
    def __init__(self, key_pem: str, cert_pem: str, att: dict[str, Any], token: str) -> None:
        self.att = att
        self.token = token
        self.observed_auth: list[str] = []
        self.files: dict[str, bytes] = {}
        self._tmpdir = tempfile.TemporaryDirectory()
        cert_file = Path(self._tmpdir.name) / "cert.pem"
        key_file = Path(self._tmpdir.name) / "key.pem"
        cert_file.write_text(cert_pem)
        key_file.write_text(key_pem)
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ssl_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        self.ssl_ctx.load_cert_chain(str(cert_file), str(key_file))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, raw_client: socket.socket) -> None:
        try:
            with self.ssl_ctx.wrap_socket(raw_client, server_side=True) as conn:
                buf = bytearray()
                while True:
                    idx = buf.find(b"\r\n\r\n")
                    while idx == -1:
                        chunk = conn.recv(65536)
                        if not chunk:
                            return
                        buf.extend(chunk)
                        idx = buf.find(b"\r\n\r\n")
                    head = bytes(buf[:idx]).decode("utf-8")
                    lines = head.split("\r\n")
                    method, raw_target, _ = lines[0].split(" ", 2)
                    headers: dict[str, str] = {}
                    for line in lines[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            headers[k.strip().lower()] = v.strip()
                    cl = int(headers.get("content-length", "0"))
                    body_start = idx + 4
                    while len(buf) < body_start + cl:
                        chunk = conn.recv(65536)
                        if not chunk:
                            return
                        buf.extend(chunk)
                    body = bytes(buf[body_start : body_start + cl])
                    del buf[: body_start + cl]

                    if "authorization" in headers:
                        self.observed_auth.append(headers["authorization"])

                    def send(status: int, reason: str, payload: bytes = b"", ctype: str = "application/json") -> None:
                        hdr = f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(payload)}\r\nConnection: keep-alive\r\n\r\n"
                        conn.sendall(hdr.encode("utf-8") + payload)

                    if method == "GET" and raw_target == "/v1/data-plane/attestation":
                        send(200, "OK", json.dumps(self.att).encode("utf-8"))
                        continue
                    if headers.get("authorization") != f"Bearer {self.token}":
                        send(401, "Unauthorized", json.dumps({"error": {"code": "unauthorized", "message": "bad"}}).encode("utf-8"))
                        continue
                    parsed = urlsplit(raw_target)
                    qs = parse_qs(parsed.query)
                    if method == "POST" and parsed.path.endswith("/guest/v1/exec"):
                        req = json.loads(body.decode("utf-8"))
                        if req["command"][0] == "cut":
                            # Ends cleanly with no exit frame, as a box does when the sandbox stops mid-command.
                            send(200, "OK", _encode_frame(GUEST_FRAME_STDOUT, "half"), "application/vnd.agental.frames")
                            continue
                        frames = (
                            _encode_frame(GUEST_FRAME_STDOUT, f"ran:{' '.join(req['command'])}")
                            + _encode_frame(GUEST_FRAME_STDERR, "ok-err")
                            + _encode_frame(GUEST_FRAME_EXIT, json.dumps({"code": 0, "timedOut": False, "truncated": False}))
                        )
                        send(200, "OK", frames, "application/vnd.agental.frames")
                    elif method == "PUT" and parsed.path.endswith("/guest/v1/files"):
                        self.files[qs.get("path", [""])[0]] = body
                        send(204, "No Content")
                    elif method == "GET" and parsed.path.endswith("/guest/v1/files"):
                        p = qs.get("path", [""])[0]
                        if p not in self.files:
                            send(404, "Not Found", json.dumps({"error": {"code": "not_found", "message": "missing"}}).encode("utf-8"))
                        else:
                            send(200, "OK", self.files[p], "application/octet-stream")
                    elif method == "DELETE" and parsed.path.endswith("/guest/v1/files"):
                        self.files.pop(qs.get("path", [""])[0], None)
                        send(204, "No Content")
                    elif method == "GET" and parsed.path.endswith("/guest/v1/folder"):
                        send(200, "OK", json.dumps({"entries": [{"name": k} for k in self.files]}).encode("utf-8"))
                    else:
                        send(404, "Not Found")
        except Exception:
            pass

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2)
        self._tmpdir.cleanup()


def test_guest_frame_decoder() -> None:
    data = (
        _encode_frame(GUEST_FRAME_STDOUT, "hello ")
        + _encode_frame(GUEST_FRAME_HEARTBEAT, b"")
        + _encode_frame(GUEST_FRAME_STDERR, "warn")
        + _encode_frame(GUEST_FRAME_EXIT, json.dumps({"code": 0}))
    )
    dec = GuestFrameDecoder()
    frames = []
    for i in range(0, len(data), 3):
        frames.extend(dec.push(data[i : i + 3]))
    dec.finish()
    assert [f.type for f in frames] == [GUEST_FRAME_STDOUT, GUEST_FRAME_HEARTBEAT, GUEST_FRAME_STDERR, GUEST_FRAME_EXIT]
    assert frames[0].payload == b"hello "
    with pytest.raises(AgentalError, match="too large"):
        decode_guest_frames(bytes([1, 0, 2, 0, 0]))
    with pytest.raises(AgentalError, match="Truncated"):
        decode_guest_frames(bytes([1, 0, 0, 0, 5, 65]))


def test_exec_result_never_calls_a_command_without_an_exit_code_a_success() -> None:
    for cut in (b"", _encode_frame(GUEST_FRAME_STDOUT, "half")):
        with pytest.raises(AgentalConnectionError, match="before the command said what it exited with"):
            _decode_exec_result(cut)
    for payload in ("{}", '{"code":null}', '{"code":"0"}', '{"code":false}', "null"):
        with pytest.raises(AgentalError, match="no valid exit code"):
            _decode_exec_result(_encode_frame(GUEST_FRAME_EXIT, payload))
    failed = _encode_frame(GUEST_FRAME_ERROR, '{"code":"spawn_failed","message":"no such file"}') + _encode_frame(GUEST_FRAME_EXIT, '{"code":127}')
    with pytest.raises(ApiError, match="no such file"):
        _decode_exec_result(failed)

    # A signal and a timeout keep the exit codes the guest gives them.
    assert _decode_exec_result(_encode_frame(GUEST_FRAME_EXIT, '{"code":137,"signal":9}')).exit_code == 137
    late = _decode_exec_result(_encode_frame(GUEST_FRAME_EXIT, '{"code":124,"timedOut":true}'))
    assert (late.exit_code, late.stderr) == (124, "command timed out\n")


def test_verify_data_plane_attestation_chain_and_failures() -> None:
    now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    org_priv, org_pub = _make_ed25519()
    _, leaf_pub = _make_ed25519()
    box_id = "box_0123456789abcdef"
    org_id = "org_acme"
    att = _make_att(box_id, org_id, leaf_pub, org_priv, now)

    verify_data_plane_attestation(att, box_id=box_id, org_id=org_id, tls_peer_sign_pub=leaf_pub, roots=[org_pub], now=now)

    with pytest.raises(SealingError):
        verify_data_plane_attestation(att, box_id="box_fedcba9876543210", org_id=org_id, tls_peer_sign_pub=leaf_pub, roots=[org_pub], now=now)
    with pytest.raises(SealingError):
        verify_data_plane_attestation(att, box_id=box_id, org_id="org_other", tls_peer_sign_pub=leaf_pub, roots=[org_pub], now=now)
    with pytest.raises(SealingError):
        verify_data_plane_attestation(att, box_id=box_id, org_id=org_id, tls_peer_sign_pub=_make_ed25519()[1], roots=[org_pub], now=now)
    with pytest.raises(SealingError):
        verify_data_plane_attestation(att, box_id=box_id, org_id=org_id, tls_peer_sign_pub=leaf_pub, roots=[_make_ed25519()[1]], now=now)
    if ROOT_PUBLIC_KEYS:
        with pytest.raises(SealingError, match="agental's root key"):
            verify_data_plane_attestation(att, box_id=box_id, org_id=org_id, tls_peer_sign_pub=leaf_pub, roots=list(ROOT_PUBLIC_KEYS), now=now)
    with pytest.raises(SealingError):
        verify_data_plane_attestation(att, box_id=box_id, org_id=org_id, tls_peer_sign_pub=leaf_pub, roots=[org_pub], now=now + timedelta(days=5))


def test_sync_direct_tls13_and_preauth_refusal() -> None:
    now = datetime.now(timezone.utc)
    org_priv, org_pub = _make_ed25519()
    box_id = "box_0123456789abcdef"
    org_id = "org_acme"
    sbx_id = "sbx_0123456789abcdef"
    token = "agcap1.py-direct-token"
    key_pem, cert_pem, sign_pub = _make_tls_cert(f"{box_id}.box.agental.internal")
    att = _make_att(box_id, org_id, sign_pub, org_priv, now)
    srv = _MockDataPlaneServer(key_pem, cert_pem, att, token)
    try:
        with DataPlaneSession.connect_direct(
            endpoint=f"https://127.0.0.1:{srv.port}",
            box_id=box_id,
            org_id=org_id,
            sandbox_id=sbx_id,
            token=token,
            org_roots=[org_pub],
            now=now,
        ) as session:
            res = session.exec(["echo", "py-direct"])
            assert res.stdout == "ran:echo py-direct"
            assert res.exit_code == 0
            with pytest.raises(AgentalConnectionError):
                session.exec(["cut"])
            session.write_file("a.txt", b"secret")
            assert session.read_file("a.txt") == b"secret"
            assert session.list_folder(".") == {"entries": [{"name": "a.txt"}]}
            session.delete_file("a.txt")

        rogue_srv = _MockDataPlaneServer(key_pem, cert_pem, att, token)
        try:
            with pytest.raises(SealingError):
                DataPlaneSession.connect_direct(
                    endpoint=f"https://127.0.0.1:{rogue_srv.port}",
                    box_id=box_id,
                    org_id=org_id,
                    sandbox_id=sbx_id,
                    token=token,
                    org_roots=[_make_ed25519()[1]],
                    now=now,
                )
            assert rogue_srv.observed_auth == []
        finally:
            rogue_srv.close()
    finally:
        srv.close()


def test_async_direct_and_e2e_ws_relay() -> None:
    now = datetime.now(timezone.utc)
    org_priv, org_pub = _make_ed25519()
    box_id = "box_0123456789abcdef"
    org_id = "org_acme"
    sbx_id = "sbx_0123456789abcdef"
    token = "agcap1.py-e2e-token"
    key_pem, cert_pem, sign_pub = _make_tls_cert(f"{box_id}.box.agental.internal")
    att = _make_att(box_id, org_id, sign_pub, org_priv, now)
    srv = _MockDataPlaneServer(key_pem, cert_pem, att, token)

    async def run() -> None:
        async with await AsyncDataPlaneSession.connect_direct(
            endpoint=f"https://127.0.0.1:{srv.port}",
            box_id=box_id,
            org_id=org_id,
            sandbox_id=sbx_id,
            token=token,
            org_roots=[org_pub],
            now=now,
        ) as session:
            assert (await session.exec(["echo", "py-async-direct"])).stdout == "ran:echo py-async-direct"
            with pytest.raises(AgentalConnectionError):
                await session.exec(["cut"])

        async def relay_handler(ws: Any) -> None:
            auth_raw = await ws.recv()
            msg = json.loads(auth_raw)
            assert msg == {"type": "auth", "ticket": "age2e1.py-ticket"}
            reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
            await ws.send(json.dumps({"type": "ready"}))

            async def ws_to_tcp() -> None:
                async for data in ws:
                    if isinstance(data, bytes):
                        writer.write(data)
                        await writer.drain()
                writer.close()

            async def tcp_to_ws() -> None:
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    await ws.send(chunk)

            t1 = asyncio.create_task(ws_to_tcp())
            t2 = asyncio.create_task(tcp_to_ws())
            await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            t1.cancel()
            t2.cancel()
            writer.close()

        async with ws_serve(relay_handler, "127.0.0.1", 0, subprotocols=[Subprotocol(E2E_GUEST_SUBPROTOCOL)]) as ws_server:
            ws_port = ws_server.sockets[0].getsockname()[1]
            relay = SandboxE2ERelay(
                url=f"ws://127.0.0.1:{ws_port}/e2e-guest",
                subprotocol=E2E_GUEST_SUBPROTOCOL,
                ticket="age2e1.py-ticket",
                expires_at="2026-12-20T12:01:00Z",
            )
            async with await AsyncDataPlaneSession.connect_via_hub(
                relay=relay,
                box_id=box_id,
                org_id=org_id,
                sandbox_id=sbx_id,
                token=token,
                org_roots=[org_pub],
                now=now,
            ) as session:
                res = await session.exec(["echo", "py-e2e-ok"])
                assert res.stdout == "ran:echo py-e2e-ok"
                await session.write_file("e2e.txt", b"opaque")
                assert await session.read_file("e2e.txt") == b"opaque"

    try:
        asyncio.run(run())
    finally:
        srv.close()


def test_url_validation_rejects_path_and_bare_at() -> None:
    with pytest.raises(AgentalError, match="must not contain a path"):
        DataPlaneSession.connect_direct(
            endpoint="https://127.0.0.1:8443/subpath",
            box_id="box_0123456789abcdef",
            org_id="org_acme",
            sandbox_id="sbx_0123456789abcdef",
            token="agcap1.tok",
            org_roots=["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
        )

    relay = SandboxE2ERelay(
        url="wss://@evil.example/e2e-guest",
        subprotocol=E2E_GUEST_SUBPROTOCOL,
        ticket="age2e1.mock",
        expires_at="2026-12-20T12:01:00Z",
    )
    with pytest.raises(AgentalError, match="must not contain userinfo"):
        DataPlaneSession.connect_via_hub(
            relay=relay,
            box_id="box_0123456789abcdef",
            org_id="org_acme",
            sandbox_id="sbx_0123456789abcdef",
            token="agcap1.tok",
            org_roots=["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
        )

    org_priv, org_pub = _make_ed25519()
    _k, _c, sign_pub = _make_tls_cert("box_0123456789abcdef.box.agental.internal")
    att = _make_att("box_0123456789abcdef", "agental", sign_pub, org_priv, datetime.now(timezone.utc))
    with pytest.raises(SealingError, match="non-org group"):
        verify_data_plane_attestation(
            att,
            box_id="box_0123456789abcdef",
            org_id="agental",
            tls_peer_sign_pub=sign_pub,
            roots=[org_pub],
        )
