"""Minimal Python client library for MacGate Wire Protocol v1."""

from __future__ import annotations

import array
import json
import mmap
import os
import socket
import struct
import time
from pathlib import Path
from typing import Any

try:
    from loguru import logger  # type: ignore[import-not-found]
except ImportError:
    class _FallbackLogger:
        def debug(self, msg: str) -> None:
            pass

        def info(self, msg: str) -> None:
            print(f"[INFO] {msg}")

        def warning(self, msg: str) -> None:
            print(f"[WARN] {msg}")

        def error(self, msg: str) -> None:
            print(f"[ERROR] {msg}")

    logger = _FallbackLogger()  # type: ignore[assignment]

DEFAULT_APP_SUPPORT = Path.home() / "Library" / "Application Support" / "mac-gate"
RING_MAGIC = b"MGRING01"
RING_VERSION = 1
RING_HEADER_BYTES = 4096
SLOT_META_OFFSET = 64
SLOT_META_STRIDE = 64
MAX_RECV_CHUNK = 65536
_FD_CMSG_SPACE = socket.CMSG_SPACE(struct.calcsize("i"))


def default_socket_path() -> str:
    env = os.environ.get("MAC_GATE_SOCKET", "").strip()
    if env:
        return env
    return str(DEFAULT_APP_SUPPORT / "gate.sock")


def default_token() -> str | None:
    env = os.environ.get("MAC_GATE_TOKEN", "").strip()
    if env:
        return env
    token_path = DEFAULT_APP_SUPPORT / "token"
    try:
        raw = token_path.read_text(encoding="utf-8").strip()
        return raw or None
    except OSError:
        return None


def monotonic_uptime_ns() -> int:
    """Return nanoseconds matching macOS CLOCK_UPTIME_RAW / DispatchTime uptime."""
    clock = getattr(time, "CLOCK_UPTIME_RAW", None)
    if clock is not None:
        return time.clock_gettime_ns(clock)
    return time.monotonic_ns()


class MacGateRPCError(RuntimeError):
    """Raised when MacGate returns ok=false."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


class MacGateClient:
    """Context-managed AF_UNIX client supporting SCM_RIGHTS FD passing."""

    def __init__(
        self,
        socket_path: str | None = None,
        token: str | None = None,
        use_token: bool = True,
        timeout: float = 30.0,
    ) -> None:
        self.socket_path = socket_path or default_socket_path()
        if not use_token:
            self.token: str | None = None
        elif token is not None:
            self.token = token.strip() or None
        else:
            self.token = default_token()
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._buffer = bytearray()
        self._next_id = 1

    def connect(self) -> "MacGateClient":
        if self._sock is not None:
            return self
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self._sock = sock
        self._buffer.clear()
        return self

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
                self._buffer.clear()

    def __enter__(self) -> "MacGateClient":
        return self.connect()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _require_sock(self) -> socket.socket:
        if self._sock is None:
            return self.connect()._sock  # type: ignore[return-value]
        return self._sock

    def _recv_with_fd(self) -> tuple[bytes, int | None]:
        sock = self._require_sock()
        data, ancdata, _flags, _addr = sock.recvmsg(MAX_RECV_CHUNK, _FD_CMSG_SPACE)
        received_fd: int | None = None
        for cmsg_level, cmsg_type, cmsg_data in ancdata:
            if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                fds = array.array("i")
                usable = len(cmsg_data) - (len(cmsg_data) % fds.itemsize)
                if usable > 0:
                    fds.frombytes(cmsg_data[:usable])
                    for fd in fds:
                        if received_fd is None:
                            received_fd = fd
                        else:
                            os.close(fd)
        return data, received_fd

    def _read_line_and_fd(self, capture_fd: bool = True) -> tuple[bytes, int | None]:
        received_fd: int | None = None
        while True:
            nl = self._buffer.find(b"\n")
            if nl != -1:
                line = bytes(self._buffer[:nl])
                del self._buffer[: nl + 1]
                return line, received_fd

            if capture_fd and received_fd is None:
                chunk, fd = self._recv_with_fd()
                if fd is not None:
                    received_fd = fd
            else:
                chunk = self._require_sock().recv(MAX_RECV_CHUNK)

            if not chunk:
                if received_fd is not None:
                    os.close(received_fd)
                raise ConnectionError("MacGate closed the socket before sending a complete line")
            self._buffer.extend(chunk)

    def _read_exact(self, length: int) -> bytes:
        if length <= 0:
            return b""
        out = bytearray()
        if self._buffer:
            take = min(length, len(self._buffer))
            out.extend(self._buffer[:take])
            del self._buffer[:take]

        sock = self._require_sock()
        while len(out) < length:
            remaining = length - len(out)
            chunk = sock.recv(min(MAX_RECV_CHUNK, remaining))
            if not chunk:
                raise ConnectionError(
                    f"MacGate closed connection after {len(out)}/{length} binary bytes"
                )
            out.extend(chunk)
        return bytes(out)

    def request(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        expect_fd: bool = False,
    ) -> tuple[dict[str, Any], bytes, int | None]:
        """Send one JSON-line request and return (envelope, binary_bytes, fd_or_None)."""
        sock = self._require_sock()
        req_id = self._next_id
        self._next_id += 1

        payload: dict[str, Any] = {
            "id": req_id,
            "op": op,
            "params": params or {},
        }
        if self.token:
            payload["token"] = self.token

        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        sock.sendall(encoded)

        line, received_fd = self._read_line_and_fd(capture_fd=True)
        try:
            envelope = json.loads(line.decode("utf-8"))
        except Exception:
            if received_fd is not None:
                os.close(received_fd)
            raise

        if not isinstance(envelope, dict):
            if received_fd is not None:
                os.close(received_fd)
            raise ValueError(f"Expected JSON object response from MacGate, got {type(envelope).__name__}")

        if not envelope.get("ok", False):
            if received_fd is not None:
                os.close(received_fd)
            err = envelope.get("error") or {}
            raise MacGateRPCError(
                str(err.get("code", "rpc_error")),
                str(err.get("message", "Unknown MacGate error")),
            )

        binary_len = int(envelope.get("binary_len") or 0)
        binary_bytes = self._read_exact(binary_len) if binary_len > 0 else b""

        has_fd = bool(envelope.get("has_fd", False))
        if expect_fd and not has_fd:
            if received_fd is not None:
                os.close(received_fd)
            raise RuntimeError(f"Expected SCM_RIGHTS FD for op={op}, but server sent has_fd=false")
        if has_fd and received_fd is None:
            raise RuntimeError(f"Server reported has_fd=true for op={op}, but no SCM_RIGHTS FD arrived")
        if not has_fd and received_fd is not None:
            logger.warning(f"Closing unexpected SCM_RIGHTS FD for op={op}")
            os.close(received_fd)
            received_fd = None

        return envelope, binary_bytes, received_fd

    def read_event(self, timeout: float | None = None) -> dict[str, Any] | None:
        """Read one NDJSON streaming event line, or None on EOF."""
        sock = self._require_sock()
        prev_timeout = sock.gettimeout()
        try:
            if timeout is not None:
                sock.settimeout(timeout)
            while True:
                nl = self._buffer.find(b"\n")
                if nl != -1:
                    raw = bytes(self._buffer[:nl])
                    del self._buffer[: nl + 1]
                    if not raw.strip():
                        continue
                    return json.loads(raw.decode("utf-8"))
                chunk = sock.recv(MAX_RECV_CHUNK)
                if not chunk:
                    return None
                self._buffer.extend(chunk)
        finally:
            if timeout is not None:
                sock.settimeout(prev_timeout)

    def send_stop(self) -> None:
        """Best-effort request to stop the active stream on this socket."""
        if self._sock is None:
            return
        try:
            msg = (json.dumps({"op": "stream.stop", "params": {}}) + "\n").encode("utf-8")
            self._sock.sendall(msg)
        except OSError:
            pass


class ShmRingReader:
    """Zero-copy read-only mmap viewer for MacGate's shared-memory ring buffer."""

    def __init__(self, fd: int, total_bytes: int) -> None:
        if total_bytes < RING_HEADER_BYTES:
            os.close(fd)
            raise ValueError(f"total_bytes too small for ring header: {total_bytes}")

        self._fd = fd
        self._closed = False
        try:
            self._mm = mmap.mmap(fd, total_bytes, prot=mmap.PROT_READ, flags=mmap.MAP_SHARED)
        except Exception:
            os.close(fd)
            self._fd = -1
            raise

        self.total_bytes = total_bytes
        magic = self._mm[0:8]
        if magic != RING_MAGIC:
            self.close()
            raise ValueError(f"Invalid shm ring magic: {magic!r} (expected {RING_MAGIC!r})")

        version, slots, header_bytes, slot_bytes, pixel_format, _reserved, _latest_seq = (
            struct.unpack_from("<IIIIIIQ", self._mm, 8)
        )
        if version != RING_VERSION:
            self.close()
            raise ValueError(f"Unsupported shm ring version: {version} (expected {RING_VERSION})")
        if slots == 0 or slot_bytes == 0:
            self.close()
            raise ValueError(f"Invalid shm ring geometry: slots={slots}, slot_bytes={slot_bytes}")
        required = header_bytes + slots * slot_bytes
        if required > total_bytes:
            self.close()
            raise ValueError(f"Shm ring truncated: need {required} bytes, got {total_bytes}")

        self.version = version
        self.slots = slots
        self.header_bytes = header_bytes
        self.slot_bytes = slot_bytes
        self.pixel_format = pixel_format

    @property
    def latest_seq(self) -> int:
        if self._closed:
            raise RuntimeError("ShmRingReader is closed")
        return struct.unpack_from("<Q", self._mm, 32)[0]

    def read_slot(self, slot_index: int) -> tuple[dict[str, int], memoryview]:
        """Return (slot_metadata, zero_copy_memoryview) for the given slot index.

        Callers must release the returned memoryview before calling close().
        """
        if self._closed:
            raise RuntimeError("ShmRingReader is closed")
        if slot_index < 0 or slot_index >= self.slots:
            raise IndexError(f"slot_index {slot_index} out of range [0, {self.slots})")

        meta_off = SLOT_META_OFFSET + slot_index * SLOT_META_STRIDE
        seq, ts_ns, width, height, bytes_per_row, byte_len, capture_to_ready_us = (
            struct.unpack_from("<QQIIIII", self._mm, meta_off)
        )
        if byte_len > self.slot_bytes:
            raise ValueError(
                f"Slot {slot_index} byte_len {byte_len} exceeds slot_bytes {self.slot_bytes}"
            )

        pixel_off = self.header_bytes + slot_index * self.slot_bytes
        view = memoryview(self._mm)[pixel_off : pixel_off + byte_len]
        meta = {
            "seq": seq,
            "ts_ns": ts_ns,
            "width": width,
            "height": height,
            "bytes_per_row": bytes_per_row,
            "byte_len": byte_len,
            "capture_to_ready_us": capture_to_ready_us,
        }
        return meta, view

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._mm.close()
        finally:
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1

    def __enter__(self) -> "ShmRingReader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
