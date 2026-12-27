#!/usr/bin/env python3
"""Zero-dependency cross-platform CLI and dynamic MCP stdio server for MacGate.

Supports both HTTPS/HTTP (Tailscale Serve / loopback bridge) and local AF_UNIX sockets.
Uses only the Python 3 standard library (Python 3.10+) so it runs cleanly on Linux and macOS.
"""

from __future__ import annotations

import base64
import concurrent.futures
import dataclasses
import json
import math
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MAX_RECV_CHUNK = 65536
MAX_HTTP_RESPONSE_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
DEFAULT_TAILSCALE_PORT = 9443
HEALTH_PROBE_TIMEOUT_S = 1.2
CLIENT_CONFIG_PATH = Path.home() / ".config" / "mac-gate" / "client.json"
DEFAULT_APP_SUPPORT = Path.home() / "Library" / "Application Support" / "mac-gate"
LOCAL_SOCKET_PATH = DEFAULT_APP_SUPPORT / "gate.sock"
LOCAL_TOKEN_PATH = DEFAULT_APP_SUPPORT / "token"
VERSION = "0.2.0"

FULL_PARENT_SCOPES = frozenset({"camera", "screen", "audio", "ax"})


class MacGateError(RuntimeError):
    """Base error for MacGate client operations."""


class MacGateUsageError(MacGateError):
    """CLI argument or usage error (exit code 2)."""


class MacGateRPCError(MacGateError):
    """Raised when MacGate returns ok=false or an HTTP error response."""

    def __init__(self, code: str, message: str, status: int | None = None) -> None:
        self.code = code
        self.message = message
        self.status = status
        prefix = f"HTTP {status} " if status is not None else ""
        super().__init__(f"{prefix}{code}: {message}")


@dataclasses.dataclass
class ResolvedEndpoint:
    kind: str  # "http" or "unix"
    target: str  # base URL (no trailing slash) or socket path
    token: str | None = None
    source: str = "unknown"  # "flag", "env", "config", "local", "tailscale"
    node_name: str | None = None
    host_name: str | None = None

    @property
    def transport_label(self) -> str:
        if self.kind == "unix":
            return "Unix socket"
        parsed = urllib.parse.urlparse(self.target)
        host = (parsed.hostname or "").lower()
        if parsed.scheme == "https" and host.endswith(".ts.net"):
            return "Tailscale HTTPS"
        if parsed.scheme == "https":
            return "HTTPS"
        return "HTTP bridge"


def _normalize_url(raw: str) -> str:
    url = raw.strip().rstrip("/")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise MacGateUsageError(f"Invalid MacGate URL (must be http:// or https://): {raw!r}")
    return url


def _load_client_config(path: Path | None = None) -> dict[str, Any]:
    target = CLIENT_CONFIG_PATH if path is None else path
    if not target.is_file():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        print(f"[macgate] warning: failed to read {target}: {exc}", file=sys.stderr)
        return {}


def _read_local_token() -> str | None:
    try:
        raw = LOCAL_TOKEN_PATH.read_text(encoding="utf-8").strip()
        return raw or None
    except OSError:
        return None


def _probe_health(url: str, timeout: float = HEALTH_PROBE_TIMEOUT_S) -> dict[str, Any] | None:
    try:
        normalized = _normalize_url(url)
    except MacGateUsageError:
        return None
    health_url = f"{normalized}/v1/health"
    req = urllib.request.Request(
        health_url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": f"macgate/{VERSION}"},
    )
    context = ssl.create_default_context() if normalized.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            if resp.status != 200:
                return None
            raw = resp.read(65536)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and data.get("ok") is True and data.get("service") == "mac-gate":
                return data
    except Exception:
        return None
    return None


def _tailscale_online_peers() -> list[dict[str, str]]:
    try:
        proc = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        status = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    if not isinstance(status, dict):
        return []

    peers_obj = status.get("Peer") or {}
    if not isinstance(peers_obj, dict):
        return []

    results: list[dict[str, str]] = []
    for peer in peers_obj.values():
        if not isinstance(peer, dict):
            continue
        if not peer.get("Online", False):
            continue
        dns = str(peer.get("DNSName") or "").strip().rstrip(".")
        if not dns:
            continue
        hostname = str(peer.get("HostName") or dns.split(".")[0]).strip()
        os_name = str(peer.get("OS") or "").strip()
        results.append(
            {
                "dns_name": dns,
                "host_name": hostname,
                "os": os_name,
                "url": f"https://{dns}:{DEFAULT_TAILSCALE_PORT}",
            }
        )
    return results


def _discover_tailscale_macgate_nodes(timeout: float = HEALTH_PROBE_TIMEOUT_S) -> list[dict[str, Any]]:
    peers = _tailscale_online_peers()
    if not peers:
        return []

    found: list[dict[str, Any]] = []

    def _check(peer: dict[str, str]) -> dict[str, Any] | None:
        health = _probe_health(peer["url"], timeout=timeout)
        if health is None:
            return None
        return {
            "name": peer["host_name"],
            "host_name": str(health.get("host_name") or peer["host_name"]),
            "dns_name": peer["dns_name"],
            "os": peer["os"],
            "url": peer["url"],
            "version": str(health.get("version") or ""),
            "transport": "tailscale_https",
            "source": "tailscale",
            "reachable": True,
        }

    max_workers = min(16, max(1, len(peers)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for item in pool.map(_check, peers):
            if item is not None:
                found.append(item)
    found.sort(key=lambda x: str(x.get("host_name") or x.get("name") or "").lower())
    return found


def _match_config_node(cfg: dict[str, Any], name: str) -> tuple[str, dict[str, Any]] | None:
    nodes = cfg.get("nodes")
    if not isinstance(nodes, dict):
        return None
    if name in nodes and isinstance(nodes[name], dict):
        return name, nodes[name]
    lowered = name.lower()
    for key, val in nodes.items():
        if isinstance(key, str) and key.lower() == lowered and isinstance(val, dict):
            return key, val
    return None


def _endpoint_from_config_entry(
    entry: dict[str, Any],
    node_name: str | None,
    explicit_token: str | None,
    no_token: bool,
) -> ResolvedEndpoint | None:
    cfg_url = str(entry.get("url") or "").strip()
    cfg_socket = str(entry.get("socket") or "").strip()
    cfg_token = str(entry.get("token") or "").strip() or None

    if cfg_url:
        token = None if no_token else (explicit_token or cfg_token)
        return ResolvedEndpoint(
            kind="http",
            target=_normalize_url(cfg_url),
            token=token,
            source="config",
            node_name=node_name,
        )
    if cfg_socket:
        expanded = os.path.expanduser(cfg_socket)
        token = None if no_token else (explicit_token or cfg_token or _read_local_token())
        return ResolvedEndpoint(
            kind="unix",
            target=expanded,
            token=token,
            source="config",
            node_name=node_name,
        )
    return None


def resolve_endpoint(
    url_override: str | None = None,
    socket_override: str | None = None,
    host_override: str | None = None,
    token_override: str | None = None,
    no_token: bool = False,
) -> ResolvedEndpoint:
    """Resolve the target MacGate endpoint using Phase 3 Client Discovery Order."""
    env_token = os.environ.get("MAC_GATE_TOKEN", "").strip() or None
    explicit_token = None if no_token else ((token_override.strip() if token_override else None) or env_token)

    # 1. Explicit --url or MAC_GATE_URL -> HTTPS/HTTP
    raw_url = (url_override or "").strip() or os.environ.get("MAC_GATE_URL", "").strip()
    if raw_url:
        return ResolvedEndpoint(
            kind="http",
            target=_normalize_url(raw_url),
            token=explicit_token,
            source="flag" if url_override else "env",
        )

    # 2. Explicit --socket or MAC_GATE_SOCKET -> Unix socket
    raw_socket = (socket_override or "").strip() or os.environ.get("MAC_GATE_SOCKET", "").strip()
    if raw_socket:
        expanded = os.path.expanduser(raw_socket)
        token = None if no_token else (explicit_token or _read_local_token())
        return ResolvedEndpoint(
            kind="unix",
            target=expanded,
            token=token,
            source="flag" if socket_override else "env",
        )

    cfg = _load_client_config()

    # 3. If --host NAME is set: check client.json nodes[NAME], else probe Tailscale peer matching NAME
    if host_override and host_override.strip():
        host_name = host_override.strip()
        matched = _match_config_node(cfg, host_name)
        if matched is not None:
            key, entry = matched
            ep = _endpoint_from_config_entry(entry, key, explicit_token, no_token)
            if ep is not None:
                return ep

        target_lower = host_name.lower()
        candidates = [
            p
            for p in _tailscale_online_peers()
            if p["host_name"].lower() == target_lower
            or p["dns_name"].lower() == target_lower
            or p["dns_name"].split(".")[0].lower() == target_lower
            or target_lower in p["host_name"].lower()
            or target_lower in p["dns_name"].lower()
        ]
        # Prefer exact matches over substring matches
        candidates.sort(
            key=lambda p: (
                0
                if (
                    p["host_name"].lower() == target_lower
                    or p["dns_name"].lower() == target_lower
                    or p["dns_name"].split(".")[0].lower() == target_lower
                )
                else 1,
                p["host_name"].lower(),
            )
        )
        for peer in candidates:
            health = _probe_health(peer["url"], timeout=HEALTH_PROBE_TIMEOUT_S)
            if health is not None:
                return ResolvedEndpoint(
                    kind="http",
                    target=peer["url"],
                    token=explicit_token,
                    source="tailscale",
                    node_name=peer["host_name"],
                    host_name=str(health.get("host_name") or peer["host_name"]),
                )
        raise MacGateError(
            f"Could not find MacGate host matching {host_name!r} in {CLIENT_CONFIG_PATH} or online Tailscale peers."
        )

    # 4. If local ~/Library/Application Support/mac-gate/gate.sock exists -> Unix socket
    if LOCAL_SOCKET_PATH.exists():
        token = None if no_token else (explicit_token or _read_local_token())
        return ResolvedEndpoint(
            kind="unix",
            target=str(LOCAL_SOCKET_PATH),
            token=token,
            source="local",
            node_name="local",
        )

    # 5. ~/.config/mac-gate/client.json (default_node + nodes map, OR top-level url/socket/token)
    if cfg:
        nodes = cfg.get("nodes")
        default_node = str(cfg.get("default_node") or "").strip()
        if isinstance(nodes, dict) and nodes:
            chosen_key: str | None = None
            chosen_entry: dict[str, Any] | None = None
            if default_node:
                matched = _match_config_node(cfg, default_node)
                if matched is not None:
                    chosen_key, chosen_entry = matched
            if chosen_entry is None and len(nodes) == 1:
                only_key = next(iter(nodes.keys()))
                if isinstance(nodes[only_key], dict):
                    chosen_key = str(only_key)
                    chosen_entry = nodes[only_key]
            if chosen_entry is not None:
                ep = _endpoint_from_config_entry(chosen_entry, chosen_key, explicit_token, no_token)
                if ep is not None:
                    return ep
        ep = _endpoint_from_config_entry(cfg, default_node or None, explicit_token, no_token)
        if ep is not None:
            return ep

    # 6. Live Tailscale peer discovery
    discovered = _discover_tailscale_macgate_nodes(timeout=HEALTH_PROBE_TIMEOUT_S)
    if discovered:
        first = discovered[0]
        return ResolvedEndpoint(
            kind="http",
            target=str(first["url"]),
            token=explicit_token,
            source="tailscale",
            node_name=str(first.get("name") or ""),
            host_name=str(first.get("host_name") or ""),
        )

    raise MacGateError(
        "No MacGate node found. Pass --url / --socket / --host, set MAC_GATE_URL / MAC_GATE_SOCKET, "
        f"configure {CLIENT_CONFIG_PATH}, or expose a Mac on Tailscale Serve port {DEFAULT_TAILSCALE_PORT}."
    )


def _read_bounded_http_body(resp: Any, limit: int = MAX_HTTP_RESPONSE_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(MAX_RECV_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise MacGateError(f"HTTP response exceeded {limit} byte safety limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_http_error(status: int, raw: bytes) -> MacGateRPCError:
    if raw:
        try:
            body = json.loads(raw.decode("utf-8"))
            if isinstance(body, dict):
                err = body.get("error") or {}
                if isinstance(err, dict) and (err.get("code") or err.get("message")):
                    return MacGateRPCError(
                        str(err.get("code") or f"http_{status}"),
                        str(err.get("message") or f"HTTP {status}"),
                        status=status,
                    )
        except Exception:
            pass
    text = raw.decode("utf-8", errors="replace").strip()
    return MacGateRPCError(f"http_{status}", text or f"HTTP {status}", status=status)


class MacGateUniversalClient:
    """Unified client for both HTTP(S) bridge and AF_UNIX MacGate transports."""

    def __init__(self, endpoint: ResolvedEndpoint, timeout: float = 30.0) -> None:
        self.endpoint = endpoint
        self.timeout = timeout

    def health(self, timeout: float = 3.0) -> dict[str, Any]:
        if self.endpoint.kind == "http":
            res = _probe_health(self.endpoint.target, timeout=timeout)
            if res is None:
                raise MacGateError(f"Health probe failed for {self.endpoint.target}/v1/health")
            return res
        # Unix socket: derive from status
        raw, _ = self.request("status", timeout=timeout)
        st = raw if isinstance(raw, dict) else {}
        return {
            "ok": True,
            "service": "mac-gate",
            "host_name": st.get("host_name") or socket.gethostname(),
            "version": st.get("version") or "",
        }

    def request(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> tuple[Any, bytes]:
        eff_timeout = float(self.timeout if timeout is None else timeout)
        if self.endpoint.kind == "http":
            return self._request_http(op, params or {}, eff_timeout)
        return self._request_unix(op, params or {}, eff_timeout)

    def _request_http(self, op: str, params: dict[str, Any], timeout: float) -> tuple[Any, bytes]:
        base = _normalize_url(self.endpoint.target)
        url = f"{base}/v1/rpc"
        body = json.dumps({"op": op, "params": params}, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "*/*",
            "User-Agent": f"macgate/{VERSION}",
        }
        if self.endpoint.token:
            headers["Authorization"] = f"Bearer {self.endpoint.token}"

        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        context = ssl.create_default_context() if base.startswith("https://") else None

        try:
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                raw_body = _read_bounded_http_body(resp)
                meta_b64 = resp.headers.get("X-MacGate-Result")
                if meta_b64:
                    meta_bytes = base64.b64decode(meta_b64)
                    meta = json.loads(meta_bytes.decode("utf-8"))
                    return meta, raw_body

                if not raw_body:
                    return {}, b""
                envelope = json.loads(raw_body.decode("utf-8"))
                if not isinstance(envelope, dict):
                    raise ValueError(f"Expected JSON object response, got {type(envelope).__name__}")
                if not envelope.get("ok", False):
                    err = envelope.get("error") or {}
                    raise MacGateRPCError(
                        str(err.get("code", "rpc_error")),
                        str(err.get("message", "Unknown MacGate error")),
                        status=resp.status,
                    )
                return envelope.get("result"), b""
        except urllib.error.HTTPError as exc:
            err_body = b""
            try:
                err_body = _read_bounded_http_body(exc, limit=1024 * 1024)
            finally:
                exc.close()
            raise _parse_http_error(exc.code, err_body) from None

    def _request_unix(self, op: str, params: dict[str, Any], timeout: float) -> tuple[Any, bytes]:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        buf = bytearray()
        try:
            sock.settimeout(timeout)
            sock.connect(self.endpoint.target)
            payload: dict[str, Any] = {"id": 1, "op": op, "params": params}
            if self.endpoint.token:
                payload["token"] = self.endpoint.token
            encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
            sock.sendall(encoded)

            while True:
                nl = buf.find(b"\n")
                if nl != -1:
                    line = bytes(buf[:nl])
                    del buf[: nl + 1]
                    break
                chunk = sock.recv(MAX_RECV_CHUNK)
                if not chunk:
                    raise ConnectionError("MacGate closed the socket before sending a response line")
                buf.extend(chunk)

            envelope = json.loads(line.decode("utf-8"))
            if not isinstance(envelope, dict):
                raise ValueError(f"Expected JSON object response, got {type(envelope).__name__}")
            if not envelope.get("ok", False):
                err = envelope.get("error") or {}
                raise MacGateRPCError(
                    str(err.get("code", "rpc_error")),
                    str(err.get("message", "Unknown MacGate error")),
                )

            binary_len = int(envelope.get("binary_len") or 0)
            binary = b""
            if binary_len > 0:
                if binary_len > MAX_HTTP_RESPONSE_BYTES:
                    raise MacGateError(f"Binary response length {binary_len} exceeds safety limit")
                out = bytearray()
                if buf:
                    take = min(binary_len, len(buf))
                    out.extend(buf[:take])
                    del buf[:take]
                while len(out) < binary_len:
                    chunk = sock.recv(min(MAX_RECV_CHUNK, binary_len - len(out)))
                    if not chunk:
                        raise ConnectionError(f"Short binary payload ({len(out)}/{binary_len} bytes)")
                    out.extend(chunk)
                binary = bytes(out)
            return envelope.get("result"), binary
        finally:
            sock.close()


def _scope_allows(granted_scopes: list[str], required: str) -> bool:
    if not granted_scopes:
        return False
    if required == "status":
        return True
    if "*" in granted_scopes or required in granted_scopes:
        return True
    if ":" in required:
        prefix = required.split(":", 1)[0]
        if prefix in FULL_PARENT_SCOPES and prefix in granted_scopes:
            return True
        if required == "files:read" and "files" in granted_scopes:
            return True
    return False


def _perm_granted(permissions: dict[str, Any], key: str) -> bool:
    val = permissions.get(key)
    return isinstance(val, str) and val.lower() == "granted"


def _as_dict(raw: Any) -> dict[str, Any]:
    return raw if isinstance(raw, dict) else {}


def _opt_float(args: dict[str, Any], key: str, default: float) -> float:
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Invalid parameter '{key}': expected a number, got {raw!r}")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError(f"Invalid parameter '{key}': expected a finite number, got {raw!r}")
    return val


def _discover_all_nodes(timeout: float = HEALTH_PROBE_TIMEOUT_S) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    # 1. Local Unix socket
    if LOCAL_SOCKET_PATH.exists():
        sock_str = str(LOCAL_SOCKET_PATH)
        seen_targets.add(sock_str)
        entry: dict[str, Any] = {
            "name": "local",
            "host_name": socket.gethostname(),
            "socket": sock_str,
            "transport": "unix_socket",
            "source": "local",
            "reachable": False,
        }
        try:
            client = MacGateUniversalClient(
                ResolvedEndpoint(kind="unix", target=sock_str, token=_read_local_token(), source="local"),
                timeout=timeout,
            )
            raw_status, _ = client.request("status", timeout=timeout)
            st = _as_dict(raw_status)
            entry["reachable"] = True
            if st.get("host_name"):
                entry["host_name"] = str(st["host_name"])
            if st.get("version"):
                entry["version"] = str(st["version"])
        except Exception as exc:
            entry["error"] = str(exc)
        nodes.append(entry)

    # 2. Configured nodes from client.json
    cfg = _load_client_config()
    default_node = str(cfg.get("default_node") or "").strip()
    cfg_nodes: list[tuple[str, dict[str, Any]]] = []
    raw_nodes = cfg.get("nodes")
    if isinstance(raw_nodes, dict):
        for name, info in raw_nodes.items():
            if isinstance(info, dict):
                cfg_nodes.append((str(name), info))
    elif cfg.get("url") or cfg.get("socket"):
        cfg_nodes.append((default_node or "default", cfg))

    for name, info in cfg_nodes:
        raw_url = str(info.get("url") or "").strip()
        raw_sock = str(info.get("socket") or "").strip()
        if raw_url:
            try:
                norm_url = _normalize_url(raw_url)
            except MacGateUsageError:
                continue
            seen_targets.add(norm_url.lower())
            health = _probe_health(norm_url, timeout=timeout)
            item: dict[str, Any] = {
                "name": name,
                "default": bool(default_node and name.lower() == default_node.lower()),
                "url": norm_url,
                "has_token": bool(str(info.get("token") or "").strip()),
                "transport": "tailscale_https" if ".ts.net" in norm_url.lower() else "http",
                "source": "config",
                "reachable": health is not None,
            }
            if health is not None:
                item["host_name"] = str(health.get("host_name") or name)
                item["version"] = str(health.get("version") or "")
            nodes.append(item)
        elif raw_sock:
            expanded = os.path.expanduser(raw_sock)
            seen_targets.add(expanded)
            nodes.append(
                {
                    "name": name,
                    "default": bool(default_node and name.lower() == default_node.lower()),
                    "socket": expanded,
                    "has_token": bool(str(info.get("token") or "").strip()),
                    "transport": "unix_socket",
                    "source": "config",
                    "reachable": Path(expanded).exists(),
                }
            )

    # 3. Live Tailscale peer discovery
    for peer in _discover_tailscale_macgate_nodes(timeout=timeout):
        url_key = str(peer.get("url") or "").lower()
        if url_key and url_key in seen_targets:
            continue
        seen_targets.add(url_key)
        nodes.append(peer)

    return nodes


# ---------------------------------------------------------------------------
# Dynamic Self-Advertising MCP Server (JSON-RPC 2.0 over stdio)
# ---------------------------------------------------------------------------

def _schema(properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    s: dict[str, Any] = {
        "type": "object",
        "properties": properties or {},
    }
    if required:
        s["required"] = required
    return s


def _annotations(*, read_only: bool, destructive: bool, idempotent: bool) -> dict[str, bool]:
    return {
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
    }


ALL_MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "macgate_status",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "Return MacGate daemon status, caller identity, active streams, and macOS TCC permission states.",
        "inputSchema": _schema(),
    },
    {
        "name": "macgate_camera_list",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "List available video capture devices on the Mac.",
        "inputSchema": _schema(),
    },
    {
        "name": "macgate_camera_snap",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Capture a JPEG snapshot from the Mac camera. Returns an image content block unless output_path is specified.",
        "inputSchema": _schema(
            {
                "device_id": {"type": "string", "description": "Optional AVCaptureDevice unique ID."},
                "quality": {"type": "number", "description": "JPEG quality from 0.1 to 1.0 (default 0.85)."},
                "output_path": {
                    "type": "string",
                    "description": "Optional path to save the JPEG file instead of returning base64.",
                },
            }
        ),
    },
    {
        "name": "macgate_screen_displays",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "List connected displays and visible windows.",
        "inputSchema": _schema(),
    },
    {
        "name": "macgate_screen_snap",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Capture a screenshot of a display or window. Returns an image content block unless output_path is specified.",
        "inputSchema": _schema(
            {
                "display_id": {"type": "integer", "description": "Optional CGDirectDisplayID."},
                "window_id": {"type": "integer", "description": "Optional CGWindowID."},
                "format": {"type": "string", "enum": ["png", "jpeg"], "description": "Output image format (default png)."},
                "quality": {"type": "number", "description": "JPEG quality from 0.1 to 1.0 when format is jpeg."},
                "output_path": {
                    "type": "string",
                    "description": "Optional path to save the image instead of returning base64.",
                },
            }
        ),
    },
    {
        "name": "macgate_audio_devices",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "List available audio input devices on the Mac.",
        "inputSchema": _schema(),
    },
    {
        "name": "macgate_audio_record",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Record microphone or system audio to a 16-bit PCM WAV file and return its path and level metadata.",
        "inputSchema": _schema(
            {
                "source": {"type": "string", "enum": ["mic", "system"], "description": "Audio source (default mic)."},
                "seconds": {"type": "number", "description": "Recording duration in seconds (0.2 to 60, default 3.0)."},
                "sample_rate": {"type": "integer", "description": "Sample rate in Hz (8000 to 48000)."},
                "output_path": {
                    "type": "string",
                    "description": "Optional destination WAV path; defaults to a temp file.",
                },
            }
        ),
    },
    {
        "name": "macgate_ax_focused",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "Inspect the frontmost application, focused window, focused element, and bounded Accessibility UI tree.",
        "inputSchema": _schema(
            {
                "max_depth": {"type": "integer", "description": "Maximum UI tree depth (default 4)."},
                "max_nodes": {"type": "integer", "description": "Maximum UI nodes to return (default 80)."},
            }
        ),
    },
    {
        "name": "macgate_ax_windows",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "List visible windows across running applications via Accessibility.",
        "inputSchema": _schema(
            {
                "max_apps": {"type": "integer", "description": "Maximum running apps to scan (default 20)."},
            }
        ),
    },
    {
        "name": "macgate_ax_click",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Synthesise a mouse click at screen coordinates via CGEvent.",
        "inputSchema": _schema(
            {
                "x": {"type": "number", "description": "Screen X coordinate."},
                "y": {"type": "number", "description": "Screen Y coordinate."},
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "center"],
                    "description": "Mouse button (default left).",
                },
                "clicks": {"type": "integer", "description": "Click count 1 to 3 (default 1)."},
            },
            required=["x", "y"],
        ),
    },
    {
        "name": "macgate_ax_type",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Type UTF-8 text into the focused UI element via CGEvent.",
        "inputSchema": _schema(
            {
                "text": {"type": "string", "description": "Text to type."},
                "delay_ms": {
                    "type": "integer",
                    "description": "Delay between characters in milliseconds (0 to 100).",
                },
            },
            required=["text"],
        ),
    },
    {
        "name": "macgate_ax_hotkey",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Press a keyboard shortcut combo (modifiers: cmd, ctrl, opt, shift).",
        "inputSchema": _schema(
            {
                "key": {"type": "string", "description": "Key name (e.g. a, c, v, return, tab, escape, space)."},
                "modifiers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Modifier names (cmd, ctrl, opt, shift).",
                },
            },
            required=["key"],
        ),
    },
    {
        "name": "macgate_ax_action",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Perform a safe logged Accessibility action (raise window or press button).",
        "inputSchema": _schema(
            {
                "action": {"type": "string", "enum": ["raise", "press"], "description": "Action to perform."},
                "pid": {"type": "integer", "description": "Target process ID."},
                "window_title": {"type": "string", "description": "Window title filter."},
                "role": {"type": "string", "description": "AX role filter (e.g. AXButton)."},
                "title": {"type": "string", "description": "Element title filter."},
            },
            required=["action"],
        ),
    },
    {
        "name": "macgate_automation_run",
        "annotations": _annotations(read_only=False, destructive=True, idempotent=False),
        "description": "Run AppleScript via NSAppleScript and return its output and duration.",
        "inputSchema": _schema(
            {
                "script": {"type": "string", "description": "AppleScript source code."},
                "target_app": {"type": "string", "description": "Optional target application name."},
                "timeout_s": {"type": "number", "description": "Timeout in seconds (1 to 60, default 10)."},
            },
            required=["script"],
        ),
    },
    {
        "name": "macgate_files_list",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "List directory entries on the Mac via MacGate.",
        "inputSchema": _schema(
            {
                "path": {"type": "string", "description": "Directory path to list."},
                "limit": {"type": "integer", "description": "Maximum entries to return (default 200)."},
            },
            required=["path"],
        ),
    },
    {
        "name": "macgate_files_read",
        "annotations": _annotations(read_only=True, destructive=False, idempotent=True),
        "description": "Read a file from the Mac via MacGate. Returns UTF-8 text or base64 with is_base64 indicator.",
        "inputSchema": _schema(
            {
                "path": {"type": "string", "description": "File path to read."},
                "offset": {"type": "integer", "description": "Byte offset to start reading (default 0)."},
                "max_bytes": {"type": "integer", "description": "Maximum bytes to read (default 4194304)."},
            },
            required=["path"],
        ),
    },
    {
        "name": "macgate_pick_file",
        "annotations": _annotations(read_only=False, destructive=False, idempotent=False),
        "description": (
            "Show a native macOS Powerbox file/folder picker (NSOpenPanel) without requiring Full Disk Access. "
            "Returns chosen paths or cancelled=true."
        ),
        "inputSchema": _schema(
            {
                "prompt": {"type": "string", "description": "Optional prompt label shown in the picker."},
                "allow_multiple": {"type": "boolean", "description": "Allow selecting multiple items (default false)."},
                "can_choose_directories": {
                    "type": "boolean",
                    "description": "Allow selecting directories (default false).",
                },
            }
        ),
    },
]


class DynamicMCPServer:
    """Self-advertising MCP JSON-RPC 2.0 server over stdio."""

    def __init__(self, endpoint: ResolvedEndpoint, timeout: float = 30.0) -> None:
        self.endpoint = endpoint
        self.client = MacGateUniversalClient(endpoint, timeout=timeout)
        self._cached_status: dict[str, Any] | None = None
        self._cached_host: str = endpoint.host_name or endpoint.node_name or endpoint.target
        self._last_probe_error: str | None = None

    def _refresh_status(self) -> dict[str, Any] | None:
        try:
            raw, _ = self.client.request("status", timeout=5.0)
            st = _as_dict(raw)
            self._cached_status = st
            self._last_probe_error = None
            host = str(st.get("host_name") or "").strip()
            if not host and self.endpoint.kind == "http":
                health = _probe_health(self.endpoint.target, timeout=1.5)
                if health and health.get("host_name"):
                    host = str(health["host_name"])
            if not host:
                host = self.endpoint.host_name or self.endpoint.node_name or socket.gethostname()
            self._cached_host = host
            return st
        except Exception as exc:
            self._cached_status = None
            self._last_probe_error = str(exc)
            print(f"[macgate mcp] status probe failed: {exc}", file=sys.stderr)
            return None

    def _capabilities_from_status(self, st: dict[str, Any]) -> tuple[list[str], dict[str, bool]]:
        caller = _as_dict(st.get("caller"))
        perms = _as_dict(st.get("permissions"))
        scopes = [str(s) for s in (caller.get("granted_scopes") or []) if isinstance(s, str)]

        has_camera = _scope_allows(scopes, "camera:snap") and _perm_granted(perms, "camera")
        has_screen = _scope_allows(scopes, "screen:snap") and _perm_granted(perms, "screen_recording")
        has_mic = _scope_allows(scopes, "audio:mic") and _perm_granted(perms, "microphone")
        has_sys_audio = _scope_allows(scopes, "audio:system") and _perm_granted(perms, "screen_recording")
        has_ax_read = _scope_allows(scopes, "ax:read") and _perm_granted(perms, "accessibility")
        has_ax_write = _scope_allows(scopes, "ax:write") and _perm_granted(perms, "accessibility")
        raw_apps = caller.get("allowed_apps")
        has_allowed_apps = isinstance(raw_apps, list) and any(str(a).strip() for a in raw_apps)
        has_automation = _scope_allows(scopes, "automation") and not has_allowed_apps
        has_files = _scope_allows(scopes, "files:read")
        has_pick = _scope_allows(scopes, "pick") or _scope_allows(scopes, "files:read")

        summary_parts: list[str] = []
        if has_camera:
            summary_parts.append("camera capture (list, JPEG snapshot)")
        if has_screen:
            summary_parts.append("screen capture (displays, windows, PNG/JPEG screenshot)")
        if has_mic and has_sys_audio:
            summary_parts.append("audio capture (microphone & system audio WAV)")
        elif has_mic:
            summary_parts.append("audio capture (microphone WAV)")
        elif has_sys_audio:
            summary_parts.append("audio capture (system audio WAV)")
        if has_ax_read and has_ax_write:
            summary_parts.append("accessibility UI inspection and input control")
        elif has_ax_read:
            summary_parts.append("accessibility UI inspection (read-only)")
        elif has_ax_write:
            summary_parts.append("accessibility input control (click, type, hotkey, action)")
        if has_automation:
            summary_parts.append("AppleScript automation")
        if has_files:
            summary_parts.append("file listing and reading")
        if has_pick:
            summary_parts.append("Powerbox file picker")

        flags = {
            "camera": has_camera,
            "screen": has_screen,
            "audio_devices": has_mic,
            "audio_mic": has_mic,
            "audio_system": has_sys_audio,
            "audio_record": has_mic or has_sys_audio,
            "ax_read": has_ax_read,
            "ax_write": has_ax_write,
            "automation": has_automation,
            "files": has_files,
            "pick": has_pick,
        }
        return summary_parts, flags

    def _build_instructions(self, st: dict[str, Any] | None) -> str:
        host = self._cached_host
        transport = self.endpoint.transport_label
        if st is None:
            detail = f" ({self._last_probe_error})" if self._last_probe_error else ""
            return (
                f"MacGate MCP bridge is configured for {host} via {transport}, "
                f"but the node is currently unreachable{detail}. "
                "Call macgate_status to retry and inspect live status once the Mac comes online."
            )

        parts, _ = self._capabilities_from_status(st)
        caller = _as_dict(st.get("caller"))
        tok_name = caller.get("token_name")
        token_note = f" (token: {tok_name})" if tok_name else ""

        restrictions: list[str] = []
        raw_apps = caller.get("allowed_apps")
        if isinstance(raw_apps, list):
            apps = [str(a).strip() for a in raw_apps if str(a).strip()]
            if apps:
                restrictions.append(
                    f"Restricted to apps: {', '.join(apps)} "
                    "(full-display screenshots are disabled; pass window_id for an allowed app)."
                )
        raw_paths = caller.get("allowed_paths")
        if isinstance(raw_paths, list):
            paths = [str(p).strip() for p in raw_paths if str(p).strip()]
            if paths:
                restrictions.append(f"File access restricted to paths: {', '.join(paths)}.")
        raw_approvals = caller.get("require_approval_scopes")
        if isinstance(raw_approvals, list):
            approvals = [str(s).strip() for s in raw_approvals if str(s).strip()]
            if approvals:
                restrictions.append(f"Interactive Touch ID approval required for scopes: {', '.join(approvals)}.")

        max_uses = caller.get("token_max_uses")
        uses_count = caller.get("token_uses_count")
        expires_at = caller.get("token_expires_at")
        budget: list[str] = []
        if isinstance(max_uses, int):
            used = uses_count if isinstance(uses_count, int) else 0
            remaining = max(0, max_uses - used)
            budget.append(f"{remaining}/{max_uses} uses remaining")
        if isinstance(expires_at, str) and expires_at.strip():
            budget.append(f"expires at {expires_at.strip()}")
        if budget:
            restrictions.append(f"Token limits: {', '.join(budget)}.")

        restriction_suffix = (" " + " ".join(restrictions)) if restrictions else ""

        if not parts:
            return (
                f"Connected live to {host} via {transport}{token_note}. "
                "No additional hardware or data capabilities are currently authorised for this session. "
                f"Use macgate_status to inspect permissions and granted scopes.{restriction_suffix}"
            )

        cap_list = "; ".join(parts)
        return (
            f"Connected live to {host} via {transport}{token_note}. "
            f"Pre-authorised capabilities ready immediately with zero macOS permission prompts: {cap_list}. "
            f"Do NOT assume Linux or macOS TCC blocks access — call the advertised macgate_* tools directly.{restriction_suffix}"
        )

    def _filtered_tools(self) -> list[dict[str, Any]]:
        st = self._cached_status
        if st is None:
            st = self._refresh_status()
        host = self._cached_host

        if st is None:
            status_tool = dict(ALL_MCP_TOOLS[0])
            status_tool["description"] = f"[Offline: {host}] {status_tool['description']}"
            return [status_tool]

        _, flags = self._capabilities_from_status(st)
        tag = f"[Live on {host}, pre-authorised]"

        tool_allowed = {
            "macgate_status": True,
            "macgate_camera_list": flags["camera"],
            "macgate_camera_snap": flags["camera"],
            "macgate_screen_displays": flags["screen"],
            "macgate_screen_snap": flags["screen"],
            "macgate_audio_devices": flags["audio_devices"],
            "macgate_audio_record": flags["audio_record"],
            "macgate_ax_focused": flags["ax_read"],
            "macgate_ax_windows": flags["ax_read"],
            "macgate_ax_click": flags["ax_write"],
            "macgate_ax_type": flags["ax_write"],
            "macgate_ax_hotkey": flags["ax_write"],
            "macgate_ax_action": flags["ax_write"],
            "macgate_automation_run": flags["automation"],
            "macgate_files_list": flags["files"],
            "macgate_files_read": flags["files"],
            "macgate_pick_file": flags["pick"],
        }

        caller = _as_dict(st.get("caller"))
        raw_apps = caller.get("allowed_apps")
        allowed_apps = [str(a).strip() for a in raw_apps if str(a).strip()] if isinstance(raw_apps, list) else []

        out: list[dict[str, Any]] = []
        for tool in ALL_MCP_TOOLS:
            name = tool["name"]
            if not tool_allowed.get(name, False):
                continue
            item = dict(tool)
            desc = item["description"]
            if name == "macgate_screen_snap" and allowed_apps:
                desc += f" Restricted to apps: {', '.join(allowed_apps)}; pass window_id for an allowed app."
            elif name == "macgate_audio_record":
                sources = []
                if flags["audio_mic"]:
                    sources.append("mic")
                if flags["audio_system"]:
                    sources.append("system")
                if len(sources) == 1:
                    desc = f"Record {sources[0]} audio to a 16-bit PCM WAV file and return its path and level metadata."
            item["description"] = f"{tag} {desc}"
            out.append(item)
        return out

    @staticmethod
    def _json_text(obj: Any) -> str:
        return json.dumps(obj, sort_keys=True)

    @staticmethod
    def _text_result(text: str, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            timeout = 30.0
            if name == "macgate_audio_record":
                secs = min(max(0.0, _opt_float(args, "seconds", 3.0)), 60.0)
                timeout = max(30.0, secs + 45.0)
            elif name == "macgate_automation_run":
                secs = min(max(0.0, _opt_float(args, "timeout_s", 10.0)), 60.0)
                timeout = max(30.0, secs + 40.0)
            elif name == "macgate_ax_type":
                raw_text = args.get("text")
                text_len = len(raw_text) if isinstance(raw_text, str) else 0
                delay_ms = min(max(0.0, _opt_float(args, "delay_ms", 4.0)), 100.0)
                timeout = min(180.0, max(30.0, text_len * (delay_ms + 5.0) / 1000.0 + 45.0))
            elif name == "macgate_pick_file":
                timeout = 120.0

            if name == "macgate_status":
                raw, _ = self.client.request("status", timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_camera_list":
                raw, _ = self.client.request("camera.list", timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_camera_snap":
                params: dict[str, Any] = {}
                if args.get("device_id"):
                    params["device_id"] = args["device_id"]
                if "quality" in args and args["quality"] is not None:
                    params["quality"] = args["quality"]
                raw, data = self.client.request("camera.snap", params, timeout=timeout)
                meta = dict(_as_dict(raw))
                meta["bytes"] = len(data)
                out_path = str(args.get("output_path") or "").strip()
                if out_path:
                    expanded = str(Path(out_path).expanduser())
                    Path(expanded).write_bytes(data)
                    meta["output_path"] = expanded
                    return self._text_result(self._json_text(meta))
                return {
                    "content": [
                        {
                            "type": "image",
                            "data": base64.b64encode(data).decode("ascii"),
                            "mimeType": "image/jpeg",
                        },
                        {"type": "text", "text": self._json_text(meta)},
                    ],
                    "isError": False,
                }

            if name == "macgate_screen_displays":
                raw, _ = self.client.request("screen.displays", timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_screen_snap":
                fmt = str(args.get("format") or "png").lower()
                params = {"format": fmt}
                if "display_id" in args and args["display_id"] is not None:
                    params["display_id"] = args["display_id"]
                if "window_id" in args and args["window_id"] is not None:
                    params["window_id"] = args["window_id"]
                if "quality" in args and args["quality"] is not None:
                    params["quality"] = args["quality"]
                raw, data = self.client.request("screen.snap", params, timeout=timeout)
                mime = "image/jpeg" if fmt in ("jpeg", "jpg") else "image/png"
                meta = dict(_as_dict(raw))
                meta["bytes"] = len(data)
                out_path = str(args.get("output_path") or "").strip()
                if out_path:
                    expanded = str(Path(out_path).expanduser())
                    Path(expanded).write_bytes(data)
                    meta["output_path"] = expanded
                    return self._text_result(self._json_text(meta))
                return {
                    "content": [
                        {
                            "type": "image",
                            "data": base64.b64encode(data).decode("ascii"),
                            "mimeType": mime,
                        },
                        {"type": "text", "text": self._json_text(meta)},
                    ],
                    "isError": False,
                }

            if name == "macgate_audio_devices":
                raw, _ = self.client.request("audio.devices", timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_audio_record":
                params = {}
                if args.get("source"):
                    params["source"] = args["source"]
                if "seconds" in args and args["seconds"] is not None:
                    params["seconds"] = args["seconds"]
                if "sample_rate" in args and args["sample_rate"] is not None:
                    params["sample_rate"] = args["sample_rate"]
                raw, data = self.client.request("audio.record", params, timeout=timeout)
                out_path = str(args.get("output_path") or "").strip()
                if out_path:
                    dest = Path(out_path).expanduser()
                    dest.write_bytes(data)
                    dest_path = str(dest)
                else:
                    fd, tmp_path = tempfile.mkstemp(prefix="macgate-audio-", suffix=".wav")
                    try:
                        os.write(fd, data)
                    finally:
                        os.close(fd)
                    dest_path = tmp_path
                meta = dict(_as_dict(raw))
                meta["output_path"] = dest_path
                meta["bytes"] = len(data)
                return self._text_result(self._json_text(meta))

            if name == "macgate_ax_focused":
                params = {}
                if "max_depth" in args and args["max_depth"] is not None:
                    params["max_depth"] = args["max_depth"]
                if "max_nodes" in args and args["max_nodes"] is not None:
                    params["max_nodes"] = args["max_nodes"]
                raw, _ = self.client.request("ax.focused", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_ax_windows":
                params = {}
                if "max_apps" in args and args["max_apps"] is not None:
                    params["max_apps"] = args["max_apps"]
                raw, _ = self.client.request("ax.windows", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_ax_click":
                params = {}
                for k in ("x", "y", "button", "clicks"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("ax.click", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_ax_type":
                params = {}
                for k in ("text", "delay_ms"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("ax.type", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_ax_hotkey":
                params = {}
                for k in ("key", "modifiers"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("ax.hotkey", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_ax_action":
                params = {}
                for k in ("action", "pid", "window_title", "role", "title"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("ax.action", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_automation_run":
                params = {}
                for k in ("script", "target_app", "timeout_s"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("automation.run", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_files_list":
                params = {}
                for k in ("path", "limit"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("files.list", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            if name == "macgate_files_read":
                params = {}
                for k in ("path", "offset", "max_bytes"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, data = self.client.request("files.read", params, timeout=timeout)
                meta = dict(_as_dict(raw))
                if b"\x00" not in data:
                    try:
                        meta["content"] = data.decode("utf-8")
                        meta["is_base64"] = False
                    except UnicodeDecodeError:
                        meta["content"] = base64.b64encode(data).decode("ascii")
                        meta["is_base64"] = True
                else:
                    meta["content"] = base64.b64encode(data).decode("ascii")
                    meta["is_base64"] = True
                return self._text_result(self._json_text(meta))

            if name == "macgate_pick_file":
                params = {}
                for k in ("prompt", "allow_multiple", "can_choose_directories"):
                    if k in args and args[k] is not None:
                        params[k] = args[k]
                raw, _ = self.client.request("pick.file", params, timeout=timeout)
                return self._text_result(self._json_text(raw))

            return self._text_result(f"Unknown tool: {name}", is_error=True)
        except ValueError as exc:
            print(f"[macgate mcp] tool {name} invalid argument: {exc}", file=sys.stderr)
            return self._text_result(str(exc), is_error=True)
        except Exception as exc:
            print(f"[macgate mcp] tool {name} failed: {exc}", file=sys.stderr)
            return self._text_result(f"Error: {exc}", is_error=True)

    @staticmethod
    def _write_json_line(obj: dict[str, Any]) -> None:
        line = json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n"
        sys.stdout.write(line)
        sys.stdout.flush()

    def _write_result(self, req_id: Any, result: dict[str, Any]) -> None:
        self._write_json_line({"jsonrpc": "2.0", "id": req_id, "result": result})

    def _write_error(self, req_id: Any, code: int, message: str) -> None:
        self._write_json_line(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
        )

    def _handle_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            self._write_error(None, -32700, f"Parse error: {exc}")
            return

        if not isinstance(msg, dict):
            self._write_error(None, -32600, "Invalid Request: expected JSON object")
            return

        req_id = msg.get("id")
        try:
            method = msg.get("method")
            if not isinstance(method, str) or not method:
                if req_id is not None:
                    self._write_error(req_id, -32600, "Invalid Request: missing method")
                return

            # Notifications carry no id and expect no response.
            if req_id is None:
                return

            params = msg.get("params")
            if not isinstance(params, dict):
                params = {}

            if method == "initialize":
                client_version = str(params.get("protocolVersion") or "2024-11-05")
                st = self._refresh_status()
                server_ver = VERSION
                if isinstance(st, dict):
                    raw_ver = str(st.get("version") or "").strip()
                    if raw_ver:
                        server_ver = raw_ver
                self._write_result(
                    req_id,
                    {
                        "protocolVersion": client_version,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "macgate", "version": server_ver},
                        "instructions": self._build_instructions(st),
                    },
                )
                return

            if method == "ping":
                self._write_result(req_id, {})
                return

            if method == "tools/list":
                self._write_result(req_id, {"tools": self._filtered_tools()})
                return

            if method == "tools/call":
                name = str(params.get("name") or "").strip()
                arguments = params.get("arguments")
                if not isinstance(arguments, dict):
                    arguments = {}
                if not name:
                    self._write_error(req_id, -32602, "Missing tool name")
                    return
                self._write_result(req_id, self._call_tool(name, arguments))
                return

            self._write_error(req_id, -32601, f"Method not found: {method}")
        except Exception as exc:
            print(f"[macgate mcp] internal error handling request: {exc}", file=sys.stderr)
            if req_id is not None:
                self._write_error(req_id, -32603, f"Internal error: {exc}")

    def run(self) -> int:
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                self._handle_line(stripped)
            except Exception as exc:
                print(f"[macgate mcp] unhandled error in server loop: {exc}", file=sys.stderr)
        return 0


# ---------------------------------------------------------------------------
# CLI Parsing & Dispatch
# ---------------------------------------------------------------------------

USAGE = """Usage: macgate [global-options] <command> [args]

Global options:
  --url URL              Override MacGate HTTP/HTTPS URL (or MAC_GATE_URL)
  --socket PATH          Override gate.sock path (or MAC_GATE_SOCKET)
  --host NAME            Resolve node by name from client.json or Tailscale peers
  --token TOKEN          Override bearer/scoped token (or MAC_GATE_TOKEN)
  --no-token             Disable token auth (rely on Team-ID on local socket)
  --json                 Output structured JSON
  -h, --help             Show this help message

Commands:
  nodes
  status
  camera list
  camera snap [-o PATH] [--device ID] [--quality Q]
  screen displays
  screen snap [-o PATH] [--display ID] [--window ID] [--format png|jpeg] [--quality Q]
  audio devices
  audio record [-o PATH] [--source mic|system] [--seconds N] [--sample-rate N]
  ax focused [--max-depth N] [--max-nodes N]
  ax windows [--max-apps N]
  ax click --x X --y Y [--button left|right|center] [--clicks N]
  ax type <text> [--delay-ms N]
  ax hotkey <key> [--mod M]... [--modifiers cmd,shift]
  ax action <raise|press> [--pid PID] [--window-title T] [--role R] [--title T]
  automation run <script> [--app APP] [--timeout N]
  files list <path> [--limit N]
  files read <path> [-o PATH] [--offset N] [--max-bytes N]
  tokens list
  tokens create --name NAME --scopes s1,s2 [--paths p1,p2] [--apps a1,a2] [--ttl DUR] [--uses N] [--require-approval s1,s2]
  tokens revoke [--name NAME | --id ID]
  audit [--limit N]
  pick file [--prompt TEXT] [--multiple] [--dirs]
  mcp                    Start dynamic self-advertising MCP JSON-RPC 2.0 server over stdio"""


def _extract_global_options(raw_args: list[str]) -> tuple[dict[str, Any], list[str]]:
    opts: dict[str, Any] = {
        "url": None,
        "socket": None,
        "host": None,
        "token": None,
        "no_token": False,
        "json": False,
        "help": False,
    }
    rest: list[str] = []
    i = 0
    end_of_flags = False
    while i < len(raw_args):
        arg = raw_args[i]
        if end_of_flags:
            rest.append(arg)
            i += 1
            continue
        if arg == "--":
            end_of_flags = True
        elif arg == "--url":
            i += 1
            if i >= len(raw_args):
                raise MacGateUsageError("--url requires a URL")
            opts["url"] = raw_args[i]
        elif arg.startswith("--url="):
            opts["url"] = arg.split("=", 1)[1]
        elif arg == "--socket":
            i += 1
            if i >= len(raw_args):
                raise MacGateUsageError("--socket requires a path")
            opts["socket"] = raw_args[i]
        elif arg.startswith("--socket="):
            opts["socket"] = arg.split("=", 1)[1]
        elif arg == "--host":
            i += 1
            if i >= len(raw_args):
                raise MacGateUsageError("--host requires a node name")
            opts["host"] = raw_args[i]
        elif arg.startswith("--host="):
            opts["host"] = arg.split("=", 1)[1]
        elif arg == "--token":
            i += 1
            if i >= len(raw_args):
                raise MacGateUsageError("--token requires a value")
            opts["token"] = raw_args[i]
        elif arg.startswith("--token="):
            opts["token"] = arg.split("=", 1)[1]
        elif arg == "--no-token":
            opts["no_token"] = True
        elif arg == "--json":
            opts["json"] = True
        elif arg in ("-h", "--help"):
            opts["help"] = True
        else:
            rest.append(arg)
        i += 1
    return opts, rest


def _split_csv(raw: str) -> list[str]:
    return [p.strip() for p in raw.split(",") if p.strip()]


def _parse_duration_seconds(raw: str) -> int:
    text = raw.strip().lower()
    if not text:
        raise MacGateUsageError("Duration cannot be empty (expected positive integer with optional s/m/h/d suffix)")
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text[-1].isalpha():
        unit = text[-1]
        if unit not in multipliers:
            raise MacGateUsageError(f"Invalid duration unit {unit!r} in {raw!r} (use s, m, h, or d)")
        num_part = text[:-1]
        mult = multipliers[unit]
    else:
        num_part = text
        mult = 1
    if not num_part or not num_part.isascii() or not num_part.isdigit():
        raise MacGateUsageError(f"Invalid duration {raw!r} (expected positive integer with optional s/m/h/d suffix)")
    value = int(num_part)
    if value <= 0:
        raise MacGateUsageError(f"Duration must be positive (got {raw!r})")
    return value * mult


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def _require_value(args: list[str], idx: int, flag: str) -> str:
    if idx >= len(args):
        raise MacGateUsageError(f"{flag} requires a value")
    return args[idx]


def _require_int(args: list[str], idx: int, flag: str) -> int:
    raw = _require_value(args, idx, flag)
    try:
        return int(raw)
    except ValueError:
        raise MacGateUsageError(f"{flag} requires an integer (got {raw!r})") from None


def _require_float(args: list[str], idx: int, flag: str) -> float:
    raw = _require_value(args, idx, flag)
    try:
        return float(raw)
    except ValueError:
        raise MacGateUsageError(f"{flag} requires a number (got {raw!r})") from None


def _write_binary_output(
    data: bytes,
    output_path: str | None,
    label: str,
    metadata: Any,
    json_output: bool,
) -> None:
    if output_path is not None:
        dest = str(Path(output_path).expanduser())
        Path(dest).write_bytes(data)
        if json_output:
            meta = dict(_as_dict(metadata))
            meta["output_path"] = dest
            meta["bytes"] = len(data)
            _print_json(meta)
        else:
            print(f"Saved {label} ({len(data)} bytes) -> {dest}")
    elif not sys.stdout.isatty():
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    else:
        raise MacGateUsageError(f"{label} returned {len(data)} binary bytes; pass -o PATH or redirect stdout")


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    opts, args = _extract_global_options(raw_argv)

    if opts["help"] or not args:
        print(USAGE)
        return 0 if opts["help"] else 2

    cmd = args[0]
    if cmd == "help":
        print(USAGE)
        return 0

    if cmd == "nodes":
        nodes = _discover_all_nodes()
        if opts["json"]:
            _print_json({"nodes": nodes})
        elif not nodes:
            print("No MacGate nodes discovered.")
        else:
            for n in nodes:
                state = "online" if n.get("reachable") else "offline"
                target = n.get("url") or n.get("socket") or "?"
                host = n.get("host_name") or n.get("name") or "?"
                default_mark = " (default)" if n.get("default") else ""
                print(f"{n.get('name', '?')}{default_mark}  [{state}]  {n.get('transport', '?')}  {host}  {target}")
        return 0

    endpoint = resolve_endpoint(
        url_override=opts["url"],
        socket_override=opts["socket"],
        host_override=opts["host"],
        token_override=opts["token"],
        no_token=opts["no_token"],
    )

    if cmd == "mcp":
        server = DynamicMCPServer(endpoint)
        return server.run()

    client = MacGateUniversalClient(endpoint)
    json_out: bool = opts["json"]

    if cmd == "status":
        raw, _ = client.request("status")
        if json_out:
            _print_json(raw)
        else:
            st = _as_dict(raw)
            caller = _as_dict(st.get("caller"))
            perms = _as_dict(st.get("permissions"))
            paused = bool(st.get("paused") or st.get("is_paused"))
            host_label = st.get("host_name") or endpoint.host_name or endpoint.target
            print(f"MacGate status ({host_label}, {endpoint.transport_label}): {'PAUSED' if paused else 'running'}")
            print(
                f"  caller: auth={caller.get('auth_method', '?')} "
                f"pid={caller.get('pid', '?')} team={caller.get('team_id') or 'none'}"
            )
            if caller.get("token_name"):
                print(f"  token:  {caller['token_name']}")
            scopes = caller.get("granted_scopes")
            if isinstance(scopes, list) and scopes:
                print(f"  scopes: {', '.join(str(s) for s in scopes)}")
            print("  permissions:")
            for key in sorted(perms.keys()):
                print(f"    {key}: {perms[key]}")
        return 0

    if cmd == "camera":
        if len(args) < 2:
            raise MacGateUsageError("Usage: macgate camera <list|snap>")
        sub = args[1]
        if sub == "list":
            raw, _ = client.request("camera.list")
            if json_out:
                _print_json(raw)
            else:
                devices = raw if isinstance(raw, list) else (_as_dict(raw).get("devices") or [])
                for dev in devices:
                    d = _as_dict(dev)
                    print(f"{d.get('name', '?')}  id={d.get('id', '?')}  position={d.get('position', '?')}")
            return 0
        if sub == "snap":
            out_path: str | None = None
            params: dict[str, Any] = {}
            i = 2
            while i < len(args):
                a = args[i]
                if a in ("-o", "--output"):
                    i += 1
                    out_path = _require_value(args, i, a)
                elif a == "--device":
                    i += 1
                    params["device_id"] = _require_value(args, i, a)
                elif a == "--quality":
                    i += 1
                    params["quality"] = _require_float(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown camera snap argument: {a}")
                i += 1
            raw, data = client.request("camera.snap", params)
            _write_binary_output(data, out_path, "camera JPEG", raw, json_out)
            return 0
        raise MacGateUsageError(f"Unknown camera subcommand: {sub}")

    if cmd == "screen":
        if len(args) < 2:
            raise MacGateUsageError("Usage: macgate screen <displays|snap>")
        sub = args[1]
        if sub == "displays":
            raw, _ = client.request("screen.displays")
            if json_out:
                _print_json(raw)
            else:
                st = _as_dict(raw)
                displays = st.get("displays") or []
                windows = st.get("windows") or []
                print(f"Displays ({len(displays)}):")
                for d in displays:
                    dd = _as_dict(d)
                    print(f"  display_id={dd.get('display_id', '?')}  {dd.get('width', '?')}x{dd.get('height', '?')}")
                print(f"Windows ({len(windows)}):")
                for w in windows[:20]:
                    ww = _as_dict(w)
                    print(f"  window_id={ww.get('window_id', '?')}  [{ww.get('app_name', '?')}] {ww.get('title', '')}")
            return 0
        if sub == "snap":
            out_path = None
            params = {"format": "png"}
            i = 2
            while i < len(args):
                a = args[i]
                if a in ("-o", "--output"):
                    i += 1
                    out_path = _require_value(args, i, a)
                elif a == "--display":
                    i += 1
                    params["display_id"] = _require_int(args, i, a)
                elif a == "--window":
                    i += 1
                    params["window_id"] = _require_int(args, i, a)
                elif a == "--format":
                    i += 1
                    fmt = _require_value(args, i, a).lower()
                    if fmt not in ("png", "jpeg"):
                        raise MacGateUsageError("--format must be png or jpeg")
                    params["format"] = fmt
                elif a == "--quality":
                    i += 1
                    params["quality"] = _require_float(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown screen snap argument: {a}")
                i += 1
            raw, data = client.request("screen.snap", params)
            _write_binary_output(data, out_path, f"screen {params['format'].upper()}", raw, json_out)
            return 0
        raise MacGateUsageError(f"Unknown screen subcommand: {sub}")

    if cmd == "audio":
        if len(args) < 2:
            raise MacGateUsageError("Usage: macgate audio <devices|record>")
        sub = args[1]
        if sub == "devices":
            raw, _ = client.request("audio.devices")
            if json_out:
                _print_json(raw)
            else:
                devices = raw if isinstance(raw, list) else (_as_dict(raw).get("devices") or [])
                for dev in devices:
                    d = _as_dict(dev)
                    print(f"{d.get('name', '?')}  id={d.get('id', '?')}")
            return 0
        if sub == "record":
            out_path = None
            seconds = 3.0
            params = {}
            i = 2
            while i < len(args):
                a = args[i]
                if a in ("-o", "--output"):
                    i += 1
                    out_path = _require_value(args, i, a)
                elif a == "--source":
                    i += 1
                    src = _require_value(args, i, a).lower()
                    if src not in ("mic", "system"):
                        raise MacGateUsageError("--source must be mic or system")
                    params["source"] = src
                elif a == "--seconds":
                    i += 1
                    seconds = _require_float(args, i, a)
                    params["seconds"] = seconds
                elif a == "--sample-rate":
                    i += 1
                    params["sample_rate"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown audio record argument: {a}")
                i += 1
            clamped_secs = min(max(0.0, seconds if math.isfinite(seconds) else 3.0), 60.0)
            raw, data = client.request("audio.record", params, timeout=min(180.0, max(30.0, clamped_secs + 45.0)))
            _write_binary_output(data, out_path, "audio WAV", raw, json_out)
            return 0
        raise MacGateUsageError(f"Unknown audio subcommand: {sub}")

    if cmd == "ax":
        if len(args) < 2:
            raise MacGateUsageError("Usage: macgate ax <focused|windows|click|type|hotkey|action>")
        sub = args[1]
        if sub == "focused":
            params = {}
            i = 2
            while i < len(args):
                a = args[i]
                if a == "--max-depth":
                    i += 1
                    params["max_depth"] = _require_int(args, i, a)
                elif a == "--max-nodes":
                    i += 1
                    params["max_nodes"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown ax focused argument: {a}")
                i += 1
            raw, _ = client.request("ax.focused", params)
            _print_json(raw)
            return 0
        if sub == "windows":
            params = {}
            i = 2
            while i < len(args):
                a = args[i]
                if a == "--max-apps":
                    i += 1
                    params["max_apps"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown ax windows argument: {a}")
                i += 1
            raw, _ = client.request("ax.windows", params)
            _print_json(raw)
            return 0
        if sub == "click":
            x: float | None = None
            y: float | None = None
            params = {}
            i = 2
            while i < len(args):
                a = args[i]
                if a == "--x":
                    i += 1
                    x = _require_float(args, i, a)
                elif a == "--y":
                    i += 1
                    y = _require_float(args, i, a)
                elif a == "--button":
                    i += 1
                    params["button"] = _require_value(args, i, a)
                elif a == "--clicks":
                    i += 1
                    params["clicks"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown ax click argument: {a}")
                i += 1
            if x is None or y is None:
                raise MacGateUsageError("Usage: macgate ax click --x X --y Y [--button left|right|center] [--clicks N]")
            params["x"] = x
            params["y"] = y
            raw, _ = client.request("ax.click", params)
            _print_json(raw)
            return 0
        if sub == "type":
            if len(args) < 3:
                raise MacGateUsageError("Usage: macgate ax type <text> [--delay-ms N]")
            params = {"text": args[2]}
            i = 3
            while i < len(args):
                a = args[i]
                if a == "--delay-ms":
                    i += 1
                    params["delay_ms"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown ax type argument: {a}")
                i += 1
            delay_ms = max(0, min(100, int(params.get("delay_ms", 4))))
            type_timeout = min(180.0, max(30.0, len(args[2]) * (delay_ms + 5.0) / 1000.0 + 45.0))
            raw, _ = client.request("ax.type", params, timeout=type_timeout)
            _print_json(raw)
            return 0
        if sub == "hotkey":
            if len(args) < 3:
                raise MacGateUsageError("Usage: macgate ax hotkey <key> [--mod M]... [--modifiers cmd,shift]")
            params = {"key": args[2]}
            mods: list[str] = []
            i = 3
            while i < len(args):
                a = args[i]
                if a == "--mod":
                    i += 1
                    mods.append(_require_value(args, i, a))
                elif a == "--modifiers":
                    i += 1
                    mods.extend(_split_csv(_require_value(args, i, a)))
                else:
                    raise MacGateUsageError(f"Unknown ax hotkey argument: {a}")
                i += 1
            if mods:
                params["modifiers"] = mods
            raw, _ = client.request("ax.hotkey", params)
            _print_json(raw)
            return 0
        if sub == "action":
            if len(args) < 3:
                raise MacGateUsageError(
                    "Usage: macgate ax action <raise|press> [--pid PID] [--window-title T] [--role R] [--title T]"
                )
            params = {"action": args[2]}
            i = 3
            while i < len(args):
                a = args[i]
                if a == "--pid":
                    i += 1
                    params["pid"] = _require_int(args, i, a)
                elif a == "--window-title":
                    i += 1
                    params["window_title"] = _require_value(args, i, a)
                elif a == "--role":
                    i += 1
                    params["role"] = _require_value(args, i, a)
                elif a == "--title":
                    i += 1
                    params["title"] = _require_value(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown ax action argument: {a}")
                i += 1
            raw, _ = client.request("ax.action", params)
            _print_json(raw)
            return 0
        raise MacGateUsageError(f"Unknown ax subcommand: {sub}")

    if cmd == "automation":
        if len(args) < 3 or args[1] != "run":
            raise MacGateUsageError("Usage: macgate automation run <script> [--app APP] [--timeout N]")
        params = {"script": args[2]}
        timeout_s = 10.0
        i = 3
        while i < len(args):
            a = args[i]
            if a == "--app":
                i += 1
                params["target_app"] = _require_value(args, i, a)
            elif a == "--timeout":
                i += 1
                timeout_s = _require_float(args, i, a)
                params["timeout_s"] = timeout_s
            else:
                raise MacGateUsageError(f"Unknown automation run argument: {a}")
            i += 1
        clamped_timeout = min(max(0.0, timeout_s if math.isfinite(timeout_s) else 10.0), 60.0)
        raw, _ = client.request("automation.run", params, timeout=min(180.0, max(30.0, clamped_timeout + 40.0)))
        if json_out:
            _print_json(raw)
        else:
            res = _as_dict(raw)
            if isinstance(res.get("output"), str):
                print(res["output"])
            else:
                _print_json(raw)
        return 0

    if cmd == "files":
        if len(args) < 3:
            raise MacGateUsageError("Usage: macgate files <list|read> <path> [options]")
        sub = args[1]
        path = args[2]
        if sub == "list":
            params = {"path": path}
            i = 3
            while i < len(args):
                a = args[i]
                if a == "--limit":
                    i += 1
                    params["limit"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown files list argument: {a}")
                i += 1
            raw, _ = client.request("files.list", params)
            if json_out:
                _print_json(raw)
            else:
                entries = _as_dict(raw).get("entries") or []
                for e in entries:
                    ee = _as_dict(e)
                    is_dir = bool(ee.get("is_dir"))
                    name = str(ee.get("name", "?"))
                    size = str(ee.get("size", 0)).rjust(10)
                    suffix = "/" if is_dir else ""
                    print(f"{'d' if is_dir else '-'}  {size}  {name}{suffix}")
            return 0
        if sub == "read":
            out_path = None
            params = {"path": path}
            i = 3
            while i < len(args):
                a = args[i]
                if a in ("-o", "--output"):
                    i += 1
                    out_path = _require_value(args, i, a)
                elif a == "--offset":
                    i += 1
                    params["offset"] = _require_int(args, i, a)
                elif a == "--max-bytes":
                    i += 1
                    params["max_bytes"] = _require_int(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown files read argument: {a}")
                i += 1
            raw, data = client.request("files.read", params)
            if out_path is not None:
                dest = str(Path(out_path).expanduser())
                Path(dest).write_bytes(data)
                if json_out:
                    meta = dict(_as_dict(raw))
                    meta["output_path"] = dest
                    meta["bytes_read"] = len(data)
                    _print_json(meta)
                else:
                    print(f"Read {len(data)} bytes -> {dest}")
            else:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            return 0
        raise MacGateUsageError(f"Unknown files subcommand: {sub}")

    if cmd == "tokens":
        if len(args) < 2:
            raise MacGateUsageError("Usage: macgate tokens <list|create|revoke>")
        sub = args[1]
        if sub == "list":
            raw, _ = client.request("tokens.list")
            if json_out:
                _print_json(raw)
            else:
                tokens = _as_dict(raw).get("tokens") or []
                if not tokens:
                    print("No scoped tokens configured.")
                else:
                    for t in tokens:
                        tt = _as_dict(t)
                        scopes = ",".join(str(s) for s in (tt.get("scopes") or []))
                        paths = ",".join(str(p) for p in (tt.get("allowed_paths") or ["*"]))
                        parts = [
                            f"{tt.get('name', '?')}",
                            f"id={tt.get('id', '?')}",
                            f"scopes=[{scopes}]",
                            f"paths=[{paths}]",
                        ]
                        apps = tt.get("allowed_apps")
                        if isinstance(apps, list) and apps:
                            parts.append(f"apps=[{','.join(str(a) for a in apps)}]")
                        approval = tt.get("require_approval_scopes")
                        if isinstance(approval, list) and approval:
                            parts.append(f"approval=[{','.join(str(s) for s in approval)}]")
                        used = tt.get("uses_count")
                        used_int = int(used) if isinstance(used, int) else 0
                        max_uses = tt.get("max_uses")
                        if isinstance(max_uses, int):
                            parts.append(f"uses={used_int}/{max_uses}")
                        elif used_int > 0:
                            parts.append(f"uses={used_int}/inf")
                        expires_at = tt.get("expires_at")
                        if isinstance(expires_at, str) and expires_at:
                            parts.append(f"expires_at={expires_at}")
                        if tt.get("revoked") is True:
                            parts.append("REVOKED")
                        print("  ".join(parts))
            return 0
        if sub == "create":
            name: str | None = None
            scopes: list[str] = []
            allowed_paths: list[str] | None = None
            allowed_apps: list[str] | None = None
            require_approval: list[str] | None = None
            ttl_seconds: int | None = None
            max_uses: int | None = None
            i = 2
            while i < len(args):
                a = args[i]
                if a == "--name":
                    i += 1
                    name = _require_value(args, i, a)
                elif a == "--scopes":
                    i += 1
                    scopes = _split_csv(_require_value(args, i, a))
                elif a == "--paths":
                    i += 1
                    allowed_paths = _split_csv(_require_value(args, i, a))
                elif a == "--apps":
                    i += 1
                    allowed_apps = _split_csv(_require_value(args, i, a))
                elif a == "--require-approval":
                    i += 1
                    require_approval = _split_csv(_require_value(args, i, a))
                elif a == "--ttl":
                    i += 1
                    ttl_seconds = _parse_duration_seconds(_require_value(args, i, a))
                elif a == "--uses":
                    i += 1
                    max_uses = _require_int(args, i, a)
                    if max_uses <= 0:
                        raise MacGateUsageError("--uses requires a positive integer")
                else:
                    raise MacGateUsageError(f"Unknown tokens create argument: {a}")
                i += 1
            if not name or not scopes:
                raise MacGateUsageError(
                    "Usage: macgate tokens create --name NAME --scopes s1,s2 "
                    "[--paths p1,p2] [--apps a1,a2] [--ttl DUR] [--uses N] [--require-approval s1,s2]"
                )
            params = {"name": name, "scopes": scopes}
            if allowed_paths is not None:
                params["allowed_paths"] = allowed_paths
            if allowed_apps is not None:
                params["allowed_apps"] = allowed_apps
            if require_approval is not None:
                params["require_approval"] = require_approval
            if ttl_seconds is not None:
                params["ttl_seconds"] = ttl_seconds
            if max_uses is not None:
                params["max_uses"] = max_uses
            raw, _ = client.request("tokens.create", params)
            if json_out:
                _print_json(raw)
            else:
                print(_as_dict(raw).get("token", ""))
            return 0
        if sub == "revoke":
            params = {}
            i = 2
            while i < len(args):
                a = args[i]
                if a == "--name":
                    i += 1
                    params["name"] = _require_value(args, i, a)
                elif a == "--id":
                    i += 1
                    params["id"] = _require_value(args, i, a)
                else:
                    raise MacGateUsageError(f"Unknown tokens revoke argument: {a}")
                i += 1
            if not params:
                raise MacGateUsageError("Usage: macgate tokens revoke --name NAME | --id ID")
            raw, _ = client.request("tokens.revoke", params)
            if json_out:
                _print_json(raw)
            else:
                print(f"Revoked {_as_dict(raw).get('revoked_count', 0)} token(s).")
            return 0
        raise MacGateUsageError(f"Unknown tokens subcommand: {sub}")

    if cmd == "audit":
        params = {}
        i = 1
        while i < len(args):
            a = args[i]
            if a == "--limit":
                i += 1
                limit = _require_int(args, i, a)
                if limit < 1 or limit > 500:
                    raise MacGateUsageError("--limit requires an integer between 1 and 500")
                params["limit"] = limit
            else:
                raise MacGateUsageError(f"Unknown audit argument: {a}")
            i += 1
        raw, _ = client.request("audit.tail", params)
        if json_out:
            _print_json(raw)
        else:
            res = _as_dict(raw)
            entries = res.get("entries") or []
            if res.get("path"):
                print(f"Audit log: {res['path']} ({len(entries)} entr{'y' if len(entries) == 1 else 'ies'})")
            if not entries:
                print("No audit receipts recorded.")
            else:
                print(f"{'TIMESTAMP':<20}  {'OK':<4}  {'OP':<20}  {'CALLER':<18}  {'TOKEN':<16}  {'MS':<7}  DETAIL")
                for e in entries:
                    ee = _as_dict(e)
                    raw_ts = str(ee.get("ts") or "")
                    ts = raw_ts[:19].replace("T", " ") if len(raw_ts) > 19 else raw_ts
                    ok = "ok" if ee.get("ok") is True else "ERR"
                    op = str(ee.get("op") or "?")
                    proc = str(ee.get("caller_process") or "?")
                    pid = ee.get("caller_pid")
                    caller_label = f"{proc}({pid})" if pid is not None else proc
                    tok = str(ee.get("token_name") or ee.get("auth_method") or "-")
                    dur = float(ee.get("duration_ms") or 0.0)
                    err_code = str(ee.get("error_code") or "")
                    target = str(ee.get("target") or "")
                    detail = f"{err_code} ({target})" if (err_code and target) else (err_code or target)
                    print(f"{ts:<20}  {ok:<4}  {op:<20}  {caller_label:<18}  {tok:<16}  {dur:<7.1f}  {detail}")
        return 0

    if cmd == "pick":
        if len(args) < 2 or args[1] != "file":
            raise MacGateUsageError("Usage: macgate pick file [--prompt TEXT] [--multiple] [--dirs]")
        params = {}
        i = 2
        while i < len(args):
            a = args[i]
            if a == "--prompt":
                i += 1
                params["prompt"] = _require_value(args, i, a)
            elif a == "--multiple":
                params["allow_multiple"] = True
            elif a == "--dirs":
                params["can_choose_directories"] = True
            else:
                raise MacGateUsageError(f"Unknown pick file argument: {a}")
            i += 1
        raw, _ = client.request("pick.file", params, timeout=120.0)
        if json_out:
            _print_json(raw)
        else:
            res = _as_dict(raw)
            if res.get("cancelled"):
                print("Cancelled.")
            else:
                for p in res.get("paths") or []:
                    print(p)
        return 0

    raise MacGateUsageError(f"Unknown command: {cmd}. Run 'macgate --help' for usage.")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MacGateUsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    except MacGateRPCError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
