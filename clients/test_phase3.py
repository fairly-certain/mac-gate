"""Phase 3 end-to-end test suite for MacGate HTTP/Tailscale bridge, universal CLI, and dynamic MCP.

Exercises:
1. HTTP bridge security & protocol (health, 401 missing/invalid token, 403 Origin/CORS,
   403 Host DNS rebinding, 400 http_unsupported for stream/files.open).
2. HTTP bridge scoped capabilities & binary responses (status, camera.snap, screen.snap,
   audio.record system, files.read allowed/denied, ax.type denied, tokens.list denied),
   plus optional live --tailscale-url HTTPS verification.
3. Dynamic self-advertising MCP on BOTH Swift `macgate mcp` and Python `macgate_universal.py mcp`
   (full access + narrow camera:snap-only token filtering & image block).
4. `macgate_universal.py` CLI over HTTP (status --json, camera snap, files read, nodes --json).
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from macgate_client import MacGateClient

UNIVERSAL_SCRIPT = Path(__file__).resolve().parent / "macgate_universal.py"


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _http_request(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL: {base_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname, port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)

    req_headers = dict(headers or {})
    # Use putrequest/putheader so tests can pass custom Host headers (DNS rebinding test) verbatim.
    has_explicit_host = any(k.lower() == "host" for k in req_headers)
    try:
        conn.putrequest(method, path, skip_host=has_explicit_host, skip_accept_encoding=True)
        for k, v in req_headers.items():
            conn.putheader(k, v)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def _http_rpc(
    base_url: str,
    token: str | None,
    op: str,
    params: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    payload = json.dumps({"op": op, "params": params or {}}, separators=(",", ":")).encode("utf-8")
    return _http_request(base_url, "POST", "/v1/rpc", headers=headers, body=payload, timeout=timeout)


def _decode_json(raw: bytes, label: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise AssertionError(f"{label}: failed to parse JSON body {raw[:200]!r}: {exc}") from None
    _assert(isinstance(obj, dict), f"{label}: expected JSON object, got {type(obj).__name__}")
    return obj


def _decode_macgate_result_header(headers: dict[str, str], label: str) -> dict[str, Any]:
    b64 = headers.get("x-macgate-result")
    _assert(bool(b64), f"{label}: missing X-MacGate-Result header (headers={sorted(headers.keys())})")
    assert b64 is not None
    try:
        parsed = json.loads(base64.b64decode(b64).decode("utf-8"))
    except Exception as exc:
        raise AssertionError(f"{label}: invalid X-MacGate-Result header {b64!r}: {exc}") from None
    _assert(isinstance(parsed, dict), f"{label}: X-MacGate-Result must decode to JSON object")
    return parsed


def _mcp_send(proc: subprocess.Popen[str], obj: dict[str, Any]) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
    proc.stdin.flush()


def _mcp_recv(proc: subprocess.Popen[str], expected_id: int) -> dict[str, Any]:
    assert proc.stdout is not None
    line = proc.stdout.readline()
    _assert(bool(line), f"MCP server closed stdout before responding to id={expected_id}")
    msg = json.loads(line)
    _assert(msg.get("jsonrpc") == "2.0", f"MCP response missing jsonrpc=2.0: {msg!r}")
    _assert(msg.get("id") == expected_id, f"MCP response id mismatch: expected {expected_id}, got {msg.get('id')}")
    _assert("error" not in msg, f"MCP returned JSON-RPC error for id={expected_id}: {msg.get('error')!r}")
    return msg


def _run_mcp_session(
    cmd: list[str],
    env: dict[str, str] | None,
    label: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None]:
    """Run initialize -> tools/list -> (optional) macgate_camera_snap -> clean EOF."""
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        _mcp_send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test_phase3", "version": "1.0"},
                },
            },
        )
        init_res = _mcp_recv(proc, 1).get("result") or {}
        _mcp_send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

        _mcp_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        list_res = _mcp_recv(proc, 2).get("result") or {}
        tools = list_res.get("tools") or []

        cam_call_res: dict[str, Any] | None = None
        tool_names = {t.get("name") for t in tools if isinstance(t, dict)}
        if "macgate_camera_snap" in tool_names:
            _mcp_send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "macgate_camera_snap", "arguments": {}},
                },
            )
            cam_call_res = _mcp_recv(proc, 3).get("result") or {}

        assert proc.stdin is not None
        proc.stdin.close()
        exit_code = proc.wait(timeout=15)
        stderr_text = proc.stderr.read() if proc.stderr else ""
        _assert(exit_code == 0, f"{label}: MCP server exited with code {exit_code}: {stderr_text}")
        return init_res, tools, cam_call_res
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def _assert_narrow_camera_mcp(
    init_res: dict[str, Any],
    tools: list[dict[str, Any]],
    cam_call_res: dict[str, Any] | None,
    label: str,
) -> None:
    instructions = str(init_res.get("instructions") or "")
    _assert(bool(instructions.strip()), f"{label}: empty initialize.result.instructions")
    inst_lower = instructions.lower()
    _assert("camera" in inst_lower, f"{label}: instructions missing 'camera': {instructions!r}")
    _assert("accessibility" not in inst_lower, f"{label}: narrow instructions falsely claim 'accessibility': {instructions!r}")
    _assert("files" not in inst_lower and "file listing" not in inst_lower, f"{label}: narrow instructions falsely claim 'files': {instructions!r}")

    tool_names = {str(t.get("name")) for t in tools}
    expected = {"macgate_status", "macgate_camera_list", "macgate_camera_snap"}
    _assert(
        tool_names == expected,
        f"{label}: expected exact tools {sorted(expected)}, got {sorted(tool_names)}",
    )
    for t in tools:
        desc = str(t.get("description") or "")
        _assert("[Live on " in desc, f"{label}: tool {t.get('name')} missing '[Live on ...]' tag: {desc!r}")

    _assert(cam_call_res is not None, f"{label}: macgate_camera_snap was not called")
    assert cam_call_res is not None
    _assert(cam_call_res.get("isError") is False, f"{label}: macgate_camera_snap returned isError: {cam_call_res!r}")
    content = cam_call_res.get("content") or []
    img_blocks = [c for c in content if isinstance(c, dict) and c.get("type") == "image"]
    _assert(len(img_blocks) == 1, f"{label}: expected 1 MCP image block, got {len(img_blocks)}")
    _assert(img_blocks[0].get("mimeType") == "image/jpeg", f"{label}: expected image/jpeg mimeType")
    img_bytes = base64.b64decode(img_blocks[0]["data"])
    _assert(len(img_bytes) > 100 and img_bytes.startswith(b"\xff\xd8"), f"{label}: invalid JPEG ({len(img_bytes)} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MacGate Phase 3 end-to-end tests")
    parser.add_argument("--http-url", default="http://127.0.0.1:7337", help="Loopback HTTP bridge URL")
    parser.add_argument("--tailscale-url", default=None, help="Optional live Tailscale HTTPS URL")
    parser.add_argument("--mac-bin", default="build/bin/macgate", help="Path to signed Swift macgate CLI binary")
    parser.add_argument("--socket", default=None, help="Override local gate.sock path")
    args = parser.parse_args()

    http_url = args.http_url.rstrip("/")
    parsed_http = urllib.parse.urlparse(http_url)
    http_port = parsed_http.port or (443 if parsed_http.scheme == "https" else 80)

    mac_bin = Path(args.mac_bin)
    _assert(mac_bin.exists(), f"macgate CLI binary not found at {mac_bin}")
    _assert(UNIVERSAL_SCRIPT.exists(), f"macgate_universal.py not found at {UNIVERSAL_SCRIPT}")

    tmp_dir = Path(tempfile.mkdtemp(prefix="macgate-phase3-"))
    created_token_ids: list[str] = []

    try:
        allowed_dir = tmp_dir / "allowed"
        forbidden_dir = tmp_dir / "forbidden"
        allowed_dir.mkdir(parents=True)
        forbidden_dir.mkdir(parents=True)

        allowed_payload = b"MacGate Phase 3 HTTP allowed payload\n" * 6
        allowed_file = allowed_dir / "hello.txt"
        forbidden_file = forbidden_dir / "secret.txt"
        allowed_file.write_bytes(allowed_payload)
        forbidden_file.write_bytes(b"FORBIDDEN_PHASE3_DATA\n")

        print("=== MacGate Phase 3 End-to-End Test Suite ===")

        # Mint scoped tokens via local socket admin client
        with MacGateClient(socket_path=args.socket) as admin:
            env, _, _ = admin.request(
                "tokens.create",
                {
                    "name": "phase3-http-test",
                    "scopes": ["camera:snap", "screen:snap", "audio:system", "ax:read", "files:read"],
                    "allowed_paths": [str(allowed_dir)],
                },
            )
            http_tok_res = env.get("result") or {}
            http_tok = str(http_tok_res.get("token") or "")
            http_tok_id = str((http_tok_res.get("info") or {}).get("id") or "")
            _assert(http_tok.startswith("mgt_"), "Expected mgt_ prefix for phase3-http-test")
            if http_tok_id:
                created_token_ids.append(http_tok_id)

            env, _, _ = admin.request(
                "tokens.create",
                {
                    "name": "phase3-http-unsupported",
                    "scopes": ["camera:stream", "files:read"],
                },
            )
            unsup_tok_res = env.get("result") or {}
            unsup_tok = str(unsup_tok_res.get("token") or "")
            unsup_tok_id = str((unsup_tok_res.get("info") or {}).get("id") or "")
            if unsup_tok_id:
                created_token_ids.append(unsup_tok_id)

            env, _, _ = admin.request(
                "tokens.create",
                {
                    "name": "phase3-cam-only",
                    "scopes": ["camera:snap"],
                },
            )
            cam_tok_res = env.get("result") or {}
            cam_tok = str(cam_tok_res.get("token") or "")
            cam_tok_id = str((cam_tok_res.get("info") or {}).get("id") or "")
            if cam_tok_id:
                created_token_ids.append(cam_tok_id)

        # ------------------------------------------------------------------
        # Test 1: HTTP Bridge Security & Protocol
        # ------------------------------------------------------------------
        print(f"\n[1/4] HTTP bridge security & protocol ({http_url})")
        st, hdrs, body = _http_request(http_url, "GET", "/v1/health")
        _assert(st == 200, f"GET /v1/health expected 200, got {st} ({body!r})")
        health = _decode_json(body, "GET /v1/health")
        _assert(health.get("service") == "mac-gate", f"Unexpected health service: {health!r}")
        _assert(bool(str(health.get("host_name") or "").strip()), f"Missing host_name in health: {health!r}")
        print(f"  /v1/health ok (host_name={health.get('host_name')})")

        # Missing Authorization
        st, _, body = _http_request(http_url, "GET", "/v1/status")
        _assert(st == 401, f"GET /v1/status without token expected 401, got {st} ({body!r})")
        st, _, body = _http_rpc(http_url, None, "status")
        _assert(st == 401, f"POST /v1/rpc without token expected 401, got {st} ({body!r})")

        # Invalid token
        st, _, body = _http_rpc(http_url, "mgt_" + "0" * 64, "status")
        _assert(st == 401, f"POST /v1/rpc with invalid token expected 401, got {st} ({body!r})")
        print("  401 missing/invalid bearer token ok")

        # Browser Origin CSRF block + no ACAO header
        st, hdrs, body = _http_request(
            http_url,
            "GET",
            "/v1/status",
            headers={"Authorization": f"Bearer {http_tok}", "Origin": "https://evil.example"},
        )
        _assert(st == 403, f"GET /v1/status with Origin expected 403, got {st} ({body!r})")
        _assert("access-control-allow-origin" not in hdrs, "Response leaked Access-Control-Allow-Origin header")

        st, hdrs, body = _http_rpc(
            http_url,
            http_tok,
            "status",
            extra_headers={"Origin": "https://evil.example"},
        )
        _assert(st == 403, f"POST /v1/rpc with Origin expected 403, got {st} ({body!r})")
        _assert("access-control-allow-origin" not in hdrs, "RPC response leaked Access-Control-Allow-Origin header")
        print("  403 Origin rejection & no ACAO ok")

        # DNS rebinding Host block
        st, _, body = _http_request(
            http_url,
            "GET",
            "/v1/health",
            headers={"Host": f"evil.example:{http_port}"},
        )
        _assert(st == 403, f"Host DNS rebinding expected 403, got {st} ({body!r})")
        print("  403 Host DNS rebinding rejection ok")

        # Unsupported streaming / FD ops over HTTP
        for unsup_op, unsup_params in [
            ("camera.stream.start", {}),
            ("files.open", {"path": str(allowed_file)}),
        ]:
            st, _, body = _http_rpc(http_url, unsup_tok, unsup_op, unsup_params)
            _assert(st == 400, f"{unsup_op} over HTTP expected 400, got {st} ({body!r})")
            err_env = _decode_json(body, unsup_op)
            _assert(
                (err_env.get("error") or {}).get("code") == "http_unsupported",
                f"{unsup_op} expected code='http_unsupported', got {err_env!r}",
            )
        print("  400 http_unsupported (camera.stream.start, files.open) ok")

        # ------------------------------------------------------------------
        # Test 2: HTTP Bridge Scoped Capabilities & Binary Responses
        # ------------------------------------------------------------------
        print("\n[2/4] HTTP bridge scoped capabilities & binary responses")
        st, _, body = _http_request(
            http_url, "GET", "/v1/status", headers={"Authorization": f"Bearer {http_tok}"}
        )
        _assert(st == 200, f"GET /v1/status expected 200, got {st} ({body!r})")
        status_env = _decode_json(body, "GET /v1/status")
        status_res = status_env.get("result") or {}
        _assert(
            (status_res.get("caller") or {}).get("token_name") == "phase3-http-test",
            f"Unexpected caller.token_name: {status_res.get('caller')!r}",
        )
        print("  GET /v1/status ok (token_name=phase3-http-test)")

        # camera.snap
        st, hdrs, cam_bytes = _http_rpc(http_url, http_tok, "camera.snap")
        _assert(st == 200, f"HTTP camera.snap expected 200, got {st}")
        _assert("image/jpeg" in hdrs.get("content-type", ""), f"camera.snap bad Content-Type: {hdrs.get('content-type')!r}")
        _assert(len(cam_bytes) > 100 and cam_bytes.startswith(b"\xff\xd8"), f"camera.snap invalid JPEG ({len(cam_bytes)} bytes)")
        cam_meta = _decode_macgate_result_header(hdrs, "camera.snap")
        print(f"  camera.snap ok ({len(cam_bytes)} bytes JPEG, format={cam_meta.get('format')})")

        # screen.snap
        st, hdrs, scr_bytes = _http_rpc(http_url, http_tok, "screen.snap", {"format": "png"})
        _assert(st == 200, f"HTTP screen.snap expected 200, got {st}")
        _assert("image/png" in hdrs.get("content-type", ""), f"screen.snap bad Content-Type: {hdrs.get('content-type')!r}")
        _assert(
            len(scr_bytes) > 100 and scr_bytes.startswith(b"\x89PNG\r\n\x1a\n"),
            f"screen.snap invalid PNG ({len(scr_bytes)} bytes)",
        )
        scr_meta = _decode_macgate_result_header(hdrs, "screen.snap")
        print(f"  screen.snap ok ({len(scr_bytes)} bytes PNG, {scr_meta.get('width')}x{scr_meta.get('height')})")

        # audio.record (system)
        st, hdrs, wav_bytes = _http_rpc(
            http_url, http_tok, "audio.record", {"source": "system", "seconds": 0.4}, timeout=30.0
        )
        _assert(st == 200, f"HTTP audio.record expected 200, got {st}")
        _assert("audio/wav" in hdrs.get("content-type", ""), f"audio.record bad Content-Type: {hdrs.get('content-type')!r}")
        _assert(len(wav_bytes) > 44 and wav_bytes[:4] == b"RIFF" and wav_bytes[8:12] == b"WAVE", "audio.record invalid WAV")
        _decode_macgate_result_header(hdrs, "audio.record")
        print(f"  audio.record (system) ok ({len(wav_bytes)} bytes WAV)")

        # files.read allowed
        st, hdrs, read_bytes = _http_rpc(http_url, http_tok, "files.read", {"path": str(allowed_file)})
        _assert(st == 200, f"HTTP files.read (allowed) expected 200, got {st}")
        _assert(read_bytes == allowed_payload, "HTTP files.read returned mismatched payload")
        _decode_macgate_result_header(hdrs, "files.read")
        print(f"  files.read allowed ok ({len(read_bytes)} bytes)")

        # Denied checks (403 scope_denied)
        for denied_op, denied_params, label in [
            ("files.read", {"path": str(forbidden_file)}, "files.read outside allowed_paths"),
            ("ax.type", {"text": "blocked"}, "ax.type missing scope"),
            ("tokens.list", {}, "tokens.list admin-only"),
        ]:
            st, _, body = _http_rpc(http_url, http_tok, denied_op, denied_params)
            _assert(st == 403, f"{label} expected 403, got {st} ({body!r})")
            err_env = _decode_json(body, label)
            _assert(
                (err_env.get("error") or {}).get("code") == "scope_denied",
                f"{label} expected code='scope_denied', got {err_env!r}",
            )
        print("  403 scope_denied checks (files outside dir, ax.type, tokens.list) ok")

        # Optional live Tailscale HTTPS check
        if args.tailscale_url:
            ts_url = args.tailscale_url.rstrip("/")
            print(f"  [Tailscale HTTPS] verifying {ts_url}")
            st, _, body = _http_request(ts_url, "GET", "/v1/health", timeout=10.0)
            _assert(st == 200, f"Tailscale /v1/health expected 200, got {st} ({body!r})")
            ts_health = _decode_json(body, "Tailscale /v1/health")
            _assert(ts_health.get("service") == "mac-gate", f"Tailscale bad health: {ts_health!r}")

            st, _, body = _http_rpc(ts_url, http_tok, "status", timeout=10.0)
            _assert(st == 200, f"Tailscale status RPC expected 200, got {st} ({body!r})")

            st, hdrs, ts_scr = _http_rpc(ts_url, http_tok, "screen.snap", {"format": "png"}, timeout=20.0)
            _assert(st == 200, f"Tailscale screen.snap expected 200, got {st}")
            _assert(ts_scr.startswith(b"\x89PNG\r\n\x1a\n"), "Tailscale screen.snap invalid PNG")
            _decode_macgate_result_header(hdrs, "Tailscale screen.snap")
            print(f"  Tailscale HTTPS ok ({len(ts_scr)} bytes PNG)")

        # ------------------------------------------------------------------
        # Test 3: Dynamic Self-Advertising MCP (Swift + Python)
        # ------------------------------------------------------------------
        print("\n[3/4] Dynamic self-advertising MCP (Swift & Python)")
        swift_full_cmd = [str(mac_bin)]
        if args.socket:
            swift_full_cmd.extend(["--socket", args.socket])
        swift_full_cmd.append("mcp")

        full_init, full_tools, _ = _run_mcp_session(swift_full_cmd, None, "swift full mcp")
        full_inst = str(full_init.get("instructions") or "")
        _assert(bool(full_inst.strip()), "Swift full MCP initialize.result.instructions is empty")
        _assert(len(full_tools) >= 12, f"Swift full MCP expected >= 12 tools, got {len(full_tools)}")
        for t in full_tools:
            desc = str(t.get("description") or "")
            _assert("[Live on " in desc, f"Swift full MCP tool {t.get('name')} missing '[Live on ...]': {desc!r}")
        print(f"  Swift full MCP ok ({len(full_tools)} tools, instructions={len(full_inst)} chars)")

        narrow_env = dict(os.environ)
        narrow_env["MAC_GATE_TOKEN"] = cam_tok

        sw_narrow_init, sw_narrow_tools, sw_cam_res = _run_mcp_session(
            [str(mac_bin), "mcp", "--url", http_url],
            narrow_env,
            "swift narrow mcp",
        )
        _assert_narrow_camera_mcp(sw_narrow_init, sw_narrow_tools, sw_cam_res, "swift narrow mcp")
        print("  Swift narrow camera:snap MCP ok (3 tools, image block valid)")

        py_narrow_init, py_narrow_tools, py_cam_res = _run_mcp_session(
            [sys.executable, str(UNIVERSAL_SCRIPT), "mcp", "--url", http_url],
            narrow_env,
            "python narrow mcp",
        )
        _assert_narrow_camera_mcp(py_narrow_init, py_narrow_tools, py_cam_res, "python narrow mcp")
        print("  Python universal narrow camera:snap MCP ok (3 tools, image block valid)")

        # ------------------------------------------------------------------
        # Test 4: macgate_universal.py CLI over HTTP
        # ------------------------------------------------------------------
        print("\n[4/4] macgate_universal.py CLI over HTTP")
        cli_base = [sys.executable, str(UNIVERSAL_SCRIPT), "--url", http_url, "--token", http_tok]

        p_st = subprocess.run(cli_base + ["status", "--json"], capture_output=True, text=True, timeout=15, check=False)
        _assert(p_st.returncode == 0, f"universal status failed: {p_st.stderr}")
        cli_st = json.loads(p_st.stdout)
        _assert(
            (cli_st.get("caller") or {}).get("token_name") == "phase3-http-test",
            f"universal status wrong token_name: {cli_st!r}",
        )
        print("  universal status --json ok")

        cam_out = tmp_dir / "universal_cam.jpg"
        p_cam = subprocess.run(
            cli_base + ["camera", "snap", "-o", str(cam_out)], capture_output=True, text=True, timeout=20, check=False
        )
        _assert(p_cam.returncode == 0, f"universal camera snap failed: {p_cam.stderr}")
        cam_data = cam_out.read_bytes()
        _assert(len(cam_data) > 100 and cam_data.startswith(b"\xff\xd8"), "universal camera snap invalid JPEG")
        print(f"  universal camera snap ok ({len(cam_data)} bytes)")

        read_out = tmp_dir / "universal_read.txt"
        p_rd = subprocess.run(
            cli_base + ["files", "read", str(allowed_file), "-o", str(read_out)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        _assert(p_rd.returncode == 0, f"universal files read failed: {p_rd.stderr}")
        _assert(read_out.read_bytes() == allowed_payload, "universal files read payload mismatch")
        print(f"  universal files read ok ({len(allowed_payload)} bytes)")

        p_nodes = subprocess.run(
            [sys.executable, str(UNIVERSAL_SCRIPT), "nodes", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        _assert(p_nodes.returncode == 0, f"universal nodes failed: {p_nodes.stderr}")
        nodes_obj = json.loads(p_nodes.stdout)
        _assert(isinstance(nodes_obj.get("nodes"), list), f"universal nodes missing list: {nodes_obj!r}")
        print(f"  universal nodes --json ok ({len(nodes_obj['nodes'])} node(s))")
    finally:
        if created_token_ids:
            try:
                with MacGateClient(socket_path=args.socket) as cleanup_client:
                    for tok_id in created_token_ids:
                        try:
                            cleanup_client.request("tokens.revoke", {"id": tok_id})
                        except Exception:
                            pass
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("\nPASS: All Phase 3 end-to-end checks succeeded.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
