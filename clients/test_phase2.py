"""Phase 2 end-to-end test suite for MacGate.

Exercises:
1. Scoped tokens (camera:snap, files:read + allowed_paths, traversal, revocation).
2. System audio recording (and mic recording when granted).
3. Accessibility input validation and ax:read vs ax:write scope enforcement.
4. Standalone macgate CLI (Team-ID auth, camera snap, files read) and MCP stdio server.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from macgate_client import MacGateClient, MacGateRPCError


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _assert_rpc_error(
    client: MacGateClient,
    op: str,
    params: dict[str, Any] | None,
    expected_code: str,
    label: str,
) -> None:
    try:
        client.request(op, params or {})
    except MacGateRPCError as exc:
        _assert(
            exc.code == expected_code,
            f"{label}: expected error.code={expected_code!r}, got {exc.code!r} ({exc.message})",
        )
        return
    raise AssertionError(f"{label}: expected RPC error {expected_code!r}, but call succeeded")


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


def _read_all_fd(fd: int) -> bytes:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MacGate Phase 2 end-to-end tests")
    parser.add_argument("--socket", default=None, help="Override gate.sock path")
    parser.add_argument("--bin", default="build/bin/macgate", help="Path to signed macgate CLI binary")
    args = parser.parse_args()

    cli_bin = Path(args.bin)
    _assert(cli_bin.exists(), f"macgate CLI binary not found at {cli_bin}")

    tmp_dir = Path(tempfile.mkdtemp(prefix="macgate-phase2-"))
    created_token_ids: list[str] = []

    try:
        allowed_dir = tmp_dir / "allowed"
        forbidden_dir = tmp_dir / "forbidden"
        allowed_dir.mkdir(parents=True)
        forbidden_dir.mkdir(parents=True)

        allowed_payload = b"MacGate Phase 2 allowed file payload\n" * 8
        forbidden_payload = b"TOP_SECRET_FORBIDDEN_PAYLOAD\n"
        allowed_file = allowed_dir / "ok.txt"
        forbidden_file = forbidden_dir / "secret.txt"
        allowed_file.write_bytes(allowed_payload)
        forbidden_file.write_bytes(forbidden_payload)
        traversal_path = f"{allowed_dir}/../forbidden/secret.txt"

        print("=== MacGate Phase 2 End-to-End Test Suite ===")
        with MacGateClient(socket_path=args.socket) as admin:
            env, _, _ = admin.request("status")
            status = env.get("result") or {}
            perms = status.get("permissions") or {}
            print(
                f"[Setup] auth_method={(status.get('caller') or {}).get('auth_method')} "
                f"mic={perms.get('microphone')} screen={perms.get('screen_recording')} "
                f"camera={perms.get('camera')} ax={perms.get('accessibility')}"
            )

            # 1. Scoped Tokens & Policy
            print("\n[1/4] Scoped tokens & policy enforcement")
            env, _, _ = admin.request(
                "tokens.create",
                {"name": "phase2-cam-only", "scopes": ["camera:snap"]},
            )
            cam_res = env.get("result") or {}
            cam_tok = str(cam_res.get("token") or "")
            cam_id = str((cam_res.get("info") or {}).get("id") or "")
            _assert(cam_tok.startswith("mgt_"), f"Expected mgt_ token prefix, got {cam_tok[:8]!r}")
            if cam_id:
                created_token_ids.append(cam_id)

            with MacGateClient(socket_path=args.socket, token=cam_tok) as cam_client:
                s_env, _, _ = cam_client.request("status")
                s_caller = (s_env.get("result") or {}).get("caller") or {}
                _assert(
                    s_caller.get("token_name") == "phase2-cam-only",
                    f"Expected token_name='phase2-cam-only', got {s_caller.get('token_name')!r}",
                )
                _, jpeg, _ = cam_client.request("camera.snap")
                _assert(
                    len(jpeg) > 100 and jpeg.startswith(b"\xff\xd8"),
                    f"camera.snap with scoped token returned invalid JPEG ({len(jpeg)} bytes)",
                )
                _assert_rpc_error(cam_client, "screen.snap", {"format": "png"}, "scope_denied", "cam-only screen.snap")
                _assert_rpc_error(cam_client, "ax.focused", {}, "scope_denied", "cam-only ax.focused")
                _assert_rpc_error(cam_client, "files.list", {"path": str(allowed_dir)}, "scope_denied", "cam-only files.list")
                _assert_rpc_error(cam_client, "audio.devices", {}, "scope_denied", "cam-only audio.devices")
                _assert_rpc_error(cam_client, "tokens.list", {}, "scope_denied", "cam-only tokens.list")
            print("  camera:snap scope isolation ok")

            env, _, _ = admin.request(
                "tokens.create",
                {
                    "name": "phase2-path-only",
                    "scopes": ["files:read"],
                    "allowed_paths": [str(allowed_dir)],
                },
            )
            path_res = env.get("result") or {}
            path_tok = str(path_res.get("token") or "")
            path_id = str((path_res.get("info") or {}).get("id") or "")
            _assert(path_tok.startswith("mgt_"), f"Expected mgt_ token prefix, got {path_tok[:8]!r}")
            if path_id:
                created_token_ids.append(path_id)

            with MacGateClient(socket_path=args.socket, token=path_tok) as path_client:
                _, read_bytes, _ = path_client.request("files.read", {"path": str(allowed_file)})
                _assert(read_bytes == allowed_payload, "files.read inside allowed_dir returned wrong bytes")

                _, _, fd = path_client.request("files.open", {"path": str(allowed_file), "mode": "r"}, expect_fd=True)
                assert fd is not None
                fd_bytes = _read_all_fd(fd)
                _assert(fd_bytes == allowed_payload, "files.open inside allowed_dir returned wrong bytes")

                _assert_rpc_error(
                    path_client, "files.read", {"path": str(forbidden_file)}, "scope_denied", "path-only forbidden read"
                )
                _assert_rpc_error(
                    path_client, "files.read", {"path": traversal_path}, "scope_denied", "path-only traversal read"
                )
                _assert_rpc_error(
                    path_client,
                    "files.open",
                    {"path": str(forbidden_file), "mode": "r"},
                    "scope_denied",
                    "path-only forbidden open",
                )
                _assert_rpc_error(
                    path_client,
                    "files.open",
                    {"path": str(allowed_file), "mode": "rw"},
                    "scope_denied",
                    "path-only rw open",
                )
            print("  files:read + allowed_paths + traversal rejection ok")

            # Revoke both tokens and verify unauthorized
            admin.request("tokens.revoke", {"id": cam_id} if cam_id else {"name": "phase2-cam-only"})
            if cam_id in created_token_ids:
                created_token_ids.remove(cam_id)
            admin.request("tokens.revoke", {"id": path_id} if path_id else {"name": "phase2-path-only"})
            if path_id in created_token_ids:
                created_token_ids.remove(path_id)

            with MacGateClient(socket_path=args.socket, token=cam_tok) as revoked_cam:
                _assert_rpc_error(revoked_cam, "status", {}, "unauthorized", "revoked cam token")
            with MacGateClient(socket_path=args.socket, token=path_tok) as revoked_path:
                _assert_rpc_error(revoked_path, "status", {}, "unauthorized", "revoked path token")
            print("  token revocation ok")

            # 2. System Audio Recording
            print("\n[2/4] Audio devices & recording")
            dev_env, _, _ = admin.request("audio.devices")
            dev_res = dev_env.get("result")
            devices = dev_res if isinstance(dev_res, list) else (dev_res or {}).get("devices")
            _assert(isinstance(devices, list), f"audio.devices returned unexpected type: {type(devices).__name__}")
            print(f"  audio.devices ok: count={len(devices)}")

            rec_env, wav_bytes, _ = admin.request("audio.record", {"source": "system", "seconds": 0.5})
            rec_meta = rec_env.get("result") or {}
            _assert(len(wav_bytes) > 44, f"System audio WAV too short: {len(wav_bytes)} bytes")
            _assert(wav_bytes[0:4] == b"RIFF" and wav_bytes[8:12] == b"WAVE", f"Invalid WAV header: {wav_bytes[:12]!r}")
            for key in ("rms_db", "peak_db", "sample_rate", "duration_s"):
                _assert(isinstance(rec_meta.get(key), (int, float)), f"audio.record missing numeric {key}: {rec_meta!r}")
            print(
                f"  system audio ok: {len(wav_bytes)} bytes, sr={rec_meta.get('sample_rate')}, "
                f"dur={rec_meta.get('duration_s')}s, rms_db={rec_meta.get('rms_db')}, peak_db={rec_meta.get('peak_db')}"
            )

            if perms.get("microphone") == "granted":
                mic_env, mic_wav, _ = admin.request("audio.record", {"source": "mic", "seconds": 0.5})
                mic_meta = mic_env.get("result") or {}
                _assert(len(mic_wav) > 44, f"Mic audio WAV too short: {len(mic_wav)} bytes")
                _assert(mic_wav[0:4] == b"RIFF" and mic_wav[8:12] == b"WAVE", f"Invalid mic WAV header: {mic_wav[:12]!r}")
                print(
                    f"  mic audio ok: {len(mic_wav)} bytes, sr={mic_meta.get('sample_rate')}, "
                    f"rms_db={mic_meta.get('rms_db')}"
                )
            else:
                print(f"  mic audio skipped (permission={perms.get('microphone')})")

            # 3. Accessibility Input Validation & Scope Split
            print("\n[3/4] Accessibility validation & ax:read vs ax:write")
            _assert_rpc_error(
                admin, "ax.hotkey", {"key": "not_a_real_key_xyz", "modifiers": ["cmd"]}, "invalid_params", "ax.hotkey bad key"
            )
            _assert_rpc_error(
                admin, "ax.click", {"x": 10, "y": 10, "button": "banana"}, "invalid_params", "ax.click bad button"
            )
            _assert_rpc_error(
                admin, "ax.type", {"text": ""}, "invalid_params", "ax.type empty text"
            )
            print("  invalid_params validation ok")

            env, _, _ = admin.request(
                "tokens.create",
                {"name": "phase2-ax-read", "scopes": ["ax:read"]},
            )
            ax_res = env.get("result") or {}
            ax_tok = str(ax_res.get("token") or "")
            ax_id = str((ax_res.get("info") or {}).get("id") or "")
            if ax_id:
                created_token_ids.append(ax_id)
            with MacGateClient(socket_path=args.socket, token=ax_tok) as ax_client:
                ax_client.request("ax.focused")
                ax_client.request("ax.windows")
                _assert_rpc_error(ax_client, "ax.type", {"text": "x"}, "scope_denied", "ax:read rejects ax.type")
            admin.request("tokens.revoke", {"id": ax_id} if ax_id else {"name": "phase2-ax-read"})
            if ax_id in created_token_ids:
                created_token_ids.remove(ax_id)
            print("  ax:read allows inspect & rejects ax.type ok")

        # 4. Standalone CLI & MCP Server
        print("\n[4/4] Standalone macgate CLI & MCP stdio server")
        base_cmd = [str(cli_bin)]
        if args.socket:
            base_cmd.extend(["--socket", args.socket])

        proc_status = subprocess.run(
            base_cmd + ["status", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        _assert(proc_status.returncode == 0, f"macgate status failed: {proc_status.stderr}")
        cli_status = json.loads(proc_status.stdout)
        cli_auth = (cli_status.get("caller") or {}).get("auth_method")
        print(f"  macgate status --json ok (auth_method={cli_auth})")

        cli_cam_path = tmp_dir / "cli_cam.jpg"
        proc_cam = subprocess.run(
            base_cmd + ["camera", "snap", "-o", str(cli_cam_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        _assert(proc_cam.returncode == 0, f"macgate camera snap failed: {proc_cam.stderr}")
        cam_bytes = cli_cam_path.read_bytes()
        _assert(len(cam_bytes) > 100 and cam_bytes.startswith(b"\xff\xd8"), "macgate camera snap wrote invalid JPEG")
        print(f"  macgate camera snap ok ({len(cam_bytes)} bytes)")

        cli_read_path = tmp_dir / "cli_read.txt"
        proc_read = subprocess.run(
            base_cmd + ["files", "read", str(allowed_file), "-o", str(cli_read_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        _assert(proc_read.returncode == 0, f"macgate files read failed: {proc_read.stderr}")
        _assert(cli_read_path.read_bytes() == allowed_payload, "macgate files read payload mismatch")
        print(f"  macgate files read ok ({len(allowed_payload)} bytes)")

        mcp_proc = subprocess.Popen(
            base_cmd + ["mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _mcp_send(
                mcp_proc,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test_phase2", "version": "1.0"},
                    },
                },
            )
            init_resp = _mcp_recv(mcp_proc, 1)
            init_res = init_resp.get("result") or {}
            _assert(
                (init_res.get("serverInfo") or {}).get("name") == "macgate",
                f"Unexpected MCP serverInfo: {init_res.get('serverInfo')!r}",
            )

            _mcp_send(mcp_proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

            _mcp_send(mcp_proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            list_resp = _mcp_recv(mcp_proc, 2)
            tools = (list_resp.get("result") or {}).get("tools") or []
            _assert(len(tools) >= 14, f"Expected >= 14 MCP tools, got {len(tools)}")
            print(f"  MCP tools/list ok ({len(tools)} tools)")

            _mcp_send(
                mcp_proc,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "macgate_status", "arguments": {}},
                },
            )
            st_resp = _mcp_recv(mcp_proc, 3)
            st_res = st_resp.get("result") or {}
            _assert(st_res.get("isError") is False, f"macgate_status returned isError: {st_res!r}")

            _mcp_send(
                mcp_proc,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "macgate_screen_snap", "arguments": {"format": "png"}},
                },
            )
            sn_resp = _mcp_recv(mcp_proc, 4)
            sn_res = sn_resp.get("result") or {}
            _assert(sn_res.get("isError") is False, f"macgate_screen_snap returned isError: {sn_res!r}")
            content = sn_res.get("content") or []
            img_blocks = [c for c in content if isinstance(c, dict) and c.get("type") == "image"]
            _assert(len(img_blocks) == 1, f"Expected 1 MCP image block, got {len(img_blocks)}")
            img_bytes = base64.b64decode(img_blocks[0]["data"])
            _assert(
                img_bytes.startswith(b"\x89PNG\r\n\x1a\n"),
                f"MCP screen_snap decoded bytes are not valid PNG ({len(img_bytes)} bytes)",
            )
            print(f"  MCP tools/call macgate_screen_snap ok ({len(img_bytes)} bytes PNG)")

            assert mcp_proc.stdin is not None
            mcp_proc.stdin.close()
            exit_code = mcp_proc.wait(timeout=10)
            _assert(exit_code == 0, f"MCP server exited with code {exit_code}: {mcp_proc.stderr.read() if mcp_proc.stderr else ''}")
            print("  MCP clean EOF shutdown ok (exit 0)")
        finally:
            if mcp_proc.poll() is None:
                mcp_proc.kill()
                mcp_proc.wait(timeout=5)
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

    print("\nPASS: All Phase 2 end-to-end checks succeeded.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
