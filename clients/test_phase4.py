"""Phase 4 end-to-end test suite for MacGate.

Exercises:
1. Ephemeral token TTL expiry (2s TTL -> succeeds immediately, unauthorized after 2.3s).
2. Max-uses exhaustion (status does NOT consume uses; non-status calls consume atomically).
3. `allowed_apps` isolation (non-existent app denies full-display screen.snap, ax.focused,
   ax.type/hotkey/click, automation.run, and filters screen.displays/ax.windows to [];
   matching frontmost app allows ax.focused and window_id screen.snap while still denying
   full-display screen.snap; dynamic Swift & Python MCP advertise the restriction).
4. Durable redacted audit receipts (`audit.tail`, `macgate audit --json`, mode `0600`,
   zero plaintext `mgt_` tokens in audit.jsonl).
5. CLI `macgate init --check` and `scripts/macgate-sandbox-env.sh --exec` auto-revoke.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from macgate_client import MacGateClient, MacGateRPCError

REPO_ROOT = Path(__file__).resolve().parent.parent
UNIVERSAL_SCRIPT = Path(__file__).resolve().parent / "macgate_universal.py"
SANDBOX_SCRIPT = REPO_ROOT / "scripts" / "macgate-sandbox-env.sh"
AUDIT_LOG_PATH = Path.home() / "Library" / "Application Support" / "mac-gate" / "audit.jsonl"


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _expect_rpc_error(client: MacGateClient, op: str, params: dict[str, Any] | None, expected_code: str, label: str) -> None:
    try:
        client.request(op, params or {})
    except MacGateRPCError as exc:
        _assert(
            exc.code == expected_code,
            f"{label}: expected error code {expected_code!r}, got {exc.code!r} ({exc.message})",
        )
        return
    raise AssertionError(f"{label}: expected RPC error {expected_code!r}, but call succeeded")


def _mcp_exchange(cmd: list[str], env: dict[str, str], requests: list[dict[str, Any]], label: str) -> list[dict[str, Any]]:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    responses: list[dict[str, Any]] = []
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for req in requests:
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            _assert(bool(line), f"{label}: MCP closed stdout before response to id={req.get('id')}")
            msg = json.loads(line)
            responses.append(msg)
        proc.stdin.close()
        rc = proc.wait(timeout=15)
        stderr = proc.stderr.read() if proc.stderr else ""
        _assert(rc == 0, f"{label}: MCP exited {rc}: {stderr}")
        return responses
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def _mcp_init_instructions(cmd: list[str], env: dict[str, str], label: str) -> str:
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test_phase4", "version": "1.0"},
        },
    }
    msg = _mcp_exchange(cmd, env, [init_req], label)[0]
    _assert("error" not in msg, f"{label}: MCP initialize error: {msg!r}")
    return str((msg.get("result") or {}).get("instructions") or "")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MacGate Phase 4 end-to-end tests")
    parser.add_argument("--mac-bin", default=str(REPO_ROOT / "build" / "bin" / "macgate"), help="Path to macgate CLI")
    parser.add_argument("--socket", default=None, help="Override local gate.sock path")
    args = parser.parse_args()

    mac_bin = Path(args.mac_bin)
    _assert(mac_bin.exists(), f"macgate CLI binary not found at {mac_bin}")
    _assert(UNIVERSAL_SCRIPT.exists(), f"macgate_universal.py not found at {UNIVERSAL_SCRIPT}")
    _assert(SANDBOX_SCRIPT.exists(), f"macgate-sandbox-env.sh not found at {SANDBOX_SCRIPT}")

    created_token_ids: list[str] = []
    minted_secrets: list[str] = []

    def mint_token(admin: MacGateClient, name: str, **params: Any) -> tuple[str, str]:
        payload = {"name": name, **params}
        env, _, _ = admin.request("tokens.create", payload)
        res = env.get("result") or {}
        tok = str(res.get("token") or "")
        tok_id = str((res.get("info") or {}).get("id") or "")
        _assert(tok.startswith("mgt_"), f"{name}: expected mgt_ token prefix")
        minted_secrets.append(tok)
        if tok_id:
            created_token_ids.append(tok_id)
        return tok, tok_id

    print("=== MacGate Phase 4 End-to-End Test Suite ===")
    try:
        with MacGateClient(socket_path=args.socket) as admin:
            # --------------------------------------------------------------
            # Test 1: TTL expiry
            # --------------------------------------------------------------
            print("\n[1/5] TTL expiry")
            ttl_tok, _ = mint_token(admin, "phase4-ttl", scopes=["camera:snap"], ttl_seconds=2)
            with MacGateClient(socket_path=args.socket, token=ttl_tok) as c:
                env_st, _, _ = c.request("status")
                caller = (env_st.get("result") or {}).get("caller") or {}
                _assert(bool(caller.get("token_expires_at")), "Expected caller.token_expires_at to be set")
                c.request("camera.list")
                print("  immediate status + camera.list ok")
                time.sleep(2.3)
                _expect_rpc_error(c, "camera.list", {}, "unauthorized", "TTL expired camera.list")
                _expect_rpc_error(c, "status", {}, "unauthorized", "TTL expired status")
            print("  expired after 2.3s (unauthorized) ok")

            # --------------------------------------------------------------
            # Test 2: Max-uses exhaustion
            # --------------------------------------------------------------
            print("\n[2/5] Max-uses exhaustion")
            uses_tok, _ = mint_token(admin, "phase4-uses", scopes=["camera:snap"], max_uses=2)
            with MacGateClient(socket_path=args.socket, token=uses_tok) as c:
                # Two status calls must NOT consume uses
                c.request("status")
                env_st2, _, _ = c.request("status")
                caller2 = (env_st2.get("result") or {}).get("caller") or {}
                _assert(caller2.get("token_max_uses") == 2, f"Expected token_max_uses=2, got {caller2!r}")
                _assert(caller2.get("token_uses_count") == 0, f"status consumed uses! caller={caller2!r}")
                c.request("camera.list")  # use 1
                c.request("camera.list")  # use 2
                _expect_rpc_error(c, "camera.list", {}, "unauthorized", "max_uses exhausted camera.list #3")
            print("  status did not consume uses; call #3 failed unauthorized ok")

            # --------------------------------------------------------------
            # Test 3: allowed_apps isolation + dynamic MCP instructions
            # --------------------------------------------------------------
            print("\n[3/5] allowed_apps isolation")
            env_focus, _, _ = admin.request("ax.focused", {"max_depth": 1, "max_nodes": 10})
            focus_res = env_focus.get("result") or {}
            app_obj = focus_res.get("app") or focus_res.get("frontmost_app") or {}
            front_bundle = str(app_obj.get("bundle_id") or "").strip()
            front_name = str(app_obj.get("name") or app_obj.get("app_name") or "").strip()
            app_selector = front_bundle or front_name
            _assert(bool(app_selector), f"Could not determine frontmost app from ax.focused: {focus_res!r}")

            env_disp, _, _ = admin.request("screen.displays")
            disp_res = env_disp.get("result") or {}
            all_windows = disp_res.get("windows") or []
            matching_win_id: int | None = None
            for w in all_windows:
                if not isinstance(w, dict):
                    continue
                wb = str(w.get("bundle_id") or "").strip().lower()
                wn = str(w.get("app_name") or "").strip().lower()
                if (front_bundle and wb == front_bundle.lower()) or (front_name and wn == front_name.lower()):
                    wid = w.get("window_id")
                    if isinstance(wid, int):
                        matching_win_id = wid
                        break
            print(f"  frontmost app: {app_selector} (matching window_id={matching_win_id})")

            deny_tok, _ = mint_token(
                admin,
                "phase4-apps-deny",
                scopes=["screen:snap", "screen:stream", "ax", "automation"],
                allowed_apps=["__MacGateNonExistentApp__"],
            )
            with MacGateClient(socket_path=args.socket, token=deny_tok) as c:
                _expect_rpc_error(c, "screen.snap", {}, "scope_denied", "non-matching screen.snap (full display)")
                env_d, _, _ = c.request("screen.displays")
                d_wins = (env_d.get("result") or {}).get("windows") or []
                _assert(d_wins == [], f"Expected screen.displays windows==[], got {len(d_wins)}")

                env_aw, _, _ = c.request("ax.windows")
                aw_res = env_aw.get("result")
                if isinstance(aw_res, dict):
                    aw_list = aw_res.get("windows") or []
                else:
                    aw_list = aw_res or []
                _assert(aw_list == [], f"Expected ax.windows == [], got {aw_list!r}")

                _expect_rpc_error(c, "ax.focused", {}, "scope_denied", "non-matching ax.focused")
                _expect_rpc_error(c, "ax.type", {"text": "blocked"}, "scope_denied", "non-matching ax.type")
                _expect_rpc_error(c, "ax.hotkey", {"key": "a", "modifiers": ["cmd"]}, "scope_denied", "non-matching ax.hotkey")
                _expect_rpc_error(c, "ax.click", {"x": 10, "y": 10}, "scope_denied", "non-matching ax.click")
                _expect_rpc_error(
                    c, "automation.run", {"script": 'return "hi"'}, "scope_denied", "automation.run without target_app"
                )
                _expect_rpc_error(
                    c,
                    "automation.run",
                    {"script": 'return "hi"', "target_app": "Finder"},
                    "scope_denied",
                    "automation.run mismatched target_app",
                )
            print("  non-existent app isolation denials ok")

            allow_tok, _ = mint_token(
                admin,
                "phase4-apps-allow",
                scopes=["screen:snap", "ax:read"],
                allowed_apps=[app_selector],
            )
            with MacGateClient(socket_path=args.socket, token=allow_tok) as c:
                c.request("ax.focused", {"max_depth": 1, "max_nodes": 5})
                _expect_rpc_error(
                    c, "screen.snap", {}, "scope_denied", "allowed_apps full-display screen.snap must stay denied"
                )
                if matching_win_id is not None:
                    _, png_data, _ = c.request("screen.snap", {"window_id": matching_win_id, "format": "png"})
                    _assert(
                        len(png_data) > 100 and png_data.startswith(b"\x89PNG\r\n\x1a\n"),
                        f"window_id screen.snap returned invalid PNG ({len(png_data)} bytes)",
                    )
                    print(f"  allowed app ax.focused + window_id={matching_win_id} screen.snap ok ({len(png_data)} bytes)")
                else:
                    print("  allowed app ax.focused ok (no visible window found for window_id snap)")

            mcp_env = dict(os.environ)
            mcp_env["MAC_GATE_TOKEN"] = allow_tok
            swift_mcp_cmd = [str(mac_bin)]
            if args.socket:
                swift_mcp_cmd.extend(["--socket", args.socket])
            swift_mcp_cmd.append("mcp")
            swift_inst = _mcp_init_instructions(swift_mcp_cmd, mcp_env, "swift allowed_apps mcp")
            _assert(
                app_selector in swift_inst and "window_id" in swift_inst,
                f"Swift MCP instructions missing allowed_apps restriction: {swift_inst!r}",
            )

            py_mcp_cmd = [sys.executable, str(UNIVERSAL_SCRIPT)]
            if args.socket:
                py_mcp_cmd.extend(["--socket", args.socket])
            py_mcp_cmd.append("mcp")
            py_inst = _mcp_init_instructions(py_mcp_cmd, mcp_env, "python allowed_apps mcp")
            _assert(
                app_selector in py_inst and "window_id" in py_inst,
                f"Python MCP instructions missing allowed_apps restriction: {py_inst!r}",
            )
            print("  Swift & Python dynamic MCP allowed_apps instructions ok")

            # Regression #1: allowed_apps token (even including "Finder") must deny
            # automation.run and hide macgate_automation_run from tools/list.
            auto_app_tok, _ = mint_token(
                admin,
                "phase4-apps-automation",
                scopes=["ax:read", "automation"],
                allowed_apps=["Finder"],
            )
            with MacGateClient(socket_path=args.socket, token=auto_app_tok) as c:
                _expect_rpc_error(
                    c,
                    "automation.run",
                    {"script": 'return "hi"', "target_app": "Finder"},
                    "scope_denied",
                    "allowed_apps=['Finder'] automation.run target_app=Finder must be denied",
                )
            auto_mcp_env = dict(os.environ)
            auto_mcp_env["MAC_GATE_TOKEN"] = auto_app_tok
            list_reqs = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test_phase4", "version": "1.0"},
                    },
                },
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            ]
            for label, mcp_cmd in (("swift", swift_mcp_cmd), ("python", py_mcp_cmd)):
                resps = _mcp_exchange(mcp_cmd, auto_mcp_env, list_reqs, f"{label} allowed_apps tools/list")
                _assert("error" not in resps[1], f"{label} tools/list error: {resps[1]!r}")
                tool_names = [t.get("name") for t in ((resps[1].get("result") or {}).get("tools") or [])]
                _assert(
                    "macgate_automation_run" not in tool_names,
                    f"{label} MCP must not advertise macgate_automation_run on allowed_apps token: {tool_names!r}",
                )
            print("  allowed_apps automation.run denied and hidden in Swift & Python tools/list ok")

            # Regression #2: Python MCP survives JSON null and invalid numeric tool args.
            null_arg_reqs = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test_phase4", "version": "1.0"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "macgate_audio_record", "arguments": {"source": "system", "seconds": None}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "macgate_automation_run", "arguments": {"script": "return 1", "timeout_s": None}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "macgate_audio_record", "arguments": {"source": "system", "seconds": "bad"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "macgate_audio_record", "arguments": {"source": "system", "seconds": True}},
                },
                {"jsonrpc": "2.0", "id": 6, "method": "ping", "params": {}},
            ]
            null_resps = _mcp_exchange(py_mcp_cmd, mcp_env, null_arg_reqs, "python mcp null/bad args")
            bad_res = null_resps[3].get("result") or {}
            _assert(bad_res.get("isError") is True, f"Expected isError=true for seconds='bad', got {bad_res!r}")
            bool_res = null_resps[4].get("result") or {}
            _assert(bool_res.get("isError") is True, f"Expected isError=true for seconds=true, got {bool_res!r}")
            _assert(
                null_resps[5].get("id") == 6 and "error" not in null_resps[5],
                f"Python MCP failed ping after null/bad args: {null_resps[5]!r}",
            )
            print("  Python MCP survived null/invalid/bool numeric args and answered ping ok")

            # Regression #2b: strict explicit ID validation & pre-approval not_found checks.
            _expect_rpc_error(
                admin,
                "screen.snap",
                {"window_id": 12.5},
                "invalid_params",
                "fractional window_id must fail invalid_params",
            )
            _expect_rpc_error(
                admin,
                "screen.snap",
                {"display_id": 12.5},
                "invalid_params",
                "fractional display_id must fail invalid_params",
            )
            _expect_rpc_error(
                admin,
                "ax.action",
                {"action": "raise", "pid": 12.5},
                "invalid_params",
                "fractional pid must fail invalid_params",
            )
            _expect_rpc_error(
                admin,
                "ax.action",
                {"action": "raise", "pid": 0},
                "invalid_params",
                "non-positive pid must fail invalid_params",
            )
            _expect_rpc_error(
                admin,
                "screen.stream.start",
                {"window_id": 123},
                "invalid_params",
                "screen.stream.start must reject unsupported window_id",
            )
            appr_tok, _ = mint_token(
                admin,
                "phase4-approval-precheck",
                scopes=["screen:snap", "automation"],
                require_approval=["screen:snap", "automation"],
            )
            with MacGateClient(socket_path=args.socket, token=appr_tok) as c:
                t0 = time.monotonic()
                c.request("status")
                _expect_rpc_error(
                    c,
                    "screen.snap",
                    {"window_id": 999999999},
                    "not_found",
                    "missing window_id with require_approval (no allowed_apps) must fail not_found before Touch ID",
                )
                _expect_rpc_error(
                    c,
                    "screen.snap",
                    {"display_id": 999999999},
                    "not_found",
                    "missing display_id with require_approval (no allowed_apps) must fail not_found before Touch ID",
                )
                elapsed = time.monotonic() - t0
                _assert(elapsed < 5.0, f"Pre-approval checks took too long ({elapsed:.2f}s), may have prompted")
            print("  strict window_id/display_id/pid validation & pre-approval not_found ok")

            # --------------------------------------------------------------
            # Test 4: Durable redacted audit receipts
            # --------------------------------------------------------------
            print("\n[4/5] Durable redacted audit receipts")
            env_audit, _, _ = admin.request("audit.tail", {"limit": 50})
            audit_res = env_audit.get("result") or {}
            entries = audit_res.get("entries") or []
            _assert(len(entries) > 0, "Expected non-empty audit.tail entries")
            seen_tokens = {e.get("token_name") for e in entries if isinstance(e, dict)}
            _assert("phase4-uses" in seen_tokens, f"audit.tail missing phase4-uses entries: {sorted(str(x) for x in seen_tokens)}")

            cli_audit_cmd = [str(mac_bin)]
            if args.socket:
                cli_audit_cmd.extend(["--socket", args.socket])
            cli_audit_cmd.extend(["audit", "--json", "--limit", "20"])
            p_audit = subprocess.run(cli_audit_cmd, capture_output=True, text=True, timeout=15, check=False)
            _assert(p_audit.returncode == 0, f"macgate audit --json failed: {p_audit.stderr}")
            cli_audit_obj = json.loads(p_audit.stdout)
            _assert(isinstance(cli_audit_obj.get("entries"), list), f"Unexpected audit --json output: {cli_audit_obj!r}")

            _assert(AUDIT_LOG_PATH.is_file(), f"Audit log file missing at {AUDIT_LOG_PATH}")
            mode = stat.S_IMODE(AUDIT_LOG_PATH.stat().st_mode)
            _assert(mode == 0o600, f"Expected audit.jsonl mode 0600, got {oct(mode)}")
            raw_audit = AUDIT_LOG_PATH.read_text(encoding="utf-8", errors="replace")
            _assert("mgt_" not in raw_audit, "SECURITY VIOLATION: audit.jsonl contains plaintext 'mgt_' prefix!")
            for secret in minted_secrets:
                _assert(secret not in raw_audit, "SECURITY VIOLATION: audit.jsonl leaked a minted token secret!")
            print(f"  audit.tail + macgate audit --json ok ({AUDIT_LOG_PATH}, mode 0600, zero mgt_ leaks)")

        # ------------------------------------------------------------------
        # Test 5: CLI init --check & macgate-sandbox-env.sh --exec auto-revoke
        # ------------------------------------------------------------------
        print("\n[5/5] CLI init --check & macgate-sandbox-env.sh --exec auto-revoke")
        init_cmd = [str(mac_bin)]
        if args.socket:
            init_cmd.extend(["--socket", args.socket])
        init_cmd.extend(["init", "--check"])
        p_init = subprocess.run(init_cmd, capture_output=True, text=True, timeout=15, check=False)
        _assert(p_init.returncode == 0, f"macgate init --check exited {p_init.returncode}: {p_init.stderr}\n{p_init.stdout}")
        print("  macgate init --check exited 0 ok")

        # Regression #3: init --check must reject write flags and leave tokens untouched.
        init_bad_cmd = [str(mac_bin)]
        if args.socket:
            init_bad_cmd.extend(["--socket", args.socket])
        init_bad_cmd.extend(["init", "--check", "--remote-name", "should-not-exist"])
        p_init_bad = subprocess.run(init_bad_cmd, capture_output=True, text=True, timeout=15, check=False)
        _assert(
            p_init_bad.returncode != 0,
            f"macgate init --check --remote-name should have failed, got exit 0: {p_init_bad.stdout}",
        )
        with MacGateClient(socket_path=args.socket) as check_admin:
            env_toks, _, _ = check_admin.request("tokens.list")
            tok_names = {
                str(t.get("name") or "")
                for t in ((env_toks.get("result") or {}).get("tokens") or [])
                if isinstance(t, dict)
            }
            _assert(
                "should-not-exist" not in tok_names,
                "macgate init --check --remote-name unexpectedly created token 'should-not-exist'",
            )
        print("  macgate init --check --remote-name rejected without creating token ok")

        sbx_env = dict(os.environ)
        sbx_env["MACGATE_BIN"] = str(mac_bin)
        if args.socket:
            sbx_env["MAC_GATE_SOCKET"] = args.socket

        child_code = (
            "import json, os, urllib.request; "
            "url = os.environ['MAC_GATE_URL']; "
            "tok = os.environ['MAC_GATE_TOKEN']; "
            "assert tok.startswith('mgt_'); "
            "req = urllib.request.Request(url + '/v1/status', headers={'Authorization': 'Bearer ' + tok}); "
            "resp = urllib.request.urlopen(req, timeout=10); "
            "data = json.loads(resp.read().decode()); "
            "assert data.get('ok') is True; "
            "print(json.dumps({'token': tok, 'url': url, 'token_name': data['result']['caller'].get('token_name')}))"
        )
        p_sbx = subprocess.run(
            [
                str(SANDBOX_SCRIPT),
                "--allow-loopback",
                "--name",
                "phase4-sbx",
                "--ttl",
                "60s",
                "--scopes",
                "ax:read",
                "--exec",
                sys.executable,
                "-c",
                child_code,
            ],
            capture_output=True,
            text=True,
            env=sbx_env,
            timeout=20,
            check=False,
        )
        _assert(p_sbx.returncode == 0, f"macgate-sandbox-env.sh --exec failed ({p_sbx.returncode}): {p_sbx.stderr}\n{p_sbx.stdout}")
        sbx_out = json.loads(p_sbx.stdout.strip().splitlines()[-1])
        sbx_tok = str(sbx_out["token"])
        minted_secrets.append(sbx_tok)
        _assert(sbx_out.get("token_name") == "phase4-sbx", f"Unexpected sandbox token_name: {sbx_out!r}")

        with MacGateClient(socket_path=args.socket, token=sbx_tok) as post_client:
            _expect_rpc_error(post_client, "status", {}, "unauthorized", "sandbox token must be revoked after --exec")
        print("  macgate-sandbox-env.sh --exec succeeded and auto-revoked token on exit ok")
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

    print("\nPASS: All Phase 4 end-to-end checks succeeded.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
