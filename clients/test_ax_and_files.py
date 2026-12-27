"""Test Program 2: Unsigned Python client exercising MacGate Accessibility & FD-passed files."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from macgate_client import MacGateClient


def _count_nodes(node: Any) -> int:
    if not isinstance(node, dict):
        return 0
    total = 1
    children = node.get("children")
    if isinstance(children, list):
        for child in children:
            total += _count_nodes(child)
    return total


def _pick_default_file() -> tuple[Path, bool]:
    """Return (path, should_delete) for files.open testing when --file is omitted."""
    candidates = [
        Path.home() / "Desktop",
        Path.home() / "Documents",
    ]
    for directory in candidates:
        try:
            for entry in sorted(directory.iterdir()):
                if entry.is_file() and not entry.name.startswith("."):
                    size = entry.stat().st_size
                    if 0 < size <= 10 * 1024 * 1024:
                        return entry, False
        except OSError:
            continue

    with tempfile.NamedTemporaryFile(
        prefix="macgate-fd-test-",
        suffix=".txt",
        delete=False,
    ) as tmp:
        tmp.write(b"MacGate SCM_RIGHTS file descriptor verification payload\n" * 64)
        tmp_name = tmp.name
    return Path(tmp_name), True


def _read_all_from_fd(fd: int) -> tuple[os.stat_result, bytes, float]:
    st = os.fstat(fd)
    os.lseek(fd, 0, os.SEEK_SET)
    t0 = time.perf_counter()
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        chunks.append(chunk)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return st, b"".join(chunks), elapsed_ms


def main() -> int:
    parser = argparse.ArgumentParser(description="Test MacGate Accessibility & FD-passed files")
    parser.add_argument("--file", default=None, help="File path to open via MacGate SCM_RIGHTS")
    parser.add_argument("--list-dir", default=str(Path.home() / "Desktop"), help="Directory for files.list")
    parser.add_argument("--skip-ax", action="store_true", help="Skip Accessibility tests")
    parser.add_argument("--skip-files", action="store_true", help="Skip file FD-pass tests")
    parser.add_argument("--socket", default=None, help="Override gate.sock path")
    args = parser.parse_args()

    cleanup_path: Path | None = None
    if args.file:
        target_file = Path(args.file).expanduser()
    else:
        target_file, should_delete = _pick_default_file()
        if should_delete:
            cleanup_path = target_file

    print("=== MacGate Test 2: Accessibility & FD-Passed Files (unsigned Python) ===")
    try:
        with MacGateClient(socket_path=args.socket) as client:
            env, _bin, _fd = client.request("status")
            status = env.get("result") or {}
            caller = status.get("caller") or {}
            print(
                f"[Status] caller pid={caller.get('pid')} "
                f"auth_method={caller.get('auth_method')} "
                f"process={caller.get('process_name')}"
            )

            # Step A: Accessibility
            if not args.skip_ax:
                print("\n[Accessibility]")
                env, _bin, _fd = client.request("ax.focused")
                focused = env.get("result") or {}
                app = focused.get("app") or focused.get("frontmost_app") or {}
                win = focused.get("focused_window") or {}
                tree = focused.get("tree") or focused.get("ui_tree")
                node_count = focused.get("node_count")
                if node_count is None:
                    node_count = _count_nodes(tree) if tree is not None else 0

                app_name = app.get("name") or focused.get("app_name") or "<unknown>"
                bundle_id = app.get("bundle_id") or focused.get("bundle_id") or "<unknown>"
                app_pid = app.get("pid") or focused.get("pid") or "?"
                win_title = (
                    win.get("title")
                    if isinstance(win, dict)
                    else (win or focused.get("window_title") or "<none>")
                )
                print(
                    f"  ax.focused ok: app={app_name} bundle_id={bundle_id} "
                    f"pid={app_pid} window={win_title!r} ui_nodes={node_count}"
                )

                env, _bin, _fd = client.request("ax.windows")
                wres = env.get("result") or {}
                windows = wres.get("windows") if isinstance(wres, dict) else wres
                if not isinstance(windows, list):
                    raise RuntimeError(f"ax.windows returned unexpected payload: {type(windows).__name__}")
                print(f"  ax.windows ok: count={len(windows)}")
                for w in windows[:5]:
                    if isinstance(w, dict):
                        print(
                            f"    - [{w.get('app_name', w.get('app', '?'))}] "
                            f"{w.get('title', '<untitled>')!r}"
                        )

            # Step B: FD-passed Files
            if not args.skip_files:
                print("\n[Files]")
                list_dir = str(Path(args.list_dir).expanduser())
                env, _bin, _fd = client.request("files.list", {"path": list_dir})
                lres = env.get("result") or {}
                entries = lres.get("entries") if isinstance(lres, dict) else lres
                if not isinstance(entries, list):
                    raise RuntimeError(f"files.list returned unexpected payload: {type(entries).__name__}")
                names = [
                    e.get("name", str(e)) if isinstance(e, dict) else str(e)
                    for e in entries[:5]
                ]
                print(f"  files.list({list_dir}) ok: count={len(entries)} sample={names}")

                t0 = time.perf_counter()
                env, _bin, fd = client.request(
                    "files.open",
                    {"path": str(target_file), "mode": "r"},
                    expect_fd=True,
                )
                open_ms = (time.perf_counter() - t0) * 1000.0
                assert fd is not None
                try:
                    st, data, read_ms = _read_all_from_fd(fd)
                finally:
                    os.close(fd)

                if stat.S_ISREG(st.st_mode) and len(data) != st.st_size:
                    raise RuntimeError(
                        f"Short read from passed FD: read {len(data)} of {st.st_size} bytes"
                    )

                digest = hashlib.sha256(data).hexdigest()
                mb_per_s = (
                    (len(data) / (1024 * 1024)) / (read_ms / 1000.0)
                    if read_ms > 0
                    else 0.0
                )
                fmeta = env.get("result") or {}
                print(
                    f"  files.open({target_file}) ok: fd_received=True "
                    f"ino={st.st_ino} mode={oct(stat.S_IMODE(st.st_mode))} "
                    f"size={st.st_size} read={len(data)} bytes "
                    f"open_ms={open_ms:.2f} read_ms={read_ms:.2f} ({mb_per_s:.1f} MB/s) "
                    f"sha256={digest[:16]}... "
                    f"resolved={fmeta.get('resolved_path', target_file)}"
                )
    finally:
        if cleanup_path is not None:
            with contextlib.suppress(OSError):
                cleanup_path.unlink(missing_ok=True)

    print("\nPASS: Test 2 completed cleanly.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
