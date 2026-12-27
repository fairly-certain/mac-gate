"""Non-interactive unit checks for Phase 5 & 6 MCP annotations and Swift/Python parity."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
UNIVERSAL_PY = REPO_ROOT / "clients" / "macgate_universal.py"
SWIFT_MCP = REPO_ROOT / "Sources" / "MacGateCLI" / "MCPServer.swift"

EXPECTED_READ_ONLY = {
    "macgate_status",
    "macgate_camera_list",
    "macgate_screen_displays",
    "macgate_audio_devices",
    "macgate_ax_focused",
    "macgate_ax_windows",
    "macgate_files_list",
    "macgate_files_read",
}

EXPECTED_DESTRUCTIVE = {
    "macgate_camera_snap",
    "macgate_screen_snap",
    "macgate_audio_record",
    "macgate_ax_click",
    "macgate_ax_type",
    "macgate_ax_hotkey",
    "macgate_ax_action",
    "macgate_automation_run",
}

EXPECTED_NON_READ_ONLY_NON_DESTRUCTIVE = {
    "macgate_pick_file",
}


def _load_universal():
    spec = importlib.util.spec_from_file_location("macgate_universal", UNIVERSAL_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_swift_annotations(swift_text: str) -> dict[str, dict[str, bool]]:
    pattern = re.compile(
        r'"name":\s*"(macgate_[a-z0-9_]+)",\s*'
        r'"annotations":\s*toolAnnotations\(readOnly:\s*(true|false),\s*'
        r'destructive:\s*(true|false),\s*idempotent:\s*(true|false)\)',
        re.MULTILINE,
    )
    out: dict[str, dict[str, bool]] = {}
    for m in pattern.finditer(swift_text):
        out[m.group(1)] = {
            "readOnlyHint": m.group(2) == "true",
            "destructiveHint": m.group(3) == "true",
            "idempotentHint": m.group(4) == "true",
        }
    return out


def main() -> None:
    mod = _load_universal()
    py_tools = mod.ALL_MCP_TOOLS
    expected_all = EXPECTED_READ_ONLY | EXPECTED_DESTRUCTIVE | EXPECTED_NON_READ_ONLY_NON_DESTRUCTIVE

    py_annotations: dict[str, dict[str, bool]] = {}
    for tool in py_tools:
        name = tool["name"]
        assert "annotations" in tool, f"Missing annotations on Python tool {name}"
        ann = tool["annotations"]
        for key in ("readOnlyHint", "destructiveHint", "idempotentHint"):
            assert key in ann and isinstance(ann[key], bool), f"Invalid {key} on {name}: {ann!r}"
        py_annotations[name] = ann

    assert set(py_annotations.keys()) == expected_all, (
        f"Unexpected Python tool set: {sorted(py_annotations.keys())}"
    )

    swift_annotations = _parse_swift_annotations(SWIFT_MCP.read_text(encoding="utf-8"))
    assert set(swift_annotations.keys()) == expected_all, (
        f"Unexpected Swift tool set: {sorted(swift_annotations.keys())}"
    )

    assert swift_annotations == py_annotations, (
        f"Swift/Python annotation mismatch:\nSwift={swift_annotations}\nPython={py_annotations}"
    )

    for name in EXPECTED_READ_ONLY:
        assert py_annotations[name]["readOnlyHint"] is True, f"{name} must be readOnlyHint=True"
        assert py_annotations[name]["destructiveHint"] is False, f"{name} must be destructiveHint=False"

    for name in EXPECTED_DESTRUCTIVE:
        assert py_annotations[name]["readOnlyHint"] is False, f"{name} must be readOnlyHint=False"
        assert py_annotations[name]["destructiveHint"] is True, f"{name} must be destructiveHint=True"

    for name in EXPECTED_NON_READ_ONLY_NON_DESTRUCTIVE:
        assert py_annotations[name]["readOnlyHint"] is False, f"{name} must be readOnlyHint=False"
        assert py_annotations[name]["destructiveHint"] is False, f"{name} must be destructiveHint=False"

    print(f"OK: {len(py_annotations)} tools annotated and strictly synced between Swift and Python.")


if __name__ == "__main__":
    main()
