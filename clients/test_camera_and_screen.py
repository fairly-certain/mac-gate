"""Test Program 1: Unsigned Python client exercising MacGate camera & screen capture."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from macgate_client import MacGateClient, ShmRingReader, monotonic_uptime_ns


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((p / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def _sample_bgra(view: memoryview, width: int, height: int, bytes_per_row: int) -> tuple[bool, float]:
    """Sample a 9x9 grid of BGRA pixels directly from the zero-copy memoryview."""
    if width <= 0 or height <= 0 or bytes_per_row < width * 4 or len(view) == 0:
        return False, 0.0

    nonzero_found = False
    luma_sum = 0.0
    samples = 0

    for gy in range(9):
        y = min(height - 1, int((gy + 0.5) * height / 9))
        row_off = y * bytes_per_row
        for gx in range(9):
            x = min(width - 1, int((gx + 0.5) * width / 9))
            off = row_off + x * 4
            if off + 3 >= len(view):
                continue
            b = view[off]
            g = view[off + 1]
            r = view[off + 2]
            a = view[off + 3]
            if b or g or r or a:
                nonzero_found = True
            luma_sum += 0.2126 * r + 0.7152 * g + 0.0722 * b
            samples += 1

    mean_luma = (luma_sum / samples) if samples else 0.0
    return nonzero_found, mean_luma


def _consume_stream(
    socket_path: str | None,
    start_op: str,
    seconds: float,
    label: str,
) -> dict[str, object]:
    with MacGateClient(socket_path=socket_path, timeout=max(15.0, seconds + 10.0)) as client:
        envelope, _bin, fd = client.request(start_op, {}, expect_fd=True)
        assert fd is not None
        res = envelope.get("result") or {}
        total_bytes = int(res["total_bytes"])
        width = int(res.get("width", 0))
        height = int(res.get("height", 0))
        slots = int(res.get("slots", 0))
        print(
            f"  [{label}] stream started: id={res.get('stream_id')} "
            f"{width}x{height} slots={slots} total_bytes={total_bytes}"
        )

        frames = 0
        nonzero_frames = 0
        luma_samples: list[float] = []
        cap_us: list[float] = []
        delivery_us: list[float] = []
        first_frame_t: float | None = None
        last_frame_t: float | None = None

        deadline = time.monotonic() + seconds

        with ShmRingReader(fd, total_bytes) as reader:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 and frames > 0:
                    break
                wait_s = max(0.25, remaining) if frames > 0 else max(3.0, remaining)
                try:
                    event = client.read_event(timeout=wait_s)
                except TimeoutError:
                    if frames > 0:
                        break
                    raise
                if event is None:
                    break
                if event.get("event") != "frame":
                    continue

                slot = int(event["slot"])
                meta, view = reader.read_slot(slot)
                try:
                    if meta["byte_len"] <= 0:
                        raise RuntimeError(f"{label} frame slot {slot} had byte_len=0")
                    nonzero, mean_luma = _sample_bgra(
                        view,
                        meta["width"],
                        meta["height"],
                        meta["bytes_per_row"],
                    )
                finally:
                    view.release()

                now_ns = monotonic_uptime_ns()
                now_m = time.monotonic()
                if first_frame_t is None:
                    first_frame_t = now_m
                last_frame_t = now_m

                frames += 1
                if nonzero:
                    nonzero_frames += 1
                luma_samples.append(mean_luma)
                cap_us.append(float(meta["capture_to_ready_us"]))

                ts_ns = meta["ts_ns"]
                if ts_ns > 0 and now_ns >= ts_ns:
                    delta_us = (now_ns - ts_ns) / 1000.0
                    if delta_us < 60_000_000.0:
                        delivery_us.append(delta_us)

        client.send_stop()

    if frames == 0:
        raise RuntimeError(f"{label} stream delivered 0 frames within {seconds:.1f}s")
    if nonzero_frames == 0:
        raise RuntimeError(f"{label} stream delivered {frames} frames, but all sampled pixels were zero")

    elapsed = max(0.001, (last_frame_t - first_frame_t) if (first_frame_t and last_frame_t and last_frame_t > first_frame_t) else seconds)
    fps = frames / elapsed if frames > 1 else frames / seconds
    mean_cap = sum(cap_us) / len(cap_us)
    p95_cap = _percentile(cap_us, 95.0)
    mean_delivery = (sum(delivery_us) / len(delivery_us)) if delivery_us else 0.0
    mean_luma = sum(luma_samples) / len(luma_samples)

    print(
        f"  [{label}] stream ok: frames={frames} ({fps:.1f} fps) "
        f"nonzero={nonzero_frames}/{frames} mean_luma={mean_luma:.1f} "
        f"capture_to_ready_us mean={mean_cap:.0f} p95={p95_cap:.0f} "
        f"e2e_delivery_us mean={mean_delivery:.0f}"
    )
    return {
        "frames": frames,
        "fps": fps,
        "mean_cap_us": mean_cap,
        "p95_cap_us": p95_cap,
        "mean_delivery_us": mean_delivery,
        "mean_luma": mean_luma,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Test MacGate camera & screen capture from unsigned Python")
    parser.add_argument("--out-dir", default="build/test-outputs", help="Directory for snapshot outputs")
    parser.add_argument("--stream-seconds", type=float, default=2.0, help="Seconds to consume each shm stream")
    parser.add_argument("--skip-camera", action="store_true", help="Skip camera tests")
    parser.add_argument("--skip-screen", action="store_true", help="Skip screen recording tests")
    parser.add_argument("--socket", default=None, help="Override gate.sock path")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=== MacGate Test 1: Camera & Screen (unsigned Python) ===")
    with MacGateClient(socket_path=args.socket) as client:
        # Step A: status
        env, _bin, _fd = client.request("status")
        status = env.get("result") or {}
        caller = status.get("caller") or {}
        perms = status.get("permissions") or {}
        print(
            f"[Status] caller pid={caller.get('pid')} "
            f"auth_method={caller.get('auth_method')} "
            f"process={caller.get('process_name')} "
            f"team_id={caller.get('team_id')}"
        )
        print(
            "[Permissions] "
            f"camera={perms.get('camera')} "
            f"screen_recording={perms.get('screen_recording')} "
            f"accessibility={perms.get('accessibility')} "
            f"full_disk_access={perms.get('full_disk_access')}"
        )

        # Step B: Camera
        if not args.skip_camera:
            print("\n[Camera]")
            env, _bin, _fd = client.request("camera.list")
            cam_res = env.get("result")
            devices = cam_res if isinstance(cam_res, list) else ((cam_res or {}).get("devices") or [])
            if not devices:
                raise RuntimeError("camera.list returned 0 video devices")
            print(f"  devices ({len(devices)}):")
            for dev in devices:
                print(
                    f"    - {dev.get('name')} (id={dev.get('id')}, pos={dev.get('position')})"
                )

            t0 = time.perf_counter()
            env, jpeg_bytes, _fd = client.request("camera.snap")
            roundtrip_ms = (time.perf_counter() - t0) * 1000.0
            meta = env.get("result") or {}
            if not jpeg_bytes.startswith(b"\xff\xd8") or len(jpeg_bytes) < 100:
                raise RuntimeError(
                    f"camera.snap returned invalid JPEG ({len(jpeg_bytes)} bytes, header={jpeg_bytes[:4]!r})"
                )
            cam_path = out_dir / "camera_snap.jpg"
            cam_path.write_bytes(jpeg_bytes)
            print(
                f"  snap ok: {cam_path} ({meta.get('width')}x{meta.get('height')}, "
                f"{len(jpeg_bytes)} bytes, capture_ms={meta.get('capture_ms')}, "
                f"roundtrip_ms={roundtrip_ms:.1f})"
            )

            _consume_stream(args.socket, "camera.stream.start", args.stream_seconds, "camera")

        # Step C: Screen Recording
        if not args.skip_screen:
            print("\n[Screen]")
            env, _bin, _fd = client.request("screen.displays")
            sres = env.get("result") or {}
            displays = sres.get("displays") or []
            windows = sres.get("windows") or []
            if not displays:
                raise RuntimeError("screen.displays returned 0 displays")
            print(f"  displays={len(displays)} windows={len(windows)}")
            for disp in displays:
                print(
                    f"    - display_id={disp.get('display_id')} "
                    f"{disp.get('width')}x{disp.get('height')}"
                )

            t0 = time.perf_counter()
            env, png_bytes, _fd = client.request("screen.snap", {"format": "png"})
            roundtrip_ms = (time.perf_counter() - t0) * 1000.0
            meta = env.get("result") or {}
            if not png_bytes.startswith(b"\x89PNG") or len(png_bytes) < 100:
                raise RuntimeError(
                    f"screen.snap returned invalid PNG ({len(png_bytes)} bytes, header={png_bytes[:8]!r})"
                )
            scr_path = out_dir / "screen_snap.png"
            scr_path.write_bytes(png_bytes)
            print(
                f"  snap ok: {scr_path} ({meta.get('width')}x{meta.get('height')}, "
                f"{len(png_bytes)} bytes, capture_ms={meta.get('capture_ms')}, "
                f"roundtrip_ms={roundtrip_ms:.1f})"
            )

            _consume_stream(args.socket, "screen.stream.start", args.stream_seconds, "screen")

    print("\nPASS: Test 1 completed cleanly.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
