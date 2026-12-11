"""Keyframe extractor tests: fake runner seam, PNG parsing, caps."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from PIL import Image

from aegis.pipeline.keyframes import FfmpegFrameExtractor, FrameExtractionError, parse_png_frames


def _png(color: int) -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (8, 8), (color, color, color)).save(buffer, format="PNG")
    return buffer.getvalue()


def test_extract_builds_fps_then_scene_command_and_spools_bytes() -> None:
    captured: dict[str, Any] = {}
    frames = [_png(10), _png(20), _png(30)]

    def runner(command: list[str], timeout: float) -> bytes:
        captured["command"] = list(command)
        captured["timeout"] = timeout
        spool = Path(command[command.index("-i") + 1])
        captured["spool_existed"] = spool.exists()
        captured["spool_bytes"] = spool.read_bytes()
        captured["spool_path"] = spool
        return b"noise" + b"".join(frames) + b"trailing-garbage"

    extractor = FfmpegFrameExtractor(runner=runner)
    result = extractor.extract(b"fake-video-bytes")

    assert result == frames
    command: list[str] = captured["command"]
    assert command[0] == "ffmpeg"
    assert command[command.index("-vf") + 1] == "fps=fps=0.5,select='gt(scene,0.4)'"
    assert command[command.index("-vsync") + 1] == "vfr"
    assert command[command.index("-frames:v") + 1] == "30"
    assert command.index("-frames:v") < command.index("-f")
    assert command[command.index("-f") + 1] == "image2pipe"
    assert command[command.index("-c:v") + 1] == "png"
    assert captured["timeout"] == pytest.approx(120.0)
    assert captured["spool_existed"] is True
    assert captured["spool_bytes"] == b"fake-video-bytes"
    assert not captured["spool_path"].exists()


def test_extract_terminates_at_max_frames() -> None:
    frames = [_png(i % 250 + 1) for i in range(35)]

    def runner(command: list[str], timeout: float) -> bytes:
        return b"".join(frames)

    extractor = FfmpegFrameExtractor(runner=runner)
    result = extractor.extract(b"video")

    assert len(result) == 30
    assert result == frames[:30]


def test_extract_respects_custom_threshold_gap_and_cap() -> None:
    captured: dict[str, Any] = {}
    frames = [_png(1), _png(2), _png(3), _png(4)]

    def runner(command: list[str], timeout: float) -> bytes:
        captured["command"] = list(command)
        return b"".join(frames)

    extractor = FfmpegFrameExtractor(
        scene_threshold=0.25,
        min_gap_seconds=0.5,
        max_frames=2,
        timeout_seconds=10.0,
        runner=runner,
    )
    result = extractor.extract(b"video")

    assert result == frames[:2]
    command: list[str] = captured["command"]
    assert command[command.index("-vf") + 1] == "fps=fps=2,select='gt(scene,0.25)'"
    assert command[command.index("-frames:v") + 1] == "2"


def test_extract_falls_back_to_fps_mode_when_vsync_unrecognized() -> None:
    frames = [_png(3)]
    commands: list[list[str]] = []

    def runner(command: list[str], timeout: float) -> bytes:
        commands.append(list(command))
        if "-vsync" in command:
            raise FrameExtractionError("ffmpeg failed: Unrecognized option 'vsync'")
        return b"".join(frames)

    extractor = FfmpegFrameExtractor(runner=runner)
    assert extractor.extract(b"video") == frames
    assert len(commands) == 2
    assert "-fps_mode" in commands[1]
    assert commands[0][commands[0].index("-frames:v") + 1] == "30"
    assert commands[1][commands[1].index("-frames:v") + 1] == "30"


def test_extract_propagates_runner_failure() -> None:
    def runner(command: list[str], timeout: float) -> bytes:
        raise FrameExtractionError("ffmpeg failed with exit code 1")

    extractor = FfmpegFrameExtractor(runner=runner)
    with pytest.raises(FrameExtractionError, match="exit code 1"):
        extractor.extract(b"video")


def test_extract_missing_ffmpeg_binary_raises_frame_extraction_error() -> None:
    extractor = FfmpegFrameExtractor(ffmpeg_path="/nonexistent/ffmpeg-wp22-test")
    with pytest.raises(FrameExtractionError):
        extractor.extract(b"video-bytes")


def test_extract_empty_and_zero_cap_return_no_frames() -> None:
    def runner(command: list[str], timeout: float) -> bytes:
        raise AssertionError("runner must not be called")

    assert FfmpegFrameExtractor(runner=runner).extract(b"") == []
    assert FfmpegFrameExtractor(max_frames=0, runner=runner).extract(b"video") == []


def test_parse_png_frames_skips_noise_and_truncated_tail() -> None:
    first, second = _png(7), _png(9)
    stream = b"junk" + first + b"between" + second + b"\x89PNG\r\n\x1a\ntruncated"

    assert parse_png_frames(stream, max_frames=10) == [first, second]
    assert parse_png_frames(stream, max_frames=1) == [first]
    assert parse_png_frames(b"no pngs here", max_frames=10) == []
