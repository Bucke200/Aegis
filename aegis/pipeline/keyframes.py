"""ffmpeg scene-change keyframe extraction for video media.

``FfmpegFrameExtractor`` spools the (already size-capped) video bytes to a
temp file, runs ffmpeg with ``fps`` quantisation before scene selection —
this fps-then-scene ordering is invented here, as the design only fixes
"at most 1 per 2 seconds, capped at 30" — and parses sequential PNG frames
from stdout. ``-frames:v`` makes ffmpeg itself stop at ``max_frames`` so the
buffered stdout stays bounded; the parse cap is only a backstop. The subprocess runner is an
injectable seam so unit tests fake ffmpeg entirely; real ffmpeg is only
exercised in the stack job. The primary command uses ``-vsync vfr``; ffmpeg
8+ removed that option, so an unrecognised-option failure retries once with
its replacement ``-fps_mode vfr``.
"""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_IEND = b"IEND"


class FrameExtractionError(RuntimeError):
    """Raised when ffmpeg cannot extract keyframes from the video bytes."""


class FrameExtractor(Protocol):
    """The keyframe extraction surface the media worker depends on."""

    def extract(self, data: bytes) -> list[bytes]: ...


FrameRunner = Callable[[list[str], float], bytes]


def _default_runner(command: list[str], timeout_seconds: float) -> bytes:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise FrameExtractionError(f"ffmpeg timed out after {timeout_seconds} seconds") from error
    except OSError as error:
        raise FrameExtractionError(f"ffmpeg could not be run: {error}") from error
    if completed.returncode != 0:
        stderr_tail = completed.stderr.decode(errors="ignore").strip()[-300:]
        raise FrameExtractionError(f"ffmpeg failed with exit code {completed.returncode}: {stderr_tail}")
    return bytes(completed.stdout)


def parse_png_frames(data: bytes, *, max_frames: int) -> list[bytes]:
    """Split sequential PNG frames out of an image2pipe byte stream."""

    frames: list[bytes] = []
    offset = 0
    while len(frames) < max_frames:
        start = data.find(PNG_SIGNATURE, offset)
        if start < 0:
            break
        end = data.find(_PNG_IEND, start + len(PNG_SIGNATURE))
        if end < 0:
            break
        frame_end = end + len(_PNG_IEND) + 4
        if frame_end > len(data):
            break
        frames.append(data[start:frame_end])
        offset = frame_end
    return frames


class FfmpegFrameExtractor:
    """Extract scene-change keyframes as PNG bytes via ffmpeg."""

    def __init__(
        self,
        *,
        scene_threshold: float = 0.4,
        min_gap_seconds: float = 2.0,
        max_frames: int = 30,
        timeout_seconds: float = 120.0,
        ffmpeg_path: str = "ffmpeg",
        runner: FrameRunner | None = None,
    ) -> None:
        if min_gap_seconds <= 0:
            raise ValueError("min_gap_seconds must be positive")
        self._scene_threshold = float(scene_threshold)
        self._min_gap_seconds = float(min_gap_seconds)
        self._max_frames = int(max_frames)
        self._timeout_seconds = float(timeout_seconds)
        self._ffmpeg_path = ffmpeg_path
        self._runner = runner if runner is not None else _default_runner

    def _filter(self) -> str:
        fps = 1.0 / self._min_gap_seconds
        return f"fps=fps={fps:g},select='gt(scene,{self._scene_threshold:g})'"

    def extract(self, data: bytes) -> list[bytes]:
        if self._max_frames <= 0 or not data:
            return []
        with tempfile.NamedTemporaryFile(delete=False, suffix=".video") as spool:
            spool.write(data)
            spool_path = Path(spool.name)
        try:
            stdout = self._run(spool_path, "-vsync")
            return parse_png_frames(stdout, max_frames=self._max_frames)
        finally:
            spool_path.unlink(missing_ok=True)

    def _run(self, spool_path: Path, sync_flag: str) -> bytes:
        command = [
            self._ffmpeg_path,
            "-y",
            "-i",
            str(spool_path),
            "-vf",
            self._filter(),
            sync_flag,
            "vfr",
            "-frames:v",
            str(self._max_frames),
            "-f",
            "image2pipe",
            "-c:v",
            "png",
            "pipe:1",
        ]
        try:
            return self._runner(command, self._timeout_seconds)
        except FrameExtractionError as error:
            if sync_flag != "-vsync" or ("vsync" not in str(error) and "fps_mode" not in str(error)):
                raise
            return self._run(spool_path, "-fps_mode")
