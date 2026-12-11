"""OCR engine tests: fake paddleocr module, patch/restore, fake-path purity."""

from __future__ import annotations

import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from aegis.common.config import Settings
from aegis.pipeline.ocr import PaddleOcrEngine, get_ocr_engine

HINDI_LINE = "\u0939\u0948\u0932\u094b \u0926\u0941\u0928\u093f\u092f\u093e"


def _box() -> list[list[int]]:
    return [[0, 0], [1, 0], [1, 1], [0, 1]]


class _FakePaddleOCR:
    constructions: list[dict[str, Any]] = []

    def __init__(self, *, lang: str, use_gpu: bool) -> None:
        paddle_module = sys.modules["paddleocr.paddleocr"]
        type(self).constructions.append(
            {
                "lang": lang,
                "use_gpu": use_gpu,
                "base_dir": paddle_module.BASE_DIR,
                "env_base": os.environ.get("PADDLE_OCR_BASE_DIR"),
                "env_pdx": os.environ.get("PADDLE_PDX_CACHE_HOME"),
            }
        )
        self.lang = lang

    def ocr(self, image: Any) -> Any:
        if self.lang == "en":
            return [[_box(), ("hello", 0.99)], [_box(), ("world", 0.9)]]
        return [[_box(), ("world", 0.8)], [_box(), (HINDI_LINE, 0.95)]]


def _install_fake_paddle(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    _FakePaddleOCR.constructions = []
    stub = types.ModuleType("paddleocr")
    stub.PaddleOCR = _FakePaddleOCR  # type: ignore[attr-defined]
    paddle_module = types.ModuleType("paddleocr.paddleocr")
    paddle_module.BASE_DIR = "before-base"  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "paddleocr", stub)
    monkeypatch.setitem(sys.modules, "paddleocr.paddleocr", paddle_module)
    return paddle_module


def test_ocr_settings_defaults() -> None:
    settings = Settings(_env_file=None)
    assert settings.media_ocr_enabled is True
    assert settings.media_ocr_max_chars == 20_000
    assert settings.media_keyframe_scene_threshold == pytest.approx(0.4)
    assert settings.media_keyframe_min_gap_seconds == pytest.approx(2.0)
    assert settings.media_keyframe_max_frames == 30
    assert settings.media_keyframe_timeout_seconds == pytest.approx(120.0)


def test_paddle_engine_patches_and_restores_base_dir_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paddle_module = _install_fake_paddle(monkeypatch)
    monkeypatch.setenv("PADDLE_OCR_BASE_DIR", "before-env")
    monkeypatch.delenv("PADDLE_PDX_CACHE_HOME", raising=False)

    engine = PaddleOcrEngine(models_dir=tmp_path)
    assert engine.loaded is False

    text = engine.recognize(b"fake-image-bytes")

    assert text == f"hello\nworld\n{HINDI_LINE}"
    assert [call["lang"] for call in _FakePaddleOCR.constructions] == ["en", "hi"]
    assert all(call["use_gpu"] is False for call in _FakePaddleOCR.constructions)
    assert [call["base_dir"] for call in _FakePaddleOCR.constructions] == [
        str(tmp_path / "paddleocr-en"),
        str(tmp_path / "paddleocr-hi"),
    ]
    assert [call["env_base"] for call in _FakePaddleOCR.constructions] == [
        str(tmp_path / "paddleocr-en"),
        str(tmp_path / "paddleocr-hi"),
    ]
    assert [call["env_pdx"] for call in _FakePaddleOCR.constructions] == [
        str(tmp_path / "paddleocr-en"),
        str(tmp_path / "paddleocr-hi"),
    ]
    assert paddle_module.BASE_DIR == "before-base"  # type: ignore[attr-defined]
    assert os.environ["PADDLE_OCR_BASE_DIR"] == "before-env"
    assert "PADDLE_PDX_CACHE_HOME" not in os.environ


def test_paddle_engine_is_deterministic_and_reuses_singletons(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_paddle(monkeypatch)
    monkeypatch.delenv("PADDLE_OCR_BASE_DIR", raising=False)

    engine = PaddleOcrEngine(models_dir=tmp_path)
    first = engine.recognize(b"one")
    second = engine.recognize(b"two")

    assert first == second == f"hello\nworld\n{HINDI_LINE}"
    assert len(_FakePaddleOCR.constructions) == 2
    assert engine.loaded is True
    assert "PADDLE_OCR_BASE_DIR" not in os.environ


def test_get_ocr_engine_singleton_keyed_by_models_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_paddle(monkeypatch)
    first = get_ocr_engine(Settings(_env_file=None, models_dir=str(tmp_path)))
    again = get_ocr_engine(Settings(_env_file=None, models_dir=str(tmp_path)))
    other = get_ocr_engine(Settings(_env_file=None, models_dir=str(tmp_path / "other")))

    assert first is again
    assert other is not first


def test_ocr_module_import_never_imports_paddle() -> None:
    code = (
        "import sys\n"
        "import aegis.pipeline.ocr\n"
        "import aegis.pipeline.media\n"
        "assert 'paddleocr' not in sys.modules, 'paddleocr imported at load'\n"
        "assert 'paddle' not in sys.modules, 'paddle imported at load'\n"
        "print('clean')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=str(Path(__file__).resolve().parent.parent),
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "clean" in result.stdout
