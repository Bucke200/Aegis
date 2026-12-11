"""PaddleOCR text recognition behind a protocol, loaded lazily in production.

The production loader is a lazy per-language singleton keyed by
``(lang, base_dir)`` under one module lock guarding both construction and
every ``recognize`` call (the worker runs prefetch=1, so there is no
contention; the lock also protects the shared ``BASE_DIR`` patch window).
It mirrors ``fetch_models``: the ``PADDLE_OCR_BASE_DIR`` /
``PADDLE_PDX_CACHE_HOME`` env vars and the ``paddleocr.paddleocr.BASE_DIR``
module global are pointed at ``{models_dir}/paddleocr-{lang}`` — the
directory ``fetch_models`` stages — for ``PaddleOCR(lang, use_gpu=False)``
construction, then restored. English lines are merged before Hindi lines
with exact duplicates dropped. Tests inject a fake engine, so real
PaddleOCR (and its weights) never load in CI; ``paddleocr`` is imported
only inside construction, never at module load.
"""

from __future__ import annotations

import importlib
import os
import threading
from io import BytesIO
from pathlib import Path
from typing import Any, Protocol

from aegis.common.config import Settings, get_settings

OCR_LANGUAGES = ("en", "hi")
_PADDLE_ENV_VARS = ("PADDLE_OCR_BASE_DIR", "PADDLE_PDX_CACHE_HOME")


class OcrEngine(Protocol):
    """The OCR surface the media worker depends on."""

    def recognize(self, data: bytes) -> str: ...


def _collect_lines(node: Any, out: list[str]) -> None:
    if isinstance(node, str):
        text = node.strip()
        if text:
            out.append(text)
        return
    if isinstance(node, dict):
        handled = False
        for key in ("text", "rec_text"):
            value = node.get(key)
            if isinstance(value, str):
                text = value.strip()
                if text:
                    out.append(text)
                handled = True
        if not handled:
            for value in node.values():
                _collect_lines(value, out)
        return
    if isinstance(node, (list, tuple)):
        if len(node) == 2 and isinstance(node[1], (list, tuple)) and node[1] and isinstance(node[1][0], str):
            text = node[1][0].strip()
            if text:
                out.append(text)
            return
        if len(node) == 2 and isinstance(node[1], str):
            text = node[1].strip()
            if text:
                out.append(text)
            return
        for item in node:
            _collect_lines(item, out)


def _extract_lines(result: Any) -> list[str]:
    lines: list[str] = []
    if result is not None:
        _collect_lines(result, lines)
    return lines


def _to_model_input(data: bytes) -> Any:
    try:
        import numpy as np
        from PIL import Image

        with Image.open(BytesIO(data)) as image:
            return np.asarray(image.convert("RGB"))
    except Exception:
        return data


_LOCK = threading.Lock()


class PaddleOcrEngine:
    """Lazy PaddleOCR engine; construction loads nothing."""

    def __init__(self, *, models_dir: str | Path) -> None:
        self._models_dir = Path(models_dir)
        self._engines: dict[tuple[str, str], Any] = {}

    @property
    def loaded(self) -> bool:
        return bool(self._engines)

    def _base_dir(self, lang: str) -> Path:
        return self._models_dir / f"paddleocr-{lang}"

    def _ensure_engine(self, lang: str) -> Any:
        base_dir = self._base_dir(lang)
        key = (lang, str(base_dir))
        existing = self._engines.get(key)
        if existing is not None:
            return existing
        previous_env = {name: os.environ.get(name) for name in _PADDLE_ENV_VARS}
        for name in _PADDLE_ENV_VARS:
            os.environ[name] = str(base_dir)
        paddle_module: Any = None
        module_had_base_dir = False
        previous_base_dir: Any = None
        try:
            paddleocr = importlib.import_module("paddleocr")
            try:
                paddle_module = importlib.import_module("paddleocr.paddleocr")
            except ImportError:
                paddle_module = None
            if paddle_module is not None and hasattr(paddle_module, "BASE_DIR"):
                module_had_base_dir = True
                previous_base_dir = paddle_module.BASE_DIR
                paddle_module.BASE_DIR = str(base_dir)
            engine = paddleocr.PaddleOCR(lang=lang, use_gpu=False)
        finally:
            if module_had_base_dir and paddle_module is not None:
                paddle_module.BASE_DIR = previous_base_dir
            for name, value in previous_env.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self._engines[key] = engine
        return engine

    def recognize(self, data: bytes) -> str:
        with _LOCK:
            image = _to_model_input(data)
            merged: list[str] = []
            seen: set[str] = set()
            for lang in OCR_LANGUAGES:
                engine = self._ensure_engine(lang)
                for line in _extract_lines(engine.ocr(image)):
                    if line not in seen:
                        seen.add(line)
                        merged.append(line)
            return "\n".join(merged)


_singleton: PaddleOcrEngine | None = None
_singleton_key: str | None = None


def get_ocr_engine(settings: Settings | None = None) -> OcrEngine:
    """Return the lazy production engine for the configured models directory."""

    resolved = settings if settings is not None else get_settings()
    global _singleton, _singleton_key
    key = str(Path(resolved.models_dir))
    with _LOCK:
        if _singleton is None or _singleton_key != key:
            _singleton = PaddleOcrEngine(models_dir=key)
            _singleton_key = key
        return _singleton
