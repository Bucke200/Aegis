"""CLIP image embeddings behind a protocol, loaded lazily in production.

The production loader is a process-wide singleton that imports OpenCLIP only
on the first embedded image and stages weights from
``{models_dir}/openclip-vit-b-32`` — the directory ``fetch_models`` populates
with ``create_model_and_transforms("ViT-B-32", pretrained="openai",
cache_dir=...)``. Tests inject a deterministic fake embedder instead, so real
OpenCLIP never loads in CI. The model runs on CPU in dev (the 4 GB GPU holds
the LLM); normalization is done in pure Python so fakes need no torch tensors.
"""

from __future__ import annotations

import importlib
import math
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any, Protocol

from PIL import Image

from aegis.common.config import Settings, get_settings

OPENCLIP_MODEL_NAME = "ViT-B-32"
OPENCLIP_PRETRAINED = "openai"
OPENCLIP_CACHE_DIR_NAME = "openclip-vit-b-32"
EMBEDDING_DIMENSIONS = 512
SENTENCE_MODEL_NAME = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
SENTENCE_CACHE_DIR_NAME = "sentence-embedding"
BIO_EMBEDDING_DIMENSIONS = 384


class MediaEmbedder(Protocol):
    """The embedding surface the media worker depends on."""

    def embed(self, data: bytes) -> list[float]: ...


class OpenClipEmbedder:
    """Lazy OpenCLIP ViT-B/32 embedder; construction loads nothing."""

    def __init__(self, *, models_dir: str | Path) -> None:
        self._models_dir = Path(models_dir)
        self._model: Any = None
        self._preprocess: Any = None
        self._torch: Any = None

    @property
    def loaded(self) -> bool:
        return self._model is not None

    def _ensure_loaded(self) -> None:
        if self._model is not None:
            return
        open_clip = importlib.import_module("open_clip")
        self._torch = importlib.import_module("torch")
        cache_dir = self._models_dir / OPENCLIP_CACHE_DIR_NAME
        model, _tokenizer, preprocess = open_clip.create_model_and_transforms(
            OPENCLIP_MODEL_NAME,
            pretrained=OPENCLIP_PRETRAINED,
            cache_dir=str(cache_dir),
        )
        model.eval()
        self._model = model
        self._preprocess = preprocess

    @contextmanager
    def _no_grad(self) -> Iterator[None]:
        torch = self._torch
        if torch is None:
            yield
            return
        no_grad = getattr(torch, "no_grad", None)
        if no_grad is None:
            yield
            return
        with no_grad():
            yield

    def embed(self, data: bytes) -> list[float]:
        self._ensure_loaded()
        with Image.open(BytesIO(data)) as image:
            tensor = self._preprocess(image)
        with self._no_grad():
            features = self._model.encode_image(tensor.unsqueeze(0))
        rows = features.tolist()
        vector = [float(value) for value in (rows[0] if rows and isinstance(rows[0], list) else rows)]
        norm = math.sqrt(sum(value * value for value in vector))
        if norm == 0.0:
            return vector
        return [value / norm for value in vector]


_singleton: OpenClipEmbedder | None = None
_singleton_key: str | None = None
_singleton_lock = threading.Lock()


class SentenceEmbedder(Protocol):
    """The multilingual text embedding surface the media worker depends on."""

    def embed(self, text: str) -> list[float]: ...


class MiniLmEmbedder:
    """Lazy multilingual MiniLM embedder; construction loads nothing."""

    def __init__(self, *, models_dir: str | Path) -> None:
        self._models_dir = Path(models_dir)
        self._model: Any = None

    @property
    def loaded(self) -> bool:
        return self._model is not None

    def _ensure_loaded(self) -> None:
        if self._model is not None:
            return
        module = importlib.import_module("sentence_transformers")
        cache_folder = self._models_dir / SENTENCE_CACHE_DIR_NAME
        self._model = module.SentenceTransformer(SENTENCE_MODEL_NAME, cache_folder=str(cache_folder))

    def embed(self, text: str) -> list[float]:
        self._ensure_loaded()
        try:
            encoded = self._model.encode(text, show_progress_bar=False)
        except TypeError:
            encoded = self._model.encode(text)
        vector = [float(value) for value in encoded.tolist()]
        norm = math.sqrt(sum(value * value for value in vector))
        if norm == 0.0:
            return vector
        return [value / norm for value in vector]


_sentence_singleton: MiniLmEmbedder | None = None
_sentence_singleton_key: str | None = None
_sentence_singleton_lock = threading.Lock()


def get_sentence_embedder(settings: Settings | None = None) -> SentenceEmbedder:
    """Return the lazy production sentence embedder for the configured models directory."""

    resolved = settings if settings is not None else get_settings()
    global _sentence_singleton, _sentence_singleton_key
    key = str(Path(resolved.models_dir))
    with _sentence_singleton_lock:
        if _sentence_singleton is None or _sentence_singleton_key != key:
            _sentence_singleton = MiniLmEmbedder(models_dir=key)
            _sentence_singleton_key = key
        return _sentence_singleton


def get_media_embedder(settings: Settings | None = None) -> MediaEmbedder:
    """Return the lazy production embedder for the configured models directory."""

    resolved = settings if settings is not None else get_settings()
    global _singleton, _singleton_key
    key = str(Path(resolved.models_dir))
    with _singleton_lock:
        if _singleton is None or _singleton_key != key:
            _singleton = OpenClipEmbedder(models_dir=key)
            _singleton_key = key
        return _singleton
