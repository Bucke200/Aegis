"""Idempotent pre-download of model weights into the models directory.

Each model is skipped when its marker file is already present, so a populated
``models_dir`` makes ``make fetch-models`` safe to run offline. Heavy libraries
are imported lazily inside the downloaders; the skip path needs none of them.

Weights are staged in the models volume. The toxicity loader passes
``cache_dir`` (via ``model_kwargs``) pointing at the staged toxicity snapshot
when that directory is present (see ``aegis.detectors.toxicity``); runtime
loaders for OpenCLIP,
PaddleOCR, and sentence embeddings do not exist yet and will opt in to these
staged directories in WP-21/22 (media) and WP-25 (embedding).
"""

from __future__ import annotations

import importlib
import os
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from aegis.common.config import get_settings

MARKER_NAME = ".aegis-fetched"
SENTENCE_EMBEDDING_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
PADDLE_CACHE_HOME_ENVS = ("PADDLE_OCR_BASE_DIR", "PADDLE_PDX_CACHE_HOME")


@dataclass(frozen=True, slots=True)
class ModelSpec:
    name: str
    directory: str
    download: Callable[[Path], None]


def _has_payload(target: Path) -> bool:
    """Return True when ``target`` holds any non-empty file besides the marker."""

    if not target.exists():
        return False
    return any(path.is_file() and path.name != MARKER_NAME and path.stat().st_size > 0 for path in target.rglob("*"))


def _verify_downloaded(target: Path, name: str) -> None:
    if not _has_payload(target):
        raise RuntimeError(f"download for {name} produced no files in {target}")


def _download_openclip(target: Path) -> None:
    open_clip = importlib.import_module("open_clip")
    create = open_clip.create_model_and_transforms
    create("ViT-B-32", pretrained="openai", cache_dir=str(target))


def _paddle_default_cache_home() -> Path:
    """Return PaddleX/PaddleOCR's default cache home when no env override applies."""

    return Path.home() / ".paddleocr"


def _download_paddleocr(lang: str) -> Callable[[Path], None]:
    """Download PaddleOCR models into ``target`` via its cache-base env vars.

    The locked paddleocr 2.10.0 reads ``PADDLE_OCR_BASE_DIR`` at import time
    (``paddleocr/paddleocr.py``: ``BASE_DIR = os.environ.get(
    "PADDLE_OCR_BASE_DIR", os.path.expanduser("~/.paddleocr/"))``) and writes
    model dirs under ``BASE_DIR/whl/...``; it has no paddlex dependency and
    does not honour ``PADDLE_PDX_CACHE_HOME``, which is also set so
    PaddleX-based builds write to the same target. Both vars are set before
    ``paddleocr`` is imported. When the target is still empty after
    construction (for example the module was already imported elsewhere in
    the process), files newly written under the default cache are copied
    into ``target``. The result is verified to hold payload files.
    """

    def download(target: Path) -> None:
        target.mkdir(parents=True, exist_ok=True)
        default_home = _paddle_default_cache_home()
        before = (
            {path.relative_to(default_home) for path in default_home.rglob("*") if path.is_file()}
            if default_home.exists()
            else set()
        )
        previous = {name: os.environ.get(name) for name in PADDLE_CACHE_HOME_ENVS}
        for name in PADDLE_CACHE_HOME_ENVS:
            os.environ[name] = str(target)
        try:
            paddleocr = importlib.import_module("paddleocr")
            paddleocr.PaddleOCR(lang=lang, use_gpu=False)
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        if not _has_payload(target) and default_home.exists():
            for path in sorted(default_home.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(default_home)
                if relative in before:
                    continue
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, destination)
        _verify_downloaded(target, f"paddleocr-{lang}")

    return download


def _download_huggingface(repo_id: str) -> Callable[[Path], None]:
    def download(target: Path) -> None:
        hub = importlib.import_module("huggingface_hub")
        snapshot_download = hub.snapshot_download
        target.mkdir(parents=True, exist_ok=True)
        snapshot_download(repo_id=repo_id, local_dir=str(target))

    return download


def _download_huggingface_cached(repo_id: str) -> Callable[[Path], None]:
    """Download into a Hugging Face cache layout rooted at ``target``."""

    def download(target: Path) -> None:
        hub = importlib.import_module("huggingface_hub")
        snapshot_download = hub.snapshot_download
        target.mkdir(parents=True, exist_ok=True)
        snapshot_download(repo_id=repo_id, cache_dir=str(target))

    return download


def model_specs(toxicity_model: str) -> tuple[ModelSpec, ...]:
    """Return the weights this deployment pre-downloads."""

    return (
        ModelSpec("openclip-vit-b-32", "openclip-vit-b-32", _download_openclip),
        ModelSpec("paddleocr-en", "paddleocr-en", _download_paddleocr("en")),
        ModelSpec("paddleocr-hi", "paddleocr-hi", _download_paddleocr("hi")),
        ModelSpec("toxicity-xlm-r", "toxicity-xlm-r", _download_huggingface_cached(toxicity_model)),
        ModelSpec("sentence-embedding", "sentence-embedding", _download_huggingface(SENTENCE_EMBEDDING_MODEL)),
    )


def fetch_models(
    models_dir: Path,
    *,
    toxicity_model: str | None = None,
    downloaders: dict[str, Callable[[Path], None]] | None = None,
) -> list[str]:
    """Download every missing model, returning the names fetched this run.

    A failing model does not stop the remaining downloads: its marker is not
    written, successes keep theirs, and a ``RuntimeError`` summarising every
    failure is raised after the loop.
    """

    resolved_model = toxicity_model if toxicity_model is not None else get_settings().toxicity_model
    fetched: list[str] = []
    failures: list[tuple[str, str]] = []
    for spec in model_specs(resolved_model):
        target = models_dir / spec.directory
        marker = target / MARKER_NAME
        if marker.exists():
            continue
        download = (downloaders or {}).get(spec.name, spec.download)
        target.mkdir(parents=True, exist_ok=True)
        try:
            download(target)
            _verify_downloaded(target, spec.name)
        except Exception as error:
            failures.append((spec.name, f"{type(error).__name__}: {error}"))
            continue
        marker.write_text(spec.name + "\n", encoding="utf-8")
        fetched.append(spec.name)
    if failures:
        summary = ", ".join(name for name, _ in failures)
        details = "; ".join(f"{name}: {message}" for name, message in failures)
        raise RuntimeError(f"failed to download models: {summary} ({details})")
    return fetched


def main() -> int:
    """Fetch missing model weights into the configured models directory."""

    settings = get_settings()
    try:
        fetched = fetch_models(Path(settings.models_dir), toxicity_model=settings.toxicity_model)
    except RuntimeError as error:
        print(str(error), file=sys.stderr)
        return 1
    if fetched:
        print(f"downloaded models into {settings.models_dir}: {', '.join(fetched)}")
    else:
        print(f"models already present in {settings.models_dir}; nothing to download")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
