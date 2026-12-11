"""Idempotent pre-download of model weights into the models directory.

Each model is skipped when its marker file is already present, so a populated
``models_dir`` makes ``make fetch-models`` safe to run offline. Heavy libraries
are imported lazily inside the downloaders; the skip path needs none of them.

Weights are staged in the models volume. Toxicity and sentence embeddings
use the Hugging Face cache layout (``cache_dir``); the toxicity loader passes
``cache_dir`` (via ``model_kwargs``) pointing at the staged toxicity snapshot
when that directory is present (see ``aegis.detectors.toxicity``), so the
WP-25 sentence-embedding loader can use ``cache_dir`` symmetrically. OpenCLIP
and PaddleOCR use local directories; their runtime loaders do not exist yet
and will opt in to these staged directories in WP-21/22 (media).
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


def _relative_files(target: Path) -> set[Path]:
    if not target.exists():
        return set()
    return {path.relative_to(target) for path in target.rglob("*") if path.is_file()}


def _has_new_payload(target: Path, before: set[Path]) -> bool:
    return any(
        (target / relative).stat().st_size > 0
        for relative in _relative_files(target) - before
        if relative.name != MARKER_NAME
    )


def _download_paddleocr(lang: str) -> Callable[[Path], None]:
    """Download PaddleOCR models into ``target`` via its cache-base env vars.

    The locked paddleocr 2.10.0 reads ``PADDLE_OCR_BASE_DIR`` at import time
    (``paddleocr/paddleocr.py``: ``BASE_DIR = os.environ.get(
    "PADDLE_OCR_BASE_DIR", os.path.expanduser("~/.paddleocr/"))``) and writes
    model dirs under ``BASE_DIR/whl/...``; it has no paddlex dependency and
    does not honour ``PADDLE_PDX_CACHE_HOME``, which is also set so
    PaddleX-based builds write to the same target. Both vars are set before
    ``paddleocr`` is imported, and the cached ``paddleocr.paddleocr`` module
    global ``BASE_DIR`` is reset to ``target`` before each construction when
    present, because a second language in the same process would otherwise
    write under the first language's frozen import-time value. When no new
    files land in ``target`` after construction (for example the module was
    already imported elsewhere in the process), files newly written under
    the default cache are copied into ``target``. Verification requires new
    payload files, so pre-existing files alone do not pass.
    """

    def download(target: Path) -> None:
        target.mkdir(parents=True, exist_ok=True)
        default_home = _paddle_default_cache_home()
        before_default = _relative_files(default_home)
        before_target = _relative_files(target)
        previous = {name: os.environ.get(name) for name in PADDLE_CACHE_HOME_ENVS}
        for name in PADDLE_CACHE_HOME_ENVS:
            os.environ[name] = str(target)
        paddle_module: object | None = None
        module_had_base_dir = False
        previous_base_dir: object = None
        try:
            paddleocr = importlib.import_module("paddleocr")
            try:
                paddle_module = importlib.import_module("paddleocr.paddleocr")
            except ImportError:
                paddle_module = None
            if paddle_module is not None and hasattr(paddle_module, "BASE_DIR"):
                module_had_base_dir = True
                previous_base_dir = getattr(paddle_module, "BASE_DIR")  # noqa: B009
                setattr(paddle_module, "BASE_DIR", str(target))  # noqa: B010
            paddleocr.PaddleOCR(lang=lang, use_gpu=False)
        finally:
            if module_had_base_dir and paddle_module is not None:
                setattr(paddle_module, "BASE_DIR", previous_base_dir)  # noqa: B010
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        if not _has_new_payload(target, before_target) and default_home.exists():
            for path in sorted(default_home.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(default_home)
                if relative in before_default:
                    continue
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, destination)
        if not _has_new_payload(target, before_target):
            raise RuntimeError(f"download for paddleocr-{lang} produced no files in {target}")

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
        ModelSpec("sentence-embedding", "sentence-embedding", _download_huggingface_cached(SENTENCE_EMBEDDING_MODEL)),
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
