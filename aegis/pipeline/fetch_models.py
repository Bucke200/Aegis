"""Idempotent pre-download of model weights into the models directory.

Each model is skipped when its marker file is already present, so a populated
``models_dir`` makes ``make fetch-models`` safe to run offline. Heavy libraries
are imported lazily inside the downloaders; the skip path needs none of them.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from aegis.common.config import get_settings

MARKER_NAME = ".aegis-fetched"
SENTENCE_EMBEDDING_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"


@dataclass(frozen=True, slots=True)
class ModelSpec:
    name: str
    directory: str
    download: Callable[[Path], None]


def _download_openclip(target: Path) -> None:
    open_clip = importlib.import_module("open_clip")
    create = open_clip.create_model_and_transforms
    create("ViT-B-32", pretrained="openai", cache_dir=str(target))


def _download_paddleocr(lang: str) -> Callable[[Path], None]:
    def download(target: Path) -> None:
        paddleocr = importlib.import_module("paddleocr")
        cls = paddleocr.PaddleOCR
        cls(lang=lang, use_gpu=False)

    return download


def _download_huggingface(repo_id: str) -> Callable[[Path], None]:
    def download(target: Path) -> None:
        hub = importlib.import_module("huggingface_hub")
        snapshot_download = hub.snapshot_download
        target.mkdir(parents=True, exist_ok=True)
        snapshot_download(repo_id=repo_id, local_dir=str(target))

    return download


def model_specs(toxicity_model: str) -> tuple[ModelSpec, ...]:
    """Return the weights this deployment pre-downloads."""

    return (
        ModelSpec("openclip-vit-b-32", "openclip-vit-b-32", _download_openclip),
        ModelSpec("paddleocr-en", "paddleocr-en", _download_paddleocr("en")),
        ModelSpec("paddleocr-hi", "paddleocr-hi", _download_paddleocr("hi")),
        ModelSpec("toxicity-xlm-r", "toxicity-xlm-r", _download_huggingface(toxicity_model)),
        ModelSpec("sentence-embedding", "sentence-embedding", _download_huggingface(SENTENCE_EMBEDDING_MODEL)),
    )


def fetch_models(
    models_dir: Path,
    *,
    toxicity_model: str | None = None,
    downloaders: dict[str, Callable[[Path], None]] | None = None,
) -> list[str]:
    """Download every missing model, returning the names fetched this run."""

    resolved_model = toxicity_model if toxicity_model is not None else get_settings().toxicity_model
    fetched: list[str] = []
    for spec in model_specs(resolved_model):
        target = models_dir / spec.directory
        marker = target / MARKER_NAME
        if marker.exists():
            continue
        download = (downloaders or {}).get(spec.name, spec.download)
        target.mkdir(parents=True, exist_ok=True)
        download(target)
        marker.write_text(spec.name + "\n", encoding="utf-8")
        fetched.append(spec.name)
    return fetched


def main() -> int:
    """Fetch missing model weights into the configured models directory."""

    settings = get_settings()
    fetched = fetch_models(Path(settings.models_dir), toxicity_model=settings.toxicity_model)
    if fetched:
        print(f"downloaded models into {settings.models_dir}: {', '.join(fetched)}")
    else:
        print(f"models already present in {settings.models_dir}; nothing to download")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
