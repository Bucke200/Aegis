"""Content-type allowlists shared by evidence capture and media storage.

ItemV1 ``file`` is a catch-all: a sniffed allowlisted type is accepted
regardless of the declared ``file`` type, and the row records the actual
sniffed MIME type.
"""

from __future__ import annotations

ALLOWED_MEDIA_CONTENT_TYPES = frozenset(
    {"image/jpeg", "image/png", "image/gif", "image/webp", "video/mp4", "video/webm"}
)
ALLOWED_IMAGE_CONTENT_TYPES = frozenset({"image/jpeg", "image/png", "image/gif", "image/webp"})
ALLOWED_VIDEO_CONTENT_TYPES = frozenset({"video/mp4", "video/webm"})
