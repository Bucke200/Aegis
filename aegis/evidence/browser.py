"""Playwright renderer behind a protocol, lazily imported.

The browser is not an HTTP client and never uses ``SafeFetcher``. Its egress
is enforced at the network layer: in Compose the capture container sits on
``capture_net`` (``internal: true``) whose only route out is the Squid
``egress-proxy``, and Playwright is launched with
``proxy=capture_egress_proxy`` so Squid resolves DNS itself at connect time
and denies the D-08 ranges. An empty proxy setting means direct egress and
the capture startup guard refuses it unless ``capture_allow_direct_egress``
is explicitly set.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from aegis import __version__
from aegis.common.config import Settings, get_settings

USER_AGENT = f"aegis-capture/{__version__} (Playwright Chromium)"
VIEWPORT_WIDTH = 1366
VIEWPORT_HEIGHT = 768


class PageCaptureError(RuntimeError):
    """Raised when a page cannot be rendered within the capture timeout."""


@dataclass(frozen=True, slots=True)
class PageCaptureResult:
    """Rendered page artifacts for one URL."""

    screenshot: bytes
    html: str | None
    final_url: str
    screenshot_capped: bool = False
    html_too_large: bool = False


class PageRenderer(Protocol):
    """Renders one URL into screenshot and HTML artifacts."""

    async def capture_page(self, url: str) -> PageCaptureResult: ...

    async def close(self) -> None: ...


class PlaywrightRenderer:
    """Chromium renderer launched once per process with a fresh context per capture."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        timeout_seconds: int | None = None,
        max_screenshot_height: int | None = None,
        html_max_bytes: int | None = None,
        proxy: str | None = None,
    ) -> None:
        resolved = settings if settings is not None else get_settings()
        self._timeout_ms = int(
            (timeout_seconds if timeout_seconds is not None else resolved.capture_timeout_seconds) * 1000
        )
        self._max_screenshot_height = (
            max_screenshot_height if max_screenshot_height is not None else resolved.capture_max_screenshot_height
        )
        self._html_max_bytes = html_max_bytes if html_max_bytes is not None else resolved.capture_html_max_bytes
        self._proxy = proxy if proxy is not None else resolved.capture_egress_proxy
        self._chromium_sandbox = resolved.capture_chromium_sandbox
        self._playwright: Any = None
        self._browser: Any = None

    async def start(self) -> None:
        """Launch Chromium once; subsequent calls are no-ops."""

        if self._browser is not None:
            return
        from playwright.async_api import async_playwright

        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(headless=True, chromium_sandbox=self._chromium_sandbox)

    async def close(self) -> None:
        """Close the browser and the Playwright driver."""

        if self._browser is not None:
            await self._browser.close()
            self._browser = None
        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None

    async def capture_page(self, url: str) -> PageCaptureResult:
        """Render ``url`` in a fresh context and return screenshot plus HTML."""

        url = url.strip()
        try:
            scheme = urlsplit(url).scheme.lower()
        except ValueError as exc:
            raise PageCaptureError("unsupported URL scheme") from exc
        if scheme not in {"http", "https"}:
            raise PageCaptureError("unsupported URL scheme")
        await self.start()
        browser = self._browser
        context_options: dict[str, Any] = {
            "service_workers": "block",
            "accept_downloads": False,
            "user_agent": USER_AGENT,
            "locale": "en-IN",
            "timezone_id": "UTC",
            "viewport": {"width": VIEWPORT_WIDTH, "height": VIEWPORT_HEIGHT},
        }
        if self._proxy:
            context_options["proxy"] = {"server": self._proxy}
        context = await browser.new_context(**context_options)
        try:
            context.set_default_timeout(self._timeout_ms)
            page = await context.new_page()
            response = await page.goto(url, wait_until="load", timeout=self._timeout_ms)
            if response is not None and response.status >= 400:
                raise PageCaptureError(f"HTTP {response.status} for {url}")
            height_value = await page.evaluate(
                "() => Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)"
            )
            page_height = int(height_value or 0)
            if page_height > self._max_screenshot_height:
                screenshot = await page.screenshot(
                    type="png",
                    full_page=True,
                    clip={
                        "x": 0,
                        "y": 0,
                        "width": VIEWPORT_WIDTH,
                        "height": self._max_screenshot_height,
                    },
                )
                capped = True
            else:
                screenshot = await page.screenshot(type="png", full_page=True)
                capped = False
            html_length_value = await page.evaluate("() => document.documentElement.outerHTML.length")
            if int(html_length_value or 0) > self._html_max_bytes:
                return PageCaptureResult(
                    screenshot=bytes(screenshot),
                    html=None,
                    final_url=str(page.url),
                    screenshot_capped=capped,
                    html_too_large=True,
                )
            html = await page.content()
            return PageCaptureResult(
                screenshot=bytes(screenshot),
                html=str(html),
                final_url=str(page.url),
                screenshot_capped=capped,
            )
        except PageCaptureError:
            raise
        except Exception as exc:
            raise PageCaptureError(str(exc) or type(exc).__name__) from exc
        finally:
            await context.close()
