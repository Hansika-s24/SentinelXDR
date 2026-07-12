"""PDF rendering behind a Protocol.

WeasyPrint pulls heavy native libs (cairo/pango) that aren't worth installing for
CI, so the renderer is swappable: the real ``WeasyPrintRenderer`` runs in the
container; tests use ``HtmlRenderer`` which returns the HTML bytes, letting them
assert on deterministic content without rendering a real PDF.
"""

from __future__ import annotations

from typing import Protocol


class PdfRenderer(Protocol):
    #: mime type the renderer produces, for the HTTP response.
    media_type: str

    def render(self, html: str) -> bytes: ...


class HtmlRenderer:
    """Returns the HTML unchanged. Used by tests and as a no-native-deps fallback."""

    media_type = "text/html"

    def render(self, html: str) -> bytes:
        return html.encode("utf-8")


class WeasyPrintRenderer:
    """Renders HTML to a real PDF. Imported lazily so the module loads even where
    WeasyPrint's native deps are absent."""

    media_type = "application/pdf"

    def render(self, html: str) -> bytes:
        from weasyprint import HTML

        return HTML(string=html).write_pdf()


def default_renderer() -> PdfRenderer:
    """Prefer WeasyPrint; fall back to HTML if its native deps aren't available."""
    try:
        import weasyprint  # noqa: F401

        return WeasyPrintRenderer()
    except Exception:  # noqa: BLE001 - missing native libs etc.
        return HtmlRenderer()
