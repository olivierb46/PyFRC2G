"""
The name and the logo of the organisation, shown at the top of the PDF reports (the executive report, the compliance
reports, the dashboard export) and in the scheduled reports. Set in Administration > Settings; the logo is a PNG or
a JPEG of at most 200 KB and 1200 x 600 pixels, kept (encrypted) in the settings.
"""

import base64
import io
import re

MAX_LOGO_BYTES = 200_000
MAX_SIZE = (1200, 600)
NAME_MAX = 60


class BrandingError(ValueError):
    pass


def check_logo(content):
    """Validate an uploaded logo (bytes) and return (bytes, "png" or "jpeg"); raise BrandingError."""
    from PIL import Image, UnidentifiedImageError

    if len(content) > MAX_LOGO_BYTES:
        raise BrandingError(f"The logo is too large ({MAX_LOGO_BYTES // 1000} KB at most).")
    try:
        with Image.open(io.BytesIO(content)) as image:
            image.verify()
        with Image.open(io.BytesIO(content)) as image:
            kind, size = image.format, image.size
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as e:
        raise BrandingError("The logo must be a PNG or a JPEG image.") from e
    if kind not in ("PNG", "JPEG"):
        raise BrandingError("The logo must be a PNG or a JPEG image.")
    if size[0] > MAX_SIZE[0] or size[1] > MAX_SIZE[1]:
        raise BrandingError(f"The logo is too big ({size[0]} x {size[1]}): {MAX_SIZE[0]} x {MAX_SIZE[1]} at most.")
    return content, kind.lower()


def encode(content):
    return base64.b64encode(content).decode("ascii")


def get(settings):
    """{"name", "logo": bytes or None} from the settings."""
    logo = settings.get("org_logo") or ""
    try:
        data = base64.b64decode(logo) if logo else None
    except ValueError:
        data = None
    return {"name": (settings.get("org_name") or "").strip()[:NAME_MAX], "logo": data}


def flowables(branding, styles, mm):
    """The header of a PDF: the logo (at most 40 x 16 mm) and the name, or nothing when none is set."""
    from xml.sax.saxutils import escape

    from reportlab.platypus import Image, Paragraph, Spacer, Table, TableStyle

    if not branding or not (branding.get("logo") or branding.get("name")):
        return []
    cells = []
    if branding.get("logo"):
        try:
            from reportlab.lib.utils import ImageReader

            width, height = ImageReader(io.BytesIO(branding["logo"])).getSize()
            scale = min(40 * mm / width, 16 * mm / height)
            cells.append(Image(io.BytesIO(branding["logo"]), width=width * scale, height=height * scale))
        except Exception:  # A broken logo must never break a report.
            cells = []
    if branding.get("name"):
        cells.append(Paragraph(f"<b>{escape(branding['name'])}</b>", styles["Heading3"]))
    if not cells:
        return []
    table = Table([cells], hAlign="LEFT")
    table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    return [table, Spacer(1, 3 * mm)]


# ---------------------------------------------------------------------------------------------- accent colour

ACCENT_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_LIGHT_PANEL, _DARK_PANEL, _DARK_TEXT, _INK = "#ffffff", "#161a21", "#0e1116", "#ffffff"


def clean_accent(value):
    """The accent colour as "#rrggbb" in lower case, or "" when empty; raise BrandingError when it is not a colour."""
    value = (value or "").strip()
    if not value:
        return ""
    if not ACCENT_RE.match(value):
        raise BrandingError("The accent colour must look like #3b5bdb.")
    return value.lower()


def _rgb(colour):
    return tuple(int(colour[i:i + 2], 16) for i in (1, 3, 5))


def _hex(rgb):
    return "#" + "".join(f"{max(0, min(255, round(v))):02x}" for v in rgb)


def _luminance(colour):
    parts = [v / 255 for v in _rgb(colour)]
    parts = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in parts]
    return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]


def contrast(a, b):
    """The WCAG contrast ratio of two "#rrggbb" colours (1 to 21)."""
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def _mix(colour, target, share):
    return _hex(tuple(c + (t - c) * share for c, t in zip(_rgb(colour), _rgb(target))))


def _readable(colour, background, toward):
    """Move colour towards `toward` until it reads on `background` (4.5:1, WCAG AA for text)."""
    for step in range(21):
        candidate = _mix(colour, toward, step * 0.05)
        if contrast(candidate, background) >= 4.5:
            return candidate
    return toward


def _text_on(colour, dark_text):
    return _INK if contrast(colour, _INK) >= contrast(colour, dark_text) else dark_text


def accent_css(colour):
    """The stylesheet that sets the accent colour in both themes, every pair kept readable (4.5:1); "" for none."""
    if not colour or not ACCENT_RE.match(colour):
        return ""
    light = _readable(colour, _LIGHT_PANEL, "#000000")
    light_fg = _text_on(light, _DARK_TEXT)
    if contrast(light, light_fg) < 4.5:  # a mid-tone: darken it until white text reads on it
        light = _readable(light, _INK, "#000000")
        light_fg = _INK
    dark = _readable(colour, _DARK_PANEL, "#ffffff")
    dark_fg = _text_on(dark, _DARK_TEXT)
    light_vars = f"--accent: {light}; --accent-fg: {light_fg};"
    dark_vars = f"--accent: {dark}; --accent-fg: {dark_fg};"
    return (f":root {{ {light_vars} }}\n"
            f"@media (prefers-color-scheme: dark) {{ :root:not([data-theme=\"light\"]) {{ {dark_vars} }} }}\n"
            f":root[data-theme=\"dark\"] {{ {dark_vars} }}\n")
