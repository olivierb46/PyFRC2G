"""
The name and the logo of the organisation, shown at the top of the PDF reports (the executive report, the compliance
reports, the dashboard export) and in the scheduled reports. Set in Administration > Settings; the logo is a PNG or
a JPEG of at most 200 KB and 1200 x 600 pixels, kept (encrypted) in the settings.
"""

import base64
import io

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
