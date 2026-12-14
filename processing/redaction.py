from PIL import Image, ImageDraw
from io import BytesIO


def redact_image(
    original_image,
    findings,
    selected_ids,
    manual_boxes=None,
    padding=5
):
    """
    Redact selected automatic findings and manually drawn areas.

    Args:
        original_image: Original PIL image.
        findings: Automatically detected sensitive information.
        selected_ids: Indices of automatic findings to redact.
        manual_boxes: Rectangles in original image coordinates.
        padding: Extra pixels around automatic finding boxes.

    Returns:
        A new RGB PIL image with opaque black redaction rectangles.
    """
    result = original_image.convert("RGB").copy()
    draw = ImageDraw.Draw(result)

    if manual_boxes is None:
        manual_boxes = []

    selected_ids = set(selected_ids or [])

    # Automatic redactions: coordinates should cover the sensitive
    # value itself; a small padding helps avoid leaving edge pixels visible.
    for index, finding in enumerate(findings or []):
        if index not in selected_ids:
            continue

        coordinates = finding.get("coordinates")
        if not coordinates or len(coordinates) != 4:
            continue

        x1, y1, x2, y2 = coordinates
        x1 = max(0, int(x1 - padding))
        y1 = max(0, int(y1 - padding))
        x2 = min(result.width, int(x2 + padding))
        y2 = min(result.height, int(y2 + padding))

        if x2 > x1 and y2 > y1:
            draw.rectangle((x1, y1, x2, y2), fill=(0, 0, 0))

    # Manual redactions: coordinates are already converted to the
    # original image's pixel dimensions by the drawing-canvas code.
    for box in manual_boxes:
        if not box or len(box) != 4:
            continue

        try:
            x1, y1, x2, y2 = map(int, box)
        except (TypeError, ValueError):
            continue

        x1 = max(0, min(result.width, x1))
        y1 = max(0, min(result.height, y1))
        x2 = max(0, min(result.width, x2))
        y2 = max(0, min(result.height, y2))

        if x2 > x1 and y2 > y1:
            draw.rectangle((x1, y1, x2, y2), fill=(0, 0, 0))

    return result


def image_to_bytes(image):
    """
    Export a flattened PNG.

    Saving a fresh RGB image avoids carrying the original image's
    metadata through the export.
    """
    output = BytesIO()
    image.convert("RGB").save(output, format="PNG")
    return output.getvalue()
