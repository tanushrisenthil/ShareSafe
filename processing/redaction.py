
from PIL import Image, ImageDraw
from io import BytesIO


def redact_image(
    original_image,
    findings,
    selected_ids,
    manual_boxes=None
):
    """
    Redact only the detected sensitive values.
    Keep field labels visible.
    """

    result = original_image.convert("RGB").copy()
    draw = ImageDraw.Draw(result)

    if manual_boxes is None:
        manual_boxes = []

    selected_ids = set(selected_ids or [])

    # AUTOMATIC REDACTIONS
    for index, finding in enumerate(findings or []):

        if index not in selected_ids:
            continue

        coordinates = finding.get("coordinates")

        if not coordinates or len(coordinates) != 4:
            continue

        x1, y1, x2, y2 = coordinates

        # No extra padding: use exact OCR coordinates.
        x1 = max(0, min(result.width, int(x1)))
        y1 = max(0, min(result.height, int(y1)))
        x2 = max(0, min(result.width, int(x2)))
        y2 = max(0, min(result.height, int(y2)))

        if x2 > x1 and y2 > y1:
            draw.rectangle(
                (x1, y1, x2, y2),
                fill=(0, 0, 0)
            )

    # MANUAL REDACTIONS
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
            draw.rectangle(
                (x1, y1, x2, y2),
                fill=(0, 0, 0)
            )

    return result


def image_to_bytes(image):
    output = BytesIO()

    image.convert("RGB").save(
        output,
        format="PNG"
    )

    return output.getvalue()
