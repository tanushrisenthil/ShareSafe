
from PIL import Image, ImageDraw
from io import BytesIO


def redact_image(
    original_image,
    findings,
    selected_ids,
    manual_boxes=None
):
    """
    Redact sensitive information from an image.

    Args:
        original_image: Original PIL image.
        findings: Automatically detected sensitive information.
        selected_ids: Indices of automatic findings to redact.
        manual_boxes: List of manually selected rectangles
                      in original image coordinates.

    Returns:
        Redacted PIL Image.
    """

    # Create a copy so the original image remains unchanged.
    result = original_image.convert("RGB").copy()

    draw = ImageDraw.Draw(result)

    if manual_boxes is None:
        manual_boxes = []

    # --------------------------------------------------
    # AUTOMATIC REDACTIONS
    # --------------------------------------------------

    for index, finding in enumerate(findings):

        if index not in selected_ids:
            continue

        coordinates = finding.get("coordinates")

        if not coordinates or len(coordinates) != 4:
            continue

        x1, y1, x2, y2 = coordinates

        # Add padding around detected sensitive information.
        padding = 5

        x1 = max(0, int(x1 - padding))
        y1 = max(0, int(y1 - padding))

        x2 = min(result.width, int(x2 + padding))
        y2 = min(result.height, int(y2 + padding))

        if x2 > x1 and y2 > y1:

            draw.rectangle(
                (x1, y1, x2, y2),
                fill="black"
            )

    # --------------------------------------------------
    # MANUAL REDACTIONS
    # --------------------------------------------------

    for box in manual_boxes:

        if not box or len(box) != 4:
            continue

        x1, y1, x2, y2 = map(int, box)

        # Ensure coordinates stay within image boundaries.
        x1 = max(0, min(result.width, x1))
        y1 = max(0, min(result.height, y1))

        x2 = max(0, min(result.width, x2))
        y2 = max(0, min(result.height, y2))

        # Draw black rectangle over manually selected region.
        if x2 > x1 and y2 > y1:

            draw.rectangle(
                (x1, y1, x2, y2),
                fill="black"
            )

    return result


# --------------------------------------------------
# CONVERT IMAGE TO PNG BYTES
# --------------------------------------------------

def image_to_bytes(image):

    output = BytesIO()

    image.convert("RGB").save(
        output,
        format="PNG"
    )

    return output.getvalue()
