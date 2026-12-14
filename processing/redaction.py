
from PIL import Image, ImageDraw
from io import BytesIO


def normalise_box(box):
    """
    Convert a bounding box into:
        (x1, y1, x2, y2)
    """

    if box is None:
        return None

    if (
        isinstance(box, (list, tuple))
        and len(box) == 4
        and all(
            isinstance(value, (int, float))
            for value in box
        )
    ):

        x1, y1, x2, y2 = map(float, box)

        return (
            min(x1, x2),
            min(y1, y2),
            max(x1, x2),
            max(y1, y2)
        )

    return None


def redact_image(
    original_image,
    findings,
    selected_ids,
    manual_boxes=None
):
    """
    Redacts automatically detected and manually selected areas.

    Automatic finding coordinates should be:
        (x1, y1, x2, y2)

    Manual boxes should use original image coordinates.
    """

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

        if coordinates is None:
            continue

        # Support both a single box and multiple boxes.
        if (
            isinstance(coordinates, (list, tuple))
            and len(coordinates) == 4
            and all(
                isinstance(value, (int, float))
                for value in coordinates
            )
        ):
            boxes = [coordinates]

        elif isinstance(coordinates, (list, tuple)):
            boxes = coordinates

        else:
            continue

        for box in boxes:

            bbox = normalise_box(box)

            if bbox is None:
                continue

            x1, y1, x2, y2 = bbox

            padding = 5

            x1 = max(0, int(x1 - padding))
            y1 = max(0, int(y1 - padding))

            x2 = min(result.width, int(x2 + padding))
            y2 = min(result.height, int(y2 + padding))

            if x2 > x1 and y2 > y1:

                draw.rectangle(
                    (x1, y1, x2, y2),
                    fill=(0, 0, 0)
                )

    # --------------------------------------------------
    # MANUAL REDACTIONS
    # --------------------------------------------------

    for box in manual_boxes:

        bbox = normalise_box(box)

        if bbox is None:
            continue

        x1, y1, x2, y2 = bbox

        x1 = max(0, min(result.width, int(x1)))
        y1 = max(0, min(result.height, int(y1)))

        x2 = max(0, min(result.width, int(x2)))
        y2 = max(0, min(result.height, int(y2)))

        if x2 > x1 and y2 > y1:

            draw.rectangle(
                (x1, y1, x2, y2),
                fill=(0, 0, 0)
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
