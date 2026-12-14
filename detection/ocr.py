
import pytesseract
from pytesseract import Output


def extract_text(image):
    image = image.convert("RGB")
    image_width, image_height = image.size

    # Extract recognised words and their bounding boxes.
    data = pytesseract.image_to_data(
        image,
        output_type=Output.DICT,
        config="--psm 6"
    )

    # Extract individual character bounding boxes.
    character_data = pytesseract.image_to_boxes(
        image,
        config="--psm 6"
    )

    character_boxes = []

    for item in character_data.splitlines():
        parts = item.split()

        if len(parts) < 5:
            continue

        character = parts[0]

        try:
            left = int(parts[1])
            bottom = int(parts[2])
            right = int(parts[3])
            top = int(parts[4])
        except ValueError:
            continue

        # Tesseract uses a bottom-left origin.
        # PIL uses a top-left origin.
        character_boxes.append({
            "text": character,
            "left": left,
            "top": image_height - top,
            "right": right,
            "bottom": image_height - bottom
        })

    lines = {}

    for i in range(len(data["text"])):
        word = data["text"][i].strip()

        if not word:
            continue

        try:
            confidence = float(data["conf"][i])
        except (ValueError, TypeError):
            continue

        if confidence < 30:
            continue

        key = (
            data["block_num"][i],
            data["par_num"][i],
            data["line_num"][i]
        )

        left = data["left"][i]
        top = data["top"][i]
        right = left + data["width"][i]
        bottom = top + data["height"][i]

        # Find character boxes belonging to this OCR word.
        matching_characters = []

        for char_box in character_boxes:
            center_x = (
                char_box["left"] + char_box["right"]
            ) / 2

            center_y = (
                char_box["top"] + char_box["bottom"]
            ) / 2

            if (
                left <= center_x <= right
                and top <= center_y <= bottom
            ):
                matching_characters.append(char_box)

        matching_characters.sort(
            key=lambda item: item["left"]
        )

        # Use character-level boxes only when the character
        # count matches the recognised word length.
        if len(matching_characters) == len(word):

            positions = []

            for char_box in matching_characters:
                positions.append({
                    "text": char_box["text"],
                    "coordinates": (
                        char_box["left"],
                        char_box["top"],
                        char_box["right"],
                        char_box["bottom"]
                    )
                })

        else:
            # Fallback when character recognition does not
            # align with the recognised word.
            positions = []

            for character in word:
                positions.append({
                    "text": character,
                    "coordinates": (
                        left,
                        top,
                        right,
                        bottom
                    )
                })

        lines.setdefault(key, []).append({
            "text": word,
            "left": left,
            "positions": positions
        })

    extracted_lines = []

    for words in lines.values():
        words.sort(key=lambda item: item["left"])

        text_parts = []
        word_positions = []
        current_position = 0

        for word in words:

            if text_parts:
                text_parts.append(" ")
                current_position += 1

            text_parts.append(word["text"])

            for position in word["positions"]:

                word_positions.append({
                    "start": current_position,
                    "end": current_position + 1,
                    "coordinates": position["coordinates"]
                })

                current_position += 1

        extracted_lines.append({
            "text": "".join(text_parts),
            "words": word_positions
        })

    return extracted_lines

