
import pytesseract
from pytesseract import Output


def extract_text(image):
    image = image.convert("RGB")

    data = pytesseract.image_to_data(
        image,
        output_type=Output.DICT,
        config="--psm 6"
    )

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
        width = data["width"][i]
        height = data["height"][i]

        lines.setdefault(key, []).append({
            "text": word,
            "left": left,
            "top": top,
            "right": left + width,
            "bottom": top + height
        })

    extracted_lines = []

    for words in lines.values():
        words.sort(key=lambda item: item["left"])

        text_parts = []
        character_positions = []
        current_position = 0

        for word in words:

            if text_parts:
                text_parts.append(" ")
                current_position += 1

            text_parts.append(word["text"])

            # Estimate individual character positions
            # within the OCR word rectangle.
            char_count = len(word["text"])
            word_width = word["right"] - word["left"]

            for char_index, character in enumerate(word["text"]):

                char_left = (
                    word["left"]
                    + word_width * char_index / char_count
                )

                char_right = (
                    word["left"]
                    + word_width * (char_index + 1) / char_count
                )

                character_positions.append({
                    "start": current_position,
                    "end": current_position + 1,
                    "coordinates": (
                        round(char_left),
                        word["top"],
                        round(char_right),
                        word["bottom"]
                    )
                })

                current_position += 1

        extracted_lines.append({
            "text": "".join(text_parts),
            "words": character_positions
        })

    return extracted_lines
