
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

        left = int(data["left"][i])
        top = int(data["top"][i])
        width = int(data["width"][i])
        height = int(data["height"][i])

        word_data = {
            "text": word,
            "left": left,
            "top": top,
            "right": left + width,
            "bottom": top + height
        }

        lines.setdefault(key, []).append(word_data)

    extracted_lines = []

    for words in lines.values():

        words.sort(key=lambda item: item["left"])

        text_parts = []
        word_positions = []
        current_position = 0

        for word in words:

            if text_parts:
                current_position += 1

            start = current_position

            text_parts.append(word["text"])

            current_position += len(word["text"])

            end = current_position

            word_positions.append({
                "text": word["text"],
                "start": start,
                "end": end,
                "coordinates": (
                    word["left"],
                    word["top"],
                    word["right"],
                    word["bottom"]
                )
            })

        extracted_lines.append({
            "text": " ".join(text_parts),
            "words": word_positions
        })

    return extracted_lines
