
import re


# ==================================================
# 1. GENERAL SENSITIVE INFORMATION
# ==================================================

PATTERNS = {
    "Email": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "Phone Number": re.compile(
        r"(?<!\w)(?:\+65[\s-]?)?[689]\d{3}[\s-]?\d{4}(?!\w)"
    ),

    "Web Link": re.compile(
        r"\b(?:https?://|www\.)[^\s]+",
        re.IGNORECASE
    ),

    "Personal Identifier": re.compile(
        r"\b[STFG]\d{7}[A-Z]\b",
        re.IGNORECASE
    )
}


# ==================================================
# 2. FINANCIAL HEADING PATTERNS
# ==================================================

FINANCIAL_HEADINGS = {
    "Account Number": (
        r"(?:my\s+)?(?:account|acct)"
        r"(?:\s+(?:number|no\.?))?"
    ),

    "Payment Reference Number": (
        r"payment\s+reference\s+(?:number|no\.?)"
    ),

    "Transaction Reference Number": (
        r"transaction\s+reference\s+(?:number|no\.?)"
    ),

    "Transaction Reference": (
        r"transaction\s+reference"
    ),

    "Transaction Number": (
        r"transaction\s+(?:number|no\.?)"
    ),

    "Reference Number": (
        r"reference\s+(?:number|no\.?)"
    )
}


# ==================================================
# 3. FINANCIAL VALUE PATTERNS
# ==================================================

# Supports:
# 12345
# 123456789
# 123-456-789
# 12-3-45678
# 1234-5678-9012
# 12 - 3 - 45678

ACCOUNT_VALUE_REGEX = (
    r"[A-Z0-9]+(?:\s*-\s*[A-Z0-9]+)*"
)

REFERENCE_VALUE_REGEX = (
    r"[A-Z0-9]+(?:\s*-\s*[A-Z0-9]+)*"
)

ACCOUNT_VALUE_PATTERN = re.compile(
    r"^" + ACCOUNT_VALUE_REGEX + r"$",
    re.IGNORECASE
)

REFERENCE_VALUE_PATTERN = re.compile(
    r"^" + REFERENCE_VALUE_REGEX + r"$",
    re.IGNORECASE
)


# ==================================================
# 4. OCR WORD SPANS
# ==================================================

def get_word_spans(text, words):
    """
    Maps OCR words to character positions in the line.
    """

    spans = []
    cursor = 0

    for word in words:

        if not isinstance(word, dict):
            continue

        start = word.get("start")
        end = word.get("end")

        if (
            isinstance(start, int)
            and isinstance(end, int)
            and 0 <= start < end <= len(text)
        ):
            spans.append((start, end, word))
            cursor = end
            continue

        word_text = str(
            word.get("text", word.get("word", ""))
        ).strip()

        if not word_text:
            continue

        position = text.find(word_text, cursor)

        if position == -1:
            position = text.find(word_text)

        if position == -1:
            continue

        word_end = position + len(word_text)

        spans.append((position, word_end, word))
        cursor = word_end

    return spans


# ==================================================
# 5. COMBINE OCR WORD BOXES INTO ONE BOX
# ==================================================

def get_bounding_box(line, start, end):
    """
    Returns one combined bounding box:

        (x1, y1, x2, y2)

    This is the format expected by redaction.py.
    """

    text = line.get("text", "")

    words = (
        line.get("words")
        or line.get("tokens")
        or []
    )

    spans = get_word_spans(text, words)

    boxes = []

    for word_start, word_end, word in spans:

        if word_start < end and word_end > start:

            box = (
                word.get("coordinates")
                or word.get("bbox")
                or word.get("box")
            )

            if box is None:
                continue

            # OCR coordinates may be a tuple or list.
            if (
                isinstance(box, (list, tuple))
                and len(box) == 4
                and all(
                    isinstance(value, (int, float))
                    for value in box
                )
            ):

                x1, y1, x2, y2 = map(float, box)

                boxes.append((x1, y1, x2, y2))

    if not boxes:
        return None

    # Combine all overlapping word boxes.
    return (
        min(box[0] for box in boxes),
        min(box[1] for box in boxes),
        max(box[2] for box in boxes),
        max(box[3] for box in boxes)
    )


# ==================================================
# 6. VALIDATION
# ==================================================

def is_valid_account_value(value):

    value = value.strip()

    if not ACCOUNT_VALUE_PATTERN.fullmatch(value):
        return False

    digit_count = sum(
        character.isdigit()
        for character in value
    )

    return 5 <= digit_count <= 30


def is_valid_reference_value(value):

    value = value.strip()

    if not REFERENCE_VALUE_PATTERN.fullmatch(value):
        return False

    digit_count = sum(
        character.isdigit()
        for character in value
    )

    return 4 <= digit_count <= 30


def normalise_heading(text):

    text = text.strip()

    text = re.sub(r"[:#]+$", "", text)

    text = re.sub(r"\s+", " ", text)

    return text


# ==================================================
# 7. CREATE STANDARDISED FINDINGS
# ==================================================

def create_finding(category, value, coordinates):

    explanations = {
        "Account Number":
            "Possible account number detected.",

        "Payment Reference Number":
            "Possible payment reference number detected.",

        "Transaction Reference Number":
            "Possible transaction reference number detected.",

        "Transaction Reference":
            "Possible transaction reference detected.",

        "Transaction Number":
            "Possible transaction number detected.",

        "Reference Number":
            "Possible reference number detected.",

        "Email":
            "Email address detected.",

        "Phone Number":
            "Phone number detected.",

        "Web Link":
            "Web link detected.",

        "Personal Identifier":
            "Possible personal identifier detected."
    }

    return {
        "category": category,
        "text": value,
        "coordinates": coordinates,
        "explanation": explanations.get(
            category,
            "Potential sensitive information detected."
        )
    }


# ==================================================
# 8. FINANCIAL DETECTION ON THE SAME LINE
# ==================================================

def detect_financial_same_line(line):

    findings = []

    text = line.get("text", "")

    if not text:
        return findings

    for category, heading_regex in FINANCIAL_HEADINGS.items():

        value_regex = (
            ACCOUNT_VALUE_REGEX
            if category == "Account Number"
            else REFERENCE_VALUE_REGEX
        )

        pattern = re.compile(
            r"(?<!\w)"
            r"(?P<label>" + heading_regex + r")"
            r"\s*[:#]?\s*"
            r"(?P<value>" + value_regex + r")"
            r"(?![A-Z0-9-])",
            re.IGNORECASE
        )

        for match in pattern.finditer(text):

            value = match.group("value")

            valid = (
                is_valid_account_value(value)
                if category == "Account Number"
                else is_valid_reference_value(value)
            )

            if not valid:
                continue

            start, end = match.span("value")

            coordinates = get_bounding_box(
                line,
                start,
                end
            )

            if coordinates is not None:

                findings.append(
                    create_finding(
                        category,
                        value,
                        coordinates
                    )
                )

    return findings


# ==================================================
# 9. FINANCIAL DETECTION BELOW A HEADING
# ==================================================

def detect_financial_next_line(extracted_lines):

    findings = []

    for i, line in enumerate(extracted_lines):

        heading = normalise_heading(
            line.get("text", "")
        )

        if not heading:
            continue

        matched_category = None
        heading_end_index = i

        # Check a heading on one line.
        for category, heading_regex in FINANCIAL_HEADINGS.items():

            if re.fullmatch(
                heading_regex,
                heading,
                re.IGNORECASE
            ):

                matched_category = category
                break

        # Check headings split across up to three lines.
        if matched_category is None:

            combined_heading = heading

            for offset in range(1, 3):

                next_index = i + offset

                if next_index >= len(extracted_lines):
                    break

                next_part = normalise_heading(
                    extracted_lines[next_index].get("text", "")
                )

                if not next_part:
                    break

                if not re.fullmatch(
                    r"[A-Za-z#:. ]{1,40}",
                    next_part
                ):
                    break

                combined_heading += " " + next_part

                for category, heading_regex in FINANCIAL_HEADINGS.items():

                    if re.fullmatch(
                        heading_regex,
                        combined_heading,
                        re.IGNORECASE
                    ):

                        matched_category = category
                        heading_end_index = next_index
                        break

                if matched_category:
                    break

        if matched_category is None:
            continue

        # Find the first non-empty line after the heading.
        value_index = heading_end_index + 1

        while value_index < len(extracted_lines):

            candidate = extracted_lines[value_index].get(
                "text", ""
            ).strip()

            if candidate:
                break

            value_index += 1

        if value_index >= len(extracted_lines):
            continue

        value_line = extracted_lines[value_index]

        original_text = value_line.get("text", "")
        value_text = original_text.strip()

        if matched_category == "Account Number":

            valid = is_valid_account_value(value_text)

        else:

            valid = is_valid_reference_value(value_text)

        if not valid:
            continue

        start = original_text.find(value_text)

        if start == -1:
            continue

        end = start + len(value_text)

        coordinates = get_bounding_box(
            value_line,
            start,
            end
        )

        if coordinates is not None:

            findings.append(
                create_finding(
                    matched_category,
                    value_text,
                    coordinates
                )
            )

    return findings


# ==================================================
# 10. MAIN DETECTION FUNCTION
# ==================================================

def detect_sensitive_information(
    extracted_lines,
    include_identifiers=False
):

    findings = []

    # Financial information on the same line.
    for line in extracted_lines:

        findings.extend(
            detect_financial_same_line(line)
        )

    # Financial information below its heading.
    findings.extend(
        detect_financial_next_line(extracted_lines)
    )

    # General sensitive information.
    for line in extracted_lines:

        text = line.get("text", "")

        if not text:
            continue

        for category, pattern in PATTERNS.items():

            if (
                category == "Personal Identifier"
                and not include_identifiers
            ):
                continue

            for match in pattern.finditer(text):

                start, end = match.span()

                coordinates = get_bounding_box(
                    line,
                    start,
                    end
                )

                if coordinates is not None:

                    findings.append(
                        create_finding(
                            category,
                            match.group(),
                            coordinates
                        )
                    )

    # Remove duplicate findings.
    unique_findings = []
    seen = set()

    for finding in findings:

        key = (
            finding["category"],
            finding["text"].lower(),
            tuple(finding["coordinates"])
        )

        if key not in seen:

            seen.add(key)
            unique_findings.append(finding)

    return unique_findings
