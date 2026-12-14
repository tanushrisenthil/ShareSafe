
import re


# --------------------------------------------------
# SENSITIVE INFORMATION PATTERNS
# --------------------------------------------------

PATTERNS = {
    "Email": {
        "pattern": r"(?P<value>[\w.+-]+@[\w.-]+\.[A-Za-z]{2,})",
        "explanation": "An email address can identify or contact a person.",
        "risk_points": 2,
    },

    "Phone Number": {
        "pattern": (
            r"(?P<value>(?<!\d)(?:\+65[\s-]?)?"
            r"[689]\d{3}[\s-]?\d{4}(?!\d))"
        ),
        "explanation": "A phone number can be used to contact or identify someone.",
        "risk_points": 2,
    },

    "Web Link": {
        "pattern": r"(?P<value>(?:https?://|www\.)[^\s]+)",
        "explanation": "A link may expose a personal profile or private destination.",
        "risk_points": 1,
    },

    "Account Number": {
        "pattern": (
            r"\b(?:my\s+)?(?:account(?:\s*(?:number|no\.?))?|acct\.?|a/c)"
            r"\s*[:#-]?\s*"
            r"(?P<value>(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{5,19})\b"
        ),
        "explanation": "An account number may expose financial account information.",
        "risk_points": 3,
    },

    "Payment Reference Number": {
        "pattern": (
            r"\b(?:payment\s+(?:reference|ref)|"
            r"transaction\s+(?:reference|ref|id)|"
            r"reference|ref(?:erence)?)"
            r"(?:\s+(?:number|no\.?))?\s*[:#-]?\s*"
            r"(?!number\b|no\.?\b)"
            r"(?P<value>(?=[A-Z0-9/-]*\d)"
            r"[A-Z0-9][A-Z0-9/-]{3,29})\b"
        ),
        "explanation": "A transaction reference may reveal details about a payment.",
        "risk_points": 3,
    },

    "NRIC / FIN": {
        "pattern": r"(?P<value>\b[STFGM]\d{7}[A-Z]\b)",
        "explanation": "An NRIC or FIN is a highly sensitive personal identifier.",
        "risk_points": 4,
    },

    "Passport Number": {
        "pattern": (
            r"\bpassport(?:\s+(?:number|no\.?))?\s*[:#-]?\s*"
            r"(?P<value>(?=[A-Z0-9]*\d)[A-Z0-9]{6,12})\b"
        ),
        "explanation": "A passport number is a sensitive identity document detail.",
        "risk_points": 4,
    },

    "Date of Birth": {
        "pattern": (
            r"\b(?:date\s+of\s+birth|birth\s+date|dob)\s*[:#-]?\s*"
            r"(?P<value>(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|"
            r"\d{4}[/-]\d{1,2}[/-]\d{1,2}))\b"
        ),
        "explanation": "A date of birth can help identify or impersonate someone.",
        "risk_points": 3,
    },

    "Home Address": {
        "pattern": (
            r"\b(?:home\s+address|residential\s+address|address)"
            r"\s*[:#-]?\s*"
            r"(?P<value>.+?)"
            r"(?=\s+(?:postal\s+code|postcode|zip\s+code|"
            r"passport(?:\s+(?:number|no\.?))?|"
            r"email(?:\s+address)?|mobile\s+number|"
            r"phone\s+number|date\s+of\s+birth|dob)\b|$)"
        ),
        "explanation": "A home or residential address reveals where someone may live.",
        "risk_points": 4,
    },

    "Postal Code": {
        "pattern": (
            r"\b(?:postal\s+code|postcode|zip\s+code)\s*[:#-]?\s*"
            r"(?P<value>\d{5,6})\b"
        ),
        "explanation": "A postal code can reveal a person's location when combined with other details.",
        "risk_points": 2,
    },

    "Personal Name": {
        "pattern": (
            r"\b(?:full\s+name|account\s+holder|recipient\s+name|name)"
            r"\s*[:#-]\s*"
            r"(?P<value>[A-Z][A-Za-z'-]+"
            r"(?:\s+[A-Z][A-Za-z'-]+){0,3})\b"
        ),
        "explanation": "A name can identify a person, especially alongside other personal details.",
        "risk_points": 2,
    },

    "Payment Card Number": {
        "pattern": r"(?P<value>(?<!\d)(?:\d[ -]?){12,18}\d(?!\d))",
        "explanation": "A payment card number is sensitive financial information.",
        "risk_points": 4,
    },

    "Personal Identifier": {
        "pattern": r"(?P<value>\b[A-Z]{2,4}[- ]?\d{5,8}\b)",
        "explanation": "This may be an identifier linked to a particular person.",
        "risk_points": 3,
    },
}


# --------------------------------------------------
# LABEL-ONLY PATTERNS
# --------------------------------------------------

LABEL_ONLY_PATTERNS = [
    re.compile(
        r"^\s*(?:(?:payment\s+)?(?:reference|ref(?:erence)?)|"
        r"transaction\s+(?:reference|ref|id))"
        r"(?:\s+(?:number|no\.?|#))?\s*[:#-]?\s*$",
        re.IGNORECASE,
    ),

    re.compile(
        r"^\s*(?:(?:my\s+)?account(?:\s*(?:number|no\.?))?|"
        r"acct\.?|a/c)\s*[:#-]?\s*$",
        re.IGNORECASE,
    ),

    re.compile(
        r"^\s*(?:passport(?:\s*(?:number|no\.?))?|"
        r"date\s+of\s+birth|birth\s+date|dob|"
        r"home\s+address|residential\s+address|address|"
        r"postal\s+code|postcode|zip\s+code|"
        r"full\s+name|account\s+holder|recipient\s+name|name)"
        r"\s*[:#-]?\s*$",
        re.IGNORECASE,
    ),
]


# Recognises when the next OCR line already starts with another field label.
FIELD_LABEL_PATTERN = re.compile(
    r"^\s*(?:"
    r"passport(?:\s+(?:number|no\.?))?|"
    r"postal\s+code|postcode|zip\s+code|"
    r"home\s+address|residential\s+address|address|"
    r"email(?:\s+address)?|"
    r"mobile\s+number|phone\s+number|"
    r"date\s+of\s+birth|birth\s+date|dob|"
    r"full\s+name|account\s+holder|recipient\s+name|name|"
    r"payment\s+(?:reference|ref)|"
    r"transaction\s+(?:reference|ref|id)|"
    r"reference|account(?:\s+(?:number|no\.?))?"
    r")\b",
    re.IGNORECASE,
)


# --------------------------------------------------
# COORDINATE MAPPING
# --------------------------------------------------

def _coordinates_for_span(words, start, end):
    """
    Return the union of OCR word boxes overlapping a text span.
    """

    boxes = [
        word["coordinates"]
        for word in words
        if (
            word.get("start") is not None
            and word.get("end") is not None
            and word.get("coordinates") is not None
            and word["start"] < end
            and word["end"] > start
        )
    ]

    if not boxes:
        return None

    return (
        min(box[0] for box in boxes),
        min(box[1] for box in boxes),
        max(box[2] for box in boxes),
        max(box[3] for box in boxes),
    )


# --------------------------------------------------
# JOIN LABEL AND VALUE LINES
# --------------------------------------------------

def _make_combined_line(first, second):
    """
    Join adjacent OCR lines while preserving word offsets.
    """

    first_text = first.get("text", "")
    second_text = second.get("text", "")

    offset = len(first_text) + 1

    combined_words = list(first.get("words", []))

    for word in second.get("words", []):

        shifted = dict(word)

        shifted["start"] = word["start"] + offset
        shifted["end"] = word["end"] + offset

        combined_words.append(shifted)

    return {
        "text": first_text + " " + second_text,
        "words": combined_words,
    }


# --------------------------------------------------
# PAYMENT CARD VALIDATION
# --------------------------------------------------

def _passes_luhn(number_text):
    """
    Validate a possible payment card number.
    """

    digits = [
        int(char)
        for char in number_text
        if char.isdigit()
    ]

    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    parity = len(digits) % 2

    for index, digit in enumerate(digits):

        if index % 2 == parity:

            digit *= 2

            if digit > 9:
                digit -= 9

        total += digit

    return total % 10 == 0


# --------------------------------------------------
# DETECT SENSITIVE INFORMATION
# --------------------------------------------------

def detect_sensitive_information(
    extracted_lines,
    include_identifiers=False
):
    """
    Detect likely sensitive values in OCR lines.

    Context-based values can be on the same OCR line as
    their label or on the immediately following line.

    Only the value's OCR word boxes are returned.
    """

    findings = []

    candidate_lines = list(extracted_lines or [])

    # Join a label-only line with the next line only
    # when the next line does not start with another label.
    for index in range(len(candidate_lines) - 1):

        current = candidate_lines[index]
        next_line = candidate_lines[index + 1]

        current_text = current.get("text", "")
        next_text = next_line.get("text", "")

        is_label_only = any(
            pattern.match(current_text)
            for pattern in LABEL_ONLY_PATTERNS
        )

        next_starts_with_label = bool(
            FIELD_LABEL_PATTERN.match(next_text)
        )

        if is_label_only and not next_starts_with_label:

            candidate_lines.append(
                _make_combined_line(current, next_line)
            )

    # Run detection patterns.
    for line in candidate_lines:

        text = line.get("text", "")
        words = line.get("words", [])

        for category, details in PATTERNS.items():

            if (
                category == "Personal Identifier"
                and not include_identifiers
            ):
                continue

            for match in re.finditer(
                details["pattern"],
                text,
                re.IGNORECASE
            ):

                start, end = match.span("value")

                raw_value = match.group("value")

                value = raw_value.strip(" ,;")

                if not value:
                    continue

                if (
                    category == "Payment Card Number"
                    and not _passes_luhn(value)
                ):
                    continue

                # Remove surrounding punctuation from coordinates.
                leading = len(raw_value) - len(raw_value.lstrip(" ,;"))
                trailing = len(raw_value.rstrip(" ,;"))

                start += leading
                end = match.start("value") + trailing

                coordinates = _coordinates_for_span(
                    words,
                    start,
                    end
                )

                if coordinates is None:
                    continue

                findings.append({
                    "category": category,
                    "text": value,
                    "coordinates": coordinates,
                    "explanation": details["explanation"],
                    "risk_points": details["risk_points"],
                })

    # Remove duplicate findings.
    unique = []
    seen = set()

    for finding in findings:

        key = (
            finding["category"],
            finding["text"].casefold(),
            finding["coordinates"],
        )

        if key not in seen:

            seen.add(key)
            unique.append(finding)

    return unique


# --------------------------------------------------
# PRIVACY RISK CALCULATION
# --------------------------------------------------

def calculate_privacy_risk(findings):
    """
    Return a heuristic risk score, not a security guarantee.
    """

    score = min(
        100,
        sum(
            item.get("risk_points", 1)
            for item in findings
        ) * 10
    )

    if score >= 60:

        level = "High"
        explanation = (
            "Several potentially sensitive items were detected."
        )

    elif score >= 30:

        level = "Medium"
        explanation = (
            "Some potentially sensitive information was detected."
        )

    elif score > 0:

        level = "Low"
        explanation = (
            "A small amount of potentially sensitive information was detected."
        )

    else:

        level = "No matches detected"
        explanation = (
            "The current checks found no matching patterns. "
            "This does not prove the image is safe to share."
        )

    return {
        "score": score,
        "level": level,
        "explanation": explanation,
        "detected_count": len(findings),
    }
