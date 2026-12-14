import re


# Patterns use a named "value" group so the bounding box covers the
# sensitive value, not the descriptive label beside it.
PATTERNS = {
    "Email": {
        "pattern": r"(?P<value>[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,})",
        "explanation": (
            "An email address may reveal someone's identity "
            "or allow others to contact them."
        ),
        "risk_points": 2,
    },

    "Phone Number": {
        "pattern": (
            r"(?P<value>(?<!\d)(?:\+65[\s-]?)?"
            r"[689]\d{3}[\s-]?\d{4}(?!\d))"
        ),
        "explanation": (
            "A phone number may allow someone to contact "
            "or identify the person."
        ),
        "risk_points": 2,
    },

    "Web Link": {
        "pattern": r"(?P<value>(?:https?://|www\.)[^\s]+)",
        "explanation": (
            "A web link may reveal a personal account, "
            "website or other online destination."
        ),
        "risk_points": 1,
    },

    "Account Number": {
        "pattern": (
            r"\b(?:account(?:\s*(?:number|no\.?))?|"
            r"acct\.?|a/c)\s*[:#-]?\s*"
            r"(?P<value>[A-Z0-9][A-Z0-9-]{5,19})\b"
        ),
        "explanation": (
            "An account number may expose financial "
            "or account-related information."
        ),
        "risk_points": 3,
    },

    "Payment Reference Number": {
        "pattern": (
            r"\b(?:payment\s+(?:reference|ref)(?:\s*(?:number|no\.?))?|"
            r"transaction\s+(?:reference|ref|id)(?:\s*(?:number|no\.?))?|"
            r"reference(?:\s*(?:number|no\.?))?|"
            r"ref(?:erence)?(?:\s*(?:number|no\.?))?|"
            r"transaction\s+id)"
            r"\s*[:#-]?\s*"
            r"(?P<value>[A-Z0-9][A-Z0-9/-]{3,29})\b"
        ),
        "explanation": (
            "A payment reference or transaction ID may reveal "
            "information about a particular transaction."
        ),
        "risk_points": 3,
    },

    "Personal Identifier": {
        "pattern": r"(?P<value>\b[A-Z]{2,4}[- ]?\d{5,8}\b)",
        "explanation": (
            "This pattern may match an identifier that "
            "could be linked to a particular person."
        ),
        "risk_points": 3,
    },
}


REFERENCE_LABEL_ONLY = re.compile(
    r"^\s*(?:payment\s+)?(?:reference|ref(?:erence)?|"
    r"transaction\s+(?:reference|ref|id))"
    r"(?:\s*(?:number|no\.?|#))?\s*[:#-]?\s*$",
    re.IGNORECASE,
)


def _coordinates_for_span(words, start, end):
    """Return the union of OCR word boxes overlapping a text span."""
    matched_boxes = [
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

    if not matched_boxes:
        return None

    x1 = min(box[0] for box in matched_boxes)
    y1 = min(box[1] for box in matched_boxes)
    x2 = max(box[2] for box in matched_boxes)
    y2 = max(box[3] for box in matched_boxes)
    return (x1, y1, x2, y2)


def _make_combined_line(first, second):
    """Join two OCR lines while preserving character offsets for word boxes."""
    first_text = first["text"]
    second_text = second["text"]
    offset = len(first_text) + 1

    combined_words = list(first["words"])
    for word in second["words"]:
        shifted = dict(word)
        shifted["start"] = word["start"] + offset
        shifted["end"] = word["end"] + offset
        combined_words.append(shifted)

    return {
        "text": first_text + " " + second_text,
        "words": combined_words,
    }


def detect_sensitive_information(
    extracted_lines,
    include_identifiers=False
):
    """
    Detect potentially sensitive values in OCR lines.

    Reference labels and their values may be on the same OCR line or
    on two consecutive lines. Coordinates are calculated around the
    value itself, excluding the label where OCR positions permit.
    """
    findings = []
    candidate_lines = list(extracted_lines)

    # If OCR places a reference label on one line and its value on the
    # next, combine those adjacent lines so the contextual pattern can match.
    for index in range(len(extracted_lines) - 1):
        current = extracted_lines[index]
        following = extracted_lines[index + 1]

        if REFERENCE_LABEL_ONLY.match(current.get("text", "")):
            candidate_lines.append(_make_combined_line(current, following))

    for line in candidate_lines:
        text = line.get("text", "")
        words = line.get("words", [])

        for category, details in PATTERNS.items():
            if category == "Personal Identifier" and not include_identifiers:
                continue

            for match in re.finditer(
                details["pattern"],
                text,
                re.IGNORECASE
            ):
                # Only box the captured sensitive value, not its label.
                try:
                    match_start, match_end = match.span("value")
                    matched_text = match.group("value")
                except (IndexError, KeyError):
                    match_start, match_end = match.span()
                    matched_text = match.group()

                coordinates = _coordinates_for_span(
                    words,
                    match_start,
                    match_end
                )

                if coordinates is None:
                    continue

                findings.append({
                    "category": category,
                    "text": matched_text,
                    "coordinates": coordinates,
                    "explanation": details["explanation"],
                    "risk_points": details["risk_points"],
                })

    # Remove duplicates caused by the original and combined OCR lines.
    unique_findings = []
    seen = set()

    for finding in findings:
        key = (
            finding["category"],
            finding["text"].lower(),
            finding["coordinates"]
        )

        if key not in seen:
            seen.add(key)
            unique_findings.append(finding)

    return unique_findings


def calculate_privacy_risk(findings):
    """
    Return a simple, explainable risk summary for the app interface.

    This is a heuristic indicator, not a security guarantee.
    """
    score = min(
        100,
        sum(item.get("risk_points", 1) for item in findings) * 10
    )

    if score >= 60:
        level = "High"
        explanation = "Several potentially sensitive items were detected."
    elif score >= 30:
        level = "Medium"
        explanation = "Some potentially sensitive information was detected."
    elif score > 0:
        level = "Low"
        explanation = "A small amount of potentially sensitive information was detected."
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
