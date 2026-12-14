
import re


PATTERNS = {
    "Email": {
        "pattern": r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}",
        "explanation": (
            "An email address may reveal someone's identity "
            "or allow others to contact them."
        )
    },

    "Phone Number": {
        "pattern": (
            r"(?<!\d)(?:\+65[\s-]?)?"
            r"[689]\d{3}[\s-]?\d{4}(?!\d)"
        ),
        "explanation": (
            "A phone number may allow someone to contact "
            "or identify the person."
        )
    },

    "Web Link": {
        "pattern": r"(?:https?://|www\.)[^\s]+",
        "explanation": (
            "A web link may reveal a personal account, "
            "website or other online destination."
        )
    },

    "Personal Identifier": {
        "pattern": r"\b[A-Z]{2,4}[- ]?\d{5,8}\b",
        "explanation": (
            "This pattern may match an identifier that "
            "could be linked to a particular person."
        )
    }
}


FINANCIAL_PATTERNS = [
    {
        "category": "Transaction Reference Number",
        "label": r"transaction\s+reference\s*(?:number|no\.?)?",
        "value": r"[A-Z0-9][A-Z0-9-]{4,24}",
        "explanation": (
            "A transaction reference number may reveal "
            "information about a particular transaction."
        )
    },

    {
        "category": "Transaction Reference",
        "label": r"transaction\s+reference",
        "value": r"[A-Z0-9][A-Z0-9-]{4,24}",
        "explanation": (
            "A transaction reference may reveal information "
            "about a particular transaction."
        )
    },

    {
        "category": "Transaction Number",
        "label": (
            r"transaction\s*(?:number|no\.?)"
            r"|txn\s*(?:number|no\.?|ref)?"
            r"|trans(?:action)?\s*id"
        ),
        "value": r"[A-Z0-9][A-Z0-9-]{4,24}",
        "explanation": (
            "A transaction number may reveal information "
            "about a particular transaction."
        )
    },

    {
        "category": "Account Number",
        "label": (
            r"account\s*(?:number|no\.?)"
            r"|account|acct\.?|a/c"
        ),
        "value": (
            r"(?=[A-Z0-9-]{6,30}\b)"
            r"(?=[A-Z0-9-]*\d)"
            r"[A-Z0-9]+(?:-[A-Z0-9]+)*"
        ),
        "explanation": (
            "An account number may expose financial "
            "or account-related information."
        )
    },

    {
        "category": "Payment Reference Number",
        "label": (
            r"payment\s*reference"
            r"(?:\s*(?:number|no\.?))?"
            r"|payment\s*ref(?:erence)?"
        ),
        "value": r"[A-Z0-9][A-Z0-9-]{4,24}",
        "explanation": (
            "A payment reference may reveal information "
            "about a particular transaction."
        )
    },

    {
        "category": "Reference Number",
        "label": r"reference\s+number|reference\s+no\.?",
        "value": r"[A-Z0-9][A-Z0-9-]{4,24}",
        "explanation": (
            "A reference number may reveal information "
            "about a particular transaction."
        )
    }
]


HEADING_WORDS = {
    "account",
    "acct",
    "a/c",
    "number",
    "no",
    "no.",
    "reference",
    "ref",
    "ref.",
    "payment",
    "transaction",
    "txn",
    "trans",
    "id"
}


def get_word_spans(text, words):
    """
    Obtain character positions for OCR words.
    """

    spans = []
    cursor = 0

    for word in words:

        word_text = word.get("text")

        if word_text:
            position = text.find(word_text, cursor)

            if position != -1:
                spans.append({
                    "start": position,
                    "end": position + len(word_text),
                    "coordinates": word["coordinates"]
                })

                cursor = position + len(word_text)
                continue

        if "start" in word and "end" in word:
            spans.append({
                "start": word["start"],
                "end": word["end"],
                "coordinates": word["coordinates"]
            })

    return spans


def get_bounding_box(line, start, end):
    """
    Calculate coordinates using ONLY OCR words
    overlapping with the sensitive value.
    """

    word_spans = get_word_spans(
        line["text"],
        line["words"]
    )

    matched_words = [
        word["coordinates"]
        for word in word_spans
        if (
            word["start"] < end
            and word["end"] > start
        )
    ]

    if not matched_words:
        return None

    x1 = min(box[0] for box in matched_words)
    y1 = min(box[1] for box in matched_words)
    x2 = max(box[2] for box in matched_words)
    y2 = max(box[3] for box in matched_words)

    return (x1, y1, x2, y2)


def add_finding(
    findings,
    category,
    matched_text,
    coordinates,
    explanation
):
    if coordinates is None:
        return

    findings.append({
        "category": category,
        "text": matched_text,
        "coordinates": coordinates,
        "explanation": explanation
    })


def detect_financial_same_line(lines, findings):
    """
    Detect financial headings and values on the same line.
    """

    for line in lines:

        text = line["text"]

        for details in FINANCIAL_PATTERNS:

            pattern = (
                r"(?<!\w)(?:"
                + details["label"]
                + r")(?!\w)\s*[:#-]?\s*"
                r"(?P<value>"
                + details["value"]
                + r")\b"
            )

            match = re.search(
                pattern,
                text,
                re.IGNORECASE
            )

            if not match:
                continue

            start, end = match.span("value")

            coordinates = get_bounding_box(
                line,
                start,
                end
            )

            add_finding(
                findings,
                details["category"],
                match.group("value"),
                coordinates,
                details["explanation"]
            )


def detect_financial_information(lines, findings):
    """
    Detect financial headings and values across multiple lines.
    """

    for i in range(len(lines)):

        heading_parts = []

        for j in range(i, min(i + 3, len(lines))):

            heading_text = lines[j]["text"].strip()

            if not heading_text:
                break

            cleaned = heading_text.strip(" :#-")
            tokens = cleaned.lower().split()

            if not tokens or not all(
                token in HEADING_WORDS
                for token in tokens
            ):
                break

            heading_parts.append(cleaned)
            combined_heading = " ".join(heading_parts)

            for details in FINANCIAL_PATTERNS:

                if not re.fullmatch(
                    details["label"],
                    combined_heading,
                    re.IGNORECASE
                ):
                    continue

                value_index = j + 1

                while (
                    value_index < len(lines)
                    and not lines[value_index]["text"].strip()
                ):
                    value_index += 1

                if value_index >= len(lines):
                    continue

                value_line = lines[value_index]

                value_match = re.fullmatch(
                    r"\s*(?P<value>"
                    + details["value"]
                    + r")\s*",
                    value_line["text"],
                    re.IGNORECASE
                )

                if not value_match:
                    continue

                start, end = value_match.span("value")

                coordinates = get_bounding_box(
                    value_line,
                    start,
                    end
                )

                add_finding(
                    findings,
                    details["category"],
                    value_match.group("value"),
                    coordinates,
                    details["explanation"]
                )

                break


def detect_sensitive_information(
    extracted_lines,
    include_identifiers=False
):

    findings = []

    detect_financial_same_line(
        extracted_lines,
        findings
    )

    detect_financial_information(
        extracted_lines,
        findings
    )

    for line in extracted_lines:

        text = line["text"]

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

                start, end = match.span()

                coordinates = get_bounding_box(
                    line,
                    start,
                    end
                )

                add_finding(
                    findings,
                    category,
                    match.group(),
                    coordinates,
                    details["explanation"]
                )

    # Remove duplicate findings.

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

