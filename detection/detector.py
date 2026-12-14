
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

    "Account Number": {
        "pattern": (
            r"\b(?:account(?:\s*(?:number|no\.?))?|"
            r"acct\.?|a/c)\s*[:#-]?\s*"
            r"[A-Z0-9][A-Z0-9-]{5,19}\b"
        ),
        "explanation": (
            "An account number may expose financial "
            "or account-related information."
        )
    },

    "Payment Reference Number": {
        "pattern": (
            r"\b(?:payment\s*ref(?:erence)?|"
            r"transaction\s*ref(?:erence)?|"
            r"reference\s*(?:number|no\.?)?|"
            r"ref\.?)\s*[:#-]?\s*"
            r"[A-Z0-9][A-Z0-9-]{4,24}\b"
        ),
        "explanation": (
            "A payment reference may reveal information "
            "about a particular transaction."
        )
    },

    "Home Address": {
        "pattern": (
            r"\b(?:home\s+address|residential\s+address|"
            r"address)\s*[:#-]?\s*"
            r"(?P<value>.+)"
        ),
        "explanation": (
            "A home address may reveal where someone lives."
        )
    },

    "Postal Code": {
        "pattern": (
            r"\b(?:postal\s+code|postcode|zip\s+code|"
            r"postal)\s*[:#-]?\s*"
            r"(?P<value>\d{5,6})\b"
        ),
        "explanation": (
            "A postal code may reveal someone's residential "
            "area when combined with other information."
        )
    },

    "Passport Number": {
        "pattern": (
            r"\bpassport(?:\s+(?:number|no\.?))?"
            r"\s*[:#-]?\s*"
            r"(?P<value>[A-Z0-9]{6,12})\b"
        ),
        "explanation": (
            "A passport number is sensitive identity "
            "information."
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


def detect_sensitive_information(
    extracted_lines,
    include_identifiers=False
):
    findings = []

    for line in extracted_lines:
        text = line["text"]
        words = line["words"]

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

                # Redact only the sensitive value.
                # Keep the field label visible.
                value_group = match.groupdict().get("value")

                if value_group is not None:
                    match_start, match_end = match.span("value")
                    detected_text = value_group
                else:
                    match_start, match_end = match.span()
                    detected_text = match.group()

                matched_words = [
                    word["coordinates"]
                    for word in words
                    if (
                        word["start"] < match_end
                        and word["end"] > match_start
                    )
                ]

                if not matched_words:
                    continue

                x1 = min(box[0] for box in matched_words)
                y1 = min(box[1] for box in matched_words)
                x2 = max(box[2] for box in matched_words)
                y2 = max(box[3] for box in matched_words)

                findings.append({
                    "category": category,
                    "text": detected_text,
                    "coordinates": (x1, y1, x2, y2),
                    "explanation": details["explanation"]
                })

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
