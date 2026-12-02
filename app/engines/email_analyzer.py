import re
from email.utils import parseaddr
from urllib.parse import urlparse

from app.engines.url_detector import analyze_url


MAX_EMBEDDED_URLS = 20


URGENT_KEYWORDS = [
    "urgent",
    "immediately",
    "suspended",
    "locked",
    "limited time",
    "act now",
    "verify your account",
    "unauthorized access",
]

CREDENTIAL_KEYWORDS = [
    "password",
    "login details",
    "bank details",
    "credit card",
    "pin",
    "one-time password",
    "otp",
    "verification code",
]

THREAT_KEYWORDS = [
    "account will be closed",
    "account will be suspended",
    "legal action",
    "permanently disabled",
    "unauthorized transaction",
]


def analyze_email(sender, subject, body, reply_to=None):
    """
    Analyse supplied email content for common phishing indicators.

    This function does not connect to an email account,
    send messages, or visit embedded URLs.
    """

    sender_name, sender_address = parseaddr(sender or "")
    reply_name, reply_address = parseaddr(reply_to or "")

    content = f"{subject or ''} {body or ''}".lower()

    findings = []
    risk_score = 0

    def add_finding(description, points):
        nonlocal risk_score
        findings.append(description)
        risk_score += points

    # 1. Check sender address.
    if not sender_address or "@" not in sender_address:
        add_finding("The sender address is missing or invalid.", 15)

    # 2. Check reply-to mismatch.
    if reply_address and sender_address:
        if reply_address.lower() != sender_address.lower():
            add_finding(
                "The Reply-To address differs from the sender address.",
                20
            )

    # 3. Check urgent language.
    matched_urgent = [
        word for word in URGENT_KEYWORDS
        if word in content
    ]

    if matched_urgent:
        add_finding(
            "Urgency-related language detected: "
            + ", ".join(matched_urgent),
            10
        )

    # 4. Check credential requests.
    matched_credentials = [
        word for word in CREDENTIAL_KEYWORDS
        if word in content
    ]

    if matched_credentials:
        add_finding(
            "Potential credential or sensitive-information request: "
            + ", ".join(matched_credentials),
            20
        )

    # 5. Check threatening language.
    matched_threats = [
        word for word in THREAT_KEYWORDS
        if word in content
    ]

    if matched_threats:
        add_finding(
            "Threatening or coercive language detected: "
            + ", ".join(matched_threats),
            15
        )

    # 6. Extract and analyse a bounded number of embedded URLs.
    url_pattern = re.compile(
        r"https?://[^\\s<>\\\"']+|www\\.[^\\s<>\\\"']+",
        flags=re.IGNORECASE
    )

    url_results = []
    url_matches = iter(url_pattern.finditer(body or ""))

    for match in url_matches:
        if len(url_results) >= MAX_EMBEDDED_URLS:
            add_finding(
                f"Only the first {MAX_EMBEDDED_URLS} embedded URLs were analysed; "
                "additional URLs were omitted.",
                0
            )
            break

        extracted_url = match.group(0).rstrip(".,;!?)\\\"]}")

        result = analyze_url(extracted_url)
        url_results.append(result)

        if result["valid"] and result["risk_score"] >= 30:
            add_finding(
                f"Suspicious embedded URL detected: {extracted_url}",
                15
            )

    # 7. Final score and classification.
    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not findings:
        findings.append(
            "No obvious phishing indicators were detected."
        )

    return {
        "sender": sender_address,
        "sender_name": sender_name,
        "reply_to": reply_address or None,
        "subject": subject,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "embedded_urls": url_results,
    }