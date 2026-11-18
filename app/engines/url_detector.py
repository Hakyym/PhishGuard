import ipaddress
import re
from urllib.parse import urlparse


# Known URL shortening services
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
}

# Examples of TLDs that may warrant additional scrutiny
SUSPICIOUS_TLDS = {
    ".top",
    ".xyz",
    ".click",
    ".work",
    ".support",
    ".zip",
}


def analyze_url(url):
    """
    Analyse a URL for common phishing indicators.

    This function performs offline analysis only.
    It does not visit or connect to the submitted website.
    """

    if not isinstance(url, str) or not url.strip():
        return {
            "url": url,
            "valid": False,
            "risk_score": 0,
            "risk_level": "Invalid",
            "findings": ["No valid URL was supplied."],
        }

    url = url.strip()

    # Add a scheme when the user supplies only a domain or URL path.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme.lower() not in {"http", "https"}:
        return {
            "url": url,
            "valid": False,
            "risk_score": 0,
            "risk_level": "Invalid",
            "findings": ["Unsupported URL scheme."],
        }

    hostname = parsed.hostname

    if not hostname:
        return {
            "url": url,
            "valid": False,
            "risk_score": 0,
            "risk_level": "Invalid",
            "findings": ["The URL does not contain a valid hostname."],
        }

    hostname = hostname.lower().rstrip(".")
    findings = []
    risk_score = 0

    def add_finding(description, points):
        nonlocal risk_score
        findings.append(description)
        risk_score += points

    # 1. Check whether HTTPS is missing.
    if parsed.scheme.lower() == "http":
        add_finding(
            "The URL uses HTTP instead of encrypted HTTPS.",
            10
        )

    # 2. Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        add_finding(
            "The URL uses an IP address instead of a domain name.",
            20
        )
    except ValueError:
        pass

    # 3. Check for an @ symbol in the URL.
    if "@" in url:
        add_finding(
            "The URL contains an @ symbol, which can disguise its destination.",
            20
        )

    # 4. Check for unusually long URLs.
    if len(url) > 100:
        add_finding(
            "The URL is unusually long.",
            10
        )

    # 5. Check for excessive subdomains.
    if hostname.count(".") >= 4:
        add_finding(
            "The hostname contains an unusually large number of subdomains.",
            15
        )

    # 6. Check for suspicious keywords.
    suspicious_keywords = [
        "login",
        "verify",
        "account",
        "update",
        "secure",
        "password",
        "banking",
        "confirm",
    ]

    matched_keywords = [
        keyword for keyword in suspicious_keywords
        if keyword in url.lower()
    ]

    if matched_keywords:
        add_finding(
            "The URL contains potentially deceptive keywords: "
            + ", ".join(matched_keywords),
            10
        )

    # 7. Check for URL shortening services.
    if hostname in SHORTENERS:
        add_finding(
            "The URL uses a known URL shortening service.",
            15
        )

    # 8. Check for punycode.
    if "xn--" in hostname:
        add_finding(
            "The hostname contains punycode, which can be used in "
            "internationalized domain homograph attacks.",
            20
        )

    # 9. Check for suspicious top-level domains.
    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        add_finding(
            "The domain uses a top-level domain that warrants additional scrutiny.",
            10
        )

    # 10. Check for non-standard ports.
    try:
        port = parsed.port

        if port and port not in {80, 443}:
            add_finding(
                f"The URL uses a non-standard port: {port}.",
                10
            )

    except ValueError:
        add_finding(
            "The URL contains an invalid port specification.",
            10
        )

    # Keep the score within the 0–100 range.
    risk_score = min(risk_score, 100)

    # Classify the URL.
    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not findings:
        findings.append(
            "No suspicious indicators were detected by the current checks."
        )

    return {
        "url": url,
        "valid": True,
        "hostname": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
    }