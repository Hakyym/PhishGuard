import ipaddress
import re
from urllib.parse import urlparse


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
}

SUSPICIOUS_TLDS = {
    ".top",
    ".xyz",
    ".click",
    ".work",
    ".support",
    ".zip",
}


def _invalid_result(url, reason):
    return {
        "url": url,
        "valid": False,
        "risk_score": 0,
        "risk_level": "Invalid",
        "findings": [reason],
    }


def analyze_url(url):
    """
    Analyse a URL for common phishing indicators.

    This function performs offline analysis only. It does not visit
    or connect to the submitted website.
    """

    if not isinstance(url, str) or not url.strip():
        return _invalid_result(url, "No valid URL was supplied.")

    url = url.strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
    except ValueError:
        return _invalid_result(url, "The URL contains malformed authority information.")

    if scheme not in {"http", "https"}:
        return _invalid_result(url, "Unsupported URL scheme.")

    if not hostname:
        return _invalid_result(url, "The URL does not contain a valid hostname.")

    # Reject whitespace/control characters in the authority. Spaces in a
    # path or query are left to Requests to quote during HTTP preparation.
    if any(character.isspace() or ord(character) < 32 for character in parsed.netloc):
        return _invalid_result(url, "The URL hostname contains invalid whitespace.")

    if "\\" in parsed.netloc:
        return _invalid_result(url, "The URL contains an invalid backslash in its authority.")

    hostname = hostname.lower().rstrip(".")

    if not hostname:
        return _invalid_result(url, "The URL does not contain a valid hostname.")

    # Validate the port now, rather than allowing malformed ports to pass
    # URL validation and fail later during a network request.
    try:
        port = parsed.port
    except ValueError:
        return _invalid_result(
            url,
            "The URL contains an invalid port specification."
        )

    if port == 0:
        return _invalid_result(
            url,
            "The URL port must be between 1 and 65535."
        )

    # Validate IP literals and internationalized/domain hostnames.
    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

        try:
            ascii_hostname = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return _invalid_result(url, "The URL contains an invalid hostname.")

        if len(ascii_hostname) > 253:
            return _invalid_result(url, "The URL hostname is too long.")

        labels = ascii_hostname.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels
        ):
            return _invalid_result(url, "The URL contains an invalid hostname.")

        hostname_for_checks = ascii_hostname
    else:
        hostname_for_checks = hostname

    findings = []
    risk_score = 0

    def add_finding(description, points):
        nonlocal risk_score
        findings.append(description)
        risk_score += points

    if scheme == "http":
        add_finding(
            "The URL uses HTTP instead of encrypted HTTPS.",
            10,
        )

    if is_ip_address:
        add_finding(
            "The URL uses an IP address instead of a domain name.",
            20,
        )

    if "@" in url:
        add_finding(
            "The URL contains an @ symbol, which can disguise its destination.",
            20,
        )

    if len(url) > 100:
        add_finding("The URL is unusually long.", 10)

    if not is_ip_address and hostname_for_checks.count(".") >= 4:
        add_finding(
            "The hostname contains an unusually large number of subdomains.",
            15,
        )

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
            10,
        )

    if any(
        hostname_for_checks == shortener
        or hostname_for_checks.endswith("." + shortener)
        for shortener in SHORTENERS
    ):
        add_finding(
            "The URL uses a known URL shortening service.",
            15,
        )

    if "xn--" in hostname_for_checks:
        add_finding(
            "The hostname contains punycode, which can be used in "
            "internationalized domain homograph attacks.",
            20,
        )

    if any(hostname_for_checks.endswith(tld) for tld in SUSPICIOUS_TLDS):
        add_finding(
            "The domain uses a top-level domain that warrants additional scrutiny.",
            10,
        )

    if port is not None and port not in {80, 443}:
        add_finding(
            f"The URL uses a non-standard port: {port}.",
            10,
        )

    risk_score = min(risk_score, 100)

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
