import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from app.engines.url_detector import analyze_url


USER_AGENT = "PhishGuard-WebsiteAnalyzer/1.0"

TIMEOUT = 8

MAX_RESPONSE_SIZE = 1_000_000


def is_public_hostname(hostname):
    """
    Reject IP addresses that are not globally routable.
    Resolve domain names and reject private or reserved addresses.
    """

    try:
        ip = ipaddress.ip_address(hostname)

        return ip.is_global

    except ValueError:
        pass

    try:
        addresses = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )

        if not addresses:
            return False

        return all(
            ipaddress.ip_address(address[4][0]).is_global
            for address in addresses
        )

    except (socket.gaierror, ValueError):
        return False


def analyze_website(url):
    """
    Inspect publicly accessible webpage content for phishing indicators.

    Does not submit forms, execute JavaScript, or enter credentials.
    """

    url_result = analyze_url(url)

    if not url_result["valid"]:
        return {
            "url": url,
            "valid": False,
            "risk_score": 0,
            "risk_level": "Invalid",
            "findings": ["The supplied URL is invalid."]
        }

    parsed = urlparse(url_result["url"])
    hostname = parsed.hostname

    findings = []
    risk_score = url_result["risk_score"]

    findings.extend(url_result["findings"])

    if not is_public_hostname(hostname):
        return {
            "url": url_result["url"],
            "valid": False,
            "risk_score": min(risk_score, 100),
            "risk_level": "Blocked",
            "findings": findings + [
                "Website retrieval blocked because the hostname "
                "does not resolve exclusively to globally routable IP addresses."
            ]
        }

    if parsed.scheme != "https":
        findings.append(
            "The website does not use HTTPS."
        )

    try:
        response = requests.get(
            url_result["url"],
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
            verify=True
        )

        if response.is_redirect or response.is_permanent_redirect:
            findings.append(
                "The website returned an HTTP redirect. "
                "Automatic redirect following is disabled."
            )

            response.close()

            return {
                "url": url_result["url"],
                "valid": True,
                "risk_score": min(risk_score + 10, 100),
                "risk_level": "Medium",
                "findings": findings
            }

        response.raise_for_status()

        content_type = response.headers.get(
            "Content-Type", ""
        ).lower()

        if "text/html" not in content_type:
            response.close()

            findings.append(
                "The requested resource is not an HTML webpage."
            )

            return {
                "url": url_result["url"],
                "valid": True,
                "risk_score": min(risk_score, 100),
                "risk_level": "Low",
                "findings": findings
            }

        content_length = response.headers.get("Content-Length")

        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_SIZE:
                    response.close()

                    findings.append(
                        "The webpage exceeds the permitted response size."
                    )

                    return {
                        "url": url_result["url"],
                        "valid": True,
                        "risk_score": min(risk_score, 100),
                        "risk_level": "Medium",
                        "findings": findings
                    }

            except ValueError:
                pass

        content = bytearray()

        for chunk in response.iter_content(chunk_size=8192):
            if len(content) + len(chunk) > MAX_RESPONSE_SIZE:
                findings.append(
                    "Webpage analysis stopped at the response-size limit."
                )
                break

            content.extend(chunk)

        response.close()

        soup = BeautifulSoup(
            bytes(content),
            "html.parser"
        )

        # Examine webpage title.
        title_tag = soup.find("title")

        title = (
            title_tag.get_text(strip=True)
            if title_tag else ""
        )

        # Examine forms.
        forms = soup.find_all("form")

        password_forms = []

        for form in forms:
            password_fields = form.find_all(
                "input",
                attrs={"type": lambda value: value and value.lower() == "password"}
            )

            if password_fields:
                password_forms.append(form)

        if password_forms:
            findings.append(
                f"Found {len(password_forms)} form(s) containing password fields."
            )

            risk_score += 15

        # Examine external links.
        external_links = []

        for link in soup.find_all("a", href=True):
            destination = urljoin(
                url_result["url"],
                link["href"]
            )

            destination_host = urlparse(destination).hostname

            if destination_host and destination_host.lower() != hostname.lower():
                external_links.append(destination)

        if len(external_links) > 20:
            findings.append(
                "The webpage contains an unusually large number "
                "of external links."
            )

            risk_score += 10

        # Examine page content for common phishing language.
        page_text = soup.get_text(" ", strip=True).lower()

        phishing_terms = [
            "verify your account",
            "confirm your password",
            "account suspended",
            "update your banking details",
            "enter your credentials"
        ]

        detected_terms = [
            term for term in phishing_terms
            if term in page_text
        ]

        if detected_terms:
            findings.append(
                "Potential phishing language found: "
                + ", ".join(detected_terms)
            )

            risk_score += 15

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
            "url": url_result["url"],
            "valid": True,
            "title": title,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "forms_found": len(forms),
            "password_forms_found": len(password_forms),
            "external_links_found": len(external_links),
            "findings": findings
        }

    except requests.exceptions.SSLError:
        findings.append(
            "The website presented an SSL/TLS certificate verification error."
        )

    except requests.exceptions.Timeout:
        findings.append(
            "The website request timed out."
        )

    except requests.exceptions.RequestException as error:
        findings.append(
            f"Website retrieval failed: {type(error).__name__}."
        )

    return {
        "url": url_result["url"],
        "valid": True,
        "risk_score": min(risk_score, 100),
        "risk_level": "Unknown",
        "findings": findings
    }