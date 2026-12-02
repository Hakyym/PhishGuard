import ipaddress
import time

import dns.exception
import dns.resolver
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from app.engines.url_detector import analyze_url
from app.engines.secure_transport import PinnedIPAdapter


USER_AGENT = "PhishGuard-WebsiteAnalyzer/1.0"
TIMEOUT = 8
MAX_RESPONSE_SIZE = 1_000_000
DNS_QUERY_TIMEOUT = 2.0
DNS_TOTAL_TIMEOUT = 4.0


def _risk_level_for_score(score):
    """Return the risk label required by the database constraints."""

    if score < 30:
        return "Low"
    if score < 60:
        return "Medium"
    return "High"


def _build_result(url, valid, risk_score, findings, **extra):
    """Build a result with a bounded score and a database-compatible label."""

    score = max(0, min(int(risk_score), 100))

    result = {
        "url": url,
        "valid": valid,
        "risk_score": score,
        "risk_level": _risk_level_for_score(score),
        "findings": findings,
    }
    result.update(extra)
    return result


def get_public_ip_addresses(hostname):
    """Resolve a hostname with a strict DNS deadline and validate every IP.

    A and AAAA records are queried explicitly. Any non-global address blocks
    the hostname, preventing mixed public/private DNS answers from being used.
    The same validated IP is subsequently pinned for the HTTP connection.
    """

    if not isinstance(hostname, str) or not hostname:
        return None

    try:
        ip = ipaddress.ip_address(hostname)
        return [str(ip)] if ip.is_global else None
    except ValueError:
        pass

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = DNS_QUERY_TIMEOUT
    deadline = time.monotonic() + DNS_TOTAL_TIMEOUT
    validated_addresses = []

    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None

        resolver.lifetime = remaining

        try:
            answers = resolver.resolve(
                hostname,
                record_type,
                lifetime=remaining,
                raise_on_no_answer=False,
            )
        except dns.resolver.NoAnswer:
            continue
        except (dns.exception.DNSException, OSError, ValueError):
            return None

        if answers.rrset is None:
            continue

        for answer in answers.rrset:
            try:
                ip = ipaddress.ip_address(answer.address)
            except (AttributeError, ValueError):
                return None

            if not ip.is_global:
                return None

            normalized_ip = str(ip)
            if normalized_ip not in validated_addresses:
                validated_addresses.append(normalized_ip)

    return validated_addresses or None


def _count_external_links(soup, base_url, hostname):
    """Count HTTP(S) links whose host differs from the analyzed host."""

    external_links = []
    normalized_hostname = hostname.casefold().rstrip(".")

    for link in soup.find_all("a", href=True):
        try:
            destination = urljoin(base_url, link["href"])
            parsed_destination = urlparse(destination)
            destination_host = parsed_destination.hostname
        except (TypeError, ValueError):
            continue

        if (
            parsed_destination.scheme.lower() in {"http", "https"}
            and destination_host
            and destination_host.casefold().rstrip(".") != normalized_hostname
        ):
            external_links.append(destination)

    return external_links


def analyze_website(url):
    """
    Inspect publicly accessible webpage content for phishing indicators.

    Does not submit forms, execute JavaScript, or enter credentials.
    Redirects are not followed. Only globally routable addresses are
    contacted, using a pinned IP while retaining TLS hostname validation.
    """

    url_result = analyze_url(url)

    if not url_result["valid"]:
        return _build_result(
            url_result["url"],
            False,
            0,
            ["The supplied URL is invalid."] + url_result["findings"],
        )

    normalized_url = url_result["url"]

    try:
        parsed = urlparse(normalized_url)
        hostname = parsed.hostname
    except ValueError:
        return _build_result(
            normalized_url,
            False,
            0,
            ["The supplied URL contains malformed hostname information."],
        )

    if not hostname:
        return _build_result(
            normalized_url,
            False,
            0,
            ["The supplied URL does not contain a valid hostname."],
        )

    findings = list(url_result["findings"])
    risk_score = url_result["risk_score"]

    public_ips = get_public_ip_addresses(hostname)

    if not public_ips:
        findings.append(
            "Website retrieval blocked because the hostname does not "
            "resolve exclusively to globally routable IP addresses."
        )
        return _build_result(
            normalized_url,
            False,
            risk_score,
            findings,
        )

    if parsed.scheme.lower() != "https":
        findings.append("The website does not use HTTPS.")

    session = None
    response = None

    try:
        session = requests.Session()
        session.trust_env = False

        adapter = PinnedIPAdapter(
            hostname=hostname,
            pinned_ip=public_ips[0],
        )

        session.mount(f"{parsed.scheme.lower()}://", adapter)

        response = session.get(
            normalized_url,
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
            verify=True,
        )

        if response.is_redirect or response.is_permanent_redirect:
            findings.append(
                "The website returned an HTTP redirect. "
                "Automatic redirect following is disabled."
            )
            risk_score += 10
            return _build_result(
                normalized_url,
                True,
                risk_score,
                findings,
            )

        response.raise_for_status()

        content_type = response.headers.get("Content-Type", "")
        content_type = content_type.split(";", 1)[0].strip().lower()

        if content_type not in {"text/html", "application/xhtml+xml"}:
            findings.append("The requested resource is not an HTML webpage.")
            return _build_result(
                normalized_url,
                True,
                risk_score,
                findings,
            )

        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                declared_length = int(content_length)
            except (TypeError, ValueError):
                declared_length = None

            if declared_length is not None and declared_length > MAX_RESPONSE_SIZE:
                findings.append(
                    "The webpage exceeds the permitted response size; "
                    "content inspection was skipped."
                )
                return _build_result(
                    normalized_url,
                    True,
                    risk_score,
                    findings,
                )

        content = bytearray()
        truncated = False

        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue

            remaining = MAX_RESPONSE_SIZE - len(content)
            if len(chunk) > remaining:
                if remaining > 0:
                    content.extend(chunk[:remaining])
                truncated = True
                break

            content.extend(chunk)

            if len(content) >= MAX_RESPONSE_SIZE:
                # A further chunk is needed to prove that content was
                # truncated, so continue until it arrives or the stream ends.
                continue

        if truncated:
            findings.append(
                "Webpage content exceeded the inspection limit; "
                "only the first permitted portion was analysed."
            )

        soup = BeautifulSoup(bytes(content), "html.parser")

        title_tag = soup.find("title")
        title = title_tag.get_text(" ", strip=True) if title_tag else ""

        forms = soup.find_all("form")
        password_forms = []

        for form in forms:
            password_fields = form.find_all(
                "input",
                attrs={
                    "type": lambda value: (
                        isinstance(value, str) and value.lower() == "password"
                    )
                },
            )
            if password_fields:
                password_forms.append(form)

        if password_forms:
            findings.append(
                f"Found {len(password_forms)} form(s) containing password fields."
            )
            risk_score += 15

        external_links = _count_external_links(
            soup,
            normalized_url,
            hostname,
        )

        if len(external_links) > 20:
            findings.append(
                "The webpage contains an unusually large number "
                "of external links."
            )
            risk_score += 10

        page_text = soup.get_text(" ", strip=True).casefold()

        phishing_terms = [
            "verify your account",
            "confirm your password",
            "account suspended",
            "update your banking details",
            "enter your credentials",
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

        if not findings:
            findings.append(
                "No obvious phishing indicators were detected."
            )

        return _build_result(
            normalized_url,
            True,
            risk_score,
            findings,
            title=title,
            forms_found=len(forms),
            password_forms_found=len(password_forms),
            external_links_found=len(external_links),
            content_truncated=truncated,
        )

    except requests.exceptions.SSLError:
        findings.append(
            "The website presented an SSL/TLS certificate verification error."
        )

    except requests.exceptions.Timeout:
        findings.append("The website request timed out.")

    except requests.exceptions.RequestException as error:
        findings.append(
            f"Website retrieval failed: {type(error).__name__}."
        )

    except (TypeError, ValueError, UnicodeError) as error:
        # Malformed response content or URL-derived values must not crash
        # the Flask request handler.
        findings.append(
            f"Website content could not be analysed: {type(error).__name__}."
        )

    finally:
        if response is not None:
            response.close()

        if session is not None:
            session.close()

    return _build_result(
        normalized_url,
        True,
        risk_score,
        findings,
    )
