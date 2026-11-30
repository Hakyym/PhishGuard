import ipaddress

from urllib.parse import urlparse

from requests.adapters import HTTPAdapter
from requests.exceptions import InvalidURL, RequestException
from urllib3.util import parse_url


class PinnedIPAdapter(HTTPAdapter):
    """
    Requests adapter that connects to a previously validated IP address.

    The original hostname is preserved for the HTTP Host header and
    HTTPS certificate verification.
    """

class PinnedIPAdapter(HTTPAdapter):

    def __init__(self, hostname, pinned_ip, *args, **kwargs):
        super().__init__(*args, **kwargs)

        ip = ipaddress.ip_address(pinned_ip)

        if not ip.is_global:
            raise ValueError(
                "Pinned IP address must be globally routable."
            )

        self.hostname = hostname
        self.pinned_ip = str(ip)

    def get_connection_with_tls_context(
        self,
        request,
        verify,
        proxies=None,
        cert=None
    ):
        if proxies:
            raise RequestException(
                "Proxy connections are disabled for website analysis."
            )

        parsed = urlparse(request.url)

        if parsed.hostname != self.hostname:
            raise InvalidURL(
                "Request hostname does not match the validated hostname."
            )

        try:
            ipaddress.ip_address(self.pinned_ip)
        except ValueError as error:
            raise InvalidURL("Invalid pinned IP address.") from error

        host_params, pool_kwargs = (
            self.build_connection_pool_key_attributes(
                request,
                verify,
                cert
            )
        )

        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            raise InvalidURL("Unsupported URL scheme.")

        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        # Preserve the original hostname for HTTPS SNI and
        # certificate hostname verification.
        if scheme == "https":
            pool_kwargs["server_hostname"] = self.hostname
            pool_kwargs["assert_hostname"] = self.hostname

        # Connect to the validated IP instead of resolving the
        # original hostname again.
        return self.poolmanager.connection_from_host(
            host=self.pinned_ip,
            port=port,
            scheme=scheme,
            pool_kwargs=pool_kwargs
        )

    def send(self, request, **kwargs):
        parsed = urlparse(request.url)

        if parsed.hostname != self.hostname:
            raise InvalidURL(
                "Request hostname does not match the validated hostname."
            )

        if kwargs.get("proxies"):
            raise RequestException(
                "Proxy connections are disabled for website analysis."
            )

        # Preserve the original hostname in the HTTP Host header.
        if parsed.port is None:
            request.headers["Host"] = self.hostname
        else:
            request.headers["Host"] = (
                f"{self.hostname}:{parsed.port}"
            )

        return super().send(request, **kwargs)