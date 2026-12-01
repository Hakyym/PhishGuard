import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from unittest.mock import patch

import requests
import urllib3.util.connection
from requests.adapters import HTTPAdapter

from app.engines.secure_transport import PinnedIPAdapter


class RecordingHandler(BaseHTTPRequestHandler):
    last_host = None

    def do_GET(self):
        RecordingHandler.last_host = self.headers.get("Host")

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

        self.wfile.write(b"PhishGuard integration test passed")

    def log_message(self, format, *args):
        pass


class TestPinnedIPAdapter(unittest.TestCase):

    def setUp(self):
        self.adapter = PinnedIPAdapter(
            hostname="example.com",
            pinned_ip="93.184.216.34"
        )

    def tearDown(self):
        self.adapter.close()

    def prepare_request(self, url):
        return requests.Request("GET", url).prepare()

    def test_http_connection_uses_pinned_ip(self):
        request = self.prepare_request("http://example.com/")

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        self.assertEqual(pool.host, "93.184.216.34")

    def test_https_connection_uses_pinned_ip(self):
        request = self.prepare_request("https://example.com/")

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        self.assertEqual(pool.host, "93.184.216.34")
        self.assertEqual(pool.assert_hostname, "example.com")

    def test_https_preserves_sni_and_certificate_hostname(self):
        request = self.prepare_request("https://example.com/")

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        self.assertEqual(
            pool.conn_kw["server_hostname"],
            "example.com"
        )

        self.assertEqual(
            pool.assert_hostname,
            "example.com"
        )

    def test_socket_connects_to_pinned_ip(self):
        request = self.prepare_request("https://example.com/")

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        connection = pool._new_conn()

        with patch(
            "urllib3.util.connection.create_connection"
        ) as mock_connect:
            connection._new_conn()

            mock_connect.assert_called_once()

            address = mock_connect.call_args.args[0]
            self.assertEqual(address[0], "93.184.216.34")

    def test_mismatched_hostname_is_rejected(self):
        request = self.prepare_request(
            "https://different-example.com/"
        )

        with self.assertRaises(requests.exceptions.InvalidURL):
            self.adapter.get_connection_with_tls_context(
                request,
                verify=True,
                proxies={}
            )

    def test_proxy_connections_are_rejected(self):
        request = self.prepare_request("https://example.com/")

        with self.assertRaises(requests.exceptions.RequestException):
            self.adapter.get_connection_with_tls_context(
                request,
                verify=True,
                proxies={
                    "https": "http://127.0.0.1:8080"
                }
            )

    def test_http_host_header_preserves_hostname(self):
        request = self.prepare_request("http://example.com/")

        with patch.object(
            HTTPAdapter,
            "send",
            return_value="success"
        ):
            result = self.adapter.send(
                request,
                proxies={}
            )

        self.assertEqual(request.headers["Host"], "example.com")
        self.assertEqual(result, "success")

    def test_https_host_header_preserves_hostname(self):
        request = self.prepare_request("https://example.com/")

        with patch.object(
            HTTPAdapter,
            "send",
            return_value="success"
        ):
            self.adapter.send(
                request,
                proxies={}
            )

        self.assertEqual(request.headers["Host"], "example.com")

    def test_ipv6_host_header_uses_square_brackets(self):
        adapter = PinnedIPAdapter(
            hostname="2606:4700:4700::1111",
            pinned_ip="2606:4700:4700::1111"
        )

        try:
            request = self.prepare_request(
                "https://[2606:4700:4700::1111]/"
            )

            with patch.object(
                HTTPAdapter,
                "send",
                return_value="success"
            ):
                adapter.send(
                    request,
                    proxies={}
                )

            self.assertEqual(
                request.headers["Host"],
                "[2606:4700:4700::1111]"
            )
        finally:
            adapter.close()

    def test_custom_port_is_preserved_in_host_header(self):
        request = self.prepare_request(
            "https://example.com:8443/"
        )

        with patch.object(
            HTTPAdapter,
            "send",
            return_value="success"
        ):
            self.adapter.send(
                request,
                proxies={}
            )

        self.assertEqual(
            request.headers["Host"],
            "example.com:8443"
        )

    def test_private_and_reserved_ipv4_addresses_are_rejected(self):
        prohibited_ips = [
            "192.168.1.10",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0"
        ]

        for ip in prohibited_ips:
            with self.subTest(ip=ip):
                with self.assertRaises(ValueError):
                    PinnedIPAdapter("example.com", ip)

    def test_non_global_ipv6_addresses_are_rejected(self):
        prohibited_ips = [
            "::1",
            "fc00::1",
            "fe80::1"
        ]

        for ip in prohibited_ips:
            with self.subTest(ip=ip):
                with self.assertRaises(ValueError):
                    PinnedIPAdapter("example.com", ip)

    def test_send_rejects_mismatched_hostname(self):
        request = self.prepare_request(
            "https://malicious-example.com/"
        )

        with self.assertRaises(requests.exceptions.InvalidURL):
            self.adapter.send(
                request,
                proxies={}
            )

    def test_http_integration_preserves_hostname_and_connects_to_pinned_ip(self):
        RecordingHandler.last_host = None

        server = HTTPServer(
            ("127.0.0.1", 0),
            RecordingHandler
        )

        server_thread = Thread(
            target=server.serve_forever,
            daemon=True
        )

        session = requests.Session()
        session.trust_env = False
        response = None

        adapter = PinnedIPAdapter(
            hostname="example.com",
            pinned_ip="93.184.216.34"
        )
        session.mount("http://", adapter)

        original_connect = urllib3.util.connection.create_connection

        def redirect_connection(address, *args, **kwargs):
            self.assertEqual(address[0], "93.184.216.34")

            # Redirect only the underlying test socket to the local
            # HTTP server. The adapter must still request the pinned IP.
            return original_connect(
                ("127.0.0.1", address[1]),
                *args,
                **kwargs
            )

        try:
            server_thread.start()

            with patch(
                "urllib3.util.connection.create_connection",
                side_effect=redirect_connection
            ):
                response = session.get(
                    f"http://example.com:{server.server_port}/",
                    timeout=5
                )

            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.text,
                "PhishGuard integration test passed"
            )
            self.assertEqual(
                RecordingHandler.last_host,
                f"example.com:{server.server_port}"
            )

        finally:
            if response is not None:
                response.close()

            session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
