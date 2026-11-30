import unittest

from unittest.mock import patch

import requests

from requests.adapters import HTTPAdapter

from app.engines.secure_transport import PinnedIPAdapter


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
        request = self.prepare_request(
            "http://example.com/"
        )

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        self.assertEqual(pool.host, "93.184.216.34")

    def test_https_connection_uses_pinned_ip(self):
        request = self.prepare_request(
            "https://example.com/"
        )

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        self.assertEqual(pool.host, "93.184.216.34")

        self.assertEqual(
            pool.assert_hostname,
            "example.com"
        )
    
    def test_socket_connects_to_pinned_ip(self):
        request = self.prepare_request(
            "https://example.com/"
        )

        pool = self.adapter.get_connection_with_tls_context(
            request,
            verify=True,
            proxies={}
        )

        connection = pool._new_conn()

        with patch(
            "urllib3.connection.connection.create_connection"
        ) as mock_connect:

            connection._new_conn()

            mock_connect.assert_called_once()

            address = mock_connect.call_args.args[0]

            self.assertEqual(
                address[0],
                "93.184.216.34"
            )
    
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
        request = self.prepare_request(
            "https://example.com/"
        )

        with self.assertRaises(requests.exceptions.RequestException):
            self.adapter.get_connection_with_tls_context(
                request,
                verify=True,
                proxies={"https": "http://127.0.0.1:8080"}
            )

    def test_http_host_header_preserves_hostname(self):
        request = self.prepare_request(
            "http://example.com/"
        )

        with patch.object(
            HTTPAdapter,
            "send",
            return_value="success"
        ):
            result = self.adapter.send(
                request,
                proxies={}
            )

        self.assertEqual(
            request.headers["Host"],
            "example.com"
        )

        self.assertEqual(result, "success")

    def test_https_host_header_preserves_hostname(self):
        request = self.prepare_request(
            "https://example.com/"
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
            "example.com"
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

if __name__ == "__main__":
    unittest.main()