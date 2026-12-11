from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from preflight import check_dns, discover_addresses


class DNSPreflightTests(unittest.TestCase):
    def resolve(self, ipv4, ipv6):
        def lookup(domain, port, family):
            values = ipv4 if family == socket.AF_INET else ipv6
            if isinstance(values, Exception):
                raise values
            return [(family, socket.SOCK_STREAM, 6, '', (value, 0)) for value in values]
        return lookup

    def test_aaaa_blocks_installation(self):
        lookup = self.resolve(['192.0.2.10'], ['2001:db8::10'])
        with patch('preflight.socket.getaddrinfo', side_effect=lookup), self.assertRaisesRegex(ValueError, 'AAAA.*2001:db8::10'):
            check_dns('vpn.example.com', '192.0.2.10')

    def test_missing_aaaa_is_normal(self):
        for code in (socket.EAI_NONAME, socket.EAI_NODATA):
            lookup = self.resolve(['192.0.2.10'], socket.gaierror(code, 'test DNS answer'))
            with patch('preflight.socket.getaddrinfo', side_effect=lookup):
                check_dns('vpn.example.com', '192.0.2.10')

    def test_aaaa_lookup_failure_blocks_installation(self):
        lookup = self.resolve(['192.0.2.10'], socket.gaierror(socket.EAI_AGAIN, 'test DNS answer'))
        with patch('preflight.socket.getaddrinfo', side_effect=lookup), self.assertRaisesRegex(ValueError, 'Cannot resolve DNS AAAA'):
            check_dns('vpn.example.com', '192.0.2.10')

    def test_wrong_or_multiple_a_records_still_stop_installation(self):
        for addresses in (['192.0.2.11'], ['192.0.2.10', '192.0.2.11'], []):
            with patch('preflight.socket.getaddrinfo', side_effect=self.resolve(addresses, [])), self.assertRaises(ValueError):
                check_dns('vpn.example.com', '192.0.2.10')

    def test_detection_uses_dns_and_ignores_non_public_addresses(self):
        lookup = self.resolve(['8.8.8.8'], [])
        addresses = {'9.9.9.9', '8.8.8.8', '127.0.0.1', '10.0.0.1', '239.0.0.1'}
        with patch('preflight.socket.getaddrinfo', side_effect=lookup), patch('preflight.assigned_ipv4', return_value=addresses):
            self.assertEqual(discover_addresses('vpn.example.com'), ('8.8.8.8', '9.9.9.9'))

    def test_detection_requires_explicit_outbound_when_ambiguous(self):
        lookup = self.resolve(['8.8.8.8'], [])
        with patch('preflight.socket.getaddrinfo', side_effect=lookup), patch('preflight.assigned_ipv4', return_value={'8.8.8.8', '9.9.9.9', '1.1.1.1'}):
            with self.assertRaisesRegex(ValueError, 'Specify --outbound=IP'):
                discover_addresses('vpn.example.com')
            self.assertEqual(discover_addresses('vpn.example.com', outbound='1.1.1.1'), ('8.8.8.8', '1.1.1.1'))
            for invalid in ('8.8.8.8', '4.4.4.4'):
                with self.assertRaisesRegex(ValueError, 'another public IPv4'):
                    discover_addresses('vpn.example.com', outbound=invalid)

    def test_detection_rejects_dns_not_on_vps_and_missing_second_ip(self):
        lookup = self.resolve(['8.8.8.8'], [])
        with patch('preflight.socket.getaddrinfo', side_effect=lookup):
            with patch('preflight.assigned_ipv4', return_value={'9.9.9.9', '1.1.1.1'}), self.assertRaisesRegex(ValueError, 'not a public IPv4 assigned'):
                discover_addresses('vpn.example.com')
            with patch('preflight.assigned_ipv4', return_value={'8.8.8.8'}), self.assertRaisesRegex(ValueError, 'Assign a second public IPv4'):
                discover_addresses('vpn.example.com')
