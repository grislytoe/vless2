from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from preflight import check, check_dns, discover_addresses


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
            self.assertEqual(discover_addresses('vpn.example.com', outbound='8.8.8.8'), ('8.8.8.8', '8.8.8.8'))
            for invalid in ('10.0.0.1', '4.4.4.4'):
                with self.assertRaisesRegex(ValueError, 'public IPv4 assigned'):
                    discover_addresses('vpn.example.com', outbound=invalid)

    def test_detection_rejects_dns_not_on_vps(self):
        lookup = self.resolve(['8.8.8.8'], [])
        with patch('preflight.socket.getaddrinfo', side_effect=lookup):
            with patch('preflight.assigned_ipv4', return_value={'9.9.9.9', '1.1.1.1'}), self.assertRaisesRegex(ValueError, 'not a public IPv4 assigned'):
                discover_addresses('vpn.example.com')

    def test_detection_reuses_only_public_address(self):
        lookup = self.resolve(['8.8.8.8'], [])
        with patch('preflight.socket.getaddrinfo', side_effect=lookup), patch('preflight.assigned_ipv4', return_value={'8.8.8.8', '10.0.0.1'}):
            self.assertEqual(discover_addresses('vpn.example.com'), ('8.8.8.8', '8.8.8.8'))

    @patch('preflight.dns_inbound', return_value='8.8.8.8')
    def test_explicit_modes_choose_different_egress_on_the_same_vps(self, _dns):
        domain = 'vpn.example.com'
        with patch('preflight.assigned_ipv4', return_value={'8.8.8.8', '9.9.9.9'}):
            self.assertEqual(discover_addresses(domain, mode='single-ip'), ('8.8.8.8', '8.8.8.8'))
            self.assertEqual(discover_addresses(domain, mode='dual-ip'), ('8.8.8.8', '9.9.9.9'))
            for mode, outbound in [('single-ip', '9.9.9.9'), ('dual-ip', '8.8.8.8')]:
                with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, f'--{mode}'):
                    discover_addresses(domain, outbound=outbound, mode=mode)
                with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, f'--{mode}'):
                    check(domain, '8.8.8.8', outbound, mode)

    @patch('preflight.dns_inbound', return_value='8.8.8.8')
    def test_explicit_dual_mode_requires_one_other_address_or_an_override(self, _dns):
        domain = 'vpn.example.com'
        with patch('preflight.assigned_ipv4', return_value={'8.8.8.8', '10.0.0.1'}):
            with self.assertRaisesRegex(ValueError, 'requires a second public IPv4'):
                discover_addresses(domain, mode='dual-ip')
        with patch('preflight.assigned_ipv4', return_value={'8.8.8.8', '9.9.9.9', '1.1.1.1'}):
            with self.assertRaisesRegex(ValueError, 'Specify --outbound=IP'):
                discover_addresses(domain, mode='dual-ip')
            self.assertEqual(discover_addresses(domain, outbound='1.1.1.1', mode='dual-ip'), ('8.8.8.8', '1.1.1.1'))

    def test_preflight_binds_and_validates_actual_egress_in_single_ip_mode(self):
        address = '8.8.8.8'
        with patch('preflight.check_dns') as dns, patch('preflight.assigned_ipv4', return_value={address}), \
                patch('preflight.subprocess.run') as route, patch('preflight.http.client.HTTPSConnection') as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'8.8.8.8\n'
            check('vpn.example.com', address, address)
            dns.assert_called_once_with('vpn.example.com', address)
            route.assert_called_once_with(['ip', '-4', 'route', 'get', '1.1.1.1', 'from', address], check=True)
            connect.assert_called_once_with('api.ipify.org', timeout=12, source_address=(address, 0))
            response.read.return_value = b'9.9.9.9\n'
            with self.assertRaisesRegex(ValueError, 'Actual outbound IPv4'):
                check('vpn.example.com', address, address)
            with self.assertRaisesRegex(ValueError, 'Outgoing IPv4.*not assigned'):
                check('vpn.example.com', address, '9.9.9.9')
