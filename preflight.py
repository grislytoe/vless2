#!/usr/bin/env python3
"""Read-only network preflight, including a source-bound external IPv4 check."""
import argparse
import http.client
import ipaddress
import json
import socket
import subprocess
import sys

from config import DEFAULTS, validate


def dns_addresses(domain, family):
    try:
        return {r[4][0] for r in socket.getaddrinfo(domain, None, family)}
    except socket.gaierror as exc:
        if exc.errno in (socket.EAI_NONAME, socket.EAI_NODATA):
            return set()
        record = 'A' if family == socket.AF_INET else 'AAAA'
        raise ValueError(f'Cannot resolve DNS {record} for {domain}: {exc}. Retry after checking DNS.') from exc


def dns_inbound(domain):
    answers = dns_addresses(domain, socket.AF_INET)
    if len(answers) != 1:
        found = ', '.join(sorted(answers)) or 'none'
        raise ValueError(f'{domain} needs exactly one DNS A pointing directly at the VPS; found {found}.')
    return next(iter(answers))


def check_dns(domain, inbound):
    actual = dns_inbound(domain)
    if actual != inbound:
        raise ValueError(f'DNS A for {domain} points to {actual}; expected {inbound}.')
    ipv6 = dns_addresses(domain, socket.AF_INET6)
    if ipv6:
        found = ', '.join(sorted(ipv6))
        raise ValueError(f'DNS returned AAAA for {domain}: {found}. Remove AAAA, disable CDN '
                         'proxying for this name and wait for DNS caches to expire before retrying.')


def assigned_ipv4():
    interfaces = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show'], text=True))
    return {entry['local'] for iface in interfaces for entry in iface.get('addr_info', [])}


def public_ipv4(value):
    address = ipaddress.IPv4Address(value)
    return address.is_global and not address.is_multicast and not address.is_reserved


def check_ip_mode(inbound, outbound, mode):
    if mode == 'single-ip' and inbound != outbound:
        raise ValueError('--single-ip uses the incoming IPv4 for outgoing traffic.')
    if mode == 'dual-ip' and inbound == outbound:
        raise ValueError('--dual-ip requires a separate outgoing IPv4.')


def discover_addresses(domain, inbound='', outbound='', mode='auto'):
    validate(dict(DEFAULTS, domain=domain))
    server_ips = {value for value in assigned_ipv4() if public_ipv4(value)}
    inbound = inbound or dns_inbound(domain)
    if inbound not in server_ips:
        raise ValueError(f'Incoming address {inbound} for {domain} is not a public IPv4 assigned on this VPS.')
    alternatives = server_ips - {inbound}
    if outbound:
        check_ip_mode(inbound, outbound, mode)
        if outbound not in server_ips:
            raise ValueError('The outbound address must be a public IPv4 assigned on this VPS.')
    elif mode == 'single-ip':
        outbound = inbound
    elif len(alternatives) == 1:
        outbound = next(iter(alternatives))
    elif alternatives:
        choices = ', '.join(sorted(alternatives))
        raise ValueError(f'Multiple outgoing IPv4 candidates: {choices}. Specify --outbound=IP.')
    elif mode == 'dual-ip':
        raise ValueError('--dual-ip requires a second public IPv4 assigned on this VPS.')
    else:
        outbound = inbound
    return inbound, outbound


def check(domain, inbound, outbound, mode='auto'):
    s = validate(dict(DEFAULTS, domain=domain, inbound_ip=inbound, outbound_ip=outbound))
    check_ip_mode(inbound, outbound, mode)
    for value in (inbound, outbound):
        if not public_ipv4(value):
            raise ValueError(f'{value} must be a public IPv4 address.')
    check_dns(domain, inbound)
    assigned = assigned_ipv4()
    if inbound not in assigned:
        raise ValueError(f'Incoming IPv4 {inbound} is not assigned on this VPS.')
    if outbound not in assigned:
        raise ValueError(f'Outgoing IPv4 {outbound} is not assigned on this VPS.')
    subprocess.run(['ip', '-4', 'route', 'get', '1.1.1.1', 'from', outbound], check=True)
    for host in ('api.ipify.org', 'checkip.amazonaws.com'):
        conn = http.client.HTTPSConnection(host, timeout=12, source_address=(outbound, 0))
        try:
            conn.request('GET', '/')
            response = conn.getresponse()
            actual = str(ipaddress.IPv4Address(response.read(128).decode().strip()))
            if response.status != 200:
                continue
        except (OSError, ValueError, http.client.HTTPException):
            continue
        finally:
            conn.close()
        if actual != s['outbound_ip']:
            raise ValueError(f'Actual outbound IPv4 is {actual}, expected {outbound}. Check provider NAT.')
        print(f'Source-bound external IPv4 confirmed: {actual}')
        return
    raise RuntimeError('Cannot verify the source-bound external IPv4.')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--domain', required=True)
    p.add_argument('--inbound', default='')
    p.add_argument('--outbound', default='')
    p.add_argument('--detect-addresses', action='store_true')
    p.add_argument('--ip-mode', choices=['auto', 'single-ip', 'dual-ip'], default='auto')
    a = p.parse_args()
    try:
        if a.detect_addresses:
            print(*discover_addresses(a.domain, a.inbound, a.outbound, a.ip_mode), sep='\n')
        else:
            check(a.domain, a.inbound, a.outbound, a.ip_mode)
    except (ValueError, RuntimeError, subprocess.CalledProcessError, OSError) as exc:
        p.exit(1, f'ERROR: {exc}\n')
