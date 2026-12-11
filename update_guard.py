"""Validate managed identity and enforce preservation across an in-place update."""
import argparse
import hashlib
import json
from pathlib import Path

from config import COVER_PATH, validate, validate_credentials, write
from admin import validate_clients


def capture(state=Path('/var/lib/vless-optimized'), auth=Path('/etc/vless-panel/admin.json'), cover=COVER_PATH):
    state, auth = Path(state), Path(auth)
    settings = validate(json.loads((state / 'settings.json').read_text()))
    credentials = validate_credentials(json.loads((state / 'credentials.json').read_text()))
    clients = validate_clients(json.loads((state / 'clients.json').read_text()))
    account = json.loads(auth.read_text())
    required = ('username', 'salt', 'password_hash', 'secret', 'domain', 'panel_path')
    if any(not isinstance(account.get(k), str) or not account[k] for k in required):
        raise ValueError('Incomplete admin credentials; update refused.')
    if any(account[k] != settings.get(k) for k in ('domain', 'panel_path')):
        raise ValueError('Panel identity differs from server settings.')
    cover_hash = None
    try:
        with Path(cover).open('rb') as file:
            digest = hashlib.sha256()
            for block in iter(lambda: file.read(65536), b''):
                digest.update(block)
            cover_hash = digest.hexdigest()
    except FileNotFoundError:
        pass
    return dict(settings=settings, credentials=credentials, clients=clients, account=account, cover_hash=cover_hash)


def verify(before, after, single_ip=False):
    expected = before['settings'].copy()
    if single_ip:
        expected['outbound_ip'] = expected['inbound_ip']
    for key, value in expected.items():
        if after['settings'].get(key) != value:
            raise ValueError('Update changed an existing server setting; rolling back.')
    for key in ('credentials', 'clients', 'account'):
        if before[key] != after[key]:
            raise ValueError('Update changed protected user data; rolling back.')
    if before.get('cover_hash') is not None and before['cover_hash'] != after.get('cover_hash'):
        raise ValueError('Update changed the public HTML page; rolling back.')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['parameters', 'capture', 'verify'])
    parser.add_argument('--snapshot', type=Path)
    parser.add_argument('--single-ip', action='store_true')
    args = parser.parse_args()
    current = capture()
    if args.command == 'parameters':
        print('\n'.join(current['settings'][k] for k in ('domain', 'inbound_ip', 'outbound_ip')))
    elif args.command == 'capture':
        if args.snapshot is None:
            parser.error('--snapshot required')
        write(args.snapshot, current)
    else:
        if args.snapshot is None:
            parser.error('--snapshot required')
        verify(json.loads(args.snapshot.read_text()), current, single_ip=args.single_ip)
        print('Verified: clients, revoked states, VPN identity, panel credentials and public HTML preserved.')


if __name__ == '__main__':
    main()
