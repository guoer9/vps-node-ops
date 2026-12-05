#!/usr/bin/env python3
"""External probe using an isolated Mihomo sidecar and read-only credentials.

Example (choose the copied server JSON appropriate to --kind):
  python3 ops/probe_mihomo.py --kind hysteria --port 28443 --seconds 300 \
      --credential-source vps-private/validation/hysteria-server.json --fresh

For a Hysteria canary, pass private files containing the Mihomo password value
and Salamander password with --hysteria-auth-file and --salamander-password-file.

SS2022 multi-user credentials are built as server-key:user-key. Configuration,
state, listeners and the process are private to this invocation. The existing
Clash profile, controller and running client are never accessed.
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile

if __package__:
    from . import probe_hysteria as probe
else:
    import probe_hysteria as probe


DEFAULT_BINARY = '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'


def read_private_value(path, error_code):
    try:
        value = Path(path).read_text().strip()
    except (OSError, UnicodeError):
        raise probe.ProbeError(error_code) from None
    if not value or '\n' in value or '\r' in value or len(value) > 4096:
        raise probe.ProbeError(error_code)
    return value


def build_proxy(kind, port, credential_source=None, username='mac',
                hysteria_auth_file=None, salamander_password_file=None):
    node = {'name': 'probe-only', 'server': probe.SERVER, 'port': port}
    if kind == 'hysteria':
        password = (
            read_private_value(hysteria_auth_file, 'credentials')
            if hysteria_auth_file
            else username + ':' + probe.load_password(credential_source, username)
        )
        proxy = {**node, 'type': 'hysteria2', 'password': password,
                 'sni': probe.SERVER, 'skip-cert-verify': False}
        if salamander_password_file:
            proxy.update({
                'obfs': 'salamander',
                'obfs-password': read_private_value(salamander_password_file, 'obfs_credentials'),
            })
        return proxy
    if hysteria_auth_file or salamander_password_file:
        raise probe.ProbeError('hysteria_options_kind')
    try:
        source = json.loads(Path(credential_source).read_text())
        candidates = source.get('servers', source.get('inbounds', [source]))
        candidates = [entry for entry in candidates if isinstance(entry, dict)
                      and isinstance(entry.get('method'), str)
                      and entry['method'].startswith('2022-') == (kind == 'ss2022')]
        matching_port = [entry for entry in candidates
                         if entry.get('server_port', entry.get('listen_port')) == port]
        if len(matching_port) == 1:
            selected = matching_port[0]
        elif len(candidates) == 1:
            selected = candidates[0]
        else:
            raise ValueError()
        password = selected['password']
        if not isinstance(password, str) or not password:
            raise ValueError()
        if kind == 'ss2022' and selected.get('users'):
            users = [user for user in selected['users'] if user.get('name') == username]
            if len(users) != 1 or not isinstance(users[0].get('password'), str) or not users[0]['password']:
                raise ValueError()
            password += ':' + users[0]['password']
        return {**node, 'type': 'ss', 'cipher': selected['method'],
                'password': password, 'udp': True}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise probe.ProbeError('credentials') from None


def build_config(node, socks_port):
    return {'socks-port': socks_port, 'port': 0, 'mixed-port': 0,
            'redir-port': 0, 'tproxy-port': 0, 'allow-lan': False,
            'bind-address': '127.0.0.1', 'mode': 'rule', 'log-level': 'silent',
            'ipv6': False, 'external-controller': '', 'tun': {'enable': False},
            'profile': {'store-selected': False, 'store-fake-ip': False},
            'proxies': [node], 'rules': ['MATCH,probe-only']}


@contextmanager
def sidecar(config, binary=DEFAULT_BINARY):
    with tempfile.TemporaryDirectory(prefix='vps-mihomo-probe-') as directory:
        path = Path(directory) / 'config.json'
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            os.fchmod(output.fileno(), 0o600)
            json.dump(config, output)
        try:
            process = subprocess.Popen([binary, '-d', directory, '-f', str(path)],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            raise probe.ProbeError('client_start') from None
        try:
            yield process
        finally:
            probe.stop_client(process)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', choices=('hysteria', 'ss2022', 'ss'), required=True)
    parser.add_argument('--port', type=probe.server_port, required=True)
    parser.add_argument('--seconds', type=probe.duration, default=0)
    parser.add_argument('--credential-source')
    parser.add_argument('--hysteria-auth-file', type=Path,
                        help='private file containing the complete Mihomo Hysteria password value')
    parser.add_argument('--salamander-password-file', type=Path,
                        help='private file containing the Hysteria Salamander password')
    parser.add_argument('--username', choices=('mac', 'phone', 'spare', 'shadowrocket'), default='mac')
    parser.add_argument('--fresh', action='store_true', help='check one new TCP stream after the hold')
    parser.add_argument('--binary', default=DEFAULT_BINARY)
    parser.add_argument('--stop-file', type=Path)
    args = parser.parse_args(argv)
    reporter = probe.Reporter()
    previous = signal.signal(signal.SIGTERM, probe.interrupt)
    error, interrupted = None, False
    try:
        node = build_proxy(
            args.kind, args.port, args.credential_source, args.username,
            hysteria_auth_file=args.hysteria_auth_file,
            salamander_password_file=args.salamander_password_file,
        )
        port = probe.free_port()
        with sidecar(build_config(node, port), args.binary) as process:
            probe.run_probe(process, port, args.seconds, args.fresh, reporter, args.stop_file)
    except probe.ProbeError as exc:
        error = str(exc)
    except KeyboardInterrupt:
        interrupted = True
    except Exception:
        error = 'internal_error'
    finally:
        signal.signal(signal.SIGTERM, previous)
    reporter.summary(error=error, interrupted=interrupted)
    return 130 if interrupted else int(error is not None or reporter.failures > 0)


if __name__ == '__main__':
    raise SystemExit(main())
