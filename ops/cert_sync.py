"""Publish the Hysteria DNS certificate through an atomic, versioned TLS symlink.

Run as root. Consumers use ROOT/current/tls.crt and ROOT/current/tls.key.
Each generation is immutable; all previous generations are retained. This
helper only publishes files and never controls the consuming process.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import grp
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_ROOT = Path('/var/lib/vps-node/tls')
DEFAULT_HOST = 'reality.node.example'
DEFAULT_SOURCE = Path('/etc/letsencrypt/live/reality.node.example')
DEFAULT_CERTIFICATE_NAME = 'fullchain.pem'
DEFAULT_PRIVATE_KEY_NAME = 'privkey.pem'
DEFAULT_STATE_FILE = Path('/var/lib/vps-node/state.json')
DEFAULT_GROUP = 'vps-hysteria'
MIN_VALID_SECONDS = 24 * 60 * 60


class CertSyncError(ValueError):
    """An input cannot safely be published."""


def _openssl(arguments, data, error):
    # Capture diagnostics too: neither malformed inputs nor private keys should
    # reach stdout/stderr, and encrypted keys must never prompt a timer job.
    try:
        result = subprocess.run(
            ['openssl', *arguments], input=data, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CertSyncError(error) from None
    if result.returncode:
        raise CertSyncError(error)
    return result.stdout


def _validate(cert, key, host):
    _openssl(
        ['x509', '-noout', '-checkend', str(MIN_VALID_SECONDS)], cert,
        'Certificate must remain valid for more than 24 hours',
    )
    dates = _openssl(['x509', '-noout', '-dates'], cert, 'Invalid certificate dates')
    try:
        fields = dict(line.split('=', 1) for line in dates.decode('ascii').splitlines())
        starts = ssl.cert_time_to_seconds(fields['notBefore'])
        expires = ssl.cert_time_to_seconds(fields['notAfter'])
    except (KeyError, ValueError, UnicodeError):
        raise CertSyncError('Invalid certificate dates') from None
    now = time.time()
    if starts > now:
        raise CertSyncError('Certificate is not valid yet')
    if expires <= now + MIN_VALID_SECONDS:
        raise CertSyncError('Certificate must remain valid for more than 24 hours')
    san = _openssl(
        ['x509', '-noout', '-ext', 'subjectAltName'], cert,
        'Certificate subjectAltName is unavailable',
    ).decode('ascii', errors='replace')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        dns_names = re.findall(r'(?<![A-Za-z0-9-])DNS:([^,\s]+)', san)
        if host.lower() not in {name.lower() for name in dns_names}:
            raise CertSyncError('Certificate DNS SAN does not match the host')
        match = _openssl(
            ['x509', '-noout', '-checkhost', host], cert,
            'Certificate DNS SAN check failed (openssl x509 -checkhost is required)',
        )
        if b'does match certificate' not in match:
            raise CertSyncError('Certificate DNS SAN does not match the host')
    else:
        ip_addresses = re.findall(r'(?<![A-Za-z0-9])IP Address:([^,\s]+)', san)
        try:
            matches_san = any(ipaddress.ip_address(value) == address for value in ip_addresses)
        except ValueError:
            matches_san = False
        if not matches_san:
            raise CertSyncError('Certificate IP SAN does not match the host')
        match = _openssl(
            ['x509', '-noout', '-checkip', host], cert,
            'Certificate IP SAN check failed (openssl x509 -checkip is required)',
        )
        if b'does match certificate' not in match:
            raise CertSyncError('Certificate IP SAN does not match the host')
    public_cert = _openssl(['x509', '-noout', '-pubkey'], cert, 'Invalid certificate')
    public_cert = _openssl(
        ['pkey', '-pubin', '-outform', 'DER'], public_cert,
        'Invalid certificate public key',
    )
    public_key = _openssl(
        ['pkey', '-passin', 'pass:', '-pubout', '-outform', 'DER'], key,
        'Invalid or encrypted private key',
    )
    if public_cert != public_key:
        raise CertSyncError('Certificate and private key do not match')
    der = _openssl(['x509', '-outform', 'DER'], cert, 'Invalid certificate')
    return {
        'changed': False,
        'fingerprint': hashlib.sha256(der).hexdigest(),
        'expires_at': datetime.fromtimestamp(expires, timezone.utc).isoformat().replace('+00:00', 'Z'),
    }


def _group_id(group):
    try:
        gid = int(group) if isinstance(group, int) or str(group).isdecimal() else grp.getgrnam(group).gr_gid
        if gid < 0:
            raise ValueError
        return gid
    except (KeyError, TypeError, ValueError):
        raise CertSyncError('Unknown or invalid TLS group') from None


def _current_matches(root, fingerprint, key):
    try:
        current = root / 'current'
        if not current.is_symlink():
            return False
        # Pin a single generation while comparing; never follow current twice.
        generation = current.resolve(strict=True)
        if generation.parent != root.resolve() or (generation / 'tls.key').read_bytes() != key:
            return False
        der = _openssl(
            ['x509', '-outform', 'DER'], (generation / 'tls.crt').read_bytes(),
            'Invalid current certificate',
        )
        return hashlib.sha256(der).hexdigest() == fingerprint
    except (CertSyncError, OSError, RuntimeError):
        return False


def _write_file(path, data, gid):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.chown(path, 0, gid)
    os.chmod(path, 0o640)


def _validate_host(host):
    if not isinstance(host, str) or not host or len(host) > 253:
        raise CertSyncError('Host must be an IP address or DNS name')
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    label = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    if not re.fullmatch(rf'{label}(?:\.{label})*', host):
        raise CertSyncError('Host must be an IP address or DNS name')


def _validate_source_name(name, label):
    if (not isinstance(name, str) or not name or name in ('.', '..')
            or Path(name).name != name or any(ord(char) < 0x21 for char in name)):
        raise CertSyncError(f'{label} is invalid')


def _hysteria_service_units(state_file):
    try:
        state = json.loads(Path(state_file).read_text())
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise CertSyncError('Node release state cannot be read safely') from None
    versions = set(state.get('canaries', {}))
    if state.get('active'):
        versions.add(state['active'])
    releases = state.get('releases', {})
    units = []
    for version in sorted(versions):
        if not isinstance(version, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', version):
            raise CertSyncError('Node release state contains an invalid version')
        candidate = releases.get(version)
        if candidate is None:
            candidate_path = Path(state_file).parent / f'{version}.candidate.json'
            try:
                candidate = json.loads(candidate_path.read_text())
            except FileNotFoundError:
                continue
            except (OSError, UnicodeError, json.JSONDecodeError):
                raise CertSyncError('Node canary state cannot be read safely') from None
        if candidate.get('hysteria', {}).get('enabled'):
            unit = f'vps-node-hysteria-{version}.service'
            result = subprocess.run(
                ['systemctl', 'is-active', '--quiet', unit],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15, check=False,
            )
            if result.returncode == 0:
                units.append(unit)
    return units


def _restore_current(root, target):
    current = root / 'current'
    if target is None:
        current.unlink(missing_ok=True)
        return
    resolved = (root / target).resolve(strict=True)
    if resolved.parent != root.resolve():
        raise CertSyncError('Previous TLS generation is outside the TLS root')
    temporary = root / f'.restore-{os.getpid()}-{time.time_ns()}'
    try:
        temporary.symlink_to(target, target_is_directory=True)
        os.replace(temporary, current)
    finally:
        temporary.unlink(missing_ok=True)


def sync_cert(*, root=DEFAULT_ROOT, source=DEFAULT_SOURCE,
              host=DEFAULT_HOST, group=DEFAULT_GROUP,
              certificate_name=DEFAULT_CERTIFICATE_NAME,
              private_key_name=DEFAULT_PRIVATE_KEY_NAME,
              restart_active=False, state_file=DEFAULT_STATE_FILE):
    """Validate and publish a frozen certificate pair; return public metadata.

    Source filenames are explicit because Certbot uses fullchain.pem and
    privkey.pem. ``group`` accepts a group name or numeric GID. Invalid input
    raises CertSyncError without changing the active symlink.
    """
    _validate_host(host)
    _validate_source_name(certificate_name, 'Certificate filename')
    _validate_source_name(private_key_name, 'Private key filename')
    gid = _group_id(group)
    root, source = Path(root), Path(source)
    # Read each input once. Validation and publication use the same snapshot,
    # even if Certbot rotates its live symlinks while validation is running.
    cert = (source / certificate_name).read_bytes()
    key = (source / private_key_name).read_bytes()
    result = _validate(cert, key, host)
    services = _hysteria_service_units(state_file) if restart_active else []
    if root.is_symlink():
        raise CertSyncError('TLS root must be a directory, not a symlink')
    if _current_matches(root, result['fingerprint'], key):
        return result
    current = root / 'current'
    if current.exists() and not current.is_symlink():
        raise CertSyncError('TLS current must be a symlink')
    previous_target = os.readlink(current) if current.is_symlink() else None

    root.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(root, 0, gid)
    os.chmod(root, 0o750)
    staging = Path(tempfile.mkdtemp(prefix='.staging-', dir=root))
    suffix = staging.name[len('.staging-'):]
    generation = root / f'{result["fingerprint"]}-{suffix}'
    temporary_link = root / f'.current-{suffix}'
    published = False
    generation_created = False
    try:
        # Staging stays private (0700) until both files are ready.
        _write_file(staging / 'tls.crt', cert, gid)
        _write_file(staging / 'tls.key', key, gid)
        os.chown(staging, 0, gid)
        os.chmod(staging, 0o750)
        staging.rename(generation)
        generation_created = True
        temporary_link.symlink_to(generation.name, target_is_directory=True)
        os.replace(temporary_link, current)
        published = True
    finally:
        temporary_link.unlink(missing_ok=True)
        if staging.exists():
            shutil.rmtree(staging)
        if generation_created and not published:
            shutil.rmtree(generation)
    try:
        attempted = []
        for unit in services:
            attempted.append(unit)
            subprocess.run(
                ['systemctl', 'restart', unit],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=60, check=True,
            )
    except (OSError, subprocess.SubprocessError):
        try:
            _restore_current(root, previous_target)
            for unit in attempted:
                subprocess.run(
                    ['systemctl', 'restart', unit],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=60, check=True,
                )
        except (OSError, CertSyncError, subprocess.SubprocessError):
            raise CertSyncError(
                'Hysteria certificate reload failed and rollback was incomplete',
            ) from None
        raise CertSyncError(
            'Hysteria certificate reload failed; the previous certificate was restored',
        ) from None
    result['changed'] = True
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=DEFAULT_ROOT)
    parser.add_argument('--source', type=Path, default=DEFAULT_SOURCE)
    parser.add_argument('--host', default=DEFAULT_HOST)
    parser.add_argument('--group', default=DEFAULT_GROUP, help='TLS group name or numeric GID')
    parser.add_argument('--certificate-name', default=DEFAULT_CERTIFICATE_NAME)
    parser.add_argument('--private-key-name', default=DEFAULT_PRIVATE_KEY_NAME)
    parser.add_argument('--restart-active', action='store_true')
    args = parser.parse_args(argv)
    try:
        result = sync_cert(
            root=args.root, source=args.source, host=args.host, group=args.group,
            certificate_name=args.certificate_name,
            private_key_name=args.private_key_name,
            restart_active=args.restart_active,
        )
    except (CertSyncError, OSError) as error:
        print(f'cert_sync: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
