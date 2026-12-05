#!/usr/bin/env python3
"""Versioned single-host proxy releases using systemd and conntrack-preserving DNAT."""
import argparse
import base64
import binascii
from contextlib import contextmanager
import copy
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parent))
from node_target import load_node_target

ROOT = Path('/var/lib/vps-node')
RELEASES = Path('/opt/vps-node/releases')
CONFIG = Path('/etc/vps-node')
NODE_TARGET = load_node_target()
HOST = NODE_TARGET['node']['ipv4']
DB = Path('/var/lib/vps-guests/accounts.sqlite3')
DEFAULT_HYSTERIA_PUBLIC_PORT = 28443
DEFAULT_HYSTERIA_LEGACY_PUBLIC_PORT = 8443
DEFAULT_HYSTERIA_TLS_NAME = 'reality.node.example'
HYSTERIA_VERSION = 'v2.14.0'
HYSTERIA_SHA256 = 'fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2'
DEFAULT_VLESS_PUBLIC_PORT = 28443
DEFAULT_SHADOWSOCKS_PUBLIC_PORT_OFFSET = 0
DEFAULT_SHADOWSOCKS_LEGACY_PUBLIC_PORTS = 'all'
XHTTP_MODES = ('auto', 'packet-up', 'stream-up', 'stream-one')
XRAY_CORE = Path('/opt/vps-node/cores/vps-xray')
XRAY_CORE_SHA256 = Path('/opt/vps-node/cores/vps-xray.sha256')
XRAY_CORE_VERSION = Path('/opt/vps-node/cores/vps-xray.version')
HYSTERIA_CORE = Path('/opt/vps-node/cores/vps-hysteria')
HYSTERIA_CORE_SHA256 = Path('/opt/vps-node/cores/vps-hysteria.sha256')
HYSTERIA_CORE_VERSION = Path('/opt/vps-node/cores/vps-hysteria.version')
HYSTERIA_API_KEY = Path('/etc/vps-hysteria/api-key')
OBSERVER = Path('/usr/local/lib/vps-node/observe.py')
PUBLIC_PORT_KEYS = {
    'VPS_HYSTERIA_PUBLIC_PORT',
    'VPS_HYSTERIA_LEGACY_PUBLIC_PORT',
    'VPS_SHADOWSOCKS_PUBLIC_PORT_OFFSET',
    'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS',
}
def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def atomic_json(path, value, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.tmp')
    with temp.open('w') as output:
        os.fchmod(output.fileno(), mode)
        json.dump(value, output, indent=2)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    os.replace(temp, path)


def atomic_text(path, value, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.tmp')
    with temp.open('w') as output:
        os.fchmod(output.fileno(), mode)
        output.write(value)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    os.replace(temp, path)


def sync_tunnel_origin(release, *, restart_service=True):
    """Keep the stable Cloudflare Tunnel origin bound to the active WSS release."""
    marker = CONFIG / 'tunnel-origin-enabled'
    websocket_settings = release.get('websocket', {}) if release else {}
    vless_settings = release.get('vless', {}) if release else {}
    websocket = bool(
        websocket_settings.get('enabled')
        or vless_settings.get('enabled') and vless_settings.get('transport') == 'ws'
    )
    if websocket:
        atomic_text(marker, 'enabled', 0o600)
        run(['systemctl', 'enable', '--now', 'vps-tunnel-origin.socket'])
        if restart_service:
            run(['systemctl', 'restart', 'vps-tunnel-origin.service'])
    elif marker.exists():
        run(['systemctl', 'disable', '--now', 'vps-tunnel-origin.socket'])
        marker.unlink()


def read_json(path, fallback=None):
    return json.loads(path.read_text()) if path.exists() else fallback


def public_port_settings():
    """Read the small non-secret public-port policy, if it exists."""
    values = {}
    path = CONFIG / 'public.env'
    try:
        lines = path.read_text().splitlines()
    except OSError:
        lines = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key in PUBLIC_PORT_KEYS:
            values[key] = value
    return values


def configured_port(name, default, *, allow_disabled=False):
    value = os.environ.get(name, public_port_settings().get(name, str(default))).strip()
    if allow_disabled and value.lower() in ('', 'none', 'off', 'disabled'):
        return None
    try:
        port = int(value)
    except ValueError:
        raise ValueError(f'{name} must be a numeric TCP/UDP port') from None
    if not 1 <= port <= 65535:
        raise ValueError(f'{name} must be between 1 and 65535')
    return port


def configured_offset(name, default):
    value = os.environ.get(name, public_port_settings().get(name, str(default))).strip()
    try:
        offset = int(value)
    except ValueError:
        raise ValueError(f'{name} must be a numeric port offset') from None
    if not 0 <= offset <= 65535:
        raise ValueError(f'{name} must be between 0 and 65535')
    return offset


def configured_port_list(name, default='all'):
    value = os.environ.get(name, public_port_settings().get(name, default)).strip()
    if value.lower() in ('', 'all', 'default', '*'):
        return None
    if value.lower() in ('none', 'off', 'disabled'):
        return ()
    ports = []
    for item in value.split(','):
        try:
            port = int(item.strip())
        except ValueError:
            raise ValueError(f'{name} must be a comma-separated port list') from None
        if not 1 <= port <= 65535:
            raise ValueError(f'{name} contains a port outside 1..65535')
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def parse_port_range(value, *, label='UDP port range'):
    if isinstance(value, bool):
        raise ValueError(f'{label} is invalid')
    if type(value) is int:
        parts = (value, value)
    elif isinstance(value, str):
        match = re.fullmatch(r'\s*(\d+)(?:\s*-\s*(\d+))?\s*', value)
        if not match:
            raise ValueError(f'{label} must be a port or inclusive range')
        parts = (int(match.group(1)), int(match.group(2) or match.group(1)))
    else:
        try:
            ports = tuple(value)
        except TypeError:
            raise ValueError(f'{label} is invalid') from None
        if not ports or any(type(port) is not int for port in ports):
            raise ValueError(f'{label} is invalid')
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError(f'{label} contains a port outside 1..65535')
        if len(ports) > 256 or len(set(ports)) != len(ports):
            raise ValueError(f'{label} is too large or contains duplicates')
        return ports
    start, end = parts
    if not (1 <= start <= end <= 65535):
        raise ValueError(f'{label} must be within 1..65535 and ascending')
    if end - start >= 256:
        raise ValueError(f'{label} may contain at most 256 ports')
    return tuple(range(start, end + 1))


def hysteria_public_ports():
    primary = configured_port('VPS_HYSTERIA_PUBLIC_PORT', DEFAULT_HYSTERIA_PUBLIC_PORT)
    legacy = configured_port(
        'VPS_HYSTERIA_LEGACY_PUBLIC_PORT', DEFAULT_HYSTERIA_LEGACY_PUBLIC_PORT,
        allow_disabled=True,
    )
    ports = [port for port in (legacy, primary) if port is not None]
    return tuple(dict.fromkeys(ports))


def hysteria_public_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError('Hysteria public port must be numeric') from None
    if not 1 <= port <= 65535:
        raise ValueError('Hysteria public port must be between 1 and 65535')
    return port


def read_secret(path):
    try:
        value = Path(path).read_text().strip()
    except (OSError, UnicodeError):
        raise ValueError('Hysteria obfs password file is unreadable') from None
    if not value or '\n' in value or '\r' in value or len(value) > 4096:
        raise ValueError('Hysteria obfs password file is invalid')
    return value


def hysteria_api_key():
    path = HYSTERIA_API_KEY
    if path.is_symlink():
        raise ValueError('Hysteria API credential path is unsafe')
    try:
        return read_secret(path)
    except ValueError:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        value = secrets.token_urlsafe(32)
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return read_secret(path)
        with os.fdopen(descriptor, 'w') as output:
            output.write(value + '\n')
            output.flush()
            os.fsync(output.fileno())
        os.chmod(path, 0o600)
        return value


def hysteria_release_settings(*, canary=False, public_port=None,
                              public_ports=None, salamander_password_file=None):
    if canary and public_port is None and public_ports is None:
        raise ValueError('Hysteria canary requires an explicit public port or range')
    if canary and salamander_password_file is None:
        raise ValueError('Hysteria canary requires a Salamander password file')
    if not canary and (public_port is not None or salamander_password_file is not None):
        raise ValueError('Hysteria canary options require --canary')
    if salamander_password_file is not None:
        read_secret(salamander_password_file)
    if public_ports is not None and public_port is not None:
        raise ValueError('Hysteria accepts either one public port or a port range')
    selected_ports = (
        (hysteria_public_port(public_port),) if public_port is not None
        else parse_port_range(public_ports) if public_ports is not None
        else hysteria_public_ports()
    )
    return {
        'canary': canary,
        'public_ports': selected_ports,
        'obfs': 'salamander' if salamander_password_file is not None else None,
        'password_file': str(Path(salamander_password_file)) if salamander_password_file is not None else None,
    }


def vless_public_port(value):
    if isinstance(value, bool):
        raise ValueError('VLESS public port must be numeric')
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError('VLESS public port must be numeric') from None
    if not 1 <= port <= 65535:
        raise ValueError('VLESS public port must be between 1 and 65535')
    if port in (22, 80, 443):
        raise ValueError('VLESS public port conflicts with SSH, HTTP, or HTTPS')
    return port


def read_reality_settings(path):
    try:
        settings_path = Path(path)
        metadata = settings_path.stat()
        if metadata.st_mode & 0o077:
            raise ValueError
        if os.geteuid() == 0 and metadata.st_uid != 0:
            raise ValueError
        value = json.loads(settings_path.read_text())
    except (OSError, UnicodeError, ValueError):
        raise ValueError('REALITY settings file is unreadable or insecure') from None
    if not isinstance(value, dict):
        raise ValueError('REALITY settings must be an object')

    def text_value(*names):
        for name in names:
            item = value.get(name)
            if isinstance(item, str) and item.strip():
                return item.strip()
        return None

    server_names = value.get('serverNames') or value.get('server_names') or ()
    if isinstance(server_names, str):
        server_names = [server_names]
    if not isinstance(server_names, (list, tuple)):
        server_names = ()
    sni = text_value('sni', 'serverName') or next(
        (item.strip() for item in server_names if isinstance(item, str) and item.strip()), None,
    )
    settings = {
        'private_key': text_value('privateKey', 'private_key'),
        'public_key': text_value('publicKey', 'public_key'),
        'short_id': text_value('shortId', 'short_id'),
        'sni': sni,
        'dest': text_value('dest', 'destination'),
    }
    if any(value is None for value in settings.values()):
        raise ValueError('REALITY settings are incomplete')
    if not re.fullmatch(r'[0-9a-fA-F]{1,32}', settings['short_id']):
        raise ValueError('REALITY short ID is invalid')
    key_pattern = r'[A-Za-z0-9_-]{43}'
    if not all(re.fullmatch(key_pattern, settings[name]) for name in ('private_key', 'public_key')):
        raise ValueError('REALITY key material is invalid')
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        private_bytes = base64.urlsafe_b64decode(settings['private_key'] + '=')
        public_bytes = base64.urlsafe_b64decode(settings['public_key'] + '=')
        derived_public = X25519PrivateKey.from_private_bytes(private_bytes).public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    except ImportError:
        raise ValueError('REALITY key validation requires cryptography') from None
    except (binascii.Error, ValueError):
        raise ValueError('REALITY key material is invalid') from None
    if len(private_bytes) != 32 or public_bytes != derived_public:
        raise ValueError('REALITY public key does not match private key')
    return settings


def public_vless_settings(settings):
    return {key: settings[key] for key in ('public_key', 'short_id', 'sni', 'dest')}


def websocket_release_settings(hostname, path):
    if not isinstance(hostname, str):
        raise ValueError('WebSocket hostname is invalid')
    hostname = hostname.strip().lower()
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    labels = hostname.split('.')
    if (len(hostname) > 253 or len(labels) < 2
            or any(not re.fullmatch(label, item) for item in labels[:-1])
            or not re.fullmatch(r'[a-z]{2,63}', labels[-1])):
        raise ValueError('WebSocket hostname must be a DNS hostname')
    if (not isinstance(path, str) or not path.startswith('/') or len(path) > 1024
            or any(ord(char) < 0x21 or ord(char) > 0x7e for char in path)
            or any(char in path for char in '?#\\')):
        raise ValueError('WebSocket path is invalid')
    return {
        'enabled': True,
        'transport': 'ws',
        'hostname': hostname,
        'path': path,
        'port': 443,
    }


def vless_release_settings(*, public_port=None, reality_settings_file=None,
                           transport='tcp', xhttp_path='/', xhttp_mode='auto'):
    if public_port is None and reality_settings_file is None:
        return None
    if public_port is None or reality_settings_file is None:
        raise ValueError('VLESS requires a public port and REALITY settings file')
    if transport not in ('tcp', 'xhttp'):
        raise ValueError('VLESS transport is unsupported')
    settings = read_reality_settings(reality_settings_file)
    result = {
        'enabled': True,
        'public_port': vless_public_port(public_port),
        **public_vless_settings(settings),
    }
    if transport == 'xhttp':
        if (not isinstance(xhttp_path, str) or not xhttp_path.startswith('/')
                or len(xhttp_path) > 1024
                or any(ord(char) < 0x21 or ord(char) > 0x7e for char in xhttp_path)
                or any(char in xhttp_path for char in '?#\\')):
            raise ValueError('XHTTP path is invalid')
        if xhttp_mode not in XHTTP_MODES:
            raise ValueError('XHTTP mode is invalid')
        result.update({
            'transport': 'xhttp',
            'xhttp_path': xhttp_path,
            'xhttp_mode': xhttp_mode,
        })
    return result


def verify_xray_core():
    try:
        digest = XRAY_CORE_SHA256.read_text().split()[0].lower()
        version = XRAY_CORE_VERSION.read_text().strip()
    except (OSError, IndexError, UnicodeError):
        raise ValueError('pinned Xray version or checksum is missing') from None
    if not XRAY_CORE.is_file() or not os.access(XRAY_CORE, os.X_OK):
        raise ValueError('pinned Xray binary is missing or not executable')
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('pinned Xray checksum is invalid')
    if not version or len(version) > 64 or any(not char.isprintable() for char in version):
        raise ValueError('pinned Xray version is invalid')
    actual = hashlib.sha256(XRAY_CORE.read_bytes()).hexdigest()
    if actual != digest:
        raise ValueError('pinned Xray checksum mismatch')
    try:
        pwd.getpwnam('vps-xray')
        grp.getgrnam('vps-xray')
    except KeyError:
        raise ValueError('persistent Xray service identity is missing; rerun bootstrap') from None
    return {'version': version, 'sha256': digest}


def verify_hysteria_core():
    try:
        digest = HYSTERIA_CORE_SHA256.read_text().split()[0].lower()
        version = HYSTERIA_CORE_VERSION.read_text().strip()
    except (OSError, IndexError, UnicodeError):
        raise ValueError('pinned Hysteria version or checksum is missing') from None
    if not HYSTERIA_CORE.is_file() or not os.access(HYSTERIA_CORE, os.X_OK):
        raise ValueError('pinned Hysteria binary is missing or not executable')
    if digest != HYSTERIA_SHA256 or version != HYSTERIA_VERSION:
        raise ValueError('pinned Hysteria version or checksum is not approved')
    if hashlib.sha256(HYSTERIA_CORE.read_bytes()).hexdigest() != digest:
        raise ValueError('pinned Hysteria checksum mismatch')
    try:
        pwd.getpwnam('vps-hysteria')
        grp.getgrnam('vps-hysteria')
    except KeyError:
        raise ValueError('persistent Hysteria service identity is missing; rerun bootstrap') from None
    return {'version': version, 'sha256': digest}


def vless_endpoint_settings(name, *, public_port, reality_settings_file,
                            xhttp_path='/', xhttp_mode='auto'):
    if name not in ('xhttp', 'vision'):
        raise ValueError('VLESS endpoint name is unsupported')
    settings = read_reality_settings(reality_settings_file)
    endpoint = {
        'name': name,
        'transport': 'xhttp' if name == 'xhttp' else 'tcp',
        'flow': None if name == 'xhttp' else 'xtls-rprx-vision',
        'public_port': vless_public_port(public_port),
        **public_vless_settings(settings),
    }
    if name == 'xhttp':
        if (not isinstance(xhttp_path, str) or not xhttp_path.startswith('/')
                or len(xhttp_path) > 1024
                or any(ord(char) < 0x21 or ord(char) > 0x7e for char in xhttp_path)
                or any(char in xhttp_path for char in '?#\\')):
            raise ValueError('XHTTP path is invalid')
        if xhttp_mode not in XHTTP_MODES:
            raise ValueError('XHTTP mode is invalid')
        endpoint.update({'xhttp_path': xhttp_path, 'xhttp_mode': xhttp_mode})
    return endpoint


def build_xray_config(accounts, backend_port, reality, api_port, *, websocket=None,
                      reality_transport='tcp', xhttp_backend_port=None,
                      xhttp_path='/', xhttp_mode='auto', vless_endpoints=None):
    if reality is None and websocket is None:
        raise ValueError('Xray requires at least one VLESS transport')
    if reality is not None and reality_transport not in ('tcp', 'xhttp'):
        raise ValueError('VLESS transport is unsupported')
    if vless_endpoints is not None and reality is None:
        raise ValueError('named VLESS endpoints require REALITY settings')

    proxy_inbounds = []
    if websocket is not None:
        proxy_inbounds.append({
            'listen': '127.0.0.1',
            'port': backend_port,
            'protocol': 'vless',
            'settings': {
                'clients': xray_client_entries(accounts, flow=None),
                'decryption': 'none',
            },
            'streamSettings': {
                'network': 'ws',
                'security': 'none',
                'wsSettings': {
                    'path': websocket['path'],
                    'heartbeatPeriod': 30,
                },
            },
        })
    endpoints = vless_endpoints
    if endpoints is None and reality is not None:
        network = 'xhttp' if reality_transport == 'xhttp' else 'tcp'
        endpoints = [{
            'name': 'xhttp' if network == 'xhttp' else 'vision',
            'transport': network,
            'backend': xhttp_backend_port if xhttp_backend_port is not None else backend_port,
            'xhttp_path': xhttp_path,
            'xhttp_mode': xhttp_mode,
        }]
    for endpoint in endpoints or ():
        network = endpoint['transport']
        reality_inbound = {
            'listen': '0.0.0.0',
            'port': endpoint.get('backend', backend_port),
            'protocol': 'vless',
            'settings': {
                'clients': xray_client_entries(
                    accounts, flow=None if network == 'xhttp' else 'xtls-rprx-vision',
                ),
                'decryption': 'none',
            },
            'streamSettings': {
                'network': network,
                'security': 'reality',
                'realitySettings': {
                    'show': False,
                    'target': reality['dest'],
                    'xver': 0,
                    'serverNames': [reality['sni']],
                    'privateKey': reality['private_key'],
                    'shortIds': [reality['short_id']],
                },
            },
        }
        if network == 'xhttp':
            reality_inbound['streamSettings']['xhttpSettings'] = {
                'path': endpoint.get('xhttp_path', '/'),
                'mode': endpoint.get('xhttp_mode', 'auto'),
            }
        proxy_inbounds.append(reality_inbound)
    return {
        'log': {'loglevel': 'warning'},
        'api': {'tag': 'api', 'services': ['StatsService']},
        'stats': {},
        'policy': {'levels': {'0': {
            'statsUserUplink': True, 'statsUserDownlink': True,
        }}},
        'inbounds': proxy_inbounds + [{
            'listen': '127.0.0.1',
            'port': api_port,
            'protocol': 'dokodemo-door',
            'settings': {'address': '127.0.0.1'},
            'tag': 'api',
        }],
        'routing': {
            'rules': [{
                'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api',
            }],
        },
        'outbounds': [
            {'protocol': 'freedom', 'tag': 'direct'},
            {'protocol': 'blackhole', 'tag': 'block'},
            {'protocol': 'freedom', 'tag': 'api'},
        ],
    }


def hysteria_public_routes(candidate):
    settings = candidate.get('hysteria', {})
    public_ports = settings.get('public_ports', ())
    backend = candidate.get('ports', {}).get('hysteria')
    if type(backend) is int and all(type(port) is int for port in public_ports):
        expected = [route('udp', public, backend) for public in public_ports]
        candidate_routes = candidate.get('routes', [])
        return expected if all(item in candidate_routes for item in expected) else []
    legacy_ports = set(public_ports)
    return [
        item for item in candidate.get('routes', [])
        if item.get('host') == HOST and item.get('proto') == 'udp'
        and item.get('public') in legacy_ports
    ]


def vless_public_routes(candidate, endpoint_name=None):
    endpoints = candidate.get('vless_endpoints')
    if isinstance(endpoints, list):
        return [
            route('tcp', item['public_port'], item['backend'])
            for item in endpoints
            if isinstance(item, dict)
            and (endpoint_name is None or item.get('name') == endpoint_name)
            and type(item.get('public_port')) is int
            and type(item.get('backend')) is int
        ]
    if endpoint_name is not None:
        return []
    settings = candidate.get('vless', {})
    if not settings.get('enabled') or settings.get('transport') == 'ws':
        return []
    return [route('tcp', settings['public_port'], settings['backend'])]


def canary_routes(state):
    return [
        route for item in state.get('canaries', {}).values()
        for route in item.get('routes', [])
    ]


def candidate_fingerprint(candidate):
    payload = json.dumps(candidate, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(payload).hexdigest()


def validate_promotion_acceptance(version, candidate, evidence):
    candidate_endpoints = candidate.get('vless_endpoints')
    if not isinstance(candidate_endpoints, list) or len(candidate_endpoints) != 2:
        raise ValueError('candidate does not contain all four protocols')
    endpoint_names = {
        item.get('name') for item in candidate_endpoints
        if isinstance(item, dict)
    }
    if (endpoint_names != {'xhttp', 'vision'}
            or any(not isinstance(item, dict)
                   or type(item.get('public_port')) is not int
                   or type(item.get('backend')) is not int
                   for item in candidate_endpoints)
            or len({item['backend'] for item in candidate_endpoints}) != 2):
        raise ValueError('candidate does not contain all four protocols')
    websocket = candidate.get('websocket')
    if (not isinstance(websocket, dict)
            or websocket.get('enabled') is not True
            or websocket.get('transport') != 'ws'
            or websocket.get('port') != 443):
        raise ValueError('candidate does not contain usable WSS')
    try:
        websocket_release_settings(websocket.get('hostname'), websocket.get('path'))
    except ValueError:
        raise ValueError('candidate does not contain usable WSS') from None
    hysteria = candidate.get('hysteria')
    if (not isinstance(hysteria, dict)
            or hysteria.get('enabled') is not True):
        raise ValueError('candidate does not contain all four protocols')
    if evidence is not None:
        if not isinstance(evidence, dict) or evidence.get('schema') != 3:
            raise ValueError('promotion acceptance evidence is missing or invalid')
        if (evidence.get('version') != version
                or evidence.get('candidate_sha256') != candidate_fingerprint(candidate)):
            raise ValueError('promotion acceptance evidence does not match this candidate')
        if evidence.get('client_validation') != 'deferred_by_user':
            raise ValueError('promotion acceptance has an invalid client validation status')
    return {
        'schema': 3,
        'version': version,
        'candidate_sha256': candidate_fingerprint(candidate),
        'client_validation': 'deferred_by_user',
    }


def read_promotion_acceptance(path):
    try:
        content = Path(path).read_bytes()
        if len(content) > 65536:
            raise ValueError()
        evidence = json.loads(content)
    except (OSError, UnicodeError, ValueError, TypeError):
        raise ValueError('promotion acceptance file is missing or invalid') from None
    if not isinstance(evidence, dict):
        raise ValueError('promotion acceptance file is missing or invalid')
    return evidence


def promotion_evidence_template(version, candidate):
    return {
        'schema': 3,
        'version': version,
        'candidate_sha256': candidate_fingerprint(candidate),
        'client_validation': 'deferred_by_user',
    }


def personal_release_config(personal, slot):
    """Build versioned personal listeners while retaining optional old ports."""
    offset = configured_offset(
        'VPS_SHADOWSOCKS_PUBLIC_PORT_OFFSET', DEFAULT_SHADOWSOCKS_PUBLIC_PORT_OFFSET,
    )
    legacy_ports = configured_port_list(
        'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS', DEFAULT_SHADOWSOCKS_LEGACY_PUBLIC_PORTS,
    )
    result = copy.deepcopy(personal)
    routes = []
    published = []
    seen = {}
    for server in result.get('servers', []):
        source = int(server['server_port'])
        backend = source + 10000 + slot * 1000
        public = source + offset
        if not 1 <= public <= 65535:
            raise ValueError(f'personal public port is outside 1..65535: {source}+{offset}')
        if not 1 <= backend <= 65535:
            raise ValueError(f'personal backend port is outside 1..65535: {backend}')
        legacy_enabled = legacy_ports is None or source in legacy_ports
        public_ports = [public]
        if legacy_enabled:
            public_ports.append(source)
        for public_port in dict.fromkeys(public_ports):
            previous = seen.setdefault(public_port, source)
            if previous != source:
                raise ValueError(f'personal public port collision: {public_port}')
            routes.extend(route(proto, public_port, backend) for proto in ('tcp', 'udp'))
        server['server_port'] = backend
        published.append({'source': source, 'public': public, 'legacy': legacy_enabled})
    return result, routes, published


def release_tree_permissions(root):
    root = Path(root)
    root.chmod(0o755)
    for path in root.rglob('*'):
        if path.is_dir():
            path.chmod(0o755)


def bundle_manifest(root, paths):
    return {'files': {str(p): hashlib.sha256((root / p).read_bytes()).hexdigest() for p in sorted(paths)}}


def verify_bundle(root):
    manifest = read_json(root / 'manifest.json')
    for name, digest in manifest['files'].items():
        path = root / name
        if not path.resolve().is_relative_to(root.resolve()) or path.is_symlink():
            raise ValueError('invalid bundle path')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('bundle checksum mismatch: ' + name)
    return manifest


def nat_rules(routes):
    lines = ['*nat', '-F VPS_NODE_IN', '-F VPS_NODE_OUT',
             '-A VPS_NODE_OUT -p tcp --dport 19093 -m owner --uid-owner 0 -j RETURN',
             '-A VPS_NODE_OUT -d 127.0.0.1 -p tcp --dport 19094 -j DNAT --to-destination 127.0.0.1:19093']
    for r in routes:
        chains = ['VPS_NODE_OUT'] if r['host'] == '127.0.0.1' else ['VPS_NODE_IN', 'VPS_NODE_OUT']
        for chain in chains:
            lines.append(f"-A {chain} -d {r['host']} -p {r['proto']} --dport {r['public']} -j DNAT --to-destination {r['host']}:{r['backend']}")
    return '\n'.join(lines + ['COMMIT', ''])


def managed_vless_routes(state=None):
    state = state_read() if state is None else state
    candidates = list(state.get('releases', {}).values())
    candidates.extend(read_json(path) for path in ROOT.glob('*.candidate.json'))
    routes = [
        route
        for candidate in candidates
        for route in [*vless_public_routes(candidate), *hysteria_public_routes(candidate)]
    ]
    routes.extend(
        route
        for canary in state.get('canaries', {}).values()
        for route in canary.get('routes', [])
    )
    unique = {}
    for item in routes:
        if item.get('host') == HOST and item.get('proto') in ('tcp', 'udp'):
            key = (item['host'], item['proto'], item['public'], item['backend'])
            unique[key] = item
    return list(unique.values())


def filter_rules(routes, managed_routes=()):
    lines = ['*filter', ':VPS_NODE_INPUT - [0:0]', '-F VPS_NODE_INPUT']
    active_routes = [item for item in routes if item['host'] != '127.0.0.1']
    all_routes = {
        (item['host'], item['proto'], item['public'], item['backend']): item
        for item in [*active_routes, *managed_routes]
        if item['host'] != '127.0.0.1'
    }
    active_keys = {
        (item['host'], item['proto'], item['public'], item['backend'])
        for item in active_routes
    }
    for item in all_routes.values():
        lines.append(
            f"-A VPS_NODE_INPUT -p {item['proto']} -m conntrack "
            f"--ctstate ESTABLISHED,RELATED --ctorigdst {item['host']} "
            f"--ctorigdstport {item['public']} --dport {item['backend']} -j ACCEPT"
        )
    for key, item in all_routes.items():
        if key not in active_keys:
            continue
        original = (
            f"-m conntrack --ctorigdst {item['host']} "
            f"--ctorigdstport {item['public']}"
        )
        lines.append(
            f"-A VPS_NODE_INPUT -p {item['proto']} --dport {item['backend']} "
            f"{original} -j ACCEPT"
        )
    seen_backends = set()
    for item in all_routes.values():
        backend_key = (item['proto'], item['backend'])
        if backend_key in seen_backends:
            continue
        seen_backends.add(backend_key)
        lines.append(
            f"-A VPS_NODE_INPUT -p {item['proto']} --dport {item['backend']} -j DROP"
        )
    lines.append('-A VPS_NODE_INPUT -j RETURN')
    return '\n'.join(lines + ['COMMIT', ''])


def promote(state, version, candidate, health, apply, persist):
    if not health():
        raise RuntimeError('candidate health check failed')
    old = copy.deepcopy(state)
    previous = state['releases'].get(state.get('active'), {}).get('routes', [])
    apply(candidate['routes'])
    try:
        state['releases'][version] = candidate
        state['active'] = version
        persist(state)
    except Exception:
        apply(previous)
        state.clear()
        state.update(old)
        raise


def state_read():
    return read_json(ROOT / 'state.json', {'active': None, 'releases': {}})


def workers_read():
    return read_json(ROOT / 'workers.json', {})


def unit_pid(unit):
    p = subprocess.run(['systemctl', 'show', unit, '-p', 'MainPID', '--value'], capture_output=True, text=True)
    pid = int(p.stdout.strip() or '0')
    if pid:
        return pid
    if unit.endswith('.scope'):
        cgroup = subprocess.run(['systemctl', 'show', unit, '-p', 'ControlGroup', '--value'], capture_output=True, text=True).stdout.strip()
        path = Path('/sys/fs/cgroup') / cgroup.lstrip('/') / 'cgroup.procs'
        if cgroup and path.exists():
            return next((int(p) for p in path.read_text().split() if Path('/proc', p).exists()), 0)
    return 0


def install_unit(name, command, user, env=None, envfiles=(), *, controller=False):
    lines = ['[Unit]', 'After=network-online.target vps-node-restore.service', '[Service]', f'User={user}', f'Group={user}',
             'Restart=on-failure', 'RestartSec=2', 'UMask=0077',
             'NoNewPrivileges=' + ('no' if controller else 'yes'),
             'PrivateTmp=yes', 'LimitNOFILE=65536']
    if controller:
        lines.extend(['StateDirectory=vps-guests', 'StateDirectoryMode=0700',
                      'RuntimeDirectory=vps-guests', 'RuntimeDirectoryMode=0700',
                      'RuntimeDirectoryPreserve=yes'])
    for path in envfiles:
        lines.append('EnvironmentFile=' + str(path))
    for key, value in (env or {}).items():
        lines.append('Environment=' + json.dumps(f'{key}={value}'))
    # All command parts are controlled paths and numeric arguments.
    lines.extend(['ExecStart=' + ' '.join(map(str, command)), '[Install]', 'WantedBy=multi-user.target', ''])
    path = Path('/etc/systemd/system') / name
    if path.exists():
        raise ValueError('immutable unit already exists: ' + name)
    path.write_text('\n'.join(lines))
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', name])


def route(proto, public, backend, host=HOST):
    return {'proto': proto, 'public': public, 'backend': backend, 'host': host}


def worker_routes(workers, version=None):
    result = []
    for records in workers.values():
        record = next((r for r in reversed(records) if not r.get('retired') and (version is None or r['version'] == version)), None)
        if record and record['backend'] != record['public']:
            result.extend(route(proto, record['public'], record['backend']) for proto in ('tcp', 'udp'))
    return result


def effective_release_routes(release, *, retire_legacy=False):
    """Apply the current public-port policy to a saved release route set."""
    personal_ports = release.get('personal', {}).get('ports', [])
    retired_ports = set(range(8400, 8432)) if retire_legacy else set()
    if retire_legacy:
        for item in personal_ports:
            retired_ports.add(int(item['public']))
            if item.get('legacy'):
                retired_ports.add(int(item['source']))
        for worker in release.get('workers', {}).values():
            if isinstance(worker, dict) and type(worker.get('public')) is int:
                retired_ports.add(worker['public'])
    elif personal_ports:
        legacy_ports = configured_port_list(
            'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS', DEFAULT_SHADOWSOCKS_LEGACY_PUBLIC_PORTS,
        )
        if legacy_ports is not None:
            retired_ports.update(
                int(item['source']) for item in personal_ports
                if item.get('legacy') and int(item['source']) not in legacy_ports
            )
    if not retired_ports:
        return list(release.get('routes', []))
    return [
        item for item in release.get('routes', [])
        if not (
            item['host'] == HOST
            and (
                item['public'] in retired_ports
                or (
                    retire_legacy
                    and item['proto'] == 'udp'
                    and item['public'] == DEFAULT_HYSTERIA_LEGACY_PUBLIC_PORT
                )
            )
        )
    ]


def all_current_routes(state, workers):
    release = state['releases'].get(state.get('active'), {})
    retire_legacy = bool(state.get('retired_protocols'))
    base = effective_release_routes(release, retire_legacy=retire_legacy)
    base = [r for r in base if r['host'] == '127.0.0.1' or r['public'] not in range(8400, 8432)]
    active_workers = [] if retire_legacy else worker_routes(workers, state.get('active') or 'legacy')
    canaries = canary_routes(state)
    canary_keys = {
        (item['host'], item['proto'], item['public']) for item in canaries
    }
    active = [
        item for item in [*base, *active_workers]
        if (item['host'], item['proto'], item['public']) not in canary_keys
    ]
    return active + canaries


def apply_routes(routes):
    for chain, parent in [('VPS_NODE_IN', 'PREROUTING'), ('VPS_NODE_OUT', 'OUTPUT')]:
        subprocess.run(['iptables', '-w', '-t', 'nat', '-N', chain], capture_output=True)
        check = subprocess.run(['iptables', '-w', '-t', 'nat', '-C', parent, '-j', chain], capture_output=True)
        if check.returncode:
            run(['iptables', '-w', '-t', 'nat', '-A', parent, '-j', chain])
    subprocess.run(['iptables', '-w', '-N', 'VPS_NODE_INPUT'], capture_output=True)
    check = subprocess.run(
        ['iptables', '-w', '-C', 'INPUT', '-j', 'VPS_NODE_INPUT'], capture_output=True,
    )
    if check.returncode:
        run(['iptables', '-w', '-I', 'INPUT', '1', '-j', 'VPS_NODE_INPUT'])
    run(
        ['iptables-restore', '--wait', '5', '--noflush'],
        input=filter_rules(routes, managed_vless_routes()),
    )
    run(['iptables-restore', '--wait', '5', '--noflush'], input=nat_rules(routes))


def iptables_check(arguments):
    try:
        result = subprocess.run(
            ['iptables', *arguments], capture_output=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def route_is_installed(item):
    if not isinstance(item, dict):
        return False
    host = item.get('host', HOST)
    proto = item.get('proto')
    public = item.get('public')
    backend = item.get('backend')
    if (host not in (HOST, '127.0.0.1') or proto not in ('tcp', 'udp')
            or type(public) is not int or type(backend) is not int):
        return False
    chains = ['VPS_NODE_OUT'] if host == '127.0.0.1' else ['VPS_NODE_IN', 'VPS_NODE_OUT']
    for chain in chains:
        if not iptables_check([
            '-w', '-t', 'nat', '-C', chain, '-d', host, '-p', proto,
            '--dport', str(public), '-j', 'DNAT',
            '--to-destination', f'{host}:{backend}',
        ]):
            return False
    if host != '127.0.0.1' and not iptables_check([
        '-w', '-C', 'VPS_NODE_INPUT', '-p', proto, '--dport', str(backend),
        '-m', 'conntrack', '--ctorigdst', host, '--ctorigdstport', str(public),
        '-j', 'ACCEPT',
    ]):
        return False
    return True


def routes_are_installed(routes):
    if not routes:
        return False
    hooks = [
        ['-w', '-t', 'nat', '-C', 'PREROUTING', '-j', 'VPS_NODE_IN'],
        ['-w', '-t', 'nat', '-C', 'OUTPUT', '-j', 'VPS_NODE_OUT'],
        ['-w', '-C', 'INPUT', '-j', 'VPS_NODE_INPUT'],
    ]
    external_routes = [item for item in routes if item.get('host', HOST) != '127.0.0.1']
    if not external_routes:
        hooks = hooks[1:2]
    if not all(iptables_check(arguments) for arguments in hooks):
        return False
    return all(route_is_installed(item) for item in routes)


def account_rows():
    if not DB.exists():
        return []
    try:
        with sqlite3.connect(f'file:{DB}?mode=ro', uri=True, timeout=10) as db:
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute("SELECT * FROM accounts WHERE status='active' AND port IS NOT NULL")]
    except sqlite3.OperationalError as error:
        if not DB.exists() or 'no such table: accounts' in str(error):
            return []
        raise


def wait_tcp(host, port):
    for _ in range(50):
        try:
            with socket.create_connection((host, port), timeout=.2):
                return
        except OSError:
            time.sleep(.1)
    raise RuntimeError(f'listener health failed on port {port}')


def start_worker(account, version, slot):
    ident = str(uuid.UUID(account['id']))
    public = int(account['port'])
    if public not in range(8400, 8432):
        raise ValueError('unexpected worker port')
    backend = public + 10000 + slot * 1000
    generation = uuid.uuid4().hex[:8]
    unit = f'vps-worker-{ident}-{version}-{generation}.service'
    runtime = CONFIG / 'runtime' / version
    runtime.mkdir(parents=True, exist_ok=True)
    runtime.parent.chmod(0o755)
    runtime.chmod(0o755)
    config = runtime / (ident + '-' + generation + '.json')
    atomic_json(config, {'server': HOST, 'server_port': backend, 'password': account['password'],
                         'method': 'aes-256-gcm', 'mode': 'tcp_and_udp', 'outbound_bind_addr': HOST})
    shutil.chown(config, user='root', group='vpsguests')
    config.chmod(0o640)
    data = ROOT / 'worker-data' / version
    data.mkdir(parents=True, exist_ok=True)
    data.parent.chmod(0o755)
    shutil.chown(data, user='vpsguests', group='vpsguests')
    data.chmod(0o750)
    basename = ident + '-' + generation
    env = {'VPS_PRESENCE_FILE': data / (basename + '.presence'), 'VPS_PRESENCE_PORT': backend,
           'VPS_USAGE_FILE': data / (basename + '.usage')}
    install_unit(unit, [RELEASES / version / 'bin/ssserver-guests', '-c', config,
                       '--acl', '/usr/local/lib/vps-guests/public-only.acl'], 'vpsguests', env)
    wait_tcp(HOST, backend)
    return {'unit': unit, 'version': version, 'public': public, 'backend': backend,
            'usage': str(data / (basename + '.usage')), 'presence': str(data / (basename + '.presence')),
            'credential_hash': account_fingerprint(account)}


def adopt_workers():
    workers = workers_read()
    accounts = {a['port']: a for a in account_rows()}
    cgroup = Path('/sys/fs/cgroup/system.slice/vps-guests.service/cgroup.procs')
    pids = cgroup.read_text().split() if cgroup.exists() else []
    for pid in pids:
        proc = Path('/proc') / pid
        args = proc.joinpath('cmdline').read_bytes().split(b'\0')
        if b'-c' not in args or proc.stat().st_uid != pwd.getpwnam('vpsguests').pw_uid:
            continue
        config = json.loads(Path(os.fsdecode(args[args.index(b'-c') + 1])).read_text())
        account = accounts.get(config['server_port'])
        if not account or account['id'] in workers:
            continue
        ident = str(uuid.UUID(account['id']))
        unit = f'vps-worker-{ident}-legacy.scope'
        run(['busctl', 'call', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1',
             'org.freedesktop.systemd1.Manager', 'StartTransientUnit', 'ssa(sv)a(sa(sv))',
             unit, 'fail', '2', 'Description', 's', 'Imported guest worker', 'PIDs', 'au', '1', pid, '0'])
        workers[ident] = [{'unit': unit, 'version': 'legacy', 'public': account['port'],
                          'backend': account['port'], 'usage': f'/var/lib/vps-guests/{ident}.usage',
                          'presence': f'/var/lib/vps-guests/{ident}.presence'}]
        atomic_json(ROOT / 'workers.json', workers)
    if set(workers) < {a['id'] for a in accounts.values()}:
        raise RuntimeError('not all existing workers were adopted')
    return {'adopted': len(workers), 'pids': [unit_pid(v[-1]['unit']) for v in workers.values()]}


def account_fingerprint(account):
    return hashlib.sha256(f"{account['port']}:{account['password']}".encode()).hexdigest()


def retire_worker(record):
    if record['unit'].endswith('.service'):
        run(['systemctl', 'disable', '--now', record['unit']])
    else:
        run(['systemctl', 'stop', record['unit']])
    record['retired'] = True


def retire_legacy_workers():
    workers = workers_read()
    pending = [record for records in workers.values() for record in records if not record.get('retired')]
    observer_failed = False
    if pending:
        try:
            flush_observer_counters()
        except Exception:
            observer_failed = True
    shutdown_failed = False
    for records in workers.values():
        for record in records:
            if record.get('retired'):
                continue
            try:
                retire_worker(record)
                atomic_json(ROOT / 'workers.json', workers)
            except Exception:
                shutdown_failed = True
    if observer_failed or shutdown_failed:
        raise RuntimeError('legacy worker retirement incomplete')


def ensure_worker(account, version, slot, workers):
    records = workers.setdefault(account['id'], [])
    fingerprint = account_fingerprint(account)
    selected = next((r for r in reversed(records) if r['version'] == version
                     and not r.get('retired') and r.get('credential_hash') == fingerprint), None)
    if selected and selected['unit'].endswith('.scope') and not unit_pid(selected['unit']):
        selected['retired'] = True
        selected = None
    if selected:
        if not unit_pid(selected['unit']):
            run(['systemctl', 'enable', '--now', selected['unit']])
            wait_tcp(HOST, selected['backend'])
        return selected
    for record in records:
        if record['version'] == version and not record.get('retired'):
            retire_worker(record)
    selected = start_worker(account, version, slot)
    records.append(selected)
    return selected


def worker_command(action, ident):
    ident = str(uuid.UUID(ident))
    workers = workers_read()
    records = workers.get(ident, [])
    if action == 'stop':
        for record in records:
            if not record.get('retired'):
                retire_worker(record)
        # Retain final counters for billing; retired generations never receive routes.
        atomic_json(ROOT / 'workers.json', workers)
        apply_routes(all_current_routes(state_read(), workers))
        return {'alive': False, 'pid': 0}
    state = state_read()
    active = state.get('active') or 'legacy'
    selected = next((r for r in reversed(records) if r['version'] == active and not r.get('retired')), None)
    pid = unit_pid(selected['unit']) if selected else 0
    if action == 'start':
        if state.get('retired_protocols'):
            raise ValueError('legacy proxy protocols have been retired')
        if not state['active']:
            raise RuntimeError('no active release')
        account = next((a for a in account_rows() if a['id'] == ident), None)
        if account is None:
            raise ValueError('account is not active')
        selected = ensure_worker(account, active, state['releases'][active]['slot'], workers)
        atomic_json(ROOT / 'workers.json', workers)
        apply_routes(all_current_routes(state, workers))
        pid = unit_pid(selected['unit'])
    return {'alive': bool(pid), 'pid': pid}


def release_id(value):
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}', value):
        raise ValueError('invalid release ID')
    return value


def register_legacy(source):
    """Prepare a compatible controller while preserving every original proxy PID."""
    state = state_read()
    if 'legacy' in state['releases']:
        return {'registered': 'legacy', 'existing': True}
    verify_bundle(source)
    target = RELEASES / 'legacy'
    shutil.copytree(source, target)
    release_tree_permissions(target)
    (target / 'bin').mkdir(exist_ok=True, mode=0o755)
    (target / 'bin').chmod(0o755)
    for name in ['vps-hysteria', 'ssserver-guests', 'ssserver-presence']:
        shutil.copy2(Path('/usr/local/bin') / name, target / 'bin' / name)
    atomic_json(target / 'pinned-binaries.json', bundle_manifest(target, ['bin/' + n for n in ['vps-hysteria','ssserver-guests','ssserver-presence']]), 0o644)
    ports = {'guests':39082, 'traffic':39081, 'metrics':19093, 'hysteria':8443}
    env = {'VPS_RELEASE':'legacy', 'STATE_DIRECTORY':str(DB.parent),
           'RUNTIME_DIRECTORY':'/run/vps-guests', 'VPS_WORKER_MODE':'systemd',
           'VPS_GUEST_PORT':ports['guests'], 'VPS_GUEST_STANDBY':'1',
           'VPS_GUEST_ACTIVE_FILE':ROOT / 'active', 'VPS_HYSTERIA_METRICS_FILE':ROOT / 'observed.json'}
    install_unit('vps-node-guests-legacy.service', ['/usr/bin/python3',target / 'panel/guests.py'],
                 'vpsguests',env,['/etc/vps-subscription/guests.env',
                                  '-/etc/vps-subscription/r2.env',
                                  CONFIG / 'legacy.env',
                                  CONFIG / 'public.env'],controller=True)
    install_unit('vps-node-traffic-legacy.service', ['/usr/bin/python3',target / 'panel/traffic.py'],
                 'vpssub',{'TRAFFIC_PORT':ports['traffic'],'TRAFFIC_INTERFACE':'eth1',
                           'TRAFFIC_QUOTA_BYTES':'2000000000000','VPS_RELEASE':'legacy',
                           'VPS_HYSTERIA_METRICS_FILE':ROOT / 'observed.json'})
    workers = workers_read()
    accounts = {a['id']:a for a in account_rows()}
    for ident, records in workers.items():
        for record in records:
            if record['version'] == 'legacy' and ident in accounts:
                record['credential_hash'] = account_fingerprint(accounts[ident])
    atomic_json(ROOT / 'workers.json',workers)
    state['releases']['legacy'] = {'slot':-10,'status':'ready','ports':ports,
        'workers':{k:next(r for r in reversed(v) if r['version']=='legacy') for k,v in workers.items() if any(r['version']=='legacy' for r in v)},
        'routes':[route('tcp',19092,39082,'127.0.0.1'),route('tcp',19091,39081,'127.0.0.1')],
        'personal':{'presence':'/var/lib/vps-shadowsocks-presence/latest.json'}}
    atomic_json(ROOT / 'state.json',state)
    return {'registered':'legacy','proxy_processes_changed':False}


def _stage(source, version, *, canary=False, hysteria_public_port_override=None,
           salamander_password_file=None, vless_public_port_override=None,
           hysteria_public_ports_override=None, xhttp_public_port_override=None,
           vision_public_port_override=None,
           reality_settings_file=None, wss_hostname=None, wss_path=None,
           vless_transport='tcp', xhttp_path='/', xhttp_mode='auto',
           xhttp_reuse_max_concurrency=None):
    version = release_id(version)
    verify_bundle(source)
    target = RELEASES / version
    if target.exists():
        raise ValueError('release already exists')
    if (wss_hostname is None) != (wss_path is None):
        raise ValueError('WebSocket requires both a hostname and path')
    websocket = (
        websocket_release_settings(wss_hostname, wss_path)
        if wss_hostname is not None else None
    )
    named_ports = (xhttp_public_port_override, vision_public_port_override)
    if any(port is not None for port in named_ports) and not all(
        port is not None for port in named_ports
    ):
        raise ValueError('XHTTP and Vision public ports must be configured together')
    if any(port is not None for port in named_ports) and vless_public_port_override is not None:
        raise ValueError('named VLESS endpoints cannot be mixed with a legacy VLESS port')
    named_endpoints = []
    if xhttp_public_port_override is not None:
        if reality_settings_file is None:
            raise ValueError('named VLESS endpoints require REALITY settings')
        named_endpoints = [
            vless_endpoint_settings(
                'xhttp', public_port=xhttp_public_port_override,
                reality_settings_file=reality_settings_file,
                xhttp_path=xhttp_path, xhttp_mode=xhttp_mode,
            ),
            vless_endpoint_settings(
                'vision', public_port=vision_public_port_override,
                reality_settings_file=reality_settings_file,
            ),
        ]
        if len({item['public_port'] for item in named_endpoints}) != len(named_endpoints):
            raise ValueError('VLESS public ports must be unique')
    reality_settings = None if named_endpoints else vless_release_settings(
        public_port=vless_public_port_override,
        reality_settings_file=reality_settings_file,
        transport=vless_transport,
        xhttp_path=xhttp_path,
        xhttp_mode=xhttp_mode,
    )
    if reality_settings_file is not None and reality_settings is None and not named_endpoints:
        raise ValueError('REALITY settings require an enabled VLESS endpoint')
    vless_settings = named_endpoints[0] if named_endpoints else reality_settings or websocket
    reality = (
        read_reality_settings(reality_settings_file)
        if reality_settings_file is not None and (reality_settings or named_endpoints)
        else None
    )
    if websocket and reality is not None and not named_endpoints and vless_transport != 'xhttp':
        raise ValueError('WSS can coexist with REALITY only through named XHTTP and Vision endpoints')
    hysteria_enabled = (
        not websocket or hysteria_public_ports_override is not None
        or hysteria_public_port_override is not None or canary
    )
    hysteria_settings = hysteria_release_settings(
        canary=canary,
        public_port=hysteria_public_port_override,
        public_ports=hysteria_public_ports_override,
        salamander_password_file=salamander_password_file,
    ) if hysteria_enabled else {
        'enabled': False, 'canary': False, 'public_ports': (), 'obfs': None,
        'password_file': None,
    }
    modern_hysteria = hysteria_public_ports_override is not None
    if modern_hysteria:
        hysteria_settings.update({
            'enabled': True,
            'tls_name': DEFAULT_HYSTERIA_TLS_NAME,
        })
    xray_core = verify_xray_core() if vless_settings else None
    hysteria_core = verify_hysteria_core() if modern_hysteria else None
    salamander_password = read_secret(salamander_password_file) if salamander_password_file is not None else None
    state = state_read()
    reserved = [read_json(p, {}) for p in ROOT.glob('*.candidate.json')]
    used = {r['slot'] for r in list(state['releases'].values()) + reserved if 'slot' in r}
    slot = next(i for i in range(20) if i not in used)
    atomic_json(ROOT / (version + '.candidate.json'), {'slot': slot, 'status': 'staging'})
    shutil.copytree(source, target)
    release_tree_permissions(target)
    (target / 'bin').mkdir(exist_ok=True, mode=0o755)
    (target / 'bin').chmod(0o755)
    binary_names = ['vps-hysteria'] if hysteria_enabled else []
    if not vless_settings:
        binary_names.extend(['ssserver-guests', 'ssserver-presence'])
    if vless_settings:
        binary_names.append('vps-xray')
    for name in binary_names:
        # Operators pin a reviewed core in /opt/vps-node/cores before staging.
        pinned = (
            XRAY_CORE if name == 'vps-xray'
            else HYSTERIA_CORE if name == 'vps-hysteria' and modern_hysteria
            else Path('/opt/vps-node/cores') / name
        )
        shutil.copy2(pinned if pinned.exists() else Path('/usr/local/bin') / name, target / 'bin' / name)
    atomic_json(
        target / 'pinned-binaries.json',
        bundle_manifest(target, ['bin/' + name for name in binary_names]),
        0o644,
    )
    runtime = CONFIG / 'runtime' / version
    runtime.mkdir(parents=True, exist_ok=True)
    runtime.parent.chmod(0o755)
    os.chmod(runtime, 0o755)
    ports = {'guests': 39092 + slot * 10, 'traffic': 39091 + slot * 10,
             'metrics': 39093 + slot * 10}
    if hysteria_enabled:
        ports['hysteria'] = 18443 + slot * 1000
    if vless_settings:
        ports['xray'] = 28443 + slot * 1000
        ports['xray_api'] = 19194 + slot * 10
        if named_endpoints:
            ports['xhttp'] = ports['xray'] + 1
            ports['vision'] = ports['xray'] + 2
            named_endpoints[0]['backend'] = ports['xhttp']
            named_endpoints[1]['backend'] = ports['vision']
        elif websocket and reality_settings:
            ports['xhttp'] = ports['xray'] + 1
    advertised_hysteria_port = (
        hysteria_settings['public_ports'][-1]
        if hysteria_settings['public_ports'] else DEFAULT_HYSTERIA_PUBLIC_PORT
    )
    env = {'VPS_RELEASE': version, 'STATE_DIRECTORY': '/var/lib/vps-guests',
           'RUNTIME_DIRECTORY': '/run/vps-guests', 'VPS_WORKER_MODE': 'systemd',
           'VPS_GUEST_PORT': ports['guests'], 'VPS_GUEST_STANDBY': '1',
           'VPS_GUEST_ACTIVE_FILE': ROOT / 'active', 'VPS_HYSTERIA_METRICS_FILE': ROOT / 'observed.json',
           'VPS_GUEST_HYSTERIA_PUBLIC_PORT': advertised_hysteria_port}
    if hysteria_enabled:
        env.update({
            'VPS_GUEST_HYSTERIA_HOST': HOST,
            'VPS_GUEST_HYSTERIA_SNI': (
                hysteria_settings.get('tls_name', DEFAULT_HYSTERIA_TLS_NAME)
            ),
        })
    if modern_hysteria:
        env['VPS_GUEST_HYSTERIA_PUBLIC_PORTS'] = (
            f'{hysteria_settings["public_ports"][0]}-'
            f'{hysteria_settings["public_ports"][-1]}'
        )
    env['VPS_GUEST_QUIC_ENABLED'] = '1' if hysteria_enabled else '0'
    if xhttp_reuse_max_concurrency is not None:
        concurrency = str(xhttp_reuse_max_concurrency).strip()
        if not re.fullmatch(r'\d+(?:-\d+)?', concurrency):
            raise ValueError('XHTTP reuse concurrency is invalid')
        bounds = tuple(int(value) for value in concurrency.split('-'))
        if not 1 <= bounds[0] <= bounds[-1] <= 65535:
            raise ValueError('XHTTP reuse concurrency is invalid')
        env['VPS_GUEST_XHTTP_REUSE_MAX_CONCURRENCY'] = concurrency
    if websocket:
        env.update({
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_VLESS_TRANSPORT': 'ws',
            'VPS_GUEST_VLESS_HOST': websocket['hostname'],
            'VPS_GUEST_VLESS_PORT': websocket['port'],
            'VPS_GUEST_VLESS_PATH': websocket['path'],
            'VPS_GUEST_VLESS_SNI': websocket['hostname'],
        })
    if reality_settings:
        if not websocket:
            env.update({
                'VPS_GUEST_VLESS_ENABLED': '1',
                'VPS_GUEST_VLESS_TRANSPORT': (
                    'xhttp' if vless_settings.get('transport', 'tcp') == 'xhttp' else 'reality'
                ),
                'VPS_GUEST_VLESS_PUBLIC_PORT': vless_settings['public_port'],
                'VPS_GUEST_VLESS_HOST': HOST,
                'VPS_GUEST_VLESS_PUBLIC_KEY': vless_settings['public_key'],
                'VPS_GUEST_VLESS_SHORT_ID': vless_settings['short_id'],
                'VPS_GUEST_VLESS_SNI': vless_settings['sni'],
            })
        if vless_settings.get('transport', 'tcp') == 'xhttp':
            env.update({
                'VPS_GUEST_XHTTP_ENABLED': '1',
                'VPS_GUEST_XHTTP_HOST': HOST,
                'VPS_GUEST_XHTTP_PORT': vless_settings['public_port'],
                'VPS_GUEST_XHTTP_SNI': vless_settings['sni'],
                'VPS_GUEST_XHTTP_PUBLIC_KEY': vless_settings['public_key'],
                'VPS_GUEST_XHTTP_SHORT_ID': vless_settings['short_id'],
                'VPS_GUEST_XHTTP_PATH': vless_settings['xhttp_path'],
                'VPS_GUEST_XHTTP_MODE': vless_settings['xhttp_mode'],
            })
    if named_endpoints:
        xhttp_endpoint, vision_endpoint = named_endpoints
        env.update({
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_XHTTP_ENABLED': '1',
            'VPS_GUEST_XHTTP_HOST': HOST,
            'VPS_GUEST_XHTTP_PORT': xhttp_endpoint['public_port'],
            'VPS_GUEST_XHTTP_SNI': xhttp_endpoint['sni'],
            'VPS_GUEST_XHTTP_PUBLIC_KEY': xhttp_endpoint['public_key'],
            'VPS_GUEST_XHTTP_SHORT_ID': xhttp_endpoint['short_id'],
            'VPS_GUEST_XHTTP_PATH': xhttp_endpoint['xhttp_path'],
            'VPS_GUEST_XHTTP_MODE': xhttp_endpoint['xhttp_mode'],
            'VPS_GUEST_VISION_ENABLED': '1',
            'VPS_GUEST_VISION_HOST': HOST,
            'VPS_GUEST_VISION_PORT': vision_endpoint['public_port'],
            'VPS_GUEST_VISION_SNI': vision_endpoint['sni'],
            'VPS_GUEST_VISION_PUBLIC_KEY': vision_endpoint['public_key'],
            'VPS_GUEST_VISION_SHORT_ID': vision_endpoint['short_id'],
        })
        if not websocket:
            env.update({
                'VPS_GUEST_VLESS_TRANSPORT': 'xhttp',
                'VPS_GUEST_VLESS_PUBLIC_PORT': xhttp_endpoint['public_port'],
                'VPS_GUEST_VLESS_HOST': HOST,
                'VPS_GUEST_VLESS_PUBLIC_KEY': xhttp_endpoint['public_key'],
                'VPS_GUEST_VLESS_SHORT_ID': xhttp_endpoint['short_id'],
                'VPS_GUEST_VLESS_SNI': xhttp_endpoint['sni'],
            })
    if hysteria_settings['obfs']:
        subscription_password_file = runtime / 'salamander.password'
        atomic_text(subscription_password_file, salamander_password, 0o640)
        shutil.chown(subscription_password_file, user='root', group='vpsguests')
        env.update({
            'VPS_HYSTERIA_OBFS': hysteria_settings['obfs'],
            'VPS_HYSTERIA_OBFS_PASSWORD_FILE': subscription_password_file,
            'VPS_GUEST_HYSTERIA_OBFS': hysteria_settings['obfs'],
            'VPS_GUEST_HYSTERIA_OBFS_PASSWORD_FILE': subscription_password_file,
        })
    run(['install', '-d', '-o', 'vpsguests', '-g', 'vpsguests', '-m', '700', '/run/vps-guests'])
    # sudo's policy is the privilege boundary; children remain unprivileged.
    install_unit(f'vps-node-guests-{version}.service', ['/usr/bin/python3', target / 'panel/guests.py'],
                 'vpsguests', env, ['/etc/vps-subscription/guests.env',
                                    '-/etc/vps-subscription/r2.env',
                                    CONFIG / 'legacy.env',
                                    '-' + str(CONFIG / 'public.env')], controller=True)
    if vless_settings:
        # The candidate controller migrates legacy SQLite schemas before the
        # release compiler reads account UUIDs for the first Xray config.
        xray_runtime = runtime / 'xray.json'
        atomic_json(xray_runtime, build_xray_config(
            account_rows(), ports['xray'], reality, ports['xray_api'],
            websocket=websocket,
            reality_transport=reality_settings.get('transport', 'tcp') if reality_settings else 'tcp',
            xhttp_backend_port=ports.get('xhttp'),
            xhttp_path=vless_settings.get('xhttp_path', '/'),
            xhttp_mode=vless_settings.get('xhttp_mode', 'auto'),
            vless_endpoints=named_endpoints or None,
        ), 0o640)
        validate_xray(target / 'bin/vps-xray', xray_runtime)
        shutil.chown(xray_runtime, user='root', group='vps-xray')
        install_unit(
            f'vps-node-xray-{version}.service',
            [target / 'bin/vps-xray', 'run', '-c', xray_runtime],
            'vps-xray',
        )
    install_unit(f'vps-node-traffic-{version}.service', ['/usr/bin/python3', target / 'panel/traffic.py'],
                 'vpssub', {'TRAFFIC_PORT': ports['traffic'], 'TRAFFIC_INTERFACE': 'eth1',
                            'TRAFFIC_QUOTA_BYTES': '2000000000000', 'VPS_RELEASE': version,
                            'VPS_HYSTERIA_METRICS_FILE': ROOT / 'observed.json'})
    if hysteria_enabled:
        if modern_hysteria:
            hysteria = {
                'listen': f'0.0.0.0:{ports["hysteria"]}',
                'tls': {
                    'cert': str(ROOT / 'tls/current/tls.crt'),
                    'key': str(ROOT / 'tls/current/tls.key'),
                },
                'auth': {
                    'type': 'http',
                    'http': {'url': f'http://127.0.0.1:{ports["guests"]}/hysteria-auth'},
                },
                'trafficStats': {
                    'listen': f'127.0.0.1:{ports["metrics"]}',
                    'secret': hysteria_api_key(),
                },
            }
        else:
            hysteria = read_json(Path('/etc/vps-hysteria/server.json'))
        hysteria['listen'] = f'0.0.0.0:{ports["hysteria"]}'
        hysteria['tls'] = {'cert': str(ROOT / 'tls/current/tls.crt'), 'key': str(ROOT / 'tls/current/tls.key')}
        hysteria['auth'] = {'type': 'http', 'http': {'url': f'http://127.0.0.1:{ports["guests"]}/hysteria-auth'}}
        hysteria.setdefault('trafficStats', {})['listen'] = f'127.0.0.1:{ports["metrics"]}'
        if hysteria_settings['obfs'] == 'salamander':
            hysteria['obfs'] = {
                'type': 'salamander',
                'salamander': {'password': salamander_password},
            }
        atomic_json(runtime / 'hysteria.json', hysteria, 0o640)
        shutil.chown(runtime / 'hysteria.json', group='vps-hysteria')
        install_unit(f'vps-node-hysteria-{version}.service', [target / 'bin/vps-hysteria', 'server', '-c', runtime / 'hysteria.json'], 'vps-hysteria')
    personal_data = None
    if vless_settings:
        personal, personal_routes, personal_ports = {}, [], []
    else:
        personal_source = read_json(Path('/etc/vps-shadowsocks/server.json'))
        personal, personal_routes, personal_ports = personal_release_config(personal_source, slot)
        atomic_json(runtime / 'personal.json', personal, 0o640)
        shutil.chown(runtime / 'personal.json', group='vpsproxy')
        personal_data = ROOT / 'personal' / version
        personal_data.mkdir(parents=True, exist_ok=True)
        personal_data.parent.chmod(0o755)
        shutil.chown(personal_data, user='vpsproxy', group='vpsproxy')
        install_unit(f'vps-node-personal-{version}.service', [target / 'bin/ssserver-presence', '-c', runtime / 'personal.json',
                     '--acl','/etc/vps-shadowsocks/public-only.acl'], 'vpsproxy',
                     {'VPS_PRESENCE_FILE':personal_data / 'latest.json', 'VPS_PUBLIC_PORT_OFFSET':10000 + slot * 1000})
        for server in personal['servers']:
            wait_tcp(HOST,server['server_port'])
    workers = workers_read()
    selected_workers = {}
    if not vless_settings:
        selected_workers = {a['id']: ensure_worker(a, version, slot, workers) for a in account_rows()}
        atomic_json(ROOT / 'workers.json', workers)
    hysteria_routes = [route('udp', public, ports['hysteria'])
                       for public in hysteria_settings['public_ports']]
    routes = [route('tcp',19092,ports['guests'],'127.0.0.1'), route('tcp',19091,ports['traffic'],'127.0.0.1'),
              route('tcp',19093,ports['metrics'],'127.0.0.1')] + hysteria_routes + personal_routes + worker_routes(workers, version)
    if named_endpoints:
        routes.extend(
            route('tcp', endpoint['public_port'], endpoint['backend'])
            for endpoint in named_endpoints
        )
    elif reality_settings:
        reality_backend = ports.get('xhttp', ports['xray'])
        routes.append(route('tcp', reality_settings['public_port'], reality_backend))
    route_backends = {}
    for item in routes:
        route_key = (item['host'], item['proto'], item['public'])
        previous_backend = route_backends.setdefault(route_key, item['backend'])
        if previous_backend != item['backend']:
            raise ValueError('candidate public route conflicts with another endpoint')
    personal_metadata = {'ports': personal_ports}
    if personal_data is not None:
        personal_metadata['presence'] = str(personal_data / 'latest.json')
    candidate = {'slot':slot, 'status':'ready', 'ports':ports, 'routes':routes, 'created':int(time.time()),
                 'hysteria': hysteria_settings,
                 'personal':personal_metadata,
                 'workers':selected_workers}
    if hysteria_core:
        candidate['hysteria'].update(hysteria_core)
    if named_endpoints:
        candidate['vless_endpoints'] = named_endpoints
        candidate['vless'] = {
            'enabled': True,
            'transport': 'xhttp',
            'public_port': named_endpoints[0]['public_port'],
            'backend': named_endpoints[0]['backend'],
            'canary': False,
            **xray_core,
        }
    elif vless_settings:
        candidate['vless'] = {
            **vless_settings, **xray_core,
            'canary': bool(reality_settings),
            'backend': ports.get('xhttp', ports['xray']),
        }
    if websocket:
        candidate['websocket'] = websocket
    atomic_json(ROOT / (version + '.candidate.json'), candidate)
    return {'version': version, 'ports': ports, 'guest_count': len(candidate['workers'])}


def release_units(version):
    units = Path('/etc/systemd/system')
    return [path for path in units.glob('vps-*.service')
            if (path.name.startswith('vps-node-') and path.name.endswith(f'-{version}.service'))
            or re.fullmatch(r'vps-worker-[0-9a-f-]{36}-' + re.escape(version) + r'-[0-9a-f]{8}\.service', path.name)]


def start_release_units(version):
    for path in release_units(version):
        run(['systemctl', 'enable', '--now', path.name])


def stop_release_units(version):
    for path in release_units(version):
        run(['systemctl', 'disable', '--now', path.name])


def stop_unrouted_candidate_units(state=None):
    """Stop staged release units that have no active or canary route state."""
    state = state_read() if state is None else state
    protected = set(state.get('releases', {}))
    protected.add(state.get('active'))
    protected.update(state.get('canaries', {}))
    for path in ROOT.glob('*.candidate.json'):
        version = path.name[:-len('.candidate.json')]
        if version not in protected:
            stop_release_units(version)


def stage(source, version, *, canary=False, hysteria_public_port_override=None,
          salamander_password_file=None, vless_public_port_override=None,
          hysteria_public_ports_override=None, xhttp_public_port_override=None,
          vision_public_port_override=None,
          reality_settings_file=None, wss_hostname=None, wss_path=None,
          vless_transport='tcp', xhttp_path='/', xhttp_mode='auto',
          xhttp_reuse_max_concurrency=None):
    version = release_id(version)
    if (RELEASES / version).exists():
        raise ValueError('release already exists')
    try:
        result = _stage(
            source, version, canary=canary,
            hysteria_public_port_override=hysteria_public_port_override,
            salamander_password_file=salamander_password_file,
            vless_public_port_override=vless_public_port_override,
            hysteria_public_ports_override=hysteria_public_ports_override,
            xhttp_public_port_override=xhttp_public_port_override,
            vision_public_port_override=vision_public_port_override,
            reality_settings_file=reality_settings_file,
            wss_hostname=wss_hostname,
            wss_path=wss_path,
            vless_transport=vless_transport,
            xhttp_path=xhttp_path,
            xhttp_mode=xhttp_mode,
            xhttp_reuse_max_concurrency=xhttp_reuse_max_concurrency,
        )
        if not canary:
            stop_release_units(version)
        return result
    except Exception:
        # Candidate ports remain reserved, but broken services cannot return at boot.
        for path in release_units(version):
            run(['systemctl', 'disable', '--now', path.name])
        candidate = read_json(ROOT / (version + '.candidate.json'))
        if candidate:
            candidate['status'] = 'failed'
            atomic_json(ROOT / (version + '.candidate.json'), candidate)
        raise


def health(candidate):
    try:
        for name in ['guests', 'traffic']:
            with urlopen(f'http://127.0.0.1:{candidate["ports"][name]}/healthz', timeout=3) as response:
                if not json.load(response)['ok']:
                    return False
        if candidate.get('hysteria', {}).get('enabled', True) and not hysteria_runtime_healthy(candidate):
            return False
        for r in candidate['workers'].values():
            wait_tcp(HOST, r['backend'])
        vless = candidate.get('vless', {})
        websocket = candidate.get('websocket', {})
        if websocket.get('enabled') is True:
            backend = candidate.get('ports', {}).get('xray')
            if type(backend) is not int or not tcp_listener(backend, loopback_only=True):
                return False
        elif vless.get('enabled') and vless.get('transport') == 'ws':
            if not tcp_listener(vless.get('backend'), loopback_only=True):
                return False
        endpoints = candidate.get('vless_endpoints')
        if isinstance(endpoints, list):
            if any(not tcp_listener(item['backend']) for item in endpoints):
                return False
        elif vless.get('enabled') and not tcp_listener(vless['backend']):
            return False
    except Exception:
        return False
    if candidate.get('hysteria', {}).get('enabled', True):
        metrics_port = candidate.get('ports', {}).get('metrics')
        if not hysteria_metrics_healthy(metrics_port):
            return False
    return True


def hysteria_metrics_healthy(port):
    if type(port) is not int or not HYSTERIA_API_KEY.is_file():
        return False
    try:
        request = Request(
            f'http://127.0.0.1:{port}/traffic',
            headers={'Authorization': hysteria_api_key()},
        )
        with urlopen(request, timeout=3) as response:
            if response.status != 200:
                return False
            payload = json.load(response)
    except (OSError, ValueError, TypeError):
        return False
    if not isinstance(payload, dict):
        return False
    return all(
        isinstance(client_id, str)
        and isinstance(counters, dict)
        and type(counters.get('tx')) is int
        and type(counters.get('rx')) is int
        and min(counters['tx'], counters['rx']) >= 0
        for client_id, counters in payload.items()
    )


def wait_for_health(candidate):
    deadline = time.monotonic() + 5
    while True:
        if health(candidate):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.1, remaining))


def validate_promotion_server_state(version, candidate, canary):
    public_ports = candidate['hysteria'].get('public_ports')
    if (not isinstance(public_ports, list) or len(public_ports) < 2
            or any(type(port) is not int or not 1 <= port <= 65535
                   for port in public_ports)
            or len(set(public_ports)) != len(public_ports)):
        raise ValueError('candidate has no valid Hysteria port range')

    expected_routes = vless_public_routes(candidate) + hysteria_public_routes(candidate)
    observed_routes = canary.get('routes', [])
    route_fields = ('host', 'proto', 'public', 'backend')
    expected_route_keys = {
        tuple(item.get(field) for field in route_fields)
        for item in expected_routes
    }
    observed_route_keys = {
        tuple(item.get(field) for field in route_fields)
        for item in observed_routes if isinstance(item, dict)
    }
    if (not expected_routes or len(observed_routes) != len(expected_routes)
            or observed_route_keys != expected_route_keys):
        raise ValueError('canary routes do not match the candidate endpoints')
    if not wait_for_health(candidate):
        raise RuntimeError('candidate server health check failed')
    if not routes_are_installed(expected_routes):
        raise RuntimeError('candidate public routes are not installed')

    return {
        'version': version,
        'result': 'passed',
        'checked_at': int(time.time()),
        'candidate_sha256': candidate_fingerprint(candidate),
        'listeners': {
            'wss': candidate['ports']['xray'],
            'xhttp': next(item['backend'] for item in candidate['vless_endpoints']
                          if item['name'] == 'xhttp'),
            'vision': next(item['backend'] for item in candidate['vless_endpoints']
                           if item['name'] == 'vision'),
            'hysteria': candidate['ports']['hysteria'],
        },
        'tcp_routes': [
            {'public': item['public'], 'backend': item['backend']}
            for item in expected_routes if item['proto'] == 'tcp'
        ],
        'hysteria_public_ports': sorted(public_ports),
    }


def hysteria_runtime_healthy(candidate):
    port = candidate.get('ports', {}).get('hysteria')
    if type(port) is not int or not udp_listener(port):
        return False
    public_ports = candidate.get('hysteria', {}).get('public_ports', ())
    expected_routes = [route('udp', public, port) for public in public_ports if type(public) is int]
    if not expected_routes or len(expected_routes) != len(public_ports):
        return False
    if any(expected not in candidate.get('routes', []) for expected in expected_routes):
        return False
    certificate = ROOT / 'tls/current/tls.crt'
    if not certificate.is_file():
        return False
    try:
        result = subprocess.run(
            ['openssl', 'x509', '-in', str(certificate), '-noout',
             '-checkend', '0', '-ext', 'subjectAltName'],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    tls_name = candidate.get('hysteria', {}).get('tls_name')
    san_pattern = (
        rf'(?<![A-Za-z0-9])DNS:{re.escape(tls_name)}(?![A-Za-z0-9.-])'
        if isinstance(tls_name, str) and tls_name
        else rf'(?<![A-Za-z0-9])IP Address:\s*{re.escape(HOST)}(?![0-9.])'
    )
    return re.search(san_pattern, result.stdout) is not None


def udp_listener(port):
    try:
        sockets = run(['ss', '-H', '-lun'])
    except (OSError, subprocess.CalledProcessError):
        return False
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        local_port = fields[-2].rsplit(':', 1)[-1]
        if local_port == str(port):
            return True
    return False


def tcp_listener(port, *, loopback_only=False):
    try:
        sockets = run(['ss', '-H', '-ltn'])
    except (OSError, subprocess.CalledProcessError):
        return False
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        local_address, separator, local_port = fields[-2].rpartition(':')
        if not separator or local_port != str(port):
            continue
        local_address = local_address.strip('[]')
        if not loopback_only or local_address in {'127.0.0.1', '::1'}:
            return True
    return False


def validate_xray(binary, config):
    subprocess.run(
        [str(binary), 'run', '-test', '-c', str(config)],
        check=True, capture_output=True, text=True, timeout=15,
    )


def write_xray_config(path, value):
    atomic_json(path, value, 0o640)
    shutil.chown(path, user='root', group='vps-xray')


def xray_config_metadata_matches(path):
    try:
        metadata = Path(path).stat()
        group_id = grp.getgrnam('vps-xray').gr_gid
    except (OSError, KeyError):
        return False
    return (
        stat.S_IMODE(metadata.st_mode) == 0o640
        and (os.geteuid() != 0 or metadata.st_uid == 0)
        and metadata.st_gid == group_id
    )


def flush_observer_counters():
    if not OBSERVER.is_file():
        raise ValueError('traffic observer is unavailable')
    subprocess.run(
        [sys.executable, str(OBSERVER), '--once', '--skip-xray-sync'],
        capture_output=True, text=True, timeout=30, check=True,
    )


def xray_client_entries(accounts, *, flow='xtls-rprx-vision'):
    entries = []
    for account in accounts:
        client_id = account.get('vless_uuid')
        if not isinstance(client_id, str) or not client_id:
            raise ValueError('active account has no VLESS UUID')
        entry = {
            'id': client_id,
            'email': account['id'],
        }
        if flow:
            entry['flow'] = flow
        entries.append(entry)
    return entries


def xray_sync(version, *, restart_service=True):
    state = state_read()
    candidate = state['releases'].get(version) or read_json(ROOT / (version + '.candidate.json'))
    if not candidate or not candidate.get('vless', {}).get('enabled'):
        raise ValueError('release has no VLESS runtime')
    endpoints = candidate.get('vless_endpoints')
    backends = (
        [item.get('backend') for item in endpoints]
        if isinstance(endpoints, list)
        else [candidate['vless'].get('backend')]
    )
    if not backends or any(
        type(backend) is not int or not 1 <= backend <= 65535
        for backend in backends
    ):
        raise ValueError('VLESS runtime backend port is invalid')
    config_path = CONFIG / 'runtime' / version / 'xray.json'
    binary = RELEASES / version / 'bin' / 'vps-xray'
    unit = f'vps-node-xray-{version}.service'
    if not config_path.is_file() or not binary.is_file():
        raise ValueError('VLESS runtime is incomplete')
    previous = read_json(config_path)
    updated = copy.deepcopy(previous)
    accounts = account_rows()
    proxy_inbounds = [
        inbound for inbound in updated.get('inbounds', [])
        if inbound.get('protocol') == 'vless' and isinstance(inbound.get('settings'), dict)
    ]
    if not proxy_inbounds:
        raise ValueError('Xray runtime has no VLESS inbound')
    clients_changed = False
    for inbound in proxy_inbounds:
        stream_settings = inbound.get('streamSettings') or {}
        flow = (
            'xtls-rprx-vision'
            if (stream_settings.get('security') == 'reality'
                and stream_settings.get('network', 'tcp') == 'tcp')
            else None
        )
        clients = xray_client_entries(accounts, flow=flow)
        if inbound['settings'].get('clients') != clients:
            clients_changed = True
        inbound['settings']['clients'] = clients
    restart_required = clients_changed or any(
        not tcp_listener(backend) for backend in backends
    )
    if not restart_required and xray_config_metadata_matches(config_path):
        return {'synced': version, 'clients': len(accounts), 'changed': False}
    restart_attempted = False
    try:
        if restart_required and restart_service:
            flush_observer_counters()
        write_xray_config(config_path, updated)
        validate_xray(binary, config_path)
        if restart_required and restart_service:
            restart_attempted = True
            run(['systemctl', 'restart', unit])
    except Exception as error:
        try:
            write_xray_config(config_path, previous)
            if restart_attempted:
                validate_xray(binary, config_path)
                run(['systemctl', 'restart', unit])
        except Exception:
            raise RuntimeError('Xray account sync failed and service rollback failed') from None
        raise error
    return {'synced': version, 'clients': len(accounts), 'changed': clients_changed}


def sync_vless_accounts():
    state = state_read()
    versions = set(state.get('canaries', {}))
    if state.get('active'):
        versions.add(state['active'])
    synced = []
    for version in sorted(versions):
        candidate = state['releases'].get(version) or read_json(ROOT / (version + '.candidate.json'))
        if candidate and candidate.get('vless', {}).get('enabled'):
            synced.append(xray_sync(version))
    return {'synced': synced}


def reconcile_candidate(candidate, version):
    """Rebuild guest routing from today's database, including during rollback."""
    workers = workers_read()
    if candidate.get('vless', {}).get('enabled'):
        candidate['workers'] = {}
        candidate['personal'] = {'ports': []}
        if 'hysteria' in candidate:
            candidate['hysteria']['public_ports'] = [
                port for port in candidate['hysteria'].get('public_ports', [])
                if port != DEFAULT_HYSTERIA_LEGACY_PUBLIC_PORT
            ]
        candidate['routes'] = effective_release_routes(candidate, retire_legacy=True)
        return workers
    accounts = {a['id']: a for a in account_rows()}
    for ident, records in workers.items():
        for record in records:
            if record['version'] != version or record.get('retired'):
                continue
            account = accounts.get(ident)
            if account is None or record.get('credential_hash') != account_fingerprint(account):
                retire_worker(record)
    selected = {ident: ensure_worker(account, version, candidate['slot'], workers)
                for ident, account in accounts.items()}
    candidate['workers'] = selected
    candidate['routes'] = [r for r in candidate['routes'] if r['host'] == '127.0.0.1'
                           or r['public'] not in range(8400, 8432)] + worker_routes(workers, version)
    atomic_json(ROOT / 'workers.json', workers)
    return workers


def write_active(version):
    temporary = ROOT / 'active.tmp'
    with temporary.open('w') as output:
        os.fchmod(output.fileno(), 0o644)
        output.write(version or '')
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, ROOT / 'active')


def sync_legacy_boot(version):
    state = state_read()
    if state.get('retired_protocols'):
        legacy_units = (
            'vps-hysteria.service', 'vps-shadowsocks.service',
            'vps-node-guests-legacy.service', 'vps-node-traffic-legacy.service',
        )
        personal_units = sorted(
            path.name for path in Path('/etc/systemd/system').glob('vps-node-personal-*.service')
        )
        shutdown_failed = False
        for unit in (*legacy_units, *personal_units):
            try:
                run_existing_unit(['systemctl', 'disable', '--now', unit])
            except Exception:
                shutdown_failed = True
        if shutdown_failed:
            raise RuntimeError('legacy proxy service retirement incomplete')
        return
    action = 'enable' if version == 'legacy' else 'disable'
    retire_personal = (
        version != 'legacy'
        and configured_port_list(
            'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS', DEFAULT_SHADOWSOCKS_LEGACY_PUBLIC_PORTS,
        ) == ()
    )
    for unit in ('vps-hysteria.service', 'vps-shadowsocks.service'):
        if unit == 'vps-shadowsocks.service' and retire_personal:
            run_existing_unit(['systemctl', 'disable', '--now', unit])
        else:
            run_existing_unit(['systemctl', action, unit])


def run_existing_unit(command):
    unit = command[-1]
    result = subprocess.run(
        ['systemctl', 'show', '--property=LoadState', '--value', unit],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError('could not inspect systemd unit ' + unit)
    load_state = result.stdout.strip()
    if load_state == 'not-found':
        return
    if not load_state:
        raise RuntimeError('systemd returned an empty load state for ' + unit)
    run(command)


def complete_legacy_retirement(version):
    failed_steps = []
    try:
        retire_legacy_workers()
    except Exception:
        failed_steps.append('guest worker shutdown or final accounting sample')
    try:
        sync_legacy_boot(version)
    except Exception:
        failed_steps.append('legacy service shutdown')
    if failed_steps:
        raise RuntimeError('legacy protocol retirement incomplete: ' + ', '.join(failed_steps))


def activate(version, *, promote_canary=False, acceptance=None):
    state = state_read()
    old_state = copy.deepcopy(state)
    candidate = state['releases'].get(version) or read_json(ROOT / (version + '.candidate.json'))
    if not candidate or candidate.get('status', 'ready') != 'ready':
        raise ValueError('release is not ready')
    if state.get('retired_protocols') and not candidate.get('vless', {}).get('enabled'):
        raise ValueError('legacy proxy protocols have been retired')
    other_canaries = set(state.get('canaries', {})) - {version}
    if other_canaries and isinstance(candidate.get('vless_endpoints'), list):
        raise ValueError('other release canaries must be disabled before activation')
    if candidate.get('vless', {}).get('enabled'):
        state['retired_protocols'] = ['ss', 'ssr', 'vmess']
    canary = state.get('canaries', {}).get(version)
    named_endpoints = candidate.get('vless_endpoints')
    promotion_acceptance = None
    if isinstance(named_endpoints, list):
        if version not in state.get('releases', {}):
            if not promote_canary:
                raise ValueError('named VLESS release must pass all canaries before promotion')
            expected_endpoints = {'xhttp', 'vision', 'hysteria'}
            expected_routes = vless_public_routes(candidate)
            expected_routes.extend(hysteria_public_routes(candidate))
            observed_canary_routes = canary.get('routes', []) if canary else []
            canary_route_keys = {
                (item.get('host'), item.get('proto'), item.get('public'), item.get('backend'))
                for item in observed_canary_routes
            }
            expected_route_keys = {
                (item.get('host'), item.get('proto'), item.get('public'), item.get('backend'))
                for item in expected_routes
            }
            if (not canary
                    or set(canary.get('endpoints', [])) != expected_endpoints
                    or len(observed_canary_routes) != len(expected_routes)
                    or canary_route_keys != expected_route_keys):
                raise ValueError('XHTTP, Vision, and Hysteria canaries must pass before promotion')
            client_acceptance = validate_promotion_acceptance(
                version, candidate, acceptance,
            )
            server_validation = validate_promotion_server_state(
                version, candidate, canary,
            )
            promotion_acceptance = {
                **client_acceptance,
                'server_validation': server_validation,
            }
        elif promote_canary:
            raise ValueError('an existing release cannot be promoted from canary state')
    else:
        was_canary = bool(
            candidate.get('hysteria', {}).get('canary')
            or candidate.get('vless', {}).get('canary')
        )
    if not isinstance(named_endpoints, list) and was_canary:
        routes = vless_public_routes(candidate)
        if promote_canary:
            if (not candidate.get('vless', {}).get('canary')
                    or candidate.get('hysteria', {}).get('canary')
                    or not canary or canary.get('routes') != routes or len(routes) != 1):
                raise ValueError('VLESS canary must be enabled before promotion')
        else:
            active_release = state['releases'].get(state.get('active'), {})
            active_routes = vless_public_routes(active_release)
            same_public_route = (
                not active_release.get('vless', {}).get('canary')
                and state.get('active') != version
                and len(routes) == 1
                and len(active_routes) == 1
                and all(
                    routes[0].get(key, HOST) == active_routes[0].get(key, HOST)
                    for key in ('proto', 'public', 'host')
                )
            )
            if (canary or state.get('canaries') or not same_public_route
                    or candidate.get('hysteria', {}).get('canary')):
                raise ValueError(
                    'VLESS canary requires an enabled route or the active VLESS public route',
                )
        candidate['vless']['canary'] = False
    elif not isinstance(named_endpoints, list) and promote_canary:
        raise ValueError('release is not a VLESS canary')
    if isinstance(named_endpoints, list) and canary:
        candidate['vless']['canary'] = False
        candidate.setdefault('hysteria', {})['canary'] = False
    candidate = copy.deepcopy(candidate)
    if promotion_acceptance is not None:
        candidate['promotion_acceptance'] = promotion_acceptance
    if candidate.get('vless', {}).get('enabled'):
        xray_sync(version)
    if version == 'legacy':
        for unit in ('vps-hysteria.service', 'vps-shadowsocks.service',
                     'vps-node-guests-legacy.service', 'vps-node-traffic-legacy.service'):
            run(['systemctl', 'start', unit])
    workers = reconcile_candidate(candidate, version)
    if promote_canary:
        state['canaries'].pop(version)
    if candidate.get('vless', {}).get('enabled'):
        state.pop('canaries', None)
    elif not state.get('canaries'):
        state.pop('canaries', None)
    candidate_routes = effective_release_routes(
        candidate, retire_legacy=bool(state.get('retired_protocols')),
    ) + canary_routes(state)
    # Reconciliation records are durable independently of route promotion.
    # Only state.json is authoritative; active is a small controller gate restored at boot.
    state_committed = False
    def persist(next_state):
        nonlocal state_committed
        atomic_json(ROOT / 'state.json', next_state)
        state_committed = True
        if not next_state.get('retired_protocols'):
            sync_legacy_boot(version)
        write_active(version)
        sync_tunnel_origin(next_state['releases'].get(version))
    previous_routes = all_current_routes(old_state, workers)
    if not wait_for_health(candidate):
        raise RuntimeError('candidate health check failed')
    candidate_path = ROOT / (version + '.candidate.json')
    original_candidate = read_json(candidate_path) if promote_canary else None
    atomic_json(candidate_path, candidate)
    try:
        state['releases'][version] = candidate
        state['active'] = version
        if state.get('retired_protocols'):
            atomic_json(ROOT / 'state.json', state)
            state_committed = True
            apply_routes(candidate_routes)
            write_active(version)
            sync_tunnel_origin(state['releases'].get(version))
        else:
            apply_routes(candidate_routes)
            persist(state)
    except Exception as error:
        if state_committed and state.get('retired_protocols'):
            recovery_failures = []
            try:
                apply_routes(candidate_routes)
            except Exception:
                recovery_failures.append('target routes')
            try:
                write_active(version)
            except Exception:
                recovery_failures.append('active marker')
            try:
                complete_legacy_retirement(version)
            except Exception:
                recovery_failures.append('legacy services')
            try:
                sync_tunnel_origin(state['releases'].get(version))
            except Exception:
                recovery_failures.append('Tunnel origin')
            if recovery_failures:
                raise RuntimeError(
                    'VLESS cutover is committed; recovery incomplete: '
                    + ', '.join(recovery_failures)
                    + f'; activation error: {error}'
                ) from error
            raise RuntimeError(
                f'VLESS cutover is committed; recovery completed after activation error: {error}'
            ) from error
        try:
            apply_routes(previous_routes)
        finally:
            try:
                atomic_json(ROOT / 'state.json', old_state)
            finally:
                sync_legacy_boot(old_state.get('active') or 'legacy')
                write_active(old_state.get('active'))
                sync_tunnel_origin(
                    old_state.get('releases', {}).get(old_state.get('active')),
                )
        if promote_canary and original_candidate:
            atomic_json(candidate_path, original_candidate)
        raise
    retired = bool(state.get('retired_protocols'))
    if retired:
        complete_legacy_retirement(version)
    stop_unrouted_candidate_units(state)
    return {'active':version, 'retained_versions':list(state['releases']), 'old_processes_stopped':retired}


def prepare_canary_services(version, candidate, has_vless_routes, routes, kind):
    start_release_units(version)
    try:
        if has_vless_routes:
            xray_sync(version)
        if not wait_for_health(candidate):
            raise RuntimeError('canary health check failed')
        if any(
            not (tcp_listener(item['backend']) if item['proto'] == 'tcp'
                 else udp_listener(item['backend']))
            for item in routes
        ):
            raise RuntimeError(f'canary {kind} listener health check failed')
    except Exception:
        state = state_read()
        if (version != state.get('active')
                and version not in state.get('releases', {})
                and version not in state.get('canaries', {})):
            stop_release_units(version)
        raise


def canary_enable(version, endpoint=None):
    state = state_read()
    candidate = state['releases'].get(version) or read_json(ROOT / (version + '.candidate.json'))
    if not candidate or candidate.get('status', 'ready') != 'ready':
        raise ValueError('release is not ready')
    if state.get('retired_protocols') and not candidate.get('vless', {}).get('enabled'):
        raise ValueError('legacy proxy protocols have been retired')
    named_endpoints = candidate.get('vless_endpoints')
    if isinstance(named_endpoints, list):
        has_vless_routes = endpoint in ('xhttp', 'vision')
        if endpoint in ('xhttp', 'vision'):
            routes = vless_public_routes(candidate, endpoint)
            kind = f'VLESS {endpoint.upper()} TCP'
        elif endpoint == 'hysteria':
            routes = hysteria_public_routes(candidate)
            kind = 'Hysteria UDP'
        else:
            raise ValueError('named release canary requires xhttp, vision, or hysteria endpoint')
    else:
        vless_routes = vless_public_routes(candidate)
        has_vless_routes = bool(vless_routes)
        hysteria_routes = hysteria_public_routes(candidate)
        if vless_routes:
            routes = vless_routes
            kind = 'VLESS TCP'
        elif candidate.get('hysteria', {}).get('canary'):
            routes = hysteria_routes
            kind = 'Hysteria UDP'
        else:
            raise ValueError('release is not a proxy canary')
        if len(routes) != 1:
            raise ValueError(f'canary must publish exactly one {kind} route')
    if not routes:
        raise ValueError(f'canary has no {kind} route')
    current = all_current_routes(state, workers_read())
    occupied = {(item['proto'], item['public'], item.get('host', HOST)) for item in current}
    active_release = state.get('releases', {}).get(state.get('active'), {})
    active_keys = {
        (item['proto'], item['public'], item.get('host', HOST))
        for item in [*vless_public_routes(active_release), *hysteria_public_routes(active_release)]
    }
    existing_canary_keys = {
        (item['proto'], item['public'], item.get('host', HOST))
        for item in state.get('canaries', {}).get(version, {}).get('routes', [])
    }
    for item in routes:
        key = (item['proto'], item['public'], item.get('host', HOST))
        if key in occupied and key not in active_keys and key not in existing_canary_keys:
            raise ValueError('canary public port is already routed')
    other_canary_keys = {
        (item['proto'], item['public'], item.get('host', HOST))
        for other_version, canary in state.get('canaries', {}).items()
        if other_version != version
        for item in canary.get('routes', [])
    }
    if any(
        (item['proto'], item['public'], item.get('host', HOST)) in other_canary_keys
        for item in routes
    ):
        raise ValueError('canary public port is already routed')
    prepare_canary_services(version, candidate, has_vless_routes, routes, kind)
    previous = copy.deepcopy(state)
    canary = state.setdefault('canaries', {}).setdefault(
        version, {'routes': [], 'enabled': int(time.time())},
    )
    existing_routes = {
        (item['host'], item['proto'], item['public'], item['backend'])
        for item in canary.get('routes', [])
    }
    canary['routes'].extend(
        item for item in routes
        if (item['host'], item['proto'], item['public'], item['backend']) not in existing_routes
    )
    if isinstance(named_endpoints, list):
        canary.setdefault('endpoints', [])
        if endpoint not in canary['endpoints']:
            canary['endpoints'].append(endpoint)
    try:
        atomic_json(ROOT / 'state.json', state)
        apply_routes(all_current_routes(state, workers_read()))
    except Exception:
        atomic_json(ROOT / 'state.json', previous)
        try:
            apply_routes(all_current_routes(previous, workers_read()))
        finally:
            stop_unrouted_candidate_units(previous)
        raise
    stop_unrouted_candidate_units(state)
    if isinstance(named_endpoints, list):
        return {'enabled': version, 'endpoint': endpoint,
                'ports': [item['public'] for item in routes]}
    return {'enabled': version, 'port': routes[0]['public']}


def canary_disable(version):
    state = state_read()
    if version not in state.get('canaries', {}):
        flush_observer_counters()
        stop_unrouted_candidate_units(state)
        return {'disabled': version, 'existing': False}
    previous = copy.deepcopy(state)
    state['canaries'].pop(version)
    if not state['canaries']:
        state.pop('canaries')
    try:
        atomic_json(ROOT / 'state.json', state)
        apply_routes(all_current_routes(state, workers_read()))
        flush_observer_counters()
    except Exception:
        atomic_json(ROOT / 'state.json', previous)
        apply_routes(all_current_routes(previous, workers_read()))
        raise
    stop_unrouted_candidate_units(state)
    return {'disabled': version}


def restore(*, boot=False):
    state = state_read()
    active = state.get('active')
    retired = bool(state.get('retired_protocols'))
    sync_errors = []
    if active and state['releases'].get(active, {}).get('vless', {}).get('enabled'):
        try:
            xray_sync(active, restart_service=not boot)
        except Exception as error:
            if not retired:
                raise
            sync_errors.append(error)
    for version, canary in state.get('canaries', {}).items():
        if any(route.get('proto') == 'tcp' for route in canary.get('routes', [])):
            try:
                xray_sync(version, restart_service=not boot)
            except Exception as error:
                if not retired:
                    raise
                sync_errors.append(error)
    if retired:
        recovery_failures = []
        try:
            apply_routes(all_current_routes(state, workers_read()))
        except Exception:
            recovery_failures.append('target routes')
        try:
            write_active(state.get('active'))
        except Exception:
            recovery_failures.append('active marker')
        retirement_error = None
        try:
            complete_legacy_retirement(state.get('active') or 'legacy')
        except RuntimeError as error:
            retirement_error = error
            recovery_failures.append('legacy services')
        try:
            sync_tunnel_origin(
                state.get('releases', {}).get(active), restart_service=not boot,
            )
        except Exception:
            recovery_failures.append('Tunnel origin')
        if recovery_failures:
            if recovery_failures == ['legacy services'] and not sync_errors:
                stop_unrouted_candidate_units(state)
                return {
                    'restored': True,
                    'active': state.get('active'),
                    'legacy_retirement_complete': False,
                }
            raise RuntimeError(
                'retired protocol state remains authoritative; recovery incomplete: '
                + ', '.join(recovery_failures)
            ) from (sync_errors[0] if sync_errors else retirement_error)
        if sync_errors:
            raise RuntimeError(
                'legacy protocols are retired, but Xray synchronization failed'
            ) from sync_errors[0]
        stop_unrouted_candidate_units(state)
        return {
            'restored': True,
            'active': state.get('active'),
            'legacy_retirement_complete': True,
        }
    else:
        sync_legacy_boot(state.get('active') or 'legacy')
        apply_routes(all_current_routes(state, workers_read()))
    write_active(state.get('active'))
    if not retired:
        sync_tunnel_origin(
            state.get('releases', {}).get(active), restart_service=not boot,
        )
    stop_unrouted_candidate_units(state)
    return {'restored': True, 'active': state.get('active')}


def restore_routes():
    state = state_read()
    routes = all_current_routes(state, workers_read())
    apply_routes(routes)
    return {'restored': True, 'routes': len(routes)}


@contextmanager
def controller_transaction():
    # Same lock order as the panel: controller lock, then helper operation lock.
    path = DB.parent / 'controller.lock'
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o660)
    with os.fdopen(descriptor, 'a') as lock:
        owner = pwd.getpwnam('vpsguests')
        os.fchown(lock.fileno(), owner.pw_uid, owner.pw_gid)
        os.fchmod(lock.fileno(), 0o660)
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def discard(version):
    if version in state_read()['releases']:
        raise ValueError('published releases must be retained for rollback')
    if version in state_read().get('canaries', {}):
        raise ValueError('disable canary route before discarding release')
    workers = workers_read()
    for records in workers.values():
        for record in records:
            if record['version'] == version and not record.get('retired'):
                retire_worker(record)
    atomic_json(ROOT / 'workers.json', workers)
    for path in release_units(version):
        run(['systemctl', 'disable', '--now', path.name])
        path.unlink()
    # Keep files/counters as an audit trail; removing the reservation permits slot reuse.
    (ROOT / (version + '.candidate.json')).unlink(missing_ok=True)
    run(['systemctl', 'daemon-reload'])
    return {'discarded': version}


def status():
    state = state_read()
    active = state.get('active') or 'legacy'
    workers = []
    for ident, records in workers_read().items():
        selected = next((r for r in reversed(records) if r['version'] == active and not r.get('retired')), None)
        workers.append({'id':ident, 'generations':len(records),
                        'pid':unit_pid(selected['unit']) if selected else 0,
                        'active_version':active if selected else None})
    return {'active':state['active'], 'versions':list(state['releases']),
            'canaries':list(state.get('canaries', {})), 'workers':workers}


def build_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    stage_parser = sub.add_parser('stage')
    stage_parser.add_argument('source', type=Path)
    stage_parser.add_argument('version')
    stage_parser.add_argument('--canary', action='store_true')
    stage_parser.add_argument('--hysteria-public-port', type=hysteria_public_port)
    stage_parser.add_argument('--hysteria-public-ports', type=parse_port_range)
    stage_parser.add_argument('--salamander-password-file', type=Path)
    stage_parser.add_argument('--vless-public-port', type=vless_public_port)
    stage_parser.add_argument('--xhttp-public-port', type=vless_public_port)
    stage_parser.add_argument('--vision-public-port', type=vless_public_port)
    stage_parser.add_argument('--reality-settings-file', type=Path)
    stage_parser.add_argument('--vless-transport', choices=('tcp', 'xhttp'), default='tcp')
    stage_parser.add_argument('--xhttp-path', default='/')
    stage_parser.add_argument('--xhttp-mode', choices=XHTTP_MODES, default='auto')
    stage_parser.add_argument('--xhttp-reuse-max-concurrency')
    stage_parser.add_argument('--wss-hostname')
    stage_parser.add_argument('--wss-path')
    source_parser = sub.add_parser('register-legacy')
    source_parser.add_argument('source', type=Path)
    for command in ['activate', 'rollback', 'discard', 'canary-disable', 'xray-sync']:
        command_parser = sub.add_parser(command)
        command_parser.add_argument('version')
    promote_parser = sub.add_parser('promote')
    promote_parser.add_argument('version')
    promote_parser.add_argument('--acceptance-file', type=Path)
    evidence_parser = sub.add_parser('promotion-evidence-template')
    evidence_parser.add_argument('version')
    canary_parser = sub.add_parser('canary-enable')
    canary_parser.add_argument('version')
    canary_parser.add_argument('--endpoint', choices=('xhttp', 'vision', 'hysteria'))
    for command in ['sync-vless', 'adopt', 'status', 'restore-routes']:
        sub.add_parser(command)
    restore_parser = sub.add_parser('restore')
    restore_parser.add_argument('--boot', action='store_true')
    return parser


def main():
    helper = Path(sys.argv[0]).name == 'vps-workerctl'
    args = None if helper else build_parser().parse_args()
    if os.geteuid() != 0:
        raise SystemExit('run as root')
    ROOT.mkdir(parents=True, exist_ok=True)
    controller = None if helper else controller_transaction()
    if controller:
        controller.__enter__()
    lock = (ROOT / 'operation.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX)
    if helper:
        if sys.argv[1:] == ['refresh-vless']:
            result = sync_vless_accounts()
        elif len(sys.argv) == 3 and sys.argv[1] in ('status', 'start', 'stop'):
            result = worker_command(sys.argv[1], sys.argv[2])
        else:
            raise SystemExit('usage: vps-workerctl status|start|stop UUID|refresh-vless')
    elif args.command == 'stage':
        result = stage(
            args.source, args.version, canary=args.canary,
            hysteria_public_port_override=args.hysteria_public_port,
            salamander_password_file=args.salamander_password_file,
            vless_public_port_override=args.vless_public_port,
            hysteria_public_ports_override=args.hysteria_public_ports,
            xhttp_public_port_override=args.xhttp_public_port,
            vision_public_port_override=args.vision_public_port,
            reality_settings_file=args.reality_settings_file,
            wss_hostname=args.wss_hostname,
            wss_path=args.wss_path,
            vless_transport=args.vless_transport,
            xhttp_path=args.xhttp_path,
            xhttp_mode=args.xhttp_mode,
            xhttp_reuse_max_concurrency=args.xhttp_reuse_max_concurrency,
        )
    elif args.command == 'register-legacy':
        result = register_legacy(args.source)
    elif args.command in ('activate', 'rollback'):
        result = activate(release_id(args.version))
    elif args.command == 'promote':
        result = activate(
            release_id(args.version), promote_canary=True,
            acceptance=(
                read_promotion_acceptance(args.acceptance_file)
                if args.acceptance_file is not None else None
            ),
        )
    elif args.command == 'promotion-evidence-template':
        version = release_id(args.version)
        candidate = state_read().get('releases', {}).get(version)
        if candidate is None:
            candidate = read_json(ROOT / (version + '.candidate.json'))
        if not candidate or candidate.get('status', 'ready') != 'ready':
            raise ValueError('release is not ready for acceptance evidence')
        result = promotion_evidence_template(version, candidate)
    elif args.command == 'canary-enable':
        result = canary_enable(release_id(args.version), endpoint=args.endpoint)
    elif args.command == 'canary-disable':
        result = canary_disable(release_id(args.version))
    elif args.command == 'xray-sync':
        result = xray_sync(release_id(args.version))
    elif args.command == 'sync-vless':
        result = sync_vless_accounts()
    elif args.command == 'discard':
        result = discard(release_id(args.version))
    elif args.command == 'adopt':
        result = adopt_workers()
    elif args.command == 'restore':
        result = restore(boot=args.boot)
    elif args.command == 'restore-routes':
        result = restore_routes()
    else:
        result = status()
    print(json.dumps(result))


if __name__=='__main__':
    main()
