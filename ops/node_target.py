"""Read the shared, non-secret target configuration for this VPS project."""

import ipaddress
import json
import os
from pathlib import Path
import re


SYSTEM_CONFIG = Path('/etc/vps-node/node-target.json')
SOURCE_CONFIG = Path(__file__).with_name('node-target.json')


def target_config_path():
    configured = os.environ.get('VPS_NODE_TARGET_CONFIG')
    if configured:
        return Path(configured).expanduser()
    if SYSTEM_CONFIG.is_file():
        return SYSTEM_CONFIG
    return SOURCE_CONFIG


def validate_node_target(target):
    if not isinstance(target, dict):
        raise ValueError('VPS node target configuration has invalid fields')
    schema_version = target.get('schema_version', 1)
    if type(schema_version) is not int or schema_version != 1:
        raise ValueError('VPS node target configuration version is unsupported')
    try:
        node = target['node']
    except (KeyError, TypeError):
        raise ValueError('VPS node target configuration has invalid fields') from None
    if not isinstance(node, dict):
        raise ValueError('VPS node target configuration has invalid fields')
    try:
        if not isinstance(node['ipv4'], str):
            raise ValueError
        ipaddress.IPv4Address(node['ipv4'])
    except (KeyError, TypeError, ValueError):
        raise ValueError('VPS node target configuration requires a valid IPv4 address') from None

    if node.get('ipv6') is not None:
        try:
            if not isinstance(node['ipv6'], str):
                raise ValueError
            ipaddress.IPv6Address(node['ipv6'])
        except (KeyError, TypeError, ValueError):
            raise ValueError('VPS node target configuration has an invalid IPv6 address') from None

    has_ssh = 'ssh' in target
    has_cloud = 'cloud' in target
    if has_ssh != has_cloud:
        raise ValueError('VPS node target configuration has incomplete access settings')

    if has_ssh:
        ssh = target['ssh']
        if not isinstance(ssh, dict):
            raise ValueError('VPS node target configuration has invalid SSH fields')
        try:
            if not isinstance(ssh['alias'], str) or not ssh['alias']:
                raise ValueError
            if type(ssh['port']) is not int or not 1 <= ssh['port'] <= 65535:
                raise ValueError
            if not isinstance(ssh['user'], str) or not ssh['user']:
                raise ValueError
            if not isinstance(ssh['identity_file'], str) or not ssh['identity_file']:
                raise ValueError
            if not isinstance(ssh['host_key_alias'], str) or not ssh['host_key_alias']:
                raise ValueError
            if not re.fullmatch(r'SHA256:[A-Za-z0-9+/]+', ssh['host_key_fingerprint']):
                raise ValueError
            if type(ssh['host_key_verified']) is not bool:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ValueError('VPS node target configuration has invalid SSH fields') from None

    if has_cloud:
        cloud = target['cloud']
        if not isinstance(cloud, dict):
            raise ValueError('VPS node target configuration has invalid cloud fields')
        try:
            if not isinstance(cloud['provider'], str) or not cloud['provider']:
                raise ValueError
            if cloud['security_group_policy'] != 'reuse-existing':
                raise ValueError
            if cloud['security_group_id'] is not None and not isinstance(
                cloud['security_group_id'], str,
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ValueError('VPS node target configuration has invalid cloud fields') from None
    return target


def load_node_target(path=None):
    config_path = Path(path).expanduser() if path is not None else target_config_path()
    try:
        target = json.loads(config_path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError('VPS node target configuration is missing or invalid') from None
    return validate_node_target(target)


def runtime_node_config(target):
    target = validate_node_target(target)
    return {
        'schema_version': target.get('schema_version', 1),
        'node': target['node'],
    }
