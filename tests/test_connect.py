import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / 'ops' / 'connect.py'


@pytest.fixture
def test_node_target(tmp_path):
    identity_file = tmp_path / 'test-node-key'
    identity_file.touch()
    return {
        'schema_version': 1,
        'node': {'ipv4': '203.0.113.19', 'ipv6': None},
        'ssh': {
            'alias': 'test-node',
            'port': 2222,
            'user': 'test-operator',
            'identity_file': str(identity_file),
            'host_key_alias': 'test-node-host',
            'host_key_fingerprint': 'SHA256:' + 'B' * 43,
            'host_key_verified': True,
        },
        'cloud': {
            'provider': 'example-cloud',
            'security_group_policy': 'reuse-existing',
            'security_group_id': 'sg-example',
        },
    }


def load_module():
    spec = importlib.util.spec_from_file_location('connect_under_test', MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ssh_command_uses_central_target_and_strict_host_key_check(test_node_target):
    module = load_module()
    ssh = test_node_target['ssh']
    ipv4 = test_node_target['node']['ipv4']
    command = module.build_ssh_command(test_node_target)

    assert command == [
        'ssh', '-F', '/dev/null', '-p', str(ssh['port']), '-i', ssh['identity_file'],
        '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
        '-o', f"HostKeyAlias={ssh['host_key_alias']}", f"{ssh['user']}@{ipv4}",
    ]


def test_ssh_command_refuses_an_unverified_server_host_key(test_node_target):
    module = load_module()
    test_node_target['ssh']['host_key_verified'] = False

    with pytest.raises(ValueError, match='host key.*not been verified'):
        module.build_ssh_command(test_node_target)


def test_ssh_command_refuses_a_missing_identity_file(tmp_path, test_node_target):
    module = load_module()
    test_node_target['ssh']['identity_file'] = str(tmp_path / 'missing-key')

    with pytest.raises(ValueError, match='identity file.*not found'):
        module.build_ssh_command(test_node_target)


def test_main_runs_the_configured_ssh_command(monkeypatch, tmp_path, test_node_target):
    module = load_module()
    path = tmp_path / 'node-target.json'
    path.write_text(json.dumps(test_node_target))
    monkeypatch.setenv('VPS_NODE_TARGET_CONFIG', str(path))
    commands = []
    monkeypatch.setattr(
        module.subprocess,
        'run',
        lambda command, check: commands.append((command, check)) or SimpleNamespace(returncode=0),
    )

    assert module.main() == 0
    assert commands == [(module.build_ssh_command(test_node_target), False)]
