import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_node_target import node_target_config


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / 'ops' / 'connect.py'


def load_module():
    spec = importlib.util.spec_from_file_location('connect_under_test', MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ssh_command_uses_central_target_and_strict_host_key_check(node_target_config):
    module = load_module()
    ssh = node_target_config['ssh']
    ipv4 = node_target_config['node']['ipv4']
    command = module.build_ssh_command(node_target_config)

    assert command == [
        'ssh', '-F', '/dev/null', '-p', str(ssh['port']), '-i', ssh['identity_file'],
        '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
        '-o', f"HostKeyAlias={ssh['host_key_alias']}", f"{ssh['user']}@{ipv4}",
    ]


def test_ssh_command_refuses_an_unverified_server_host_key(node_target_config):
    module = load_module()
    node_target_config['ssh']['host_key_verified'] = False

    with pytest.raises(ValueError, match='host key.*not been verified'):
        module.build_ssh_command(node_target_config)


def test_ssh_command_refuses_a_missing_identity_file(tmp_path, node_target_config):
    module = load_module()
    node_target_config['ssh']['identity_file'] = str(tmp_path / 'missing-key')

    with pytest.raises(ValueError, match='identity file.*not found'):
        module.build_ssh_command(node_target_config)


def test_main_runs_the_configured_ssh_command(monkeypatch, tmp_path, node_target_config):
    module = load_module()
    path = tmp_path / 'node-target.json'
    path.write_text(json.dumps(node_target_config))
    monkeypatch.setenv('VPS_NODE_TARGET_CONFIG', str(path))
    commands = []
    monkeypatch.setattr(
        module.subprocess,
        'run',
        lambda command, check: commands.append((command, check)) or SimpleNamespace(returncode=0),
    )

    assert module.main() == 0
    assert commands == [(module.build_ssh_command(node_target_config), False)]
