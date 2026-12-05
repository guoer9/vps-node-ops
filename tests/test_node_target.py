import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def node_target_config(tmp_path):
    identity_file = tmp_path / 'test-node-key'
    identity_file.touch()
    return {
        'schema_version': 1,
        'node': {'ipv4': '203.0.113.17', 'ipv6': '2001:db8::17'},
        'ssh': {
            'alias': 'test-node',
            'port': 2222,
            'user': 'test-operator',
            'identity_file': str(identity_file),
            'host_key_alias': 'test-node-host',
            'host_key_fingerprint': 'SHA256:' + 'A' * 43,
            'host_key_verified': True,
        },
        'cloud': {
            'provider': 'example-cloud',
            'security_group_policy': 'reuse-existing',
            'security_group_id': 'sg-example',
        },
    }


def load_source(name, relative_path):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def target_path(tmp_path, node_target_config):
    path = tmp_path / 'node-target.json'
    path.write_text(json.dumps(node_target_config))
    return path


@pytest.fixture
def target_loader():
    return load_source('node_target_under_test', 'ops/node_target.py')


def test_loader_preserves_configured_node_and_access_settings(
    target_loader, target_path, node_target_config,
):
    assert target_loader.load_node_target(target_path) == node_target_config


def test_runtime_target_projection_excludes_local_access_configuration(
    target_loader, target_path, node_target_config,
):
    target = target_loader.load_node_target(target_path)

    assert target_loader.runtime_node_config(target) == {
        'schema_version': node_target_config['schema_version'],
        'node': node_target_config['node'],
    }


def test_target_loader_rejects_invalid_public_ip(target_loader, target_path, node_target_config):
    node_target_config['node']['ipv4'] = '999.999.999.999'
    target_path.write_text(json.dumps(node_target_config))

    with pytest.raises(ValueError, match='IPv4'):
        target_loader.load_node_target(target_path)


def test_server_tools_use_the_shared_ipv4_and_stable_certificate_path(
    monkeypatch, target_path, node_target_config,
):
    monkeypatch.setenv('VPS_NODE_TARGET_CONFIG', str(target_path))

    node = load_source('node_controller_target_test', 'ops/node.py')
    probe = load_source('hysteria_probe_target_test', 'ops/probe_hysteria.py')
    refresh = load_source('refresh_cert_target_test', 'panel/refresh-cert.py')
    hysteria_unit = (ROOT / 'panel' / 'vps-hysteria.service').read_text()

    assert node.HOST == probe.SERVER == refresh.HOST == node_target_config['node']['ipv4']
    assert '/var/lib/vps-node/tls/current/tls.crt' in hysteria_unit
    assert '/var/lib/vps-node/tls/current/tls.key' in hysteria_unit
