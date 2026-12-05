import importlib.util
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / 'ops/tunnel_origin.py'


def load_module():
    assert SCRIPT.is_file(), 'Tunnel origin resolver is not installed'
    spec = importlib.util.spec_from_file_location('tunnel_origin_under_test', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_staged_release_does_not_change_the_persisted_tunnel_origin():
    module = load_module()
    state = {
        'active': 'blue',
        'releases': {
            'blue': {
                'ports': {'xray': 28443},
                'vless': {'enabled': True, 'transport': 'ws', 'backend': 28443},
            },
        },
    }

    assert module.resolve_origin(state) == '127.0.0.1:28443'


def test_tunnel_origin_uses_the_persisted_release_after_promotion():
    module = load_module()
    state = {
        'active': 'green',
        'releases': {
            'blue': {
                'ports': {'xray': 28443},
                'vless': {'enabled': True, 'transport': 'ws', 'backend': 28443},
            },
            'green': {
                'ports': {'xray': 29443},
                'vless': {'enabled': True, 'transport': 'ws', 'backend': 29443},
            },
        },
    }

    assert module.resolve_origin(state) == '127.0.0.1:29443'


def test_tunnel_origin_uses_wss_inbound_in_a_combined_release():
    module = load_module()
    state = {
        'active': 'dual',
        'releases': {
            'dual': {
                'ports': {'xray': 30443, 'xhttp': 30444},
                'vless': {'enabled': True, 'transport': 'xhttp', 'backend': 30444},
                'websocket': {'enabled': True, 'transport': 'ws', 'path': '/ws'},
            },
        },
    }

    assert module.resolve_origin(state) == '127.0.0.1:30443'


@pytest.mark.parametrize('state', [
    {'active': None, 'releases': {}},
    {'active': [], 'releases': {}},
    {'active': 'blue', 'releases': {'blue': {'vless': {'enabled': True, 'transport': 'reality'}}}},
    {'active': 'blue', 'releases': {'blue': {
        'ports': {'xray': 28443},
        'vless': {'enabled': True, 'transport': 'ws', 'backend': 29443},
    }}},
    {'active': 'blue', 'releases': {'blue': {
        'ports': None,
        'vless': {'enabled': True, 'transport': 'ws', 'backend': 28443},
    }}},
])
def test_tunnel_origin_fails_closed_without_a_consistent_active_wss_release(state):
    with pytest.raises(ValueError):
        load_module().resolve_origin(state)
