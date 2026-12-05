"""Final release regressions; services are simulated and files stay in tmp_path."""

import base64
import os
import json
import stat
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from test_release_review import FIRST, SECOND, record, release, sandbox, save


def reality_keypair():
    private_key = X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return {
        'privateKey': base64.urlsafe_b64encode(private_bytes).rstrip(b'=').decode(),
        'publicKey': base64.urlsafe_b64encode(public_bytes).rstrip(b'=').decode(),
    }


@pytest.mark.parametrize('has_active_account', [False, True], ids=['all-retired', 'active-and-retired'])
def test_stage_preserves_retired_accounts_without_requiring_candidate_workers(sandbox, has_active_account):
    node = sandbox
    retired = record(node, SECOND, 'blue', port=8401)
    retired['retired'] = True
    node.review_services.running.pop(retired['unit'])
    workers = {SECOND: [retired]}
    active_workers = {}
    if has_active_account:
        active_workers[FIRST] = [record(node, FIRST, 'blue')]
        workers.update(active_workers)
    else:
        node.review_accounts.clear()
    previous = release(node, 'blue', active_workers)
    save(node, {'active': 'blue', 'releases': {'blue': previous}}, workers)

    result = node.stage(node.review_source, 'green')

    candidate = node.read_json(node.ROOT / 'green.candidate.json')
    assert candidate['status'] == 'ready'
    assert set(candidate['workers']) == ({FIRST} if has_active_account else set())
    assert result['guest_count'] == int(has_active_account)
    assert node.workers_read()[SECOND] == [retired], 'staging discarded retired billing history'
    assert not any(route['public'] == 8401 for route in candidate['routes'])
    assert node.state_read()['active'] == 'blue', 'staging changed the active release'
    if has_active_account:
        assert node.unit_pid(active_workers[FIRST][0]['unit']), 'staging stopped the active worker'


def test_salamander_stage_pairs_server_and_subscription_runtime_without_persisting_password(
        sandbox, tmp_path, monkeypatch):
    node = sandbox
    tls_name = 'reality.example.test'
    monkeypatch.setattr(node, 'DEFAULT_HYSTERIA_TLS_NAME', tls_name)
    password_file = tmp_path / 'salamander.password'
    password_file.write_text('stage-only-canary-password\n')

    node.stage(
        node.review_source, 'green', canary=True,
        hysteria_public_port_override=29443,
        salamander_password_file=password_file,
    )

    candidate = node.read_json(node.ROOT / 'green.candidate.json')
    server_config = node.read_json(node.CONFIG / 'runtime/green/hysteria.json')
    subscription_password = (node.CONFIG / 'runtime/green/salamander.password').read_text().strip()
    assert candidate['hysteria'] == {
        'canary': True,
        'public_ports': [29443],
        'obfs': 'salamander',
        'password_file': str(password_file),
    }
    assert f'VPS_GUEST_HYSTERIA_SNI={tls_name}' in (
        node.review_units / 'vps-node-guests-green.service'
    ).read_text()
    assert server_config['obfs'] == {
        'type': 'salamander',
        'salamander': {'password': 'stage-only-canary-password'},
    }
    assert subscription_password == 'stage-only-canary-password'
    assert 'stage-only-canary-password' not in repr(candidate)


def test_vless_stage_builds_private_xray_runtime_and_public_canary_metadata(sandbox, tmp_path, monkeypatch):
    node = sandbox
    xray_core = tmp_path / 'vps-xray'
    xray_core.write_bytes(b'pinned xray test binary')
    xray_core.chmod(0o755)
    node.XRAY_CORE = xray_core
    node.XRAY_CORE_SHA256 = tmp_path / 'vps-xray.sha256'
    node.XRAY_CORE_SHA256.write_text(node.hashlib.sha256(xray_core.read_bytes()).hexdigest() + '\n')
    node.XRAY_CORE_VERSION = tmp_path / 'vps-xray.version'
    node.XRAY_CORE_VERSION.write_text('v26.2.6\n')
    monkeypatch.setattr(node.pwd, 'getpwnam', lambda _name: None)
    monkeypatch.setattr(node.grp, 'getgrnam', lambda _name: None)
    monkeypatch.setattr(node, 'validate_xray', lambda binary, config: None)
    reality_file = tmp_path / 'reality.json'
    keypair = reality_keypair()
    reality_file.write_text(json.dumps({
        **keypair,
        'shortId': 'abcd1234',
        'serverName': 'www.example.com',
        'dest': 'www.example.com:443',
    }))
    reality_file.chmod(0o600)
    node.review_accounts[:] = [{
        'id': FIRST, 'port': 8400, 'password': 'synthetic-fixture',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }]

    node.stage(
        node.review_source, 'green',
        vless_public_port_override=28443,
        reality_settings_file=reality_file,
    )

    candidate = node.read_json(node.ROOT / 'green.candidate.json')
    config = node.read_json(node.CONFIG / 'runtime/green/xray.json')
    manifest = node.read_json(node.RELEASES / 'green/pinned-binaries.json')
    assert candidate['ports']['xray_api'] != 19094
    assert config['inbounds'][1]['port'] == candidate['ports']['xray_api']
    assert candidate['vless'] == {
        'enabled': True, 'canary': True, 'public_port': 28443,
        'public_key': keypair['publicKey'], 'short_id': 'abcd1234',
        'sni': 'www.example.com', 'dest': 'www.example.com:443',
        'backend': 28443, 'version': 'v26.2.6',
        'sha256': node.hashlib.sha256(xray_core.read_bytes()).hexdigest(),
    }
    assert node.route('tcp', 28443, 28443) in candidate['routes']
    assert config['inbounds'][0]['settings']['clients'][0]['id'] == node.review_accounts[0]['vless_uuid']
    assert config['inbounds'][1]['listen'] == '127.0.0.1'
    assert config['inbounds'][0]['streamSettings']['realitySettings']['privateKey'] == keypair['privateKey']
    assert 'bin/vps-xray' in manifest['files']
    assert 'bin/ssserver-guests' not in manifest['files']
    assert 'bin/ssserver-presence' not in manifest['files']
    assert keypair['privateKey'] not in repr(candidate)
    assert candidate['workers'] == {}
    assert candidate['personal']['ports'] == []
    assert not any(route['public'] == 8400 for route in candidate['routes'])
    assert not (node.review_units / 'vps-node-personal-green.service').exists()


def test_wss_stage_builds_private_loopback_service_without_public_proxy_routes(
        sandbox, tmp_path, monkeypatch):
    node = sandbox
    xray_core = tmp_path / 'vps-xray'
    xray_core.write_bytes(b'pinned xray test binary')
    xray_core.chmod(0o755)
    node.XRAY_CORE = xray_core
    node.XRAY_CORE_SHA256 = tmp_path / 'vps-xray.sha256'
    node.XRAY_CORE_SHA256.write_text(node.hashlib.sha256(xray_core.read_bytes()).hexdigest() + '\n')
    node.XRAY_CORE_VERSION = tmp_path / 'vps-xray.version'
    node.XRAY_CORE_VERSION.write_text('v26.2.6\n')
    monkeypatch.setattr(node.pwd, 'getpwnam', lambda _name: None)
    monkeypatch.setattr(node.grp, 'getgrnam', lambda _name: None)
    monkeypatch.setattr(node, 'validate_xray', lambda binary, config: None)
    node.review_accounts[:] = [{
        'id': FIRST, 'port': 8400, 'password': 'synthetic-fixture',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }]

    node.stage(
        node.review_source, 'green',
        wss_hostname='edge.example.net', wss_path='/connect',
    )

    assert not any(
        'vps-tunnel-origin' in ' '.join(command)
        for command in node.review_services.calls
    )

    candidate = node.read_json(node.ROOT / 'green.candidate.json')
    config = node.read_json(node.CONFIG / 'runtime/green/xray.json')
    manifest = node.read_json(node.RELEASES / 'green/pinned-binaries.json')
    guest_unit = (node.review_units / 'vps-node-guests-green.service').read_text()
    proxy_inbound = config['inbounds'][0]
    assert f'EnvironmentFile=-{node.CONFIG / "public.env"}' in guest_unit
    assert candidate['vless']['transport'] == 'ws'
    assert candidate['vless']['hostname'] == 'edge.example.net'
    assert candidate['vless']['path'] == '/connect'
    assert candidate['vless']['backend'] == proxy_inbound['port']
    assert candidate['vless']['canary'] is False
    assert candidate['ports']['xray_api'] != 19094
    assert config['inbounds'][1]['port'] == candidate['ports']['xray_api']
    assert node.vless_public_routes(candidate) == []
    assert not any(route['host'] != '127.0.0.1' for route in candidate['routes'])
    assert proxy_inbound['listen'] == '127.0.0.1'
    assert proxy_inbound['streamSettings']['network'] == 'ws'
    assert proxy_inbound['settings']['clients'][0]['email'] == FIRST
    assert candidate['hysteria'] == {
        'enabled': False, 'canary': False, 'public_ports': [],
        'obfs': None, 'password_file': None,
    }
    assert 'hysteria' not in candidate['ports']
    assert 'bin/vps-xray' in manifest['files']
    assert 'bin/vps-hysteria' not in manifest['files']
    assert not (node.CONFIG / 'runtime/green/hysteria.json').exists()
    with pytest.raises(ValueError, match='not a proxy canary'):
        node.canary_enable('green')
    assert not (node.review_units / 'vps-node-personal-green.service').exists()


def test_combined_wss_and_xhttp_reality_stage_builds_two_inbounds(sandbox, tmp_path, monkeypatch):
    node = sandbox
    xray_core = tmp_path / 'vps-xray'
    xray_core.write_bytes(b'pinned xray test binary')
    xray_core.chmod(0o755)
    node.XRAY_CORE = xray_core
    node.XRAY_CORE_SHA256 = tmp_path / 'vps-xray.sha256'
    node.XRAY_CORE_SHA256.write_text(node.hashlib.sha256(xray_core.read_bytes()).hexdigest() + '\n')
    node.XRAY_CORE_VERSION = tmp_path / 'vps-xray.version'
    node.XRAY_CORE_VERSION.write_text('v26.11.9\n')
    monkeypatch.setattr(node.pwd, 'getpwnam', lambda _name: None)
    monkeypatch.setattr(node.grp, 'getgrnam', lambda _name: None)
    monkeypatch.setattr(node, 'validate_xray', lambda _binary, _config: None)
    keypair = reality_keypair()
    reality_file = tmp_path / 'reality.json'
    reality_sni = 'reality.example.test'
    reality_file.write_text(json.dumps({
        **keypair,
        'shortId': 'abcd1234',
        'serverName': reality_sni,
        'dest': f'{reality_sni}:443',
    }))
    reality_file.chmod(0o600)
    node.review_accounts[:] = [{
        'id': FIRST, 'port': 8400, 'password': 'synthetic-fixture',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }]

    node.stage(
        node.review_source, 'green',
        vless_public_port_override=22443,
        reality_settings_file=reality_file,
        vless_transport='xhttp',
        xhttp_path='/',
        xhttp_mode='auto',
        wss_hostname='edge.example.net',
        wss_path='/ws',
    )

    candidate = node.read_json(node.ROOT / 'green.candidate.json')
    config = node.read_json(node.CONFIG / 'runtime/green/xray.json')
    guest_unit = (node.review_units / 'vps-node-guests-green.service').read_text()
    proxy_inbounds = [inbound for inbound in config['inbounds'] if inbound['protocol'] == 'vless']
    xhttp = proxy_inbounds[1]
    assert [inbound['streamSettings']['network'] for inbound in proxy_inbounds] == ['ws', 'xhttp']
    assert xhttp['streamSettings']['security'] == 'reality'
    assert xhttp['streamSettings']['xhttpSettings'] == {'path': '/', 'mode': 'auto'}
    assert 'flow' not in xhttp['settings']['clients'][0]
    assert 'minClientVer' not in xhttp['streamSettings']['realitySettings']
    assert candidate['websocket'] == {
        'enabled': True, 'transport': 'ws', 'hostname': 'edge.example.net',
        'path': '/ws', 'port': 443,
    }
    assert candidate['vless']['transport'] == 'xhttp'
    assert candidate['vless']['canary'] is True
    assert candidate['vless']['backend'] == xhttp['port']
    assert node.route('tcp', 22443, xhttp['port']) in candidate['routes']
    assert 'VPS_GUEST_XHTTP_ENABLED=1' in guest_unit
    assert 'VPS_GUEST_VLESS_TRANSPORT=ws' in guest_unit


def test_four_protocol_stage_pins_hysteria_and_advertises_validated_tls_name(
        sandbox, tmp_path, monkeypatch):
    node = sandbox
    xray_core = tmp_path / 'vps-xray'
    xray_core.write_bytes(b'pinned xray fixture')
    xray_core.chmod(0o755)
    node.XRAY_CORE = xray_core
    node.XRAY_CORE_SHA256 = tmp_path / 'vps-xray.sha256'
    node.XRAY_CORE_SHA256.write_text(node.hashlib.sha256(xray_core.read_bytes()).hexdigest())
    node.XRAY_CORE_VERSION = tmp_path / 'vps-xray.version'
    node.XRAY_CORE_VERSION.write_text('v26.2.6')

    hysteria_core = tmp_path / 'vps-hysteria'
    hysteria_core.write_bytes(b'pinned hysteria fixture')
    hysteria_core.chmod(0o755)
    node.HYSTERIA_CORE = hysteria_core
    node.HYSTERIA_CORE_SHA256 = tmp_path / 'vps-hysteria.sha256'
    hysteria_digest = node.hashlib.sha256(hysteria_core.read_bytes()).hexdigest()
    node.HYSTERIA_CORE_SHA256.write_text(hysteria_digest)
    node.HYSTERIA_CORE_VERSION = tmp_path / 'vps-hysteria.version'
    node.HYSTERIA_CORE_VERSION.write_text('app/v2.14.0')
    node.HYSTERIA_SHA256 = hysteria_digest
    node.HYSTERIA_VERSION = 'app/v2.14.0'

    monkeypatch.setattr(node.pwd, 'getpwnam', lambda _name: None)
    monkeypatch.setattr(node.grp, 'getgrnam', lambda _name: None)
    monkeypatch.setattr(node, 'validate_xray', lambda _binary, _config: None)
    monkeypatch.setattr(node, 'hysteria_api_key', lambda: 'test-only-api-key')
    node.review_accounts[:] = [{
        'id': FIRST, 'port': 8400, 'password': 'synthetic-fixture',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }]

    keypair = reality_keypair()
    reality_file = tmp_path / 'reality.json'
    reality_sni = 'reality.example.test'
    hysteria_tls_name = 'hysteria.example.test'
    monkeypatch.setattr(node, 'DEFAULT_HYSTERIA_TLS_NAME', hysteria_tls_name)
    reality_file.write_text(json.dumps({
        **keypair,
        'shortId': 'abcd1234',
        'serverName': reality_sni,
        'dest': '127.0.0.1:443',
    }))
    reality_file.chmod(0o600)
    password_file = tmp_path / 'salamander.password'
    password_file.write_text('stage-only-canary-password')

    node.stage(
        node.review_source, 'green', canary=True,
        wss_hostname='edge.example.net', wss_path='/ws',
        xhttp_public_port_override=22443, vision_public_port_override=24443,
        reality_settings_file=reality_file,
        hysteria_public_ports_override='28443-28452',
        salamander_password_file=password_file,
    )

    candidate = node.read_json(node.ROOT / 'green.candidate.json')
    guest_unit = (node.review_units / 'vps-node-guests-green.service').read_text()
    hysteria_runtime = node.read_json(node.CONFIG / 'runtime/green/hysteria.json')
    assert candidate['websocket']['hostname'] == 'edge.example.net'
    assert [endpoint['name'] for endpoint in candidate['vless_endpoints']] == [
        'xhttp', 'vision',
    ]
    assert candidate['hysteria']['version'] == 'app/v2.14.0'
    assert all(endpoint['sni'] == reality_sni for endpoint in candidate['vless_endpoints'])
    assert candidate['hysteria']['tls_name'] == hysteria_tls_name
    assert candidate['hysteria']['public_ports'] == list(range(28443, 28453))
    assert f'Environment="VPS_GUEST_HYSTERIA_SNI={hysteria_tls_name}"' in guest_unit
    assert 'Environment="VPS_GUEST_HYSTERIA_PUBLIC_PORTS=28443-28452"' in guest_unit
    assert 'Environment="VPS_GUEST_QUIC_ENABLED=1"' in guest_unit
    assert hysteria_runtime['trafficStats']['listen'].startswith('127.0.0.1:')
    assert hysteria_runtime['tls']['cert'].endswith('/tls/current/tls.crt')
    assert hysteria_runtime['tls']['key'].endswith('/tls/current/tls.key')
    assert {route['public'] for route in candidate['routes'] if route['proto'] == 'udp'} >= set(
        range(28443, 28453),
    )
    assert not node.state_read().get('canaries')


def test_wss_activation_and_rollback_follow_the_active_release(sandbox, monkeypatch):
    node = sandbox
    blue = {
        'slot': 0, 'status': 'ready', 'ports': {'xray': 28443}, 'routes': [],
        'workers': {}, 'vless': {
            'enabled': True, 'transport': 'ws', 'backend': 28443,
            'hostname': 'edge.example.net', 'path': '/connect',
        },
    }
    green = {
        'slot': 1, 'status': 'ready', 'ports': {'xray': 29443}, 'routes': [],
        'workers': {}, 'vless': {
            'enabled': True, 'transport': 'ws', 'backend': 29443,
            'hostname': 'edge.example.net', 'path': '/connect',
        },
    }
    node.atomic_json(node.ROOT / 'state.json', {
        'active': 'blue', 'releases': {'blue': blue},
    })
    node.atomic_json(node.ROOT / 'workers.json', {})
    node.atomic_json(node.ROOT / 'green.candidate.json', green)
    monkeypatch.setattr(node, 'account_rows', lambda: [])
    monkeypatch.setattr(node, 'reconcile_candidate', lambda *_args: {})
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {'clients': 0})
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)

    node.activate('green')
    assert node.state_read()['active'] == 'green'
    assert node.review_services.calls[-2:] == [
        ['systemctl', 'enable', '--now', 'vps-tunnel-origin.socket'],
        ['systemctl', 'restart', 'vps-tunnel-origin.service'],
    ]

    node.activate('blue')
    assert node.state_read()['active'] == 'blue'
    assert node.review_services.calls[-2:] == [
        ['systemctl', 'enable', '--now', 'vps-tunnel-origin.socket'],
        ['systemctl', 'restart', 'vps-tunnel-origin.service'],
    ]


def test_boot_restore_uses_socket_activation_for_the_persisted_release(sandbox, monkeypatch):
    node = sandbox
    active = {
        'slot': 1, 'status': 'ready', 'ports': {'xray': 29443}, 'routes': [],
        'workers': {}, 'vless': {
            'enabled': True, 'transport': 'ws', 'backend': 29443,
            'hostname': 'edge.example.net', 'path': '/connect',
        },
    }
    node.atomic_json(node.ROOT / 'state.json', {
        'active': 'green', 'releases': {'green': active},
    })
    node.atomic_json(node.ROOT / 'workers.json', {})
    monkeypatch.setattr(node, 'account_rows', lambda: [])
    monkeypatch.setattr(node, 'xray_sync', lambda _version, restart_service=True: {'clients': 0})
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)

    assert node.restore(boot=True) == {'restored': True, 'active': 'green'}
    assert node.review_services.calls[-1:] == [
        ['systemctl', 'enable', '--now', 'vps-tunnel-origin.socket'],
    ]

def test_vless_cutover_retires_legacy_protocols_and_blocks_rollback(sandbox, monkeypatch):
    node = sandbox
    legacy_worker = record(node, FIRST, 'blue')
    blue = release(node, 'blue', {FIRST: [legacy_worker]})
    blue['personal'] = {
        'ports': [{'source': 8388, 'public': 35388, 'legacy': True}],
    }
    blue['routes'].extend([
        node.route('tcp', 8388, 18388), node.route('udp', 8388, 18388),
        node.route('tcp', 35388, 18388), node.route('udp', 35388, 18388),
    ])
    green = {
        'slot': 1, 'status': 'ready', 'ports': {'xray': 29443},
        'routes': [
            node.route('udp', 8443, 19443),
            node.route('udp', 28443, 19443),
            node.route('tcp', 28443, 29443),
        ],
        'workers': {}, 'personal': {'ports': []},
        'vless': {'enabled': True, 'canary': False, 'public_port': 28443, 'backend': 29443},
    }
    state = {'active': 'blue', 'releases': {'blue': blue}}
    state['canaries'] = {
        'hysteria': {'routes': [node.route('udp', 29443, 24443)]},
    }
    save(node, state, {FIRST: [legacy_worker]})
    node.atomic_json(node.ROOT / 'green.candidate.json', green)
    legacy_services = (
        'vps-hysteria.service', 'vps-shadowsocks.service',
        'vps-node-guests-legacy.service', 'vps-node-traffic-legacy.service',
        'vps-node-personal-blue.service',
    )
    node.review_services.enabled.update(legacy_services)
    node.review_services.running.update({unit: 44000 + i for i, unit in enumerate(legacy_services)})
    (node.review_units / 'vps-node-personal-blue.service').write_text('[Service]\n')
    monkeypatch.setattr(
        node, 'xray_sync',
        lambda _version, **_kwargs: {'synced': 'green', 'clients': 1},
    )
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: None)

    result = node.activate('green')

    promoted = node.state_read()
    assert result['old_processes_stopped'] is True
    assert promoted['retired_protocols'] == ['ss', 'ssr', 'vmess']
    assert set(node.review_services.running).isdisjoint(legacy_services)
    assert all(record.get('retired') for record in node.workers_read()[FIRST])
    assert {(route['proto'], route['public']) for route in node.review_routes[-1]} == {
        ('udp', 28443), ('tcp', 28443),
    }

    with pytest.raises(ValueError, match='retired'):
        node.activate('blue')
    with pytest.raises(ValueError, match='retired'):
        node.worker_command('start', FIRST)

    node.restore()
    assert {(route['proto'], route['public']) for route in node.review_routes[-1]} == {
        ('udp', 28443), ('tcp', 28443),
    }
    assert set(node.review_services.running).isdisjoint(legacy_services)


def test_vless_promotion_removes_retired_hysteria_port_before_health_check(sandbox, monkeypatch):
    node = sandbox
    old_hysteria = node.route('udp', 28443, 18443)
    legacy_hysteria = node.route('udp', 8443, 19443)
    active_hysteria = node.route('udp', 28443, 19443)
    canary_vless = node.route('tcp', 28443, 29443)
    save(node, {
        'active': 'blue',
        'releases': {'blue': {'slot': 0, 'routes': [old_hysteria]}},
        'canaries': {'green': {'routes': [canary_vless], 'enabled': 1}},
    }, {})
    node.atomic_json(node.ROOT / 'green.candidate.json', {
        'slot': 1,
        'status': 'ready',
        'ports': {'xray': 29443},
        'routes': [legacy_hysteria, active_hysteria, canary_vless],
        'workers': {},
        'hysteria': {'public_ports': [8443, 28443]},
        'vless': {
            'enabled': True, 'canary': True,
            'public_port': 28443, 'backend': 29443,
        },
    })
    monkeypatch.setattr(node, 'account_rows', lambda: [])
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {'clients': 0})
    health_inputs = []
    monkeypatch.setattr(node, 'health', lambda candidate: health_inputs.append(candidate) or True)
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    monkeypatch.setattr(node, 'apply_routes', lambda _routes: None)

    node.activate('green', promote_canary=True)

    assert health_inputs[0]['hysteria']['public_ports'] == [28443]
    assert [route['public'] for route in health_inputs[0]['routes'] if route['proto'] == 'udp'] == [28443]


def test_vless_release_hands_off_an_existing_public_route(sandbox, monkeypatch):
    node = sandbox
    old_route = node.route('tcp', 22443, 30444)
    new_route = node.route('tcp', 22443, 31444)
    active = {
        'slot': 2, 'status': 'ready', 'ports': {'xray': 30443, 'xhttp': 30444},
        'routes': [old_route], 'workers': {},
        'vless': {
            'enabled': True, 'canary': False, 'transport': 'xhttp',
            'public_port': 22443, 'backend': 30444,
        },
    }
    candidate = {
        'slot': 3, 'status': 'ready', 'ports': {'xray': 31443, 'xhttp': 31444},
        'routes': [new_route], 'workers': {}, 'personal': {'ports': []},
        'vless': {
            'enabled': True, 'canary': True, 'transport': 'xhttp',
            'public_port': 22443, 'backend': 31444,
        },
    }
    save(node, {
        'active': 'blue',
        'retired_protocols': ['ss', 'ssr', 'vmess'],
        'releases': {'blue': active},
    }, {})
    node.atomic_json(node.ROOT / 'green.candidate.json', candidate)
    monkeypatch.setattr(node, 'account_rows', lambda: [])
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {'clients': 1})
    monkeypatch.setattr(node, 'reconcile_candidate', lambda *_args: {})
    monkeypatch.setattr(node, 'health', lambda _candidate: True)
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    monkeypatch.setattr(node, 'write_active', lambda _version: None)
    monkeypatch.setattr(node, 'sync_tunnel_origin', lambda _release: None)
    monkeypatch.setattr(node, 'complete_legacy_retirement', lambda _version: None)
    applied_routes = []
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied_routes.append(routes))

    result = node.activate('green')

    state = node.state_read()
    assert result['active'] == 'green'
    assert state['active'] == 'green'
    assert state['releases']['green']['vless']['canary'] is False
    assert new_route in applied_routes[-1]
    assert old_route not in applied_routes[-1]
    assert node.read_json(node.ROOT / 'green.candidate.json')['vless']['canary'] is False


def test_vless_release_cannot_replace_a_different_public_route_without_canary(sandbox):
    node = sandbox
    active = {
        'routes': [node.route('tcp', 22443, 30444)],
        'vless': {'enabled': True, 'public_port': 22443, 'backend': 30444},
    }
    candidate = {
        'status': 'ready', 'routes': [node.route('tcp', 22444, 31444)],
        'vless': {
            'enabled': True, 'canary': True,
            'public_port': 22444, 'backend': 31444,
        },
    }
    save(node, {
        'active': 'blue', 'releases': {'blue': active},
    }, {})
    node.atomic_json(node.ROOT / 'green.candidate.json', candidate)

    with pytest.raises(ValueError, match='active VLESS public route'):
        node.activate('green')


def test_restore_keeps_new_release_bootable_when_legacy_service_stop_fails(sandbox, monkeypatch):
    node = sandbox
    worker = record(node, FIRST, 'blue')
    green = {
        'slot': 1,
        'routes': [node.route('udp', 28443, 19443), node.route('tcp', 28443, 29443)],
        'workers': {}, 'personal': {'ports': []},
        'vless': {'enabled': True, 'public_port': 28443, 'backend': 29443},
    }
    save(node, {
        'active': 'green', 'retired_protocols': ['ss', 'ssr', 'vmess'],
        'releases': {'green': green},
    }, {FIRST: [worker]})
    (node.ROOT / 'active').write_text('blue')
    node.review_services.enabled.add('vps-shadowsocks.service')
    node.review_services.running['vps-shadowsocks.service'] = 44000
    monkeypatch.setattr(
        node, 'xray_sync',
        lambda _version, **_kwargs: {'synced': 'green', 'clients': 1},
    )
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: None)
    original_run = node.run

    def fail_legacy_shadowsocks_stop(args, **kwargs):
        if list(map(str, args)) == ['systemctl', 'disable', '--now', 'vps-shadowsocks.service']:
            raise RuntimeError('legacy service stop failed')
        return original_run(args, **kwargs)

    monkeypatch.setattr(node, 'run', fail_legacy_shadowsocks_stop)

    result = node.restore()

    assert result == {
        'restored': True, 'active': 'green', 'legacy_retirement_complete': False,
    }
    assert (node.ROOT / 'active').read_text() == 'green'
    assert {(route['proto'], route['public']) for route in node.review_routes[-1]} == {
        ('udp', 28443), ('tcp', 28443),
    }
    assert node.review_services.running['vps-shadowsocks.service'] == 44000


def test_vless_promotion_keeps_retirement_committed_when_active_marker_write_fails(sandbox, monkeypatch):
    node = sandbox
    legacy_worker = record(node, FIRST, 'blue')
    blue = release(node, 'blue', {FIRST: [legacy_worker]})
    green = {
        'slot': 1, 'status': 'ready',
        'routes': [node.route('udp', 28443, 19443), node.route('tcp', 28443, 29443)],
        'workers': {}, 'personal': {'ports': []},
        'vless': {'enabled': True, 'public_port': 28443, 'backend': 29443},
    }
    save(node, {'active': 'blue', 'releases': {'blue': blue}}, {FIRST: [legacy_worker]})
    node.atomic_json(node.ROOT / 'green.candidate.json', green)
    legacy_services = (
        'vps-hysteria.service', 'vps-shadowsocks.service',
        'vps-node-guests-legacy.service', 'vps-node-traffic-legacy.service',
        'vps-node-personal-blue.service',
    )
    node.review_services.enabled.update(legacy_services)
    node.review_services.running.update({unit: 44000 + i for i, unit in enumerate(legacy_services)})
    (node.review_units / 'vps-node-personal-blue.service').write_text('[Service]\n')
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {'synced': 'green', 'clients': 1})
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: None)
    original_write_active = node.write_active

    def fail_green_marker(version):
        if version == 'green':
            raise OSError('injected active marker failure')
        original_write_active(version)

    monkeypatch.setattr(node, 'write_active', fail_green_marker)

    with pytest.raises(RuntimeError, match='cutover is committed'):
        node.activate('green')

    assert node.state_read()['active'] == 'green'
    assert node.state_read()['retired_protocols'] == ['ss', 'ssr', 'vmess']
    assert {(route['proto'], route['public']) for route in node.review_routes[-1]} == {
        ('udp', 28443), ('tcp', 28443),
    }
    assert set(node.review_services.running).isdisjoint(legacy_services)
    assert all(item.get('retired') for item in node.workers_read()[FIRST])


def test_restore_applies_retirement_even_when_xray_sync_fails(sandbox, monkeypatch):
    node = sandbox
    legacy_worker = record(node, FIRST, 'blue')
    green = {
        'slot': 1,
        'routes': [node.route('udp', 28443, 19443), node.route('tcp', 28443, 29443)],
        'workers': {}, 'personal': {'ports': []},
        'vless': {'enabled': True, 'public_port': 28443, 'backend': 29443},
    }
    save(node, {
        'active': 'green', 'retired_protocols': ['ss', 'ssr', 'vmess'],
        'releases': {'green': green},
    }, {FIRST: [legacy_worker]})
    legacy_services = (
        'vps-hysteria.service', 'vps-shadowsocks.service',
        'vps-node-guests-legacy.service', 'vps-node-traffic-legacy.service',
    )
    node.review_services.enabled.update(legacy_services)
    node.review_services.running.update({unit: 44000 + i for i, unit in enumerate(legacy_services)})
    monkeypatch.setattr(node, 'xray_sync', lambda _version: (_ for _ in ()).throw(
        RuntimeError('injected Xray sync failure'),
    ))
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: None)

    with pytest.raises(RuntimeError, match='Xray sync'):
        node.restore()

    assert (node.ROOT / 'active').read_text() == 'green'
    assert {(route['proto'], route['public']) for route in node.review_routes[-1]} == {
        ('udp', 28443), ('tcp', 28443),
    }
    assert set(node.review_services.running).isdisjoint(legacy_services)
    assert all(item.get('retired') for item in node.workers_read()[FIRST])


def test_boot_restore_syncs_xray_without_waiting_for_its_unit(sandbox, monkeypatch):
    node = sandbox
    release_data = {
        'slot': 1,
        'routes': [node.route('udp', 28443, 19443), node.route('tcp', 28443, 29443)],
        'workers': {}, 'personal': {'ports': []},
        'vless': {'enabled': True, 'public_port': 28443, 'backend': 29443},
    }
    save(node, {
        'active': 'green', 'retired_protocols': ['ss', 'ssr', 'vmess'],
        'releases': {'green': release_data},
    }, {})
    sync_calls = []
    monkeypatch.setattr(
        node, 'xray_sync',
        lambda version, *, restart_service: sync_calls.append((version, restart_service)),
    )
    monkeypatch.setattr(node, 'complete_legacy_retirement', lambda _version: None)

    result = node.restore(boot=True)

    assert sync_calls == [('green', False)]
    assert result == {
        'restored': True, 'active': 'green', 'legacy_retirement_complete': True,
    }


def test_restore_routes_only_reapplies_managed_routes(sandbox, monkeypatch):
    node = sandbox
    release_data = {
        'routes': [
            node.route('udp', 28443, 19443),
            node.route('tcp', 28443, 29443),
            node.route('tcp', 8400, 18400),
        ],
        'personal': {'ports': []},
    }
    save(node, {
        'active': 'green', 'retired_protocols': ['ss', 'ssr', 'vmess'],
        'releases': {'green': release_data},
    }, {})
    expected = node.all_current_routes(node.state_read(), {})
    monkeypatch.setattr(node, 'xray_sync', lambda *_args, **_kwargs: pytest.fail('unexpected Xray sync'))
    monkeypatch.setattr(node, 'complete_legacy_retirement', lambda *_args: pytest.fail('unexpected service operation'))

    result = node.restore_routes()

    assert node.review_routes[-1] == expected
    assert result == {'restored': True, 'routes': len(expected)}
    assert not node.review_services.calls


def test_invalid_canary_options_fail_before_staging_services_or_files(sandbox):
    node = sandbox

    with pytest.raises(ValueError, match='Salamander password file'):
        node.stage(
            node.review_source, 'green', canary=True,
            hysteria_public_port_override=29443,
        )

    assert not (node.RELEASES / 'green').exists()
    assert not (node.ROOT / 'green.candidate.json').exists()
    assert not node.review_services.enabled
    assert not node.review_services.running


def test_activate_preserves_an_enabled_canary_route(sandbox):
    node = sandbox
    old = release(node, 'blue', {})
    candidate = release(node, 'green', {}, slot=1)
    canary = node.route('udp', 29443, 24443)
    state = {
        'active': 'blue',
        'releases': {'blue': old},
        'canaries': {'salamander': {'routes': [canary]}},
    }
    save(node, state, {})
    node.atomic_json(node.ROOT / 'green.candidate.json', candidate)

    node.activate('green')

    public_ports = {item['public'] for item in node.review_routes[-1]}
    assert {19092, 29443}.issubset(public_ports)


def test_canary_enable_requires_hysteria_udp_listener_before_adding_route(monkeypatch, sandbox):
    node = sandbox
    active = node.route('udp', 28443, 18443)
    canary = node.route('udp', 29443, 23443)
    node.atomic_json(node.ROOT / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': [active]}},
    })
    node.atomic_json(node.ROOT / 'workers.json', {})
    node.atomic_json(node.ROOT / 'green.candidate.json', {
        'status': 'ready',
        'hysteria': {'canary': True, 'public_ports': [29443], 'obfs': 'salamander'},
        'routes': [canary],
    })
    monkeypatch.setattr(node, 'health', lambda candidate: True)
    monkeypatch.setattr(node, 'udp_listener', lambda port: False)
    applied = []
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied.append(routes))

    with pytest.raises(RuntimeError, match='Hysteria UDP listener health'):
        node.canary_enable('green')

    assert not node.state_read().get('canaries')
    assert applied == []


def test_stage_keeps_release_binary_directory_traversable_under_private_umask(sandbox):
    node = sandbox
    (node.review_source / 'panel').mkdir()
    (node.review_source / 'panel' / 'marker.py').write_text('marker')
    previous = os.umask(0o077)
    try:
        node.stage(node.review_source, 'green')
    finally:
        os.umask(previous)

    assert stat.S_IMODE((node.RELEASES / 'green').stat().st_mode) == 0o755
    assert stat.S_IMODE((node.RELEASES / 'green' / 'bin').stat().st_mode) == 0o755
    assert stat.S_IMODE((node.RELEASES / 'green' / 'panel').stat().st_mode) == 0o755


@pytest.mark.parametrize('operation', ['start', 'rollback'])
def test_dead_legacy_scope_is_replaced_by_a_persistent_service(sandbox, operation):
    node = sandbox
    legacy = record(node, FIRST, 'legacy', slot=-10)
    node.review_services.running.pop(legacy['unit'])
    legacy['unit'] = f'vps-worker-{FIRST}-legacy.scope'
    workers = {FIRST: [legacy]}
    releases = {'legacy': release(node, 'legacy', workers, slot=-10)}
    active = 'legacy'
    if operation == 'rollback':
        green = record(node, FIRST, 'green')
        workers[FIRST].append(green)
        releases['green'] = release(node, 'green', {FIRST: [green]})
        active = 'green'
    save(node, {'active': active, 'releases': releases}, workers)
    assert node.unit_pid(legacy['unit']) == 0

    if operation == 'start':
        result = node.worker_command('start', FIRST)
        assert result['alive']
    else:
        node.activate('legacy')

    records = node.workers_read()[FIRST]
    replacements = [item for item in records if item['version'] == 'legacy' and not item.get('retired')]
    assert len(replacements) == 1
    replacement = replacements[0]
    assert replacement['unit'].endswith('.service'), 'dead scope was reused instead of a service'
    assert (node.review_units / replacement['unit']).is_file()
    assert replacement['unit'] in node.review_services.enabled
    assert node.unit_pid(replacement['unit']) > 0
    assert any(item['unit'] == legacy['unit'] and item.get('retired') for item in records)
    assert not any(
        call[:2] == ['systemctl', 'enable'] and legacy['unit'] in call
        for call in node.review_services.calls
    ), 'a transient scope cannot be enabled for reboot'
    assert node.state_read()['active'] == 'legacy'
    if operation == 'rollback':
        assert node.unit_pid(green['unit']), 'rollback stopped the other release worker'

    node.review_services.reboot()
    assert node.unit_pid(replacement['unit']) > 0, 'replacement service did not survive reboot'


def test_controller_lock_symlink_cannot_change_target_permissions_or_ownership(sandbox, monkeypatch):
    node = sandbox
    monkeypatch.setattr(node, 'DB', node.ROOT / 'accounts.sqlite3')
    target = node.ROOT / 'private-key'
    target.write_bytes(b'synthetic private key\n')
    target.chmod(0o600)
    before = target.stat()
    lock_path = node.DB.parent / 'controller.lock'
    lock_path.symlink_to(target)

    # Keep real open/fchmod behavior, but never require privileges or a host service user.
    chmod = Mock(wraps=node.os.fchmod)
    chown = Mock()
    fchown = Mock()
    monkeypatch.setattr(node.os, 'fchmod', chmod)
    monkeypatch.setattr(node.shutil, 'chown', chown)
    monkeypatch.setattr(node.os, 'fchown', fchown)
    monkeypatch.setattr(node.pwd, 'getpwnam', lambda name: SimpleNamespace(
        pw_uid=os.getuid(), pw_gid=os.getgid(),
    ))
    rejected = None
    entered = False
    try:
        with node.controller_transaction():
            entered = True
    except OSError as error:
        rejected = error

    after = target.stat()
    assert stat.S_IMODE(after.st_mode) == stat.S_IMODE(before.st_mode), 'lock followed and chmodded its target'
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert target.read_bytes() == b'synthetic private key\n'
    chmod.assert_not_called()
    chown.assert_not_called()
    fchown.assert_not_called()
    assert rejected is not None and not entered, 'controller accepted a symlink as its lock file'
    assert lock_path.is_symlink() and lock_path.resolve() == target


LEGACY_PROXIES = ('vps-hysteria.service', 'vps-shadowsocks.service')
LEGACY_CONTROLLERS = ('vps-node-guests-legacy.service', 'vps-node-traffic-legacy.service')


@pytest.fixture
def legacy_boot_policy(sandbox, monkeypatch):
    node = sandbox
    node.review_accounts.clear()
    releases = {
        'legacy': release(node, 'legacy', {}, slot=-10),
        'green': release(node, 'green', {}),
    }
    save(node, {'active': 'green', 'releases': releases}, {})
    monkeypatch.setattr(node, 'DB', node.ROOT / 'accounts.sqlite3')
    protected = (
        node.DB,
        node.CONFIG / 'legacy.env',
        node.ROOT.parent / 'etc/vps-hysteria/server.json',
        node.ROOT.parent / 'etc/vps-shadowsocks/server.json',
        node.ROOT / 'tls/current/tls.crt',
        node.ROOT / 'tls/current/tls.key',
        node.ROOT / 'worker-data/legacy/account.usage',
        node.ROOT / 'observer-cursors.json',
    )
    for path in protected:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(b'synthetic protected runtime data\n')
        path.chmod(0o600)

    def snapshot():
        result = {}
        for path in protected:
            info = path.stat()
            result[path] = (
                path.read_bytes(), info.st_mode, info.st_uid, info.st_gid,
                info.st_ino, info.st_mtime_ns,
            )
        return result

    before = snapshot()
    yield node
    assert snapshot() == before, 'legacy boot policy changed protected runtime data'


@pytest.mark.parametrize('version', ['legacy', 'green'])
def test_legacy_boot_sync_only_changes_enablement(legacy_boot_policy, version):
    node = legacy_boot_policy
    services = node.review_services
    services.running.update({unit: 44000 + i for i, unit in enumerate(LEGACY_PROXIES)})
    services.enabled.add('unrelated.service')
    if version != 'legacy':
        services.enabled.update(LEGACY_PROXIES)
    running = services.running.copy()

    node.sync_legacy_boot(version)

    action = 'enable' if version == 'legacy' else 'disable'
    assert services.calls == [['systemctl', action, unit] for unit in LEGACY_PROXIES]
    assert services.running == running, 'boot enablement started or stopped a running proxy'
    expected = {'unrelated.service'} | (set(LEGACY_PROXIES) if version == 'legacy' else set())
    assert services.enabled == expected


def test_retirement_treats_missing_legacy_units_as_already_stopped(legacy_boot_policy, monkeypatch):
    node = legacy_boot_policy
    state = node.state_read()
    state['retired_protocols'] = ['ss', 'ssr', 'vmess']
    save(node, state, {})
    run_calls = []

    def missing_unit(args, **_kwargs):
        assert args[:4] == ['systemctl', 'show', '--property=LoadState', '--value']
        return SimpleNamespace(returncode=0, stdout='not-found\n', stderr='')

    monkeypatch.setattr(node.subprocess, 'run', missing_unit)
    monkeypatch.setattr(node, 'run', lambda args, **_kwargs: run_calls.append(args))

    node.sync_legacy_boot('green')

    assert run_calls == []


def test_legacy_boot_sync_stops_compat_personal_service_when_ports_are_retired(legacy_boot_policy):
    node = legacy_boot_policy
    (node.CONFIG / 'public.env').write_text('VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS=off\n')
    services = node.review_services
    services.running.update({unit: 44000 + i for i, unit in enumerate(LEGACY_PROXIES)})
    services.enabled.update(LEGACY_PROXIES)

    node.sync_legacy_boot('green')

    assert services.calls == [
        ['systemctl', 'disable', 'vps-hysteria.service'],
        ['systemctl', 'disable', '--now', 'vps-shadowsocks.service'],
    ]
    assert services.running == {'vps-hysteria.service': 44000}
    assert services.enabled == set()


@pytest.mark.parametrize('already_running', [False, True], ids=['stopped', 'running'])
def test_activate_legacy_uses_start_for_proxies_and_compat_controllers(legacy_boot_policy, monkeypatch, already_running):
    node = legacy_boot_policy
    services = node.review_services
    units = LEGACY_PROXIES + LEGACY_CONTROLLERS
    if already_running:
        services.running.update({unit: 44000 + i for i, unit in enumerate(units)})
    original_run = node.run

    def run_in_order(args, **kwargs):
        if args[1] == 'start':
            assert node.state_read()['active'] == 'green', 'legacy services were started after cutover'
        elif args[1] == 'enable':
            assert node.state_read()['active'] == 'legacy', 'boot policy changed before state was persisted'
        return original_run(args, **kwargs)

    monkeypatch.setattr(node, 'run', run_in_order)

    node.activate('legacy')

    assert services.calls == (
        [['systemctl', 'start', unit] for unit in units]
        + [['systemctl', 'enable', unit] for unit in LEGACY_PROXIES]
    ), 'legacy activation must start, not restart or stop, retained services'
    assert all(node.unit_pid(unit) > 0 for unit in units)
    assert set(LEGACY_PROXIES) <= services.enabled
    assert node.state_read()['active'] == 'legacy'


def test_switch_away_disables_legacy_boot_without_stopping_services(legacy_boot_policy, monkeypatch):
    node = legacy_boot_policy
    state = node.state_read()
    state['active'] = 'legacy'
    save(node, state, {})
    services = node.review_services
    services.enabled.update(LEGACY_PROXIES + LEGACY_CONTROLLERS)
    services.running.update({unit: 44000 + i for i, unit in enumerate(LEGACY_PROXIES + LEGACY_CONTROLLERS)})
    running = services.running.copy()
    original_run = node.run

    def disable_after_commit(args, **kwargs):
        assert node.state_read()['active'] == 'green', 'boot policy changed before state was persisted'
        return original_run(args, **kwargs)

    monkeypatch.setattr(node, 'run', disable_after_commit)

    node.activate('green')

    assert services.calls == [['systemctl', 'disable', unit] for unit in LEGACY_PROXIES]
    assert services.running == running, 'switching away interrupted retained legacy connections'
    assert services.enabled == set(LEGACY_CONTROLLERS)
    assert node.state_read()['active'] == 'green'


@pytest.mark.parametrize('previous,target', [('legacy', 'green'), ('green', 'legacy')])
def test_failed_cutover_restores_previous_legacy_boot_policy(legacy_boot_policy, monkeypatch, previous, target):
    node = legacy_boot_policy
    state = node.state_read()
    state['active'] = previous
    save(node, state, {})
    if previous == 'legacy':
        node.review_services.enabled.update(LEGACY_PROXIES)
    original_write = node.write_active

    def fail_target_marker(version):
        if version == target:
            raise OSError('injected marker failure after boot policy change')
        original_write(version)

    monkeypatch.setattr(node, 'write_active', fail_target_marker)
    with pytest.raises(OSError, match='injected marker failure'):
        node.activate(target)

    expected = set(LEGACY_PROXIES) if previous == 'legacy' else set()
    assert node.review_services.enabled == expected, 'failed cutover left the next boot on the wrong release'
    changes = [call for call in node.review_services.calls if call[1] in ('enable', 'disable')]
    target_action = 'enable' if target == 'legacy' else 'disable'
    previous_action = 'enable' if previous == 'legacy' else 'disable'
    assert changes == (
        [['systemctl', target_action, unit] for unit in LEGACY_PROXIES]
        + [['systemctl', previous_action, unit] for unit in LEGACY_PROXIES]
    )
    assert not any(call[1] in ('stop', 'restart') or '--now' in call for call in node.review_services.calls)
    assert node.state_read() == state
    assert (node.ROOT / 'active').read_text() == previous


@pytest.mark.parametrize('active', ['legacy', 'green', None], ids=['legacy', 'versioned', 'pre-release'])
def test_restore_syncs_boot_before_routes_without_starting_units(legacy_boot_policy, monkeypatch, active):
    node = legacy_boot_policy
    state = node.state_read()
    state['active'] = active
    save(node, state, {})
    services = node.review_services
    legacy_boot = active in ('legacy', None)
    if not legacy_boot:
        services.enabled.update(LEGACY_PROXIES)
    expected = set(LEGACY_PROXIES) if legacy_boot else set()
    events = []
    original_apply, original_write = node.apply_routes, node.write_active

    def apply_after_sync(routes):
        assert services.enabled == expected, 'restore applied routes before synchronizing boot policy'
        events.append('routes')
        original_apply(routes)

    def mark_after_routes(version):
        events.append('marker')
        original_write(version)

    monkeypatch.setattr(node, 'apply_routes', apply_after_sync)
    monkeypatch.setattr(node, 'write_active', mark_after_routes)

    result = node.restore()

    action = 'enable' if legacy_boot else 'disable'
    assert services.calls == [['systemctl', action, unit] for unit in LEGACY_PROXIES]
    assert services.running == {}, 'restore must not start units ordered after network-online.target'
    assert events == ['routes', 'marker']
    assert result == {'restored': True, 'active': active}
    assert (node.ROOT / 'active').read_text() == (active or '')
