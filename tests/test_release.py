import importlib.util
import base64
import json
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import pytest


TEST_GUEST_HOST = '203.0.113.48'


def node_module():
    path = Path(__file__).parents[1] / 'ops/node.py'
    assert path.exists(), 'versioned release controller is missing'
    spec = importlib.util.spec_from_file_location('vps_node', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def test_controller_help_runs_before_privileged_filesystem_setup():
    script = Path(__file__).parents[1] / 'ops/node.py'
    result = subprocess.run(
        [sys.executable, str(script), '--help'],
        capture_output=True, text=True, check=False,
    )

    assert result.returncode == 0, result.stderr
    assert 'usage:' in result.stdout.lower()


def test_changed_bundle_is_rejected_before_execution(tmp_path):
    node = node_module()
    (tmp_path / 'panel').mkdir()
    (tmp_path / 'panel/traffic.py').write_text('original')
    manifest = node.bundle_manifest(tmp_path, ['panel/traffic.py'])
    (tmp_path / 'manifest.json').write_text(json.dumps(manifest))
    node.verify_bundle(tmp_path)
    (tmp_path / 'panel/traffic.py').write_text('changed')
    with pytest.raises(ValueError, match='checksum'):
        node.verify_bundle(tmp_path)


def test_failed_candidate_never_changes_active_routes():
    node = node_module()
    state = {'active': 'old', 'releases': {'old': {'routes': ['old-route']}}}
    effects = []
    with pytest.raises(RuntimeError, match='health'):
        node.promote(state, 'new', {'routes': ['new-route']}, lambda: False,
                     lambda routes: effects.append(routes), lambda state: None)
    assert state['active'] == 'old'
    assert effects == []


def test_failed_state_write_restores_previous_routes():
    node = node_module()
    state = {'active': 'old', 'releases': {'old': {'routes': ['old-route']}}}
    effects = []
    def fail(_state):
        raise OSError('disk full')
    with pytest.raises(OSError, match='disk full'):
        node.promote(state, 'new', {'routes': ['new-route']}, lambda: True,
                     lambda routes: effects.append(routes), fail)
    assert effects == [['new-route'], ['old-route']]
    assert state['active'] == 'old'


def test_route_transaction_is_scoped_and_handles_existing_flow_filtering():
    node = node_module()
    routes = [{'proto':'tcp', 'public':8400, 'backend':18400, 'host':TEST_GUEST_HOST},
              {'proto':'udp', 'public':8443, 'backend':18443, 'host':TEST_GUEST_HOST},
              {'proto':'tcp', 'public':19092, 'backend':39092, 'host':'127.0.0.1'}]
    script = node.nat_rules(routes)
    assert '-F VPS_NODE_IN' in script and '-F VPS_NODE_OUT' in script
    assert '-F INPUT' not in script and '-F PREROUTING' not in script
    assert f'--dport 8443 -j DNAT --to-destination {TEST_GUEST_HOST}:18443' in script
    assert '-A VPS_NODE_OUT -d 127.0.0.1' in script
    assert 'conntrack' not in script  # no flushing established flow state


def test_public_routes_install_project_filter_chain(monkeypatch):
    node = node_module()
    checks = []
    commands = []
    routes = [
        node.route('tcp', 22443, 18443),
        node.route('tcp', 19092, 39092, host='127.0.0.1'),
    ]

    def subprocess_run(args, **_kwargs):
        checks.append(args)
        return SimpleNamespace(returncode=1)

    def project_run(args, **kwargs):
        commands.append((args, kwargs))

    monkeypatch.setattr(node.subprocess, 'run', subprocess_run)
    monkeypatch.setattr(node, 'run', project_run)
    monkeypatch.setattr(node, 'managed_vless_routes', lambda: [])

    node.apply_routes(routes)

    assert ['iptables', '-w', '-N', 'VPS_NODE_INPUT'] in checks
    assert ['iptables', '-w', '-I', 'INPUT', '1', '-j', 'VPS_NODE_INPUT'] in [
        args for args, _kwargs in commands
    ]
    restores = [kwargs['input'] for args, kwargs in commands if args[0] == 'iptables-restore']
    assert restores == [node.filter_rules(routes), node.nat_rules(routes)]
    assert '--ctorigdstport 22443 -j ACCEPT' in restores[0]
    assert '--dport 18443 -j DROP' in restores[0]
    assert '39092' not in restores[0]


def test_filter_rules_preserve_old_vless_flows_and_drop_direct_backend_access():
    node = node_module()
    active = node.route('tcp', 22443, 31444)
    retained = node.route('tcp', 22443, 30444)

    script = node.filter_rules([active], [active, retained])

    old_flow = (
        '-A VPS_NODE_INPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED '
        f'--ctorigdst {node.HOST} --ctorigdstport 22443 --dport 30444 -j ACCEPT'
    )
    direct_drop = '-A VPS_NODE_INPUT -p tcp --dport 30444 -j DROP'
    assert old_flow in script
    assert direct_drop in script
    assert script.index(old_flow) < script.index(direct_drop)
    assert '-A VPS_NODE_INPUT -p tcp --dport 30444 -m conntrack' not in script


def test_managed_vless_routes_include_retained_and_staged_releases(tmp_path, monkeypatch):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    retained = {
        'vless': {
            'enabled': True, 'transport': 'xhttp',
            'public_port': 22443, 'backend': 30444,
        },
    }
    active = {
        'vless': {
            'enabled': True, 'transport': 'xhttp',
            'public_port': 22443, 'backend': 31444,
        },
    }
    staged = {
        'vless': {
            'enabled': True, 'transport': 'xhttp',
            'public_port': 22443, 'backend': 32444,
        },
    }
    node.atomic_json(tmp_path / 'staged.candidate.json', staged)
    state = {
        'releases': {'retained': retained, 'active': active},
        'canaries': {
            'candidate': {'routes': [node.route('tcp', 22443, 33444)]},
        },
    }

    routes = node.managed_vless_routes(state)

    assert {(item['public'], item['backend']) for item in routes} == {
        (22443, 30444), (22443, 31444), (22443, 32444), (22443, 33444),
    }


def test_dual_release_keeps_cloudflare_origin_enabled_for_wss(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    commands = []
    monkeypatch.setattr(node, 'run', lambda args, **_kwargs: commands.append(args))

    node.sync_tunnel_origin({
        'websocket': {'enabled': True, 'transport': 'ws'},
        'vless': {'enabled': True, 'transport': 'xhttp'},
    })

    assert (tmp_path / 'tunnel-origin-enabled').read_text() == 'enabled\n'
    assert commands == [
        ['systemctl', 'enable', '--now', 'vps-tunnel-origin.socket'],
        ['systemctl', 'restart', 'vps-tunnel-origin.service'],
    ]


def test_boot_tunnel_origin_sync_uses_socket_activation_without_restart(
    monkeypatch, tmp_path,
):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    commands = []
    monkeypatch.setattr(node, 'run', lambda args, **_kwargs: commands.append(args))

    node.sync_tunnel_origin({
        'websocket': {'enabled': True, 'transport': 'ws'},
        'vless': {'enabled': True, 'transport': 'xhttp'},
    }, restart_service=False)

    assert (tmp_path / 'tunnel-origin-enabled').read_text() == 'enabled\n'
    assert commands == [
        ['systemctl', 'enable', '--now', 'vps-tunnel-origin.socket'],
    ]


def test_hysteria_public_port_migration_keeps_legacy_port_available(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    (tmp_path / 'public.env').write_text(
        'VPS_HYSTERIA_PUBLIC_PORT=28443\n'
        'VPS_HYSTERIA_LEGACY_PUBLIC_PORT=8443\n'
    )
    assert node.hysteria_public_ports() == (8443, 28443)


def test_hysteria_public_port_migration_can_retire_legacy_port(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    (tmp_path / 'public.env').write_text(
        'VPS_HYSTERIA_PUBLIC_PORT=28443\n'
        'VPS_HYSTERIA_LEGACY_PUBLIC_PORT=off\n'
    )
    assert node.hysteria_public_ports() == (28443,)


def test_salamander_release_settings_validate_private_password_without_returning_it(tmp_path):
    node = node_module()
    password_file = tmp_path / 'salamander.password'
    password_file.write_text('private-canary-password\n')

    settings = node.hysteria_release_settings(
        canary=True, public_port=29443, salamander_password_file=password_file,
    )

    assert settings == {
        'canary': True,
        'public_ports': (29443,),
        'obfs': 'salamander',
        'password_file': str(password_file),
    }
    assert 'private-canary-password' not in repr(settings)


def test_hysteria_canary_requires_a_dedicated_public_port(tmp_path):
    node = node_module()
    password_file = tmp_path / 'salamander.password'
    password_file.write_text('private-canary-password')

    with pytest.raises(ValueError, match='explicit public port'):
        node.hysteria_release_settings(
            canary=True, salamander_password_file=password_file,
        )


def test_hysteria_canary_accepts_an_inclusive_public_port_range(tmp_path):
    node = node_module()
    password_file = tmp_path / 'salamander.password'
    password_file.write_text('private-canary-password')

    settings = node.hysteria_release_settings(
        canary=True, public_ports='28443-28452',
        salamander_password_file=password_file,
    )

    assert settings['public_ports'] == tuple(range(28443, 28453))
    assert settings['canary'] is True
    assert 'private-canary-password' not in repr(settings)


def test_named_hysteria_canary_routes_the_entire_range(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    ports = tuple(range(28443, 28453))
    routes = [node.route('udp', public, 18443) for public in ports]
    candidate = {
        'status': 'ready',
        'vless': {'enabled': True},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 31444},
            {'name': 'vision', 'public_port': 24443, 'backend': 31445},
        ],
        'hysteria': {'enabled': True, 'canary': True, 'public_ports': list(ports)},
        'ports': {'hysteria': 18443},
        'routes': routes,
        'workers': {},
    }
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': []}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'green.candidate.json', candidate)
    monkeypatch.setattr(node, 'health', lambda _candidate: True)
    monkeypatch.setattr(node, 'udp_listener', lambda _port: True)
    applied = []
    monkeypatch.setattr(node, 'apply_routes', lambda current: applied.append(current))

    result = node.canary_enable('green', endpoint='hysteria')

    assert result == {'enabled': 'green', 'endpoint': 'hysteria', 'ports': list(ports)}
    assert node.state_read()['canaries']['green']['endpoints'] == ['hysteria']
    assert node.state_read()['canaries']['green']['routes'] == routes
    assert {item['public'] for item in applied[-1]} == set(ports)


def test_named_canary_cannot_claim_an_xhttp_route_used_by_another_canary(
        monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    active_xhttp = node.route('tcp', 22443, 31444)
    active_vision = node.route('tcp', 24443, 31445)
    first_canary = node.route('tcp', 22443, 32444)
    candidate = {
        'status': 'ready',
        'vless': {'enabled': True},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'ports': {'xray': 33443},
        'routes': [
            node.route('tcp', 22443, 33444),
            node.route('tcp', 24443, 33445),
        ],
    }
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'active',
        'releases': {'active': {
            'vless': {'enabled': True},
            'vless_endpoints': [
                {'name': 'xhttp', 'public_port': 22443, 'backend': 31444},
                {'name': 'vision', 'public_port': 24443, 'backend': 31445},
            ],
            'routes': [active_xhttp, active_vision],
        }},
        'canaries': {'first': {
            'routes': [first_canary], 'endpoints': ['xhttp'], 'enabled': 1,
        }},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'second.candidate.json', candidate)
    monkeypatch.setattr(node, 'health', lambda _candidate: True)
    monkeypatch.setattr(node, 'tcp_listener', lambda _port: True)
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {})
    monkeypatch.setattr(node, 'apply_routes', lambda _routes: None)

    with pytest.raises(ValueError, match='canary public port is already routed'):
        node.canary_enable('second', endpoint='xhttp')

    assert 'second' not in node.state_read()['canaries']


def test_named_canary_promotion_rejects_a_route_with_the_wrong_backend(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    expected_routes = [
        node.route('tcp', 22443, 31444),
        node.route('tcp', 24443, 31445),
        node.route('udp', 28443, 18443),
    ]
    canary_routes = [*expected_routes[:-1], node.route('udp', 28443, 18444)]
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': []}},
        'canaries': {
            'green': {
                'endpoints': ['xhttp', 'vision', 'hysteria'],
                'routes': canary_routes, 'enabled': 1,
            },
        },
    })
    node.atomic_json(tmp_path / 'green.candidate.json', {
        'status': 'ready', 'ports': {'xray': 31444, 'hysteria': 18443},
        'workers': {}, 'routes': expected_routes,
        'vless': {'enabled': True, 'canary': False},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 31444},
            {'name': 'vision', 'public_port': 24443, 'backend': 31445},
        ],
        'hysteria': {'enabled': True, 'canary': True, 'public_ports': [28443]},
    })

    with pytest.raises(ValueError, match='canaries must pass'):
        node.activate('green', promote_canary=True)


def test_named_canary_promotion_requires_other_release_canaries_to_be_disabled(
        monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    expected_routes = [
        node.route('tcp', 22443, 31444),
        node.route('tcp', 24443, 31445),
        node.route('udp', 28443, 18443),
    ]
    other_route = node.route('udp', 28500, 18500)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue',
        'releases': {'blue': {'routes': []}},
        'canaries': {
            'green': {
                'endpoints': ['xhttp', 'vision', 'hysteria'],
                'routes': expected_routes, 'enabled': 1,
            },
            'yellow': {
                'endpoints': ['hysteria'], 'routes': [other_route], 'enabled': 2,
            },
        },
    })
    node.atomic_json(tmp_path / 'green.candidate.json', {
        'status': 'ready', 'ports': {'xray': 31443, 'hysteria': 18443},
        'workers': {}, 'routes': expected_routes,
        'vless': {'enabled': True},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 31444},
            {'name': 'vision', 'public_port': 24443, 'backend': 31445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443]},
    })
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {})
    monkeypatch.setattr(node, 'reconcile_candidate', lambda _candidate, _version: {})
    monkeypatch.setattr(node, 'health', lambda _candidate: True)
    monkeypatch.setattr(node, 'apply_routes', lambda _routes: None)
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    monkeypatch.setattr(node, 'write_active', lambda _version: None)
    monkeypatch.setattr(node, 'sync_tunnel_origin', lambda _release: None)

    with pytest.raises(ValueError, match='other release canaries'):
        node.activate('green', promote_canary=True)

    assert node.state_read()['active'] == 'blue'
    assert 'yellow' in node.state_read()['canaries']


def test_hysteria_canary_requires_a_salamander_password_file(tmp_path):
    node = node_module()

    with pytest.raises(ValueError, match='Salamander password file'):
        node.hysteria_release_settings(canary=True, public_port=29443)


def test_hysteria_canary_options_cannot_change_a_normal_release(tmp_path):
    node = node_module()
    password_file = tmp_path / 'salamander.password'
    password_file.write_text('private-canary-password')

    with pytest.raises(ValueError, match='require --canary'):
        node.hysteria_release_settings(
            public_port=29443, salamander_password_file=password_file,
        )


def test_canary_enable_and_disable_preserve_active_routes(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    service_units = [Path('/etc/systemd/system/vps-node-hysteria-green.service')]
    worker_unit = Path(
        '/etc/systemd/system/vps-worker-11111111-1111-4111-8111-111111111111-green-12345678.service',
    )
    monkeypatch.setattr(node, 'release_units', lambda _version: [*service_units, worker_unit])
    commands = []
    monkeypatch.setattr(node, 'run', lambda command, **_kwargs: commands.append(command))
    active = node.route('udp', 28443, 18443)
    canary = node.route('udp', 29443, 19443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': [active]}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'green.candidate.json', {
        'status': 'ready',
        'hysteria': {'canary': True, 'public_ports': [29443], 'obfs': 'salamander',
                     'password_file': '/root/private/salamander.password'},
        'routes': [canary],
    })
    applied = []
    monkeypatch.setattr(node, 'health', lambda candidate: True)
    monkeypatch.setattr(node, 'udp_listener', lambda port: True)
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied.append(routes))

    monkeypatch.setattr(node, 'flush_observer_counters', lambda: None)
    assert node.canary_enable('green') == {'enabled': 'green', 'port': 29443}
    assert node.state_read()['canaries']['green']['routes'] == [canary]
    assert {item['public'] for item in applied[-1]} == {28443, 29443}
    assert commands == [
        ['systemctl', 'enable', '--now', 'vps-node-hysteria-green.service'],
        ['systemctl', 'enable', '--now', worker_unit.name],
    ]

    assert node.canary_disable('green') == {'disabled': 'green'}
    assert 'canaries' not in node.state_read()
    assert {item['public'] for item in applied[-1]} == {28443}
    assert commands[-2:] == [
        ['systemctl', 'disable', '--now', 'vps-node-hysteria-green.service'],
        ['systemctl', 'disable', '--now', worker_unit.name],
    ]


def test_noncanary_stage_stops_candidate_services_but_canary_stage_keeps_them(
    monkeypatch, tmp_path,
):
    node = node_module()
    monkeypatch.setattr(node, 'RELEASES', tmp_path / 'releases')
    monkeypatch.setattr(node, '_stage', lambda _source, version, **_kwargs: {'version': version})
    units = [
        Path('/etc/systemd/system/vps-node-xray-candidate.service'),
        Path('/etc/systemd/system/vps-worker-11111111-1111-4111-8111-111111111111-candidate-12345678.service'),
    ]
    monkeypatch.setattr(node, 'release_units', lambda _version: units)
    commands = []
    monkeypatch.setattr(node, 'run', lambda command, **_kwargs: commands.append(command))

    assert node.stage(tmp_path, 'candidate') == {'version': 'candidate'}
    assert commands == [
        ['systemctl', 'disable', '--now', 'vps-node-xray-candidate.service'],
        ['systemctl', 'disable', '--now', units[1].name],
    ]

    commands.clear()
    assert node.stage(tmp_path, 'canary-candidate', canary=True) == {
        'version': 'canary-candidate',
    }
    assert commands == []


def test_wait_for_health_retries_transient_startup_failure(monkeypatch):
    node = node_module()
    candidate = object()
    results = iter([False, False, True])
    checked = []
    monkeypatch.setattr(
        node, 'health', lambda item: checked.append(item) or next(results),
    )
    elapsed = [0.0]
    monkeypatch.setattr(
        node, 'time', SimpleNamespace(
            monotonic=lambda: elapsed[0],
            sleep=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds),
        ),
    )

    assert node.wait_for_health(candidate) is True
    assert checked == [candidate, candidate, candidate]


def test_wait_for_health_stops_after_bounded_startup_timeout(monkeypatch):
    node = node_module()
    elapsed = [0.0]
    checks = []
    monkeypatch.setattr(node, 'health', lambda _candidate: checks.append(True) or False)
    monkeypatch.setattr(
        node, 'time', SimpleNamespace(
            monotonic=lambda: elapsed[0],
            sleep=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds),
        ),
    )

    assert node.wait_for_health({}) is False
    assert elapsed[0] >= 5
    assert len(checks) > 1


def test_failed_canary_health_check_stops_unrouted_candidate_units(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    monkeypatch.setattr(node, 'release_units', lambda _version: [
        Path('/etc/systemd/system/vps-node-hysteria-green.service'),
    ])
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {}},
    })
    commands = []
    monkeypatch.setattr(node, 'run', lambda command, **_kwargs: commands.append(command))
    monkeypatch.setattr(node, 'wait_for_health', lambda _candidate: False)

    with pytest.raises(RuntimeError, match='canary health check failed'):
        node.prepare_canary_services(
            'green', {}, False, [node.route('udp', 29443, 19443)], 'Hysteria UDP',
        )

    assert commands == [
        ['systemctl', 'enable', '--now', 'vps-node-hysteria-green.service'],
        ['systemctl', 'disable', '--now', 'vps-node-hysteria-green.service'],
    ]


def test_udp_listener_matches_the_local_socket_port(monkeypatch):
    node = node_module()
    monkeypatch.setattr(node, 'run', lambda _args: (
        'udp UNCONN 0 0 0.0.0.0:23443 0.0.0.0:*\n'
        'udp UNCONN 0 0 [::]:24443 [::]:*'
    ))

    assert node.udp_listener(23443)
    assert node.udp_listener(24443)
    assert not node.udp_listener(29443)


@pytest.mark.parametrize(('address', 'expected'), [
    ('127.0.0.1', True),
    ('::1', True),
    ('0.0.0.0', False),
    ('::', False),
])
def test_tcp_listener_can_require_loopback_binding(monkeypatch, address, expected):
    node = node_module()
    local = f'[{address}]:2443' if ':' in address else f'{address}:2443'
    monkeypatch.setattr(
        node, 'run', lambda _args: f'LISTEN 0 4096 {local} 0.0.0.0:*',
    )

    assert node.tcp_listener(2443, loopback_only=True) is expected


def test_personal_port_migration_keeps_new_and_legacy_routes(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    (tmp_path / 'public.env').write_text(
        'VPS_SHADOWSOCKS_PUBLIC_PORT_OFFSET=27000\n'
        'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS=8388,8389\n'
    )
    personal = {'servers': [{'server_port': 8388}, {'server_port': 8389}]}
    transformed, routes, published = node.personal_release_config(personal, 0)
    assert [item['server_port'] for item in transformed['servers']] == [18388, 18389]
    assert {(item['proto'], item['public'], item['backend']) for item in routes} == {
        ('tcp', 8388, 18388), ('udp', 8388, 18388),
        ('tcp', 35388, 18388), ('udp', 35388, 18388),
        ('tcp', 8389, 18389), ('udp', 8389, 18389),
        ('tcp', 35389, 18389), ('udp', 35389, 18389),
    }
    assert published == [
        {'source': 8388, 'public': 35388, 'legacy': True},
        {'source': 8389, 'public': 35389, 'legacy': True},
    ]


def test_personal_port_migration_can_retire_legacy_routes(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    (tmp_path / 'public.env').write_text(
        'VPS_SHADOWSOCKS_PUBLIC_PORT_OFFSET=27000\n'
        'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS=off\n'
    )
    transformed, routes, published = node.personal_release_config(
        {'servers': [{'server_port': 8388}]}, 0,
    )
    assert transformed['servers'][0]['server_port'] == 18388
    assert {(item['proto'], item['public'], item['backend']) for item in routes} == {
        ('tcp', 35388, 18388), ('udp', 35388, 18388),
    }
    assert published == [{'source': 8388, 'public': 35388, 'legacy': False}]


def test_saved_release_routes_follow_current_legacy_port_policy(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'CONFIG', tmp_path)
    (tmp_path / 'public.env').write_text(
        'VPS_SHADOWSOCKS_PUBLIC_PORT_OFFSET=27000\n'
        'VPS_SHADOWSOCKS_LEGACY_PUBLIC_PORTS=off\n'
    )
    state = {
        'active': 'green',
        'releases': {
            'green': {
                'personal': {
                    'ports': [
                        {'source': 8388, 'public': 35388, 'legacy': True},
                        {'source': 8389, 'public': 35389, 'legacy': True},
                    ],
                },
                'routes': [
                    node.route('tcp', 8388, 22388),
                    node.route('udp', 8388, 22388),
                    node.route('tcp', 35388, 22388),
                    node.route('udp', 35388, 22388),
                    node.route('tcp', 8389, 22389),
                    node.route('udp', 8389, 22389),
                    node.route('tcp', 35389, 22389),
                    node.route('udp', 35389, 22389),
                ],
            },
        },
    }
    routes = node.all_current_routes(state, {})
    assert {item['public'] for item in routes} == {35388, 35389}


def test_rollback_keeps_previous_generation_and_does_not_touch_data():
    node = node_module()
    state = {'active':'new', 'releases':{'old':{'routes':['old-route']}, 'new':{'routes':['new-route']}}}
    effects=[]
    node.promote(state,'old',state['releases']['old'],lambda:True,lambda r: effects.append(r),lambda s:None)
    assert state['active']=='old'
    assert set(state['releases'])=={'old','new'}
    assert effects==[['old-route']]


def test_staged_worker_does_not_steal_current_routing():
    node=node_module()
    workers={'id':[{'version':'old','public':8400,'backend':18400}, {'version':'new','public':8400,'backend':19400}]}
    state={'active':'old','releases':{'old':{'routes':[]}}}
    routes=node.all_current_routes(state,workers)
    assert {r['backend'] for r in routes} == {18400}


def test_guests_404_is_not_a_healthy_candidate(monkeypatch):
    from urllib.error import HTTPError
    node=node_module()
    def unavailable(*args,**kwargs):
        raise HTTPError('http://localhost/healthz',404,'missing',{},None)
    monkeypatch.setattr(node,'urlopen',unavailable)
    assert node.health({'ports':{'guests':1,'traffic':2,'metrics':3},'workers':{}}) is False


def test_vless_health_requires_healthy_hysteria_fallback(monkeypatch):
    from io import BytesIO
    node = node_module()
    monkeypatch.setattr(node, 'urlopen', lambda *_args, **_kwargs: BytesIO(b'{"ok": true}'))
    monkeypatch.setattr(node, 'hysteria_runtime_healthy', lambda _candidate: False)

    assert node.health({
        'ports': {'guests': 1, 'traffic': 2, 'metrics': 3, 'hysteria': 4},
        'workers': {},
        'vless': {'enabled': True, 'backend': 5},
    }) is False


def test_wss_health_does_not_require_hysteria_metrics(monkeypatch):
    from io import BytesIO
    node = node_module()
    calls = []

    def urlopen(url, **_kwargs):
        calls.append(url)
        if url.endswith('/healthz'):
            return BytesIO(b'{"ok": true}')
        raise OSError('no Hysteria metrics listener')

    monkeypatch.setattr(node, 'urlopen', urlopen)
    monkeypatch.setattr(node, 'tcp_listener', lambda _port, **_kwargs: True)

    assert node.health({
        'ports': {'guests': 1, 'traffic': 2, 'metrics': 3, 'xray': 4},
        'workers': {},
        'hysteria': {'enabled': False},
        'vless': {'enabled': True, 'transport': 'ws', 'backend': 4},
    }) is True
    assert calls == ['http://127.0.0.1:1/healthz', 'http://127.0.0.1:2/healthz']


def test_hysteria_runtime_health_checks_udp_listener_and_ip_certificate(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    certificate = tmp_path / 'tls/current/tls.crt'
    certificate.parent.mkdir(parents=True)
    certificate.write_text('synthetic certificate')
    monkeypatch.setattr(node, 'udp_listener', lambda port: port == 18443)
    command = SimpleNamespace(
        returncode=0,
        stdout=f'X509v3 Subject Alternative Name:\n    IP Address:{node.HOST}\n',
    )
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return command

    monkeypatch.setattr(node.subprocess, 'run', run)

    candidate = {
        'ports': {'hysteria': 18443},
        'hysteria': {'public_ports': [28443]},
        'routes': [node.route('udp', 28443, 18443)],
    }
    assert node.hysteria_runtime_healthy(candidate) is True
    assert calls[0][-4:] == ['-checkend', '0', '-ext', 'subjectAltName']
    assert node.hysteria_runtime_healthy({**candidate, 'ports': {'hysteria': 18444}}) is False
    assert node.hysteria_runtime_healthy({**candidate, 'ports': {'hysteria': '18443'}}) is False
    assert node.hysteria_runtime_healthy({
        **candidate, 'routes': [node.route('udp', 28443, 18444)],
    }) is False


def test_hysteria_runtime_health_requires_matching_ip_san(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    certificate = tmp_path / 'tls/current/tls.crt'
    certificate.parent.mkdir(parents=True)
    certificate.write_text('synthetic certificate')
    monkeypatch.setattr(node, 'udp_listener', lambda _port: True)
    monkeypatch.setattr(node.subprocess, 'run', lambda *_args, **_kwargs: SimpleNamespace(
        returncode=0,
        stdout=f'X509v3 Subject Alternative Name:\n    DNS:{node.HOST}.example\n',
    ))
    candidate = {
        'ports': {'hysteria': 18443},
        'hysteria': {'public_ports': [28443]},
        'routes': [node.route('udp', 28443, 18443)],
    }

    assert node.hysteria_runtime_healthy(candidate) is False


def test_account_rows_accept_missing_or_uninitialized_database(monkeypatch, tmp_path):
    node = node_module()
    database = tmp_path / 'accounts.sqlite3'
    monkeypatch.setattr(node, 'DB', database)

    assert node.account_rows() == []
    database.touch()
    assert node.account_rows() == []


def test_same_host_clients_use_the_same_public_port_mapping():
    node = node_module()
    rules = node.nat_rules([node.route('tcp', 8405, 19405)])
    assert f'-A VPS_NODE_IN -d {node.HOST} -p tcp --dport 8405' in rules
    assert f'-A VPS_NODE_OUT -d {node.HOST} -p tcp --dport 8405' in rules


def test_vless_release_settings_validate_port_and_hide_reality_private_key(tmp_path):
    node = node_module()
    settings_file = tmp_path / 'reality.json'
    settings_file.write_text(json.dumps({
        **reality_keypair(),
        'shortId': 'abcd1234',
        'serverName': 'www.example.com',
        'dest': 'www.example.com:443',
    }))
    settings_file.chmod(0o600)

    settings = node.vless_release_settings(
        public_port=28443, reality_settings_file=settings_file,
    )

    assert settings == {
        'enabled': True,
        'public_port': 28443,
        'public_key': json.loads(settings_file.read_text())['publicKey'],
        'short_id': 'abcd1234',
        'sni': 'www.example.com',
        'dest': 'www.example.com:443',
    }
    assert json.loads(settings_file.read_text())['privateKey'] not in repr(settings)
    with pytest.raises(ValueError, match='between 1 and 65535'):
        node.vless_release_settings(public_port=0, reality_settings_file=settings_file)
    with pytest.raises(ValueError, match='numeric'):
        node.vless_public_port(True)
    with pytest.raises(ValueError, match='conflicts'):
        node.vless_public_port(443)

    invalid = json.loads(settings_file.read_text())
    invalid['publicKey'] = reality_keypair()['publicKey']
    settings_file.write_text(json.dumps(invalid))
    with pytest.raises(ValueError, match='does not match'):
        node.read_reality_settings(settings_file)


def test_pinned_xray_core_requires_matching_checksum_and_persistent_identity(monkeypatch, tmp_path):
    node = node_module()
    core = tmp_path / 'vps-xray'
    core.write_bytes(b'pinned test binary')
    core.chmod(0o755)
    digest_file = tmp_path / 'vps-xray.sha256'
    version_file = tmp_path / 'vps-xray.version'
    monkeypatch.setattr(node, 'XRAY_CORE', core)
    monkeypatch.setattr(node, 'XRAY_CORE_SHA256', digest_file)
    monkeypatch.setattr(node, 'XRAY_CORE_VERSION', version_file)
    monkeypatch.setattr(node.pwd, 'getpwnam', lambda _name: object())
    monkeypatch.setattr(node.grp, 'getgrnam', lambda _name: object())
    digest_file.write_text(node.hashlib.sha256(core.read_bytes()).hexdigest() + '\n')
    version_file.write_text('v-test\n')

    assert node.verify_xray_core() == {
        'version': 'v-test',
        'sha256': node.hashlib.sha256(core.read_bytes()).hexdigest(),
    }

    digest_file.write_text('0' * 64 + '\n')
    with pytest.raises(ValueError, match='checksum mismatch'):
        node.verify_xray_core()


def test_xray_config_rebuilds_clients_from_current_accounts_without_candidate_secrets():
    node = node_module()
    reality = {
        'private_key': 'private-key-for-test',
        'public_key': 'public-key-for-test',
        'short_id': 'abcd1234',
        'sni': 'www.example.com',
        'dest': 'www.example.com:443',
    }
    accounts = [
        {'id': '11111111-1111-4111-8111-111111111111', 'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},
        {'id': '22222222-2222-4222-8222-222222222222', 'vless_uuid': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'},
    ]

    config = node.build_xray_config(accounts, 28443, reality, 19094)

    clients = config['inbounds'][0]['settings']['clients']
    assert [client['id'] for client in clients] == [account['vless_uuid'] for account in accounts]
    assert config['inbounds'][0]['streamSettings']['security'] == 'reality'
    assert config['inbounds'][0]['streamSettings']['realitySettings']['privateKey'] == 'private-key-for-test'
    assert config['inbounds'][1]['listen'] == '127.0.0.1'
    assert config['inbounds'][1]['port'] == 19094
    assert config['api']['services'] == ['StatsService']
    assert config['routing']['rules'][0]['outboundTag'] == 'api'
    assert node.public_vless_settings(reality) == {
        'public_key': 'public-key-for-test', 'short_id': 'abcd1234',
        'sni': 'www.example.com', 'dest': 'www.example.com:443',
    }


def test_xray_config_adds_loopback_only_websocket_inbound_for_account_ids():
    node = node_module()
    accounts = [{
        'id': '11111111-1111-4111-8111-111111111111',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }]

    config = node.build_xray_config(
        accounts, 29443, None, 19094,
        websocket={'path': '/connect'},
    )

    inbound = config['inbounds'][0]
    assert inbound['listen'] == '127.0.0.1'
    assert inbound['port'] == 29443
    assert inbound['protocol'] == 'vless'
    assert inbound['settings']['clients'] == [{
        'id': accounts[0]['vless_uuid'],
        'email': accounts[0]['id'],
    }]
    assert inbound['streamSettings'] == {
        'network': 'ws',
        'security': 'none',
        'wsSettings': {'path': '/connect', 'heartbeatPeriod': 30},
    }
    assert config['inbounds'][1]['port'] == 19094


@pytest.mark.parametrize('hostname,path', [
    ('edge.example.net', '/connect'),
    ('proxy.example.com', '/ws/v1'),
])
def test_websocket_release_settings_accept_dns_hostname_and_origin_path(hostname, path):
    node = node_module()

    settings = node.websocket_release_settings(hostname, path)

    assert settings == {
        'enabled': True, 'transport': 'ws', 'hostname': hostname,
        'path': path, 'port': 443,
    }


@pytest.mark.parametrize('hostname,path', [
    ('edge.example.net:443', '/connect'),
    ('edge.example.net', 'connect'),
    ('edge.example.net', '/connect?token=secret'),
])
def test_websocket_release_settings_reject_origin_addresses_and_invalid_paths(hostname, path):
    node = node_module()

    with pytest.raises(ValueError):
        node.websocket_release_settings(hostname, path)


def test_websocket_release_settings_rejects_the_configured_node_address():
    node = node_module()

    with pytest.raises(ValueError):
        node.websocket_release_settings(node.HOST, '/connect')


def test_vless_canary_enable_adds_only_the_tcp_route_after_listener_health(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    active = node.route('udp', 28443, 18443)
    canary = node.route('tcp', 28443, 28443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': [active]}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'green.candidate.json', {
        'status': 'ready',
        'vless': {'enabled': True, 'canary': True, 'public_port': 28443, 'backend': 28443},
        'routes': [canary],
    })
    applied = []
    monkeypatch.setattr(node, 'health', lambda candidate: True)
    monkeypatch.setattr(node, 'tcp_listener', lambda port: True)
    monkeypatch.setattr(node, 'xray_sync', lambda version: {'synced': version, 'clients': 1})
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied.append(routes))

    assert node.canary_enable('green') == {'enabled': 'green', 'port': 28443}
    assert node.state_read()['canaries']['green']['routes'] == [canary]
    assert {item['public'] for item in applied[-1]} == {28443}


def test_vless_canary_requires_a_tcp_listener_before_adding_route(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    canary = node.route('tcp', 28443, 28443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': []}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'green.candidate.json', {
        'status': 'ready',
        'vless': {'enabled': True, 'canary': True, 'public_port': 28443, 'backend': 28443},
        'routes': [canary],
    })
    monkeypatch.setattr(node, 'health', lambda candidate: True)
    monkeypatch.setattr(node, 'tcp_listener', lambda port: False)
    monkeypatch.setattr(node, 'xray_sync', lambda version: {'synced': version, 'clients': 1})
    applied = []
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied.append(routes))

    with pytest.raises(RuntimeError, match='VLESS TCP listener health'):
        node.canary_enable('green')

    assert not node.state_read().get('canaries')
    assert applied == []


@pytest.mark.parametrize('restart_service', [True, False], ids=['normal', 'boot-order-safe'])
def test_xray_sync_rebuilds_current_accounts_and_respects_restart_policy(
        monkeypatch, tmp_path, restart_service):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path / 'state')
    monkeypatch.setattr(node, 'CONFIG', tmp_path / 'config')
    monkeypatch.setattr(node, 'RELEASES', tmp_path / 'releases')
    node.ROOT.mkdir()
    (node.CONFIG / 'runtime/green').mkdir(parents=True)
    (node.RELEASES / 'green/bin').mkdir(parents=True)
    (node.RELEASES / 'green/bin/vps-xray').write_bytes(b'xray')
    old_account = {
        'id': '11111111-1111-4111-8111-111111111111',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }
    new_account = {
        'id': '22222222-2222-4222-8222-222222222222',
        'vless_uuid': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    }
    reality = {
        'private_key': 'private-key-for-test', 'public_key': 'public-key-for-test',
        'short_id': 'abcd1234', 'sni': 'www.example.com', 'dest': 'www.example.com:443',
    }
    node.atomic_json(node.CONFIG / 'runtime/green/xray.json', node.build_xray_config(
        [old_account], 28443, reality, 19094,
    ))
    config = node.read_json(node.CONFIG / 'runtime/green/xray.json')
    websocket_config = node.build_xray_config(
        [old_account], 29443, None, 19095,
        websocket={'path': '/connect'},
    )
    config['inbounds'].insert(1, websocket_config['inbounds'][0])
    xhttp_config = node.build_xray_config(
        [old_account], 30443, reality, 19096,
        reality_transport='xhttp', xhttp_path='/', xhttp_mode='auto',
    )
    config['inbounds'].insert(2, xhttp_config['inbounds'][0])
    node.atomic_json(node.CONFIG / 'runtime/green/xray.json', config)
    node.atomic_json(node.ROOT / 'state.json', {
        'active': 'green',
        'releases': {
            'green': {
                'ports': {'xray': 28443},
                'vless': {'enabled': True, 'backend': 28443},
            },
        },
    })
    monkeypatch.setattr(node, 'account_rows', lambda: [new_account])
    validated = []
    monkeypatch.setattr(node, 'validate_xray', lambda binary, config: validated.append((binary, config)))
    monkeypatch.setattr(node, 'tcp_listener', lambda _port: True)
    commands = []
    monkeypatch.setattr(node, 'run', lambda args, **kwargs: commands.append(list(map(str, args))) or '')
    ownership = []
    monkeypatch.setattr(node.shutil, 'chown', lambda path, **kwargs: ownership.append((path, kwargs)))
    flushes = []
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: flushes.append(True))

    result = node.xray_sync('green', restart_service=restart_service)

    updated = node.read_json(node.CONFIG / 'runtime/green/xray.json')
    assert result == {'synced': 'green', 'clients': 1, 'changed': True}
    assert updated['inbounds'][0]['settings']['clients'][0]['id'] == new_account['vless_uuid']
    assert updated['inbounds'][1]['settings']['clients'] == [{
        'id': new_account['vless_uuid'], 'email': new_account['id'],
    }]
    assert updated['inbounds'][2]['settings']['clients'] == [{
        'id': new_account['vless_uuid'], 'email': new_account['id'],
    }]
    assert 'flow' not in updated['inbounds'][2]['settings']['clients'][0]
    assert validated
    restart_command = ['systemctl', 'restart', 'vps-node-xray-green.service']
    assert (restart_command in commands) is restart_service
    assert flushes == ([True] if restart_service else [])
    assert ownership[-1] == (config_path := node.CONFIG / 'runtime/green/xray.json',
                             {'user': 'root', 'group': 'vps-xray'})
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o640
    assert 'private-key-for-test' not in repr(result)


def test_xray_sync_restores_config_and_service_after_restart_failure(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path / 'state')
    monkeypatch.setattr(node, 'CONFIG', tmp_path / 'config')
    monkeypatch.setattr(node, 'RELEASES', tmp_path / 'releases')
    node.ROOT.mkdir()
    config_path = node.CONFIG / 'runtime/green/xray.json'
    config_path.parent.mkdir(parents=True)
    (node.RELEASES / 'green/bin').mkdir(parents=True)
    (node.RELEASES / 'green/bin/vps-xray').write_bytes(b'xray')
    old_account = {
        'id': '11111111-1111-4111-8111-111111111111',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }
    new_account = {
        'id': '22222222-2222-4222-8222-222222222222',
        'vless_uuid': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    }
    previous = node.build_xray_config([old_account], 28443, {
        'private_key': 'private-key-for-test', 'public_key': 'public-key-for-test',
        'short_id': 'abcd1234', 'sni': 'www.example.com', 'dest': 'www.example.com:443',
    }, 19094)
    node.atomic_json(config_path, previous, 0o640)
    node.atomic_json(node.ROOT / 'state.json', {
        'active': 'green',
        'releases': {'green': {'vless': {'enabled': True, 'backend': 28443}}},
    })
    monkeypatch.setattr(node, 'account_rows', lambda: [new_account])
    monkeypatch.setattr(node, 'validate_xray', lambda *_args: None)
    restarts = []

    def restart_once(args, **_kwargs):
        restarts.append(args)
        if len(restarts) == 1:
            raise RuntimeError('restart failed')
        return ''

    monkeypatch.setattr(node, 'tcp_listener', lambda _port: True)
    monkeypatch.setattr(node, 'run', restart_once)
    monkeypatch.setattr(node.shutil, 'chown', lambda *_args, **_kwargs: None)
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: None)

    with pytest.raises(RuntimeError, match='restart failed'):
        node.xray_sync('green')

    assert node.read_json(config_path) == previous
    assert restarts == [
        ['systemctl', 'restart', 'vps-node-xray-green.service'],
        ['systemctl', 'restart', 'vps-node-xray-green.service'],
    ]


def test_xray_sync_is_idempotent_when_clients_and_file_permissions_match(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path / 'state')
    monkeypatch.setattr(node, 'CONFIG', tmp_path / 'config')
    monkeypatch.setattr(node, 'RELEASES', tmp_path / 'releases')
    node.ROOT.mkdir()
    config_path = node.CONFIG / 'runtime/green/xray.json'
    config_path.parent.mkdir(parents=True)
    (node.RELEASES / 'green/bin').mkdir(parents=True)
    (node.RELEASES / 'green/bin/vps-xray').write_bytes(b'xray')
    account = {
        'id': '11111111-1111-4111-8111-111111111111',
        'vless_uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    }
    config = node.build_xray_config([account], 28443, {
        'private_key': 'private-key-for-test', 'public_key': 'public-key-for-test',
        'short_id': 'abcd1234', 'sni': 'www.example.com', 'dest': 'www.example.com:443',
    }, 19094)
    node.atomic_json(config_path, config, 0o640)
    node.atomic_json(node.ROOT / 'state.json', {
        'active': 'green', 'releases': {'green': {'vless': {'enabled': True, 'backend': 28443}}},
    })
    monkeypatch.setattr(node, 'account_rows', lambda: [account])
    monkeypatch.setattr(node, 'tcp_listener', lambda _port: True)
    monkeypatch.setattr(
        node.grp, 'getgrnam', lambda _name: SimpleNamespace(gr_gid=config_path.stat().st_gid),
    )
    monkeypatch.setattr(node, 'validate_xray', lambda *_args: pytest.fail('unchanged config was validated'))
    monkeypatch.setattr(node, 'run', lambda *_args, **_kwargs: pytest.fail('unchanged config restarted'))
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: pytest.fail('unchanged config was sampled'))

    assert node.xray_sync('green') == {'synced': 'green', 'clients': 1, 'changed': False}


def test_vless_canary_promotion_moves_its_route_into_the_active_release(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    old_route = node.route('udp', 28443, 18443)
    candidate_hysteria_route = node.route('udp', 28443, 19443)
    canary_route = node.route('tcp', 28443, 28443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue',
        'releases': {'blue': {'slot': 0, 'routes': [old_route]}},
        'canaries': {'green': {'routes': [canary_route], 'enabled': 1}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    original = {
        'slot': 1, 'status': 'ready', 'ports': {'xray': 28443},
        'routes': [candidate_hysteria_route, canary_route], 'workers': {},
        'vless': {'enabled': True, 'canary': True, 'public_port': 28443, 'backend': 28443},
    }
    node.atomic_json(tmp_path / 'green.candidate.json', original)
    monkeypatch.setattr(node, 'account_rows', lambda: [])
    monkeypatch.setattr(node, 'ensure_worker', lambda *_args: None)
    monkeypatch.setattr(node, 'health', lambda _candidate: True)
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {'clients': 1})
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    applied = []
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied.append(routes))

    result = node.activate('green', promote_canary=True)

    state = node.state_read()
    assert result['active'] == 'green'
    assert state['active'] == 'green'
    assert 'canaries' not in state
    assert state['releases']['green']['vless']['canary'] is False
    assert [route for route in applied[-1] if route['public'] == 28443] == [
        candidate_hysteria_route, canary_route,
    ]
    assert old_route not in applied[-1]
    assert node.read_json(tmp_path / 'green.candidate.json')['vless']['canary'] is False


def test_vless_canary_cannot_be_promoted_without_an_enabled_canary_route(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    node.atomic_json(tmp_path / 'state.json', {'active': 'blue', 'releases': {}})
    node.atomic_json(tmp_path / 'green.candidate.json', {
        'status': 'ready', 'routes': [],
        'vless': {'enabled': True, 'canary': True, 'public_port': 28443, 'backend': 28443},
    })

    with pytest.raises(ValueError, match='canary must be enabled'):
        node.activate('green', promote_canary=True)


def test_vless_canary_promotion_keeps_retirement_committed_after_route_failure(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    canary_route = node.route('tcp', 28443, 28443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'slot': 0, 'routes': []}},
        'canaries': {'green': {'routes': [canary_route], 'enabled': 1}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    candidate = {
        'slot': 1, 'status': 'ready', 'ports': {'xray': 28443}, 'routes': [canary_route],
        'workers': {}, 'vless': {'enabled': True, 'canary': True, 'public_port': 28443, 'backend': 28443},
    }
    node.atomic_json(tmp_path / 'green.candidate.json', candidate)
    monkeypatch.setattr(node, 'account_rows', lambda: [])
    monkeypatch.setattr(node, 'ensure_worker', lambda *_args: None)
    monkeypatch.setattr(node, 'health', lambda _candidate: True)
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {'clients': 1})
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    applied = []

    def fail_promotion_once(routes):
        applied.append(routes)
        if len(applied) == 1:
            raise RuntimeError('route apply failed')

    monkeypatch.setattr(node, 'apply_routes', fail_promotion_once)

    with pytest.raises(RuntimeError, match='cutover is committed.*route apply failed'):
        node.activate('green', promote_canary=True)

    state = node.state_read()
    assert state['active'] == 'green'
    assert state['retired_protocols'] == ['ss', 'ssr', 'vmess']
    assert 'canaries' not in state
    assert node.read_json(tmp_path / 'green.candidate.json')['vless']['canary'] is False
    assert applied[1] == [canary_route]


def test_named_canary_promotion_requires_installed_routes(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    routes = [
        node.route('tcp', 22443, 33444),
        node.route('tcp', 24443, 33445),
        node.route('udp', 28443, 24443),
        node.route('udp', 28444, 24443),
    ]
    candidate = {
        'status': 'ready', 'ports': {'xray': 33443, 'hysteria': 24443},
        'workers': {}, 'routes': routes,
        'vless': {'enabled': True},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': []}},
        'canaries': {'green': {
            'endpoints': ['xhttp', 'vision', 'hysteria'],
            'routes': routes, 'enabled': 1,
        }},
    })
    node.atomic_json(tmp_path / 'green.candidate.json', candidate)
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {})
    monkeypatch.setattr(node, 'reconcile_candidate', lambda *_args: {})
    monkeypatch.setattr(node, 'wait_for_health', lambda _candidate: True)
    monkeypatch.setattr(node, 'routes_are_installed', lambda _routes: False)
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    monkeypatch.setattr(node, 'write_active', lambda _version: None)
    monkeypatch.setattr(node, 'sync_tunnel_origin', lambda _release: None)
    monkeypatch.setattr(node, 'apply_routes', lambda _routes: None)
    monkeypatch.setattr(node, 'complete_legacy_retirement', lambda _version: None)

    with pytest.raises(RuntimeError, match='routes are not installed'):
        node.activate('green', promote_canary=True)

    state = node.state_read()
    assert state['active'] == 'blue'
    assert 'green' in state['canaries']


def test_named_canary_promotion_runs_server_checks_without_client_evidence(
    monkeypatch, tmp_path,
):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    routes = [
        node.route('tcp', 22443, 33444),
        node.route('tcp', 24443, 33445),
        node.route('udp', 28443, 24443),
        node.route('udp', 28444, 24443),
    ]
    candidate = {
        'status': 'ready', 'ports': {'xray': 33443, 'hysteria': 24443},
        'workers': {}, 'routes': routes,
        'vless': {'enabled': True},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': []}},
        'canaries': {'green': {
            'endpoints': ['xhttp', 'vision', 'hysteria'],
            'routes': routes, 'enabled': 1,
        }},
    })
    node.atomic_json(tmp_path / 'green.candidate.json', candidate)
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {})
    monkeypatch.setattr(node, 'reconcile_candidate', lambda *_args: {})
    monkeypatch.setattr(node, 'wait_for_health', lambda _candidate: True)
    monkeypatch.setattr(node, 'routes_are_installed', lambda _routes: True, raising=False)
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    monkeypatch.setattr(node, 'write_active', lambda _version: None)
    monkeypatch.setattr(node, 'sync_tunnel_origin', lambda _release: None)
    monkeypatch.setattr(node, 'apply_routes', lambda _routes: None)
    monkeypatch.setattr(node, 'complete_legacy_retirement', lambda _version: None)

    result = node.activate('green', promote_canary=True)

    promoted = node.state_read()['releases']['green']['promotion_acceptance']
    assert result['active'] == 'green'
    assert promoted['client_validation'] == 'deferred_by_user'
    assert promoted['server_validation']['result'] == 'passed'


def test_candidate_health_rejects_unavailable_authenticated_hysteria_api(monkeypatch):
    from io import BytesIO
    from urllib.error import HTTPError

    node = node_module()

    def urlopen(request, **_kwargs):
        if isinstance(request, str) and request.endswith('/healthz'):
            return BytesIO(b'{"ok": true}')
        raise HTTPError(str(request), 404, 'Not Found', {}, None)

    monkeypatch.setattr(node, 'urlopen', urlopen)
    monkeypatch.setattr(node, 'hysteria_runtime_healthy', lambda _candidate: True)
    monkeypatch.setattr(node, 'hysteria_api_key', lambda: 'test-api-key')

    assert node.health({
        'ports': {'guests': 1, 'traffic': 2, 'metrics': 3},
        'workers': {},
        'hysteria': {'enabled': True},
    }) is False


def test_candidate_health_requires_the_wss_backend_listener(monkeypatch):
    from io import BytesIO

    node = node_module()
    listener_checks = []
    monkeypatch.setattr(node, 'urlopen', lambda *_args, **_kwargs: BytesIO(b'{"ok": true}'))
    monkeypatch.setattr(
        node, 'tcp_listener', lambda port, *, loopback_only=False: (
            listener_checks.append((port, loopback_only)) or port != 33443
        ),
    )

    assert node.health({
        'ports': {'guests': 1, 'traffic': 2, 'metrics': 3, 'xray': 33443},
        'workers': {},
        'hysteria': {'enabled': False},
        'vless': {'enabled': True},
        'vless_endpoints': [
            {'name': 'xhttp', 'backend': 33444},
            {'name': 'vision', 'backend': 33445},
        ],
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
    }) is False
    assert listener_checks == [(33443, True)]


def promotion_evidence(node, candidate, version='green'):
    return {
        'schema': 3,
        'version': version,
        'candidate_sha256': node.candidate_fingerprint(candidate),
        'client_validation': 'deferred_by_user',
    }


def test_promotion_server_validation_rejects_duplicate_hysteria_ports():
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28443]},
    }

    with pytest.raises(ValueError, match='valid Hysteria port range'):
        node.validate_promotion_server_state('green', candidate, {'routes': []})


def test_promotion_acceptance_is_bound_to_the_staged_candidate():
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    evidence = promotion_evidence(node, candidate)
    candidate['created'] = 2

    with pytest.raises(ValueError, match='does not match this candidate'):
        node.validate_promotion_acceptance('green', candidate, evidence)


def test_legacy_promotion_cli_accepts_missing_acceptance_file(monkeypatch, tmp_path, capsys):
    node = node_module()
    monkeypatch.setattr(node.sys, 'argv', ['vpsctl', 'promote', 'green'])
    monkeypatch.setattr(node.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    monkeypatch.setattr(node, 'controller_transaction', lambda: None)
    promoted = {}

    def activate(version, *, promote_canary, acceptance):
        promoted.update({
            'version': version,
            'promote_canary': promote_canary,
            'acceptance': acceptance,
        })
        return {'active': version}

    monkeypatch.setattr(node, 'activate', activate)

    node.main()

    assert promoted == {
        'version': 'green', 'promote_canary': True, 'acceptance': None,
    }
    assert capsys.readouterr().out.strip() == '{"active": "green"}'


@pytest.mark.parametrize('change', [
    lambda websocket: websocket.update({'enabled': False}),
    lambda websocket: websocket.update({'path': ''}),
])
def test_promotion_acceptance_rejects_unusable_wss(change):
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    change(candidate['websocket'])
    evidence = promotion_evidence(node, candidate)

    with pytest.raises(ValueError, match='usable WSS'):
        node.validate_promotion_acceptance('green', candidate, evidence)


def test_promotion_evidence_template_is_bound_to_candidate():
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }

    template = node.promotion_evidence_template('green', candidate)

    assert template['version'] == 'green'
    assert template['schema'] == 3
    assert template['candidate_sha256'] == node.candidate_fingerprint(candidate)
    assert template['client_validation'] == 'deferred_by_user'
    assert set(template) == {
        'schema', 'version', 'candidate_sha256', 'client_validation',
    }


def test_complete_acceptance_is_saved_with_named_canary_promotion(monkeypatch, tmp_path):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    routes = [
        node.route('tcp', 22443, 33444),
        node.route('tcp', 24443, 33445),
        node.route('udp', 28443, 24443),
        node.route('udp', 28444, 24443),
    ]
    candidate = {
        'status': 'ready', 'ports': {'xray': 33443, 'hysteria': 24443},
        'workers': {}, 'routes': routes,
        'vless': {'enabled': True, 'canary': False},
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'hysteria': {
            'enabled': True, 'canary': True, 'public_ports': [28443, 28444],
        },
    }
    evidence = promotion_evidence(node, candidate)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': []}},
        'canaries': {'green': {
            'endpoints': ['xhttp', 'vision', 'hysteria'],
            'routes': routes, 'enabled': 1,
        }},
    })
    node.atomic_json(tmp_path / 'green.candidate.json', candidate)
    monkeypatch.setattr(node, 'xray_sync', lambda _version: {})
    monkeypatch.setattr(node, 'reconcile_candidate', lambda *_args: {})
    monkeypatch.setattr(node, 'wait_for_health', lambda _candidate: True)
    monkeypatch.setattr(node, 'routes_are_installed', lambda _routes: True)
    monkeypatch.setattr(node, 'sync_legacy_boot', lambda _version: None)
    monkeypatch.setattr(node, 'write_active', lambda _version: None)
    monkeypatch.setattr(node, 'sync_tunnel_origin', lambda _release: None)
    monkeypatch.setattr(node, 'apply_routes', lambda _routes: None)
    monkeypatch.setattr(node, 'complete_legacy_retirement', lambda _version: None)

    result = node.activate('green', promote_canary=True, acceptance=evidence)

    saved = node.state_read()['releases']['green']['promotion_acceptance']
    assert result['active'] == 'green'
    assert saved['candidate_sha256'] == node.candidate_fingerprint(candidate)
    assert saved['client_validation'] == 'deferred_by_user'
    assert saved['server_validation']['result'] == 'passed'
    assert saved['server_validation']['hysteria_public_ports'] == [28443, 28444]


def test_canary_disable_flushes_usage_after_route_removal_before_stopping_units(
    monkeypatch, tmp_path,
):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    active = node.route('tcp', 22443, 31444)
    canary = node.route('udp', 28443, 24443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': [active]}},
        'canaries': {'green': {'routes': [canary]}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'green.candidate.json', {'status': 'ready'})
    unit = Path('/etc/systemd/system/vps-node-hysteria-green.service')
    monkeypatch.setattr(node, 'release_units', lambda _version: [unit])
    events = []
    monkeypatch.setattr(
        node, 'apply_routes',
        lambda routes: events.append(('routes', [item['public'] for item in routes])),
    )
    monkeypatch.setattr(node, 'flush_observer_counters', lambda: events.append(('flush', None)))
    monkeypatch.setattr(node, 'run', lambda command, **_kwargs: events.append(('stop', command)))

    assert node.canary_disable('green') == {'disabled': 'green'}

    assert events == [
        ('routes', [22443]),
        ('flush', None),
        ('stop', ['systemctl', 'disable', '--now', unit.name]),
    ]


def test_canary_disable_keeps_routes_and_services_when_usage_flush_fails(
    monkeypatch, tmp_path,
):
    node = node_module()
    monkeypatch.setattr(node, 'ROOT', tmp_path)
    active = node.route('tcp', 22443, 31444)
    canary = node.route('udp', 28443, 24443)
    node.atomic_json(tmp_path / 'state.json', {
        'active': 'blue', 'releases': {'blue': {'routes': [active]}},
        'canaries': {'green': {'routes': [canary]}},
    })
    node.atomic_json(tmp_path / 'workers.json', {})
    node.atomic_json(tmp_path / 'green.candidate.json', {'status': 'ready'})
    unit = Path('/etc/systemd/system/vps-node-hysteria-green.service')
    monkeypatch.setattr(node, 'release_units', lambda _version: [unit])
    applied = []
    stopped = []
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applied.append(routes))
    monkeypatch.setattr(
        node, 'flush_observer_counters',
        lambda: (_ for _ in ()).throw(RuntimeError('observer flush failed')),
    )
    monkeypatch.setattr(node, 'run', lambda command, **_kwargs: stopped.append(command))

    with pytest.raises(RuntimeError, match='observer flush failed'):
        node.canary_disable('green')

    assert 'green' in node.state_read()['canaries']
    assert [item['public'] for item in applied[0]] == [22443]
    assert [item['public'] for item in applied[1]] == [22443, 28443]
    assert stopped == []


def test_promotion_acceptance_rejects_legacy_manual_evidence():
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    evidence = promotion_evidence(node, candidate)
    evidence['schema'] = 2

    with pytest.raises(ValueError, match='missing or invalid'):
        node.validate_promotion_acceptance('green', candidate, evidence)


def test_promotion_acceptance_contains_no_manual_server_claims():
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    evidence = promotion_evidence(node, candidate)

    accepted = node.validate_promotion_acceptance('green', candidate, evidence)

    assert accepted['client_validation'] == 'deferred_by_user'
    assert 'subscription' not in accepted
    assert 'recovery' not in accepted
    assert 'hysteria_hop_ports' not in accepted


def test_promotion_acceptance_rejects_unknown_client_validation_status():
    node = node_module()
    candidate = {
        'websocket': node.websocket_release_settings('ws.example.test', '/ws'),
        'vless_endpoints': [
            {'name': 'xhttp', 'public_port': 22443, 'backend': 33444},
            {'name': 'vision', 'public_port': 24443, 'backend': 33445},
        ],
        'hysteria': {'enabled': True, 'public_ports': [28443, 28444]},
    }
    evidence = promotion_evidence(node, candidate)
    evidence['client_validation'] = 'passed'

    with pytest.raises(ValueError, match='client validation status'):
        node.validate_promotion_acceptance('green', candidate, evidence)
