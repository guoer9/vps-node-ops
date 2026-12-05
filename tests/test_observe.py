import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


@pytest.fixture
def rig(tmp_path, monkeypatch):
    path = Path(__file__).resolve().parents[1] / 'ops/observe.py'
    assert path.exists(), 'the observer implementation is missing'
    spec = importlib.util.spec_from_file_location('observe_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    root = tmp_path / 'vps-node'
    root.mkdir()
    legacy = tmp_path / 'vps-guests'
    legacy.mkdir()
    key = tmp_path / 'api-key'
    key.write_text('private-api-key\n')
    replies, requests, identities, unit_states = {}, [], {}, {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            port = int(self.headers['X-Test-Port'])
            requests.append((port, self.path, self.headers.get('Authorization')))
            status, value = replies.get((port, self.path), (503, {}))
            body = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(status)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
    thread.start()

    class Connection(HTTPConnection):
        def __init__(self, host, port, timeout):
            assert host == '127.0.0.1'
            self.source_port = port
            super().__init__(host, server.server_port, timeout=timeout)

        def request(self, method, url, body=None, headers=None):
            super().request(method, url, body, {**(headers or {}), 'X-Test-Port': str(self.source_port)})

    monkeypatch.setattr(module, 'HTTPConnection', Connection)
    result_identity = module.process_identity
    monkeypatch.setattr(module, 'process_identity', lambda unit: identities.get(unit))

    def systemctl(args, **kwargs):
        state = unit_states.get(args[2], 'active')
        if isinstance(state, Exception):
            raise state
        return subprocess.CompletedProcess(args, 0, state + '\n', '')

    monkeypatch.setattr(module.subprocess, 'run', systemctl)

    class Rig:
        def write(self, path, value):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value))

        def worker(self, version, boot, tx, rx, updated=100, connections=0, seen=None):
            directory = legacy if version == 'legacy' else root / 'worker-data' / version
            record = {'unit': f'worker-{version}', 'version': version, 'public': 8400,
                      'backend': 8400 if version == 'legacy' else 18400,
                      'usage': str(directory / 'user.usage'), 'presence': str(directory / 'user.presence')}
            self.write(Path(record['usage']), {'bootId': boot, 'tx': tx, 'rx': rx, 'updated': updated})
            self.write(Path(record['presence']), {'updated': updated, 'devices': {
                'guest': {'tcpConnections': connections, 'lastSeen': seen}}})
            return record

        def metrics(self, port, tx, rx, sessions=1):
            replies[port, '/traffic'] = (200, {'private-user': {'tx': tx, 'rx': rx}})
            replies[port, '/online'] = (200, {'private-user': sessions})

        def database(self, boot='old-boot', tx=80, rx=160):
            with sqlite3.connect(legacy / 'accounts.sqlite3') as db:
                db.execute('CREATE TABLE usage_cursors (account_id TEXT, boot_id TEXT, tx INTEGER, rx INTEGER)')
                db.execute('INSERT INTO usage_cursors VALUES (?, ?, ?, ?)', ('user', boot, tx, rx))

        def collect(self, now=100):
            return module.Observer(
                root, key_file=key, legacy_root=legacy,
            ).collect(now=now)

    result = Rig()
    result.root, result.legacy = root, legacy
    result.replies, result.requests, result.identities = replies, requests, identities
    result.unit_states = unit_states
    result.module, result.key = module, key
    result.process_identity = result_identity
    try:
        yield result
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_two_generations_keep_legacy_baseline_and_deduplicate_metrics(rig):
    rig.database()
    old = rig.worker('legacy', 'old-boot', 100, 200, connections=2, seen=98)
    new = rig.worker('blue', 'new-boot', 25, 50, connections=3, seen=99)
    rig.write(rig.root / 'workers.json', {'user': [new, old, old]})
    rig.write(rig.root / 'state.json', {'active': 'blue', 'releases': {
        'blue': {'ports': {'metrics': 39093}}, 'alias': {'ports': {'metrics': 39093}}}})
    rig.write(rig.root / 'blue.candidate.json', {'ports': {'metrics': 39093}})
    rig.metrics(19093, 1000, 2000, 2)
    rig.metrics(39093, 250, 500, 3)

    value = rig.collect()

    assert value['guestUsage']['user'] == {'bootId': 'old-boot', 'tx': 125, 'rx': 250, 'updated': 100}
    assert value['guestPresence']['user'] == {'updated': 100, 'devices': {
        'guest': {'tcpConnections': 5, 'lastSeen': 99}}}
    assert value['quicTraffic'] == {'private-user': {'tx': 1250, 'rx': 2500}}
    assert sorted((port, path) for port, path, _ in rig.requests) == [
        (19093, '/online'), (19093, '/traffic'), (39093, '/online'), (39093, '/traffic')]
    assert all(key == 'private-api-key' for _, _, key in rig.requests)


def test_xray_endpoints_follow_version_metadata_and_accumulate_across_restarts(rig, tmp_path, monkeypatch):
    account_id = '11111111-1111-4111-8111-111111111111'
    rig.write(rig.root / 'state.json', {
        'active': 'blue',
        'releases': {
            'blue': {'ports': {'xray_api': 19104}, 'vless': {'enabled': True}},
            'old': {'ports': {'xray_api': 19094}, 'vless': {'enabled': False}},
        },
    })
    rig.write(rig.root / 'green.candidate.json', {
        'ports': {'xray_api': 19094}, 'vless': {'enabled': True},
    })
    releases = tmp_path / 'releases'
    observer = rig.module.Observer(
        rig.root, key_file=rig.key, legacy_root=rig.legacy,
        releases=releases,
    )
    endpoints = observer.xray_endpoints()
    assert set(endpoints) == {'blue', 'green'}
    assert endpoints['blue']['binary'] == releases / 'blue/bin/vps-xray'

    identities = {
        'vps-node-xray-blue.service': 'blue-process-1',
        'vps-node-xray-green.service': 'green-process-1',
    }
    samples = {
        19094: [(f'user>>>{account_id}>>>traffic>>>uplink', '100'),
                (f'user>>>{account_id}>>>traffic>>>downlink', 200)],
        19104: [(f'user>>>{account_id}>>>traffic>>>uplink', 20),
                (f'user>>>{account_id}>>>traffic>>>downlink', 30)],
    }
    monkeypatch.setattr(rig.module, 'process_identity', lambda unit: identities.get(unit))

    def query(args, **_kwargs):
        port = int(args[3].rsplit(':', 1)[1])
        return subprocess.CompletedProcess(args, 0, json.dumps({'stat': [
            {'name': name, 'value': value} for name, value in samples[port]
        ]}), '')

    monkeypatch.setattr(rig.module.subprocess, 'run', query)
    cursors = {'xraySources': {}}
    first = observer.observe_xray(cursors, endpoints, 100)
    assert first[account_id] == {'tx': 120, 'rx': 230, 'updated': 100}

    identities['vps-node-xray-green.service'] = 'green-process-2'
    samples[19094] = [(f'user>>>{account_id}>>>traffic>>>uplink', 5),
                      (f'user>>>{account_id}>>>traffic>>>downlink', 8)]
    samples[19104] = [(f'user>>>{account_id}>>>traffic>>>uplink', 25),
                      (f'user>>>{account_id}>>>traffic>>>downlink', 45)]
    second = observer.observe_xray(cursors, endpoints, 105)
    assert second[account_id] == {'tx': 130, 'rx': 253, 'updated': 105}


def test_wss_only_release_does_not_register_a_hysteria_metrics_endpoint(rig):
    rig.write(rig.root / 'state.json', {
        'active': 'green',
        'releases': {'green': {
            'ports': {'metrics': 39093, 'xray_api': 19094},
            'hysteria': {'enabled': False},
            'vless': {'enabled': True, 'transport': 'ws'},
        }},
    })
    observer = rig.module.Observer(rig.root, key_file=rig.key, legacy_root=rig.legacy)

    endpoints, _workers = observer.sources()

    assert 39093 not in endpoints
    assert observer.xray_endpoints()['green']['api_port'] == 19094


def test_unavailable_xray_api_preserves_cumulative_traffic(rig, monkeypatch):
    account_id = '11111111-1111-4111-8111-111111111111'
    observer = rig.module.Observer(rig.root, key_file=rig.key, legacy_root=rig.legacy)
    cursors = {'xraySources': {'green': {
        'identity': 'green-process', 'updated': 95,
        'users': {account_id: {'raw': {'tx': 10, 'rx': 20},
                               'total': {'tx': 50, 'rx': 80}}},
    }}}
    monkeypatch.setattr(rig.module, 'process_identity', lambda _unit: 'green-process')

    def fail_query(*_args, **_kwargs):
        raise subprocess.CalledProcessError(1, ['xray'])

    monkeypatch.setattr(rig.module.subprocess, 'run', fail_query)

    value = observer.observe_xray(cursors, {'green': {
        'api_port': 19094, 'binary': Path('/releases/green/bin/vps-xray'),
        'unit': 'vps-node-xray-green.service',
    }}, 100)

    assert value[account_id] == {'tx': 50, 'rx': 80, 'updated': 95}


def test_candidates_are_observed_before_any_activation(rig):
    rig.write(rig.root / 'green.candidate.json', {'ports': {'metrics': 39103}})
    rig.metrics(19093, 10, 20)
    rig.metrics(39103, 30, 40, 2)
    assert rig.collect()['quicTraffic']['private-user'] == {'tx': 40, 'rx': 60}


def test_kick_endpoints_include_legacy_draining_active_and_candidate_only_once(rig):
    rig.write(rig.root / 'state.json', {'active': 'green', 'releases': {
        'blue': {'ports': {'metrics': 39093}},
        'green': {'ports': {'metrics': 39103}},
    }})
    rig.write(rig.root / 'blue.candidate.json', {'ports': {'metrics': 39093}})
    rig.write(rig.root / 'next.candidate.json', {'ports': {'metrics': 39113}})
    assert rig.collect()['quicEndpoints'] == [19094, 39093, 39103, 39113]
    # Root sampling stays on the direct listener; the alias is only for kicks.
    assert {request[0] for request in rig.requests} == {19093, 39093, 39103, 39113}


def test_stopped_old_generation_leaves_kick_list_but_retains_billing_totals(rig):
    rig.write(rig.root / 'state.json', {'active': 'green', 'releases': {
        'blue': {'ports': {'metrics': 39093}},
        'green': {'ports': {'metrics': 39103}},
    }})
    rig.metrics(39093, 100, 200)
    rig.metrics(39103, 25, 50)
    assert rig.collect()['quicEndpoints'] == [19094, 39093, 39103]

    rig.replies.clear()
    rig.unit_states['vps-hysteria.service'] = 'failed'
    rig.unit_states['vps-node-hysteria-blue.service'] = 'inactive'
    rig.metrics(39103, 30, 60)
    value = rig.collect(now=101)
    assert value['quicEndpoints'] == [39103]
    assert value['quicTraffic']['private-user'] == {'tx': 130, 'rx': 260}


@pytest.mark.parametrize('state', ['active', 'activating', 'deactivating', '',
                                 OSError(), subprocess.TimeoutExpired('systemctl', 1)])
def test_unavailable_metrics_or_uncertain_unit_state_cannot_hide_a_kick_target(rig, state):
    rig.write(rig.root / 'blue.candidate.json', {'ports': {'metrics': 39093}})
    rig.unit_states['vps-node-hysteria-blue.service'] = state
    assert 39093 in rig.collect()['quicEndpoints']


def test_reachable_metrics_override_an_inactive_service_sample(rig):
    rig.write(rig.root / 'blue.candidate.json', {'ports': {'metrics': 39093}})
    rig.unit_states['vps-node-hysteria-blue.service'] = 'inactive'
    rig.metrics(39093, 10, 20)
    assert 39093 in rig.collect()['quicEndpoints']


@pytest.mark.parametrize('port', [0, -1, 65536, 80, 19094, 39094, True, '39103',
                                 'http://example.com:39103'])
def test_unsafe_registry_ports_are_neither_probed_nor_published(rig, port):
    rig.write(rig.root / 'unsafe.candidate.json', {'ports': {'metrics': port}})
    assert rig.collect()['quicEndpoints'] == [19094]
    assert {request[0] for request in rig.requests} == {19093}


def test_retired_sources_and_observer_restart_preserve_totals(rig):
    old = rig.worker('legacy', 'old-boot', 100, 200)
    new = rig.worker('blue', 'new-boot', 25, 50)
    rig.write(rig.root / 'workers.json', {'user': [old, new]})
    rig.write(rig.root / 'state.json', {'active': 'blue', 'releases': {'blue': {'ports': {'metrics': 39093}}}})
    rig.metrics(19093, 100, 200)
    rig.metrics(39093, 25, 50)
    rig.collect()

    Path(old['usage']).unlink()
    rig.write(rig.root / 'workers.json', {'user': [new]})
    rig.write(rig.root / 'state.json', {'active': None, 'releases': {}})
    rig.replies.clear()
    value = rig.collect(now=150)
    assert value['guestUsage']['user']['tx'] == 125
    assert value['quicTraffic']['private-user'] == {'tx': 125, 'rx': 250}
    assert value['guestPresence']['user']['devices']['guest']['tcpConnections'] == 0
    assert rig.collect(now=151)['quicTraffic'] == value['quicTraffic']


def test_guest_restart_and_counter_reset_add_only_new_bytes(rig):
    old = rig.worker('legacy', 'old-boot', 100, 200)
    rig.write(rig.root / 'workers.json', {'user': [old]})
    rig.collect()
    rig.worker('legacy', 'restarted', 140, 250, updated=101)
    value = rig.collect(now=101)['guestUsage']['user']
    assert (value['bootId'], value['tx'], value['rx']) == ('old-boot', 240, 450)
    assert rig.collect(now=102)['guestUsage']['user']['tx'] == 240
    rig.worker('legacy', 'restarted', 3, 8, updated=103)
    value = rig.collect(now=103)['guestUsage']['user']
    assert (value['tx'], value['rx']) == (243, 458)


def test_quic_counter_decrease_and_process_identity_change(rig):
    rig.metrics(19093, 100, 200)
    rig.identities['vps-hysteria.service'] = 'boot:pid:one'
    rig.collect()
    rig.metrics(19093, 5, 7)
    assert rig.collect()['quicTraffic']['private-user'] == {'tx': 105, 'rx': 207}
    rig.identities['vps-hysteria.service'] = 'boot:pid:two'
    rig.metrics(19093, 120, 220)
    assert rig.collect()['quicTraffic']['private-user'] == {'tx': 225, 'rx': 427}
    assert rig.collect()['quicTraffic']['private-user'] == {'tx': 225, 'rx': 427}


def test_quic_restart_resets_missing_users_before_they_return(rig):
    rig.identities['vps-hysteria.service'] = 'first'
    rig.metrics(19093, 100, 200)
    rig.collect()
    rig.identities['vps-hysteria.service'] = 'second'
    rig.replies[19093, '/traffic'] = (200, {})
    rig.replies[19093, '/online'] = (200, {})
    assert rig.collect()['quicTraffic']['private-user']['tx'] == 100
    rig.metrics(19093, 150, 300)
    assert rig.collect()['quicTraffic']['private-user'] == {'tx': 250, 'rx': 500}


@pytest.mark.parametrize('same_boot', [True, False])
def test_database_baseline_survives_missing_legacy_or_pre_observer_restart(rig, same_boot):
    rig.database()
    version, boot = ('legacy', 'old-boot') if same_boot else ('blue', 'new-boot')
    record = rig.worker(version, boot, 100, 200)
    rig.write(rig.root / 'workers.json', {'user': [record]})
    before = (rig.legacy / 'accounts.sqlite3').read_bytes()
    value = rig.collect()['guestUsage']['user']
    assert value['bootId'] == 'old-boot'
    assert (value['tx'], value['rx']) == ((100, 200) if same_boot else (180, 360))
    assert (rig.legacy / 'accounts.sqlite3').read_bytes() == before


def test_legacy_guest_discovery_before_worker_registry_exists(rig):
    rig.worker('legacy', 'old-boot', 100, 200)
    value = rig.collect()
    assert value['guestUsage']['user']['tx'] == 100


def test_invalid_samples_do_not_erase_totals_or_leak_private_values(rig, capsys):
    old = rig.worker('legacy', 'old-boot', 100, 200)
    rig.write(rig.root / 'workers.json', {'user': [old]})
    rig.metrics(19093, 100, 200)
    rig.collect()
    Path(old['usage']).write_text('{private-bad-payload')
    rig.replies[19093, '/traffic'] = (200, {'private-user': {'tx': True, 'rx': -1}})
    rig.replies[19093, '/online'] = (200, b'{private-bad-payload')
    value = rig.collect()
    assert value['guestUsage']['user']['tx'] == 100
    assert value['quicTraffic']['private-user']['tx'] == 100
    assert capsys.readouterr() == ('', '')
    assert 'private-api-key' not in (rig.root / 'observer-cursors.json').read_text()


def test_private_cursors_public_output_and_group_permissions(rig, monkeypatch):
    monkeypatch.setattr(rig.module.grp, 'getgrnam', lambda name: type('Group', (), {'gr_gid': os.getgid()})())
    rig.metrics(19093, 7, 9)
    value = rig.collect()
    for name, mode in [('observer-cursors.json', 0o600), ('observed.json', 0o640)]:
        path = rig.root / name
        assert path.stat().st_mode & 0o777 == mode
    assert (rig.root / 'observed.json').stat().st_gid == os.getgid()
    assert json.loads((rig.root / 'observed.json').read_text()) == value


def test_old_personal_presence_cursor_is_dropped(rig):
    rig.collect()
    path = rig.root / 'observer-cursors.json'
    cursors = json.loads(path.read_text())
    cursors['personalPresence'] = {'updated': 1, 'devices': {}}
    path.write_text(json.dumps(cursors))

    rig.collect()

    assert 'personalPresence' not in json.loads(path.read_text())


def test_corrupt_cursor_fails_closed_without_overwriting_totals(rig):
    rig.collect()
    output = (rig.root / 'observed.json').read_bytes()
    (rig.root / 'observer-cursors.json').write_text('{broken-private-state')
    with pytest.raises(ValueError):
        rig.collect()
    assert (rig.root / 'observed.json').read_bytes() == output


def test_independent_users_and_sources_never_share_counter_cursors(rig):
    rig.write(rig.root / 'new.candidate.json', {'ports': {'metrics': 39093}})
    rig.metrics(19093, 100, 200, 2)
    rig.metrics(39093, 10, 20, 1)
    rig.replies[19093, '/traffic'][1]['other-user'] = {'tx': 500, 'rx': 600}
    rig.replies[39093, '/online'][1]['other-user'] = 4
    value = rig.collect()
    assert value['quicTraffic'] == {'private-user': {'tx': 110, 'rx': 220},
                                    'other-user': {'tx': 500, 'rx': 600}}
    rig.metrics(19093, 2, 3)
    value = rig.collect()
    assert value['quicTraffic']['other-user'] == {'tx': 500, 'rx': 600}
    assert value['quicTraffic']['private-user'] == {'tx': 112, 'rx': 223}


def test_process_change_during_http_read_cannot_recharge_old_response(rig, monkeypatch):
    rig.identities['vps-hysteria.service'] = 'old-process'
    rig.metrics(19093, 100, 200)
    rig.collect()
    rig.metrics(19093, 150, 250)
    identities = iter(['old-process', 'new-process'])
    monkeypatch.setattr(rig.module, 'process_identity', lambda unit: next(identities))
    value = rig.collect()
    assert value['quicTraffic']['private-user'] == {'tx': 100, 'rx': 200}


def test_cursor_persisted_before_output_failure_does_not_duplicate_on_retry(rig, monkeypatch):
    rig.metrics(19093, 100, 200)
    rig.collect()
    write = rig.module.atomic_json

    def fail_output(path, *args):
        if path.name == 'observed.json':
            raise OSError('private-storage-error')
        return write(path, *args)

    rig.metrics(19093, 120, 240)
    monkeypatch.setattr(rig.module, 'atomic_json', fail_output)
    with pytest.raises(OSError):
        rig.collect()
    assert json.loads((rig.root / 'observed.json').read_text())['quicTraffic']['private-user']['tx'] == 100
    monkeypatch.setattr(rig.module, 'atomic_json', write)
    assert rig.collect()['quicTraffic']['private-user'] == {'tx': 120, 'rx': 240}


def test_concurrent_observers_publish_identical_totals(rig):
    rig.metrics(19093, 100, 200)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: rig.collect(), range(2)))
    assert [r['quicTraffic']['private-user'] for r in results] == [
        {'tx': 100, 'rx': 200}, {'tx': 100, 'rx': 200}]
    assert json.loads((rig.root / 'observed.json').read_text()) == results[-1]


def test_linux_identity_uses_boot_id_and_process_start_ticks(rig, tmp_path, monkeypatch):
    proc = tmp_path / 'proc'
    rig.write(proc / 'ignored', {})
    (proc / '123').mkdir()
    (proc / '123/stat').write_text('123 (a tricky ) process) S ' + '0 ' * 18 + '9876 0\n')
    (proc / 'sys/kernel/random').mkdir(parents=True)
    (proc / 'sys/kernel/random/boot_id').write_text('host-boot\n')
    monkeypatch.setattr(rig.module.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 0, '123\n', ''))
    assert rig.process_identity('vps-hysteria.service', proc) == 'host-boot:123:9876'
    (proc / '123/stat').unlink()
    assert rig.process_identity('vps-hysteria.service', proc) is None


def test_cli_once_writes_files_and_reports_only_generic_errors(tmp_path):
    script = Path(__file__).resolve().parents[1] / 'ops/observe.py'
    assert script.exists(), 'the observer implementation is missing'
    command = [sys.executable, str(script), '--root', str(tmp_path / 'node'), '--once']
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert (result.returncode, result.stdout, result.stderr) == (0, '', '')
    output = json.loads((tmp_path / 'node/observed.json').read_text())
    assert set(output) == {'updated', 'quicTraffic', 'quicEndpoints',
                           'guestUsage', 'xrayTraffic', 'guestPresence'}
    (tmp_path / 'node/observer-cursors.json').write_text('private-corruption')
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert result.returncode == 1
    assert result.stdout == ''
    assert result.stderr == 'observer: collection failed\n'
