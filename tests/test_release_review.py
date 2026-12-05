"""Independent release failure regressions; all service/network effects are simulated."""

import copy
import importlib.util
import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest


FIRST = '11111111-1111-4111-8111-111111111111'
SECOND = '22222222-2222-4222-8222-222222222222'


class Services:
    def __init__(self):
        self.enabled = set()
        self.running = {}
        self.calls = []
        self.units = None
        self.backends = {}

    def launch(self, name):
        path = self.units / name if self.units is not None else None
        if path is not None and path.exists() and name.startswith('vps-worker-'):
            command = next(line.split('=', 1)[1] for line in path.read_text().splitlines()
                           if line.startswith('ExecStart='))
            args = shlex.split(command)
            config = json.loads(Path(args[args.index('-c') + 1]).read_text())
            self.backends[name] = config['server_port']
            if any(self.backends.get(other) == config['server_port']
                   for other in self.running if other != name):
                # Type=simple can return from start before the child fails to bind.
                self.running.pop(name, None)
                return
        self.running[name] = 41000 + len(self.running)

    def run(self, args, **kwargs):
        args = list(map(str, args))
        self.calls.append(args)
        if args[:2] == ['systemctl', 'daemon-reload']:
            return ''
        if args[:3] == ['systemctl', 'enable', '--now']:
            self.enabled.add(args[-1])
            self.launch(args[-1])
            return ''
        if args[:2] == ['systemctl', 'enable']:
            self.enabled.add(args[-1])
            return ''
        if args[:2] in (['systemctl', 'start'], ['systemctl', 'restart']):
            self.launch(args[-1])
            return ''
        if args[:2] == ['systemctl', 'stop']:
            self.running.pop(args[-1], None)
            return ''
        if args[:2] == ['systemctl', 'disable']:
            self.enabled.discard(args[-1])
            if '--now' in args:
                self.running.pop(args[-1], None)
            return ''
        if args[:2] == ['install', '-d']:
            return ''
        raise AssertionError(f'unexpected external command: {args[0:2]}')

    def subprocess_run(self, args, **kwargs):
        if list(args[:2]) != ['systemctl', 'show']:
            raise AssertionError('test attempted an unsimulated subprocess')
        return subprocess.CompletedProcess(args, 0, str(self.running.get(args[2], 0)) + '\n', '')

    def reboot(self):
        self.running = {name: 42000 + i for i, name in enumerate(sorted(self.enabled))}


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    source = Path(__file__).parents[1] / 'ops/node.py'
    spec = importlib.util.spec_from_file_location('vps_release_review', source)
    node = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(node)
    root = tmp_path / 'state'
    releases = tmp_path / 'releases'
    config = tmp_path / 'config'
    units = tmp_path / 'units'
    for directory in (root, releases, config, units):
        directory.mkdir(mode=0o755)
    monkeypatch.setattr(node, 'ROOT', root)
    monkeypatch.setattr(node, 'RELEASES', releases)
    monkeypatch.setattr(node, 'CONFIG', config)
    real_path = Path
    etc = tmp_path / 'etc'

    def local_path(*parts):
        path = real_path(*parts)
        if path == real_path('/etc/systemd/system'):
            return units
        if str(path).startswith('/etc/'):
            return etc / path.relative_to('/etc')
        return path

    monkeypatch.setattr(node, 'Path', local_path)
    for name, data in (
        ('vps-hysteria/server.json', {'trafficStats': {}}),
        ('vps-shadowsocks/server.json', {'servers': [{'server_port': 8388}]}),
    ):
        path = etc / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    real_copy = node.shutil.copy2

    def copy_binary(source, destination, **kwargs):
        if str(source).startswith('/usr/local/bin/'):
            real_path(destination).write_bytes(b'test-only executable placeholder')
            return destination
        return real_copy(source, destination, **kwargs)

    monkeypatch.setattr(node.shutil, 'copy2', copy_binary)
    monkeypatch.setattr(node.shutil, 'chown', lambda *args, **kwargs: None)
    services = Services()
    services.units = units
    monkeypatch.setattr(node, 'run', services.run)
    monkeypatch.setattr(node.subprocess, 'run', services.subprocess_run)
    monkeypatch.setattr(node, 'wait_tcp', lambda *args: None)
    monkeypatch.setattr(node, 'health', lambda candidate: True)
    applications = []
    monkeypatch.setattr(node, 'apply_routes', lambda routes: applications.append(copy.deepcopy(routes)))
    accounts = [{'id': FIRST, 'port': 8400, 'password': 'synthetic-fixture'}]
    monkeypatch.setattr(node, 'account_rows', lambda: copy.deepcopy(accounts))
    node.review_services = services
    node.review_routes = applications
    node.review_accounts = accounts
    node.review_units = units
    node.review_source = tmp_path / 'source'
    node.review_source.mkdir()
    (node.review_source / 'manifest.json').write_text(json.dumps({'files': {}}))
    return node


def record(node, ident, version, port=8400, slot=0):
    result = {
        'unit': f'vps-worker-{ident}-{version}.service', 'version': version,
        'public': port, 'backend': port + 10000 + slot * 1000,
        'usage': str(node.ROOT / 'worker-data' / version / f'{ident}.usage'),
        'presence': str(node.ROOT / 'worker-data' / version / f'{ident}.presence'),
        'credential_hash': node.account_fingerprint({'port': port, 'password': 'synthetic-fixture'}),
    }
    node.review_services.running[result['unit']] = 43001
    node.review_services.backends[result['unit']] = result['backend']
    return result


def release(node, version, workers, slot=0):
    selected = {ident: records[-1] for ident, records in workers.items()}
    return {
        'slot': slot, 'version': version,
        'ports': {'guests': 39092 + slot * 10, 'traffic': 39091 + slot * 10, 'metrics': 39093 + slot * 10},
        'routes': [node.route('tcp', 19092, 39092 + slot * 10, '127.0.0.1')]
                  + node.worker_routes(workers, version),
        'workers': selected,
    }


def save(node, state, workers):
    node.atomic_json(node.ROOT / 'state.json', state)
    node.atomic_json(node.ROOT / 'workers.json', workers)
    (node.ROOT / 'active').write_text(state['active'] or '')


def two_releases(node):
    blue = record(node, FIRST, 'blue')
    green = record(node, FIRST, 'green', slot=1)
    old = release(node, 'blue', {FIRST: [blue]})
    candidate = release(node, 'green', {FIRST: [green]}, slot=1)
    state = {'active': 'blue', 'releases': {'blue': old}}
    workers = {FIRST: [blue, green]}
    save(node, state, workers)
    node.atomic_json(node.ROOT / 'green.candidate.json', candidate)
    return state, workers, candidate


def test_active_marker_failure_restores_durable_state(sandbox, monkeypatch):
    node = sandbox
    state, workers, _ = two_releases(node)
    replace = node.os.replace

    def fail_marker(source, destination):
        if Path(destination) == node.ROOT / 'active':
            raise OSError('injected active marker failure')
        return replace(source, destination)

    monkeypatch.setattr(node.os, 'replace', fail_marker)
    with pytest.raises(OSError, match='active marker'):
        node.activate('green')

    assert node.state_read() == state, 'failed cutover left state.json pointing at the failed candidate'
    current = node.workers_read()
    assert all(record in current[ident] for ident, records in workers.items() for record in records), \
        'failed activation removed an existing valid worker record'
    assert node.review_routes[-1] == node.all_current_routes(state, current)
    assert not any(route['backend'] == 19400 for route in node.review_routes[-1])
    assert (node.ROOT / 'active').read_text() == 'blue'


def test_failed_activation_restores_effective_routes_including_later_accounts(sandbox, monkeypatch):
    node = sandbox
    state, workers, _ = two_releases(node)
    workers[SECOND] = [record(node, SECOND, 'blue', port=8401)]
    node.atomic_json(node.ROOT / 'workers.json', workers)
    expected = node.all_current_routes(state, workers)
    write = node.atomic_json

    def fail_state(path, value, *args, **kwargs):
        if Path(path) == node.ROOT / 'state.json':
            raise OSError('injected state persistence failure')
        return write(path, value, *args, **kwargs)

    monkeypatch.setattr(node, 'atomic_json', fail_state)
    with pytest.raises(OSError, match='state persistence'):
        node.activate('green')

    assert node.review_routes[-1] == expected, 'rollback dropped an account created after the old release snapshot'


@pytest.mark.parametrize('target', ['blue', 'green'])
def test_stale_candidate_never_resurrects_a_deleted_account(sandbox, target):
    node = sandbox
    state, _, candidate = two_releases(node)
    state['releases']['green'] = candidate
    state['active'] = 'green' if target == 'blue' else 'blue'
    save(node, state, {})
    node.review_accounts.clear()

    node.activate(target)

    assert FIRST not in node.workers_read(), 'activation restored an account already deleted from the database'
    assert not any(r['public'] == 8400 for r in node.review_routes[-1])


def test_rollback_keeps_accounts_created_after_the_target_was_staged(sandbox):
    node = sandbox
    state, workers, candidate = two_releases(node)
    state['active'] = 'green'
    state['releases']['green'] = candidate
    workers[SECOND] = [record(node, SECOND, 'green', port=8401, slot=1)]
    node.review_accounts.append({'id': SECOND, 'port': 8401, 'password': 'synthetic-fixture'})
    save(node, state, workers)

    node.activate('blue')

    assert any(r['public'] == 8401 for r in node.review_routes[-1]), 'rollback removed a still-active account'
    selected = next((r for r in node.workers_read()[SECOND] if r['version'] == 'blue'), None)
    assert selected is not None, 'rollback did not prepare the missing account generation'


def test_stopped_workers_stay_stopped_after_reboot(sandbox):
    node = sandbox
    worker = node.start_worker(node.review_accounts[0], 'blue', 0)
    state = {'active': 'blue', 'releases': {'blue': release(node, 'blue', {FIRST: [worker]})}}
    save(node, state, {FIRST: [worker]})

    node.worker_command('stop', FIRST)
    node.review_services.reboot()

    assert worker['unit'] not in node.review_services.running, 'systemctl stop left the worker enabled at boot'


@pytest.mark.parametrize('reason', ['stopped', 'crashed'])
def test_existing_worker_unit_can_restart_or_reenable(sandbox, reason):
    node = sandbox
    worker = node.start_worker(node.review_accounts[0], 'blue', 0)
    state = {'active': 'blue', 'releases': {'blue': release(node, 'blue', {FIRST: [worker]})}}
    save(node, state, {FIRST: [worker]})
    if reason == 'stopped':
        node.worker_command('stop', FIRST)
    else:
        node.review_services.running.pop(worker['unit'])

    result = node.worker_command('start', FIRST)

    assert result['alive'], 'worker helper failed to reuse or replace an existing unit'


def test_changed_credentials_do_not_collide_with_the_listening_generation(sandbox):
    node = sandbox
    account = node.review_accounts[0]
    old = node.start_worker(account, 'blue', 0)
    state = {'active': 'blue', 'releases': {'blue': release(node, 'blue', {FIRST: [old]})}}
    save(node, state, {FIRST: [old]})
    account['password'] = 'changed-synthetic-fixture'

    result = node.worker_command('start', FIRST)

    assert result['alive'], 'replacement generation cannot bind the previous generation backend port'
    current = [r for r in node.workers_read()[FIRST] if not r.get('retired')]
    assert any(r.get('credential_hash') == node.account_fingerprint(account)
               and node.unit_pid(r['unit']) for r in current)
    assert all(route['backend'] in {node.review_services.backends[unit]
                                   for unit in node.review_services.running}
               for route in node.review_routes[-1] if route['public'] == 8400)


def test_restore_failure_still_restores_durable_control_state(sandbox, monkeypatch):
    node = sandbox
    state, _, _ = two_releases(node)
    original_replace = node.os.replace
    marker_attempts = 0

    def fail_first_marker(source, destination):
        nonlocal marker_attempts
        if Path(destination) == node.ROOT / 'active':
            marker_attempts += 1
            if marker_attempts == 1:
                raise OSError('injected marker write failure')
        return original_replace(source, destination)

    attempts = []

    def fail_restore(routes):
        attempts.append(routes)
        if len(attempts) == 2:
            raise RuntimeError('injected firewall restore failure')

    monkeypatch.setattr(node.os, 'replace', fail_first_marker)
    monkeypatch.setattr(node, 'apply_routes', fail_restore)
    with pytest.raises((OSError, RuntimeError)):
        node.activate('green')

    assert node.state_read() == state, 'firewall restoration error skipped durable state rollback'
    assert (node.ROOT / 'active').read_text() == 'blue'


def test_post_commit_candidate_write_does_not_report_an_unrolled_back_failure(sandbox, monkeypatch):
    node = sandbox
    state, _, _ = two_releases(node)
    original_write = node.atomic_json

    def fail_candidate(path, value, *args, **kwargs):
        if Path(path) == node.ROOT / 'green.candidate.json':
            raise OSError('injected candidate snapshot write failure')
        return original_write(path, value, *args, **kwargs)

    monkeypatch.setattr(node, 'atomic_json', fail_candidate)
    try:
        result = node.activate('green')
    except OSError:
        assert node.state_read() == state, 'activate raised failure after routing and active state had committed'
        assert (node.ROOT / 'active').read_text() == 'blue'
    else:
        assert result['active'] == 'green'
        assert node.state_read()['active'] == 'green'


def test_failed_stage_leaves_no_enabled_candidate_services(sandbox, monkeypatch):
    node = sandbox
    node.review_accounts.append({'id': SECOND, 'port': 8401, 'password': 'synthetic-fixture'})

    def listener_failure(host, port):
        if port == 18401:
            raise RuntimeError('injected second worker listener failure')

    monkeypatch.setattr(node, 'wait_tcp', listener_failure)
    with pytest.raises(RuntimeError, match='second worker'):
        node.stage(node.review_source, 'green')

    assert not node.review_services.enabled, 'failed stage left untracked candidate services enabled for reboot'
    assert not node.review_services.running


def test_helper_created_worker_paths_allow_service_user_traversal(sandbox):
    node = sandbox
    previous_umask = os.umask(0o077)
    try:
        node.start_worker(node.review_accounts[0], 'blue', 0)
    finally:
        os.umask(previous_umask)

    parents = [node.CONFIG / 'runtime', node.CONFIG / 'runtime/blue', node.ROOT / 'worker-data']
    blocked = [str(path.relative_to(node.CONFIG if path.is_relative_to(node.CONFIG) else node.ROOT))
               for path in parents if not path.stat().st_mode & 0o001]
    assert not blocked, f'root-owned parents block vpsguests traversal under UMask=0077: {blocked}'


def test_network_worker_has_no_new_privileges_while_controller_can_use_helper(sandbox):
    node = sandbox
    worker = node.start_worker(node.review_accounts[0], 'blue', 0)
    unit = (node.review_units / worker['unit']).read_text().splitlines()

    assert 'NoNewPrivileges=yes' in unit, 'network-facing worker inherits the controller sudo privilege boundary'


def test_first_release_can_rollback_to_adopted_legacy_workers(sandbox):
    node = sandbox
    legacy = record(node, FIRST, 'legacy')
    node.review_services.running.pop(legacy['unit'])
    legacy['unit'] = f'vps-worker-{FIRST}-legacy.scope'
    node.review_services.running[legacy['unit']] = 43001
    legacy['backend'] = legacy['public']
    green = record(node, FIRST, 'green', slot=1)
    save(node, {'active': None, 'releases': {}}, {FIRST: [legacy, green]})
    node.register_legacy(node.review_source)
    assert node.state_read()['active'] is None
    assert node.unit_pid(legacy['unit']) == 43001
    candidate = release(node, 'green', {FIRST: [green]}, slot=1)
    node.atomic_json(node.ROOT / 'green.candidate.json', candidate)
    node.activate('green')

    node.activate('legacy')

    assert node.state_read()['active'] == 'legacy'
    assert not any(r['public'] == 8400 for r in node.review_routes[-1])


@pytest.mark.parametrize('operation, version', [('register_legacy', 'legacy'), ('stage', 'green')])
def test_private_source_produces_readable_release_without_changing_source(sandbox, operation, version):
    node = sandbox
    node.review_source.chmod(0o700)

    if operation == 'register_legacy':
        node.register_legacy(node.review_source)
    else:
        node.stage(node.review_source, version)

    release_root = node.RELEASES / version
    guest_service = (node.review_units / f'vps-node-guests-{version}.service').read_text()
    assert 'EnvironmentFile=-/etc/vps-subscription/r2.env' in guest_service
    assert release_root.stat().st_mode & 0o005 == 0o005, 'service users cannot read and traverse release root'
    assert node.review_source.stat().st_mode & 0o777 == 0o700, 'private staging source permissions changed'
