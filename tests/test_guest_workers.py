import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import closing, nullcontext
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from panel.guests import AccountError, Accounts, Handler, Server
from panel.workers import SystemdWorker, refresh_vless, workerctl

try:
    import fcntl
except ImportError:
    fcntl = None


class WorkerHelper:
    """Fake only the privileged command; read the actual committed database."""

    def __init__(self, state, runtime):
        self.state = state
        self.runtime = runtime
        self.commands = []
        self.refreshes = 0
        self.running = {}
        self.fail_start = False
        self.started_credentials_changed = False
        self.previous_password = None

    def __call__(self, command, **kwargs):
        if command[:3] != ['sudo', '-n', '/usr/local/sbin/vps-workerctl']:
            raise AssertionError('unexpected privileged command')
        arguments = command[3:]
        if arguments == ['refresh-vless']:
            self.refreshes += 1
            return subprocess.CompletedProcess(command, 0, json.dumps({'synced': []}), '')
        if len(arguments) != 2:
            raise AssertionError('unexpected worker helper arguments')
        action, account_id = arguments
        if str(uuid.UUID(account_id)) != account_id:
            raise AssertionError('worker command did not use a canonical UUID')
        self.commands.append((action, account_id))
        if action == 'start':
            with closing(sqlite3.connect(self.state / 'accounts.sqlite3')) as database:
                row = database.execute(
                    'SELECT status, port, password FROM accounts WHERE id = ?', (account_id,),
                ).fetchone()
            if row is None or row[0] != 'active' or row[1] is None or not row[2]:
                raise AssertionError('helper cannot read committed active account')
            if not (self.runtime / f'{account_id}.json').exists():
                raise AssertionError('worker config was not prepared')
            self.started_credentials_changed = row[2] != self.previous_password
            if self.fail_start:
                raise subprocess.CalledProcessError(1, command)
            self.running[account_id] = 43001
        elif action == 'stop':
            self.running.pop(account_id, None)
        elif action != 'status':
            raise AssertionError('unexpected worker action')
        pid = self.running.get(account_id, 0)
        return subprocess.CompletedProcess(command, 0, json.dumps({'pid': pid, 'alive': bool(pid)}), '')


class GuestWorkerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.state = self.root / 'state'
        self.runtime = self.root / 'runtime'
        self.state.mkdir()
        self.runtime.mkdir()
        environment = patch.dict(os.environ, {
            'VPS_GUEST_HOST': '127.0.0.1',
            'VPS_GUEST_ADMIN_PATH': '/private-admin',
            'STATE_DIRECTORY': str(self.state),
            'RUNTIME_DIRECTORY': str(self.runtime),
            'VPS_WORKER_MODE': 'systemd',
            'VPS_GUEST_STANDBY': '0',
            'VPS_GUEST_ACTIVE_FILE': str(self.state / 'active-release'),
            'VPS_RELEASE': 'release-blue',
            'VPS_GUEST_QUIC_ENABLED': 'true',
            'VPS_HYSTERIA_METRICS_FILE': '',
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.helper = WorkerHelper(self.state, self.runtime)
        command = patch('subprocess.run', side_effect=self.helper)
        command.start()
        self.addCleanup(command.stop)
        local_process = patch('subprocess.Popen', side_effect=AssertionError('spawned a local worker'))
        self.local_process = local_process.start()
        self.addCleanup(local_process.stop)
        connect = socket.create_connection
        listener = patch('panel.guests.socket.create_connection', side_effect=lambda address, *args, **kwargs: (
            nullcontext() if 8400 <= address[1] < 8432 else connect(address, *args, **kwargs)
        ))
        listener.start()
        self.addCleanup(listener.stop)
        for name, value in [('read_quic_usage_snapshot', {}), ('kick_hysteria', None)]:
            boundary = patch.object(Accounts, name, return_value=value)
            boundary.start()
            self.addCleanup(boundary.stop)
        self.accounts = self.new_accounts()

    def new_accounts(self, **environment):
        with patch.dict(os.environ, environment):
            accounts = Accounts()
        self.addCleanup(accounts.database.close)
        return accounts

    def seed_account(self):
        with patch.object(self.accounts, 'start'):
            user = self.accounts.create(str(uuid.uuid4()), 'Guest')
        return self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()

    def serve(self, accounts, configured=False):
        server = Server() if configured else Server(('127.0.0.1', 0), Handler)
        server.accounts = accounts
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        thread.start()

        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.addCleanup(close)
        return server

    def request(self, server, method, path, data=None):
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
        try:
            connection.request(method, path, None if data is None else json.dumps(data), {
                'Content-Type': 'application/json', 'Origin': server.accounts.origin,
            })
            response = connection.getresponse()
            body = response.read()
            return response.status, json.loads(body) if body else None
        finally:
            connection.close()

    def test_controller_adopts_running_external_worker_without_spawning(self):
        account = self.seed_account()
        self.helper.running[account['id']] = 43001

        self.accounts.ensure_running(account)

        self.assertEqual(self.accounts.workers[account['id']].pid, 43001)
        self.assertEqual(self.helper.commands, [('status', account['id'])])
        self.local_process.assert_not_called()

    def test_dead_external_worker_is_started_after_status_check(self):
        account = self.seed_account()

        self.accounts.ensure_running(account)

        self.assertEqual(self.helper.commands[:2], [('status', account['id']), ('start', account['id'])])
        self.assertIsNone(self.accounts.workers[account['id']].poll())

    def test_external_stop_finds_worker_without_a_controller_handle(self):
        account = self.seed_account()
        self.helper.running[account['id']] = 43001

        self.accounts.stop(account)

        self.assertNotIn(account['id'], self.helper.running)
        self.assertIn(('stop', account['id']), self.helper.commands)

    def test_external_stop_never_signals_a_cached_local_process(self):
        account = self.seed_account()
        local_worker = Mock(pid=os.getpid())
        local_worker.poll.return_value = None
        self.accounts.workers[account['id']] = local_worker
        self.helper.running[account['id']] = 43001

        with patch('os.kill', side_effect=AssertionError('signalled a local PID')):
            self.accounts.stop(account)

        local_worker.terminate.assert_not_called()
        local_worker.kill.assert_not_called()
        self.assertNotIn(account['id'], self.helper.running)

    def test_vless_account_sync_runs_after_disable_enable_and_expiry(self):
        account = self.seed_account()

        previous = self.helper.refreshes
        self.accounts.disable(account['id'])
        self.assertGreater(self.helper.refreshes, previous)

        previous = self.helper.refreshes
        self.accounts.enable(account['id'])
        self.assertGreater(self.helper.refreshes, previous)

        with self.accounts.database:
            self.accounts.database.execute(
                'UPDATE accounts SET expires_at = 1 WHERE id = ?', (account['id'],),
            )
        previous = self.helper.refreshes
        self.accounts.expire_due(int(time.time()))
        self.assertGreater(self.helper.refreshes, previous)

    def test_refresh_vless_uses_the_limited_worker_helper_and_hides_errors(self):
        response = subprocess.CompletedProcess(
            ['sudo', '-n', '/usr/local/sbin/vps-workerctl', 'refresh-vless'],
            0, json.dumps({'synced': []}), '',
        )
        with patch('panel.workers.subprocess.run', return_value=response) as run:
            self.assertEqual(refresh_vless(), {'synced': []})
        self.assertEqual(run.call_args.args[0], [
            'sudo', '-n', '/usr/local/sbin/vps-workerctl', 'refresh-vless',
        ])

        failure = subprocess.CalledProcessError(1, ['helper'], output='private output')
        with patch('panel.workers.subprocess.run', side_effect=failure), self.assertRaises(OSError) as error:
            refresh_vless()
        self.assertNotIn('private output', str(error.exception))

    def test_create_commits_account_before_external_helper_reads_it(self):
        user = self.accounts.change({'action': 'create', 'id': str(uuid.uuid4()), 'name': 'New guest'})

        self.assertEqual(user['status'], 'active')
        self.assertIn(user['id'], self.helper.running)
        self.assertTrue(self.helper.started_credentials_changed)

    def test_enable_commits_new_credentials_before_external_start(self):
        account = self.seed_account()
        self.helper.previous_password = account['password']
        self.accounts.disable(account['id'])

        user = self.accounts.change({'action': 'enable', 'id': account['id']})

        self.assertEqual(user['status'], 'active')
        self.assertTrue(self.helper.started_credentials_changed)
        self.assertIn(account['id'], self.helper.running)

    def test_failed_create_restores_database_and_removes_config(self):
        account_id = str(uuid.uuid4())
        self.helper.fail_start = True

        with self.assertRaises(OSError):
            self.accounts.change({'action': 'create', 'id': account_id, 'name': 'Failed guest'})

        for table in ('accounts', 'account_events'):
            self.assertEqual(self.accounts.database.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 0)
        self.assertFalse((self.runtime / f'{account_id}.json').exists())

    def test_failed_enable_restores_disabled_account_and_history(self):
        account = self.seed_account()
        self.accounts.disable(account['id'])
        previous = dict(self.accounts.database.execute('SELECT * FROM accounts').fetchone())
        self.helper.fail_start = True

        with self.assertRaises(OSError):
            self.accounts.change({'action': 'enable', 'id': account['id']})

        restored = dict(self.accounts.database.execute('SELECT * FROM accounts').fetchone())
        self.assertTrue(restored == previous, 'failed enable changed the persisted account')
        self.assertEqual([row[0] for row in self.accounts.database.execute(
            'SELECT event FROM account_events ORDER BY id',
        )], ['created', 'disabled'])

    def test_default_worker_mode_preserves_local_launch(self):
        accounts = self.new_accounts(VPS_WORKER_MODE='')
        process = Mock(pid=43002)
        process.poll.return_value = None
        with patch('subprocess.Popen', return_value=process) as launch:
            user = accounts.create(str(uuid.uuid4()), 'Local guest')

        self.assertIs(accounts.workers[user['id']], process)
        self.assertEqual(launch.call_args.args[0][0], '/usr/local/bin/ssserver-guests')
        self.assertEqual(self.helper.commands, [])

    def test_vless_release_does_not_start_legacy_shadowsocks_worker(self):
        accounts = self.new_accounts(
            VPS_GUEST_VLESS_ENABLED='1',
            VPS_GUEST_VLESS_SNI='www.example.com',
            VPS_GUEST_VLESS_PUBLIC_KEY='public-key',
            VPS_GUEST_VLESS_SHORT_ID='abcd1234',
        )

        user = accounts.create(str(uuid.uuid4()), 'VLESS guest')

        self.assertTrue(user['id'])
        self.assertEqual(self.helper.commands, [])
        self.assertEqual(self.helper.refreshes, 1)

    def test_database_waits_ten_seconds_for_sqlite_writers(self):
        self.assertEqual(self.accounts.database.execute('PRAGMA busy_timeout').fetchone()[0], 10000)

    def test_simultaneous_controller_startup_serializes_legacy_migrations(self):
        state = self.root / 'legacy-state'
        state.mkdir()
        with closing(sqlite3.connect(state / 'accounts.sqlite3')) as database:
            database.execute('''
                CREATE TABLE accounts (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL,
                    port INTEGER UNIQUE, password TEXT, token TEXT UNIQUE
                )
            ''')
            database.commit()
        schema_read = threading.Barrier(2)
        connections = []
        failures = []

        class RacingConnection(sqlite3.Connection):
            def execute(self, statement, *args, **kwargs):
                result = super().execute(statement, *args, **kwargs)
                if statement == 'PRAGMA table_info(accounts)' and not self.in_transaction:
                    rows = list(result)
                    schema_read.wait(timeout=2)
                    return rows
                return result

        connect = sqlite3.connect

        def initialize():
            try:
                connections.append(Accounts())
            except Exception as error:
                failures.append(type(error).__name__)

        with patch.dict(os.environ, {'STATE_DIRECTORY': str(state)}), patch(
            'sqlite3.connect', side_effect=lambda *args, **kwargs: connect(
                *args, factory=RacingConnection, **kwargs,
            ),
        ):
            threads = [threading.Thread(target=initialize) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=4)
        for accounts in connections:
            self.addCleanup(accounts.database.close)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        self.assertEqual(len(connections), 2)

    def test_standby_rejects_post_until_matching_release_is_selected(self):
        standby = self.new_accounts(VPS_GUEST_STANDBY='1')
        server = self.serve(standby)
        payload = {'action': 'create', 'id': str(uuid.uuid4()), 'name': 'Prepared guest'}
        active_file = self.state / 'active-release'

        for selected in (None, '', 'release-green'):
            if selected is not None:
                active_file.write_text(selected)
            status, _ = self.request(server, 'POST', standby.users_path, payload)
            self.assertEqual(status, 503)
            self.assertEqual(standby.database.execute('SELECT count(*) FROM accounts').fetchone()[0], 0)

        active_file.write_text('release-blue\n')
        status, body = self.request(server, 'POST', standby.users_path, payload)
        self.assertEqual(status, 200)
        self.assertEqual(body['status'], 'active')
        active_file.write_text('release-green')
        status, _ = self.request(server, 'POST', standby.users_path, {'action': 'disable', 'id': body['id']})
        self.assertEqual(status, 503)

    def test_standby_requires_a_nonempty_release_and_active_file(self):
        for environment in ({'VPS_RELEASE': ''}, {'VPS_GUEST_ACTIVE_FILE': ''}):
            standby = self.new_accounts(VPS_GUEST_STANDBY='1', **environment)
            with self.assertRaises(AccountError) as error:
                standby.change({'action': 'create', 'id': str(uuid.uuid4()), 'name': 'Guest'})
            self.assertEqual(error.exception.status, 503)

    def test_standby_reconcile_and_get_do_not_expire_or_collect_usage(self):
        account = self.seed_account()
        with self.accounts.database:
            self.accounts.database.execute('UPDATE accounts SET expires_at = 1')
        self.accounts.usage_path(account['id']).write_text(json.dumps({
            'bootId': 'worker', 'tx': 100, 'rx': 200, 'updated': int(time.time()),
        }))
        standby = self.new_accounts(VPS_GUEST_STANDBY='1')

        standby.reconcile()
        status, _ = self.request(self.serve(standby), 'GET', standby.users_path)
        standby.find_invite(account['token'])
        standby.collect_usage(account['id'])

        self.assertEqual(status, 200)
        self.assertEqual(standby.database.execute('SELECT status FROM accounts').fetchone()[0], 'active')
        self.assertEqual(standby.database.execute('SELECT count(*) FROM account_usage').fetchone()[0], 0)
        self.assertEqual(self.helper.commands, [])

    def test_supervision_starts_after_standby_activation(self):
        account = self.seed_account()
        standby = self.new_accounts(VPS_GUEST_STANDBY='1')

        standby.reconcile()
        self.assertEqual(self.helper.commands, [])
        (self.state / 'active-release').write_text('release-blue')
        standby.reconcile()

        self.assertIn(account['id'], self.helper.running)

    def test_configurable_ports_serve_secret_free_release_health(self):
        standby = self.new_accounts(VPS_GUEST_STANDBY='1', VPS_RELEASE='release-green')
        with patch.dict(os.environ, {'VPS_GUEST_PORT': '0'}):
            blue = self.serve(self.accounts, configured=True)
            green = self.serve(standby, configured=True)

        self.assertNotEqual(blue.server_port, green.server_port)
        for server, release in ((blue, 'release-blue'), (green, 'release-green')):
            status, body = self.request(server, 'GET', '/healthz')
            self.assertEqual(status, 200)
            self.assertEqual(body, {'ok': True, 'release': release})
            status, body = self.request(server, 'HEAD', '/healthz')
            self.assertEqual((status, body), (200, None))
        self.assertEqual(self.helper.commands, [])

    def test_disabled_quic_is_not_advertised_or_authenticated(self):
        account = self.seed_account()
        accounts = self.new_accounts(VPS_GUEST_QUIC_ENABLED='false')

        _, profile = accounts.render_invite(account, 'clash.yaml')
        profile = yaml.safe_load(profile)
        self.assertEqual([proxy['type'] for proxy in profile['proxies']], ['ss'])
        exit_group = next(group for group in profile['proxy-groups'] if group['name'] == 'VPS-EXIT')
        self.assertEqual(len(exit_group['proxies']), 1)
        status, _ = self.request(self.serve(accounts), 'POST', '/hysteria-auth', {'auth': 'invalid'})
        self.assertEqual(status, 404)

    def test_worker_helper_rejects_invalid_status_and_hides_command_output(self):
        account_id = str(uuid.uuid4())
        invalid = ('not json', 'null', '[]', '{}', '{"alive":1,"pid":123}',
                   '{"alive":true,"pid":0}', '{"alive":true,"pid":true}')
        for output in invalid:
            with self.subTest(output=output), patch('subprocess.run', return_value=Mock(stdout=output)):
                with self.assertRaises(OSError):
                    workerctl('status', account_id)
        error = subprocess.CalledProcessError(1, ['helper'], output='sensitive helper output')
        with patch('subprocess.run', side_effect=error), self.assertRaises(OSError) as caught:
            workerctl('status', account_id)
        self.assertNotIn('sensitive helper output', str(caught.exception))

    def test_worker_wait_observes_exit_and_times_out_without_sending_signals(self):
        account_id = str(uuid.uuid4())
        worker = SystemdWorker(account_id)
        self.helper.running[account_id] = 43001

        with self.assertRaises(subprocess.TimeoutExpired):
            worker.wait(timeout=0)
        worker.kill()
        self.assertEqual(worker.wait(timeout=0), 0)
        self.assertEqual(self.helper.commands, [
            ('status', account_id), ('stop', account_id), ('status', account_id),
        ])

    def test_worker_helper_rejects_invalid_identity_before_running_sudo(self):
        for action, account_id in [('restart', str(uuid.uuid4())), ('start', '../other-service')]:
            with self.assertRaises(ValueError):
                workerctl(action, account_id)
        self.assertEqual(self.helper.commands, [])

    def test_observer_usage_is_preferred_without_rewriting_worker_file(self):
        account = self.seed_account()
        worker_file = self.accounts.usage_path(account['id'])
        worker_file.write_text(json.dumps({
            'bootId': 'old-worker', 'tx': 7, 'rx': 9, 'updated': int(time.time()),
        }))
        original = worker_file.read_bytes()
        observed = self.state / 'observed.json'
        accounts = self.new_accounts(VPS_HYSTERIA_METRICS_FILE=str(observed))
        for tx, rx in ((100, 200), (150, 260), (150, 260)):
            observed.write_text(json.dumps({'guestUsage': {account['id']: {
                'bootId': 'observer-generation', 'tx': tx, 'rx': rx, 'updated': int(time.time()),
            }}}))
            usage = accounts.collect_usage(account['id'])

        self.assertEqual((usage['uploadBytes'], usage['downloadBytes']), (150, 260))
        self.assertEqual(worker_file.read_bytes(), original)
        self.assertEqual(accounts.database.execute('SELECT boot_id FROM usage_cursors').fetchone()[0],
                         'observer-generation')

    def test_stale_missing_and_invalid_observer_usage_falls_back_to_worker_file(self):
        account = self.seed_account()
        self.accounts.usage_path(account['id']).write_text(json.dumps({
            'bootId': 'local-worker', 'tx': 10, 'rx': 20, 'updated': int(time.time()),
        }))
        observed = self.state / 'observed.json'
        accounts = self.new_accounts(VPS_HYSTERIA_METRICS_FILE=str(observed))
        now = int(time.time())
        for snapshot in (None, {}, {'guestUsage': {}}, {'guestUsage': {account['id']: {
                'bootId': 'old-observer', 'tx': 999, 'rx': 999, 'updated': now - 60,
        }}}, {'guestUsage': {account['id']: {
                'bootId': 'future-observer', 'tx': 999, 'rx': 999, 'updated': now + 60,
        }}}, {'guestUsage': {account['id']: {
                'bootId': 'invalid-observer', 'tx': '999', 'rx': 999, 'updated': now,
        }}}):
            if snapshot is not None:
                observed.write_text(json.dumps(snapshot))
            usage = accounts.collect_usage(account['id'])
            self.assertEqual(usage['totalBytes'], 30)

    def test_observer_presence_survives_controller_and_worker_generation_changes(self):
        account = self.seed_account()
        now = int(time.time())
        self.accounts.presence_path(account).write_text(json.dumps({
            'updated': now, 'devices': {'guest': {'tcpConnections': 0, 'lastSeen': None}},
        }))
        observed = self.state / 'observed.json'
        observed.write_text(json.dumps({'guestPresence': {account['id']: {
            'updated': now - 30, 'devices': {'guest': {'tcpConnections': 2, 'lastSeen': now - 30}},
        }}}))
        accounts = self.new_accounts(VPS_HYSTERIA_METRICS_FILE=str(observed), VPS_GUEST_STANDBY='1')

        view = accounts.describe(account)

        self.assertEqual(view['connectionStatus'], 'connected')
        self.assertEqual(view['lastSeen'], now - 30)
        self.assertEqual(self.helper.commands, [])

    def test_stale_observer_presence_falls_back_to_existing_presence_file(self):
        account = self.seed_account()
        now = int(time.time())
        self.accounts.presence_path(account).write_text(json.dumps({
            'updated': now, 'devices': {'guest': {'tcpConnections': 0, 'lastSeen': now - 10}},
        }))
        observed = self.state / 'observed.json'
        observed.write_text(json.dumps({'guestPresence': {account['id']: {
            'updated': now - 61, 'devices': {'guest': {'tcpConnections': 2, 'lastSeen': now - 61}},
        }}}))
        accounts = self.new_accounts(VPS_HYSTERIA_METRICS_FILE=str(observed))
        accounts.workers[account['id']] = Mock()
        accounts.workers[account['id']].poll.return_value = None

        self.assertEqual(accounts.describe(account)['connectionStatus'], 'recent')

    @unittest.skipIf(fcntl is None, 'requires POSIX advisory file locks')
    def test_reconcile_and_post_wait_for_file_lock_and_release_it_afterward(self):
        account = self.seed_account()
        for operation in ('reconcile', 'change', 'list'):
            entered = threading.Event()
            errors = []

            def run():
                try:
                    if operation == 'reconcile':
                        self.accounts.reconcile()
                    elif operation == 'list':
                        self.accounts.list()
                    else:
                        self.accounts.change({'action': 'renew', 'id': account['id'], 'months': 1})
                except Exception as error:
                    errors.append(type(error).__name__)

            method = 'renew' if operation == 'change' else 'expire_due'
            with (self.state / 'controller.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with patch.object(self.accounts, method, side_effect=lambda *args: entered.set()):
                    thread = threading.Thread(target=run)
                    thread.start()
                    try:
                        self.assertFalse(entered.wait(0.1), f'{operation} bypassed controller.lock')
                    finally:
                        fcntl.flock(lock, fcntl.LOCK_UN)
                        thread.join(timeout=3)
                self.assertFalse(thread.is_alive())
                self.assertTrue(entered.is_set())
                self.assertEqual(errors, [])
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(lock, fcntl.LOCK_UN)


if __name__ == '__main__':
    unittest.main()
