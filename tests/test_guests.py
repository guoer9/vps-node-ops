import base64
import os
import hashlib
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
import yaml
from datetime import datetime
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit
from zoneinfo import ZoneInfo

from panel.guests import Accounts, Handler, PROXY_NAME, Server, add_calendar_months, current_period


TEST_NODE_IPV4 = '203.0.113.48'


class FakeSubscriptionPublisher:
    def __init__(self):
        self.objects = {}
        self.publish_failures = 0
        self.delete_failures = 0
        self.list_calls = 0
        self.publish_calls = 0

    def invite_url(self, token):
        return f'https://subscriptions.example.invalid/invite/{token}'

    def publish(self, token, resources):
        self.publish_calls += 1
        if self.publish_failures:
            self.publish_failures -= 1
            raise RuntimeError('private publisher credential marker')
        self.objects[token] = dict(resources)

    def delete(self, token):
        if self.delete_failures:
            self.delete_failures -= 1
            raise RuntimeError('private publisher credential marker')
        self.objects.pop(token, None)

    def list_tokens(self):
        return {key.split('/')[1] for key in self.list_objects()}

    def list_objects(self):
        self.list_calls += 1
        return {
            f'invite/{token}/{resource}'
            for token, resources in self.objects.items()
            for resource in resources
        }


class AccountsTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.environment = patch.dict(os.environ, {
            'VPS_GUEST_HOST': TEST_NODE_IPV4,
            'VPS_GUEST_ADMIN_PATH': '/admin-test-path/users.json',
            'STATE_DIRECTORY': str(root / 'state'),
            'RUNTIME_DIRECTORY': str(root / 'runtime'),
        })
        self.environment.start()
        Path(os.environ['STATE_DIRECTORY']).mkdir()
        Path(os.environ['RUNTIME_DIRECTORY']).mkdir()
        self.accounts = Accounts()
        self.accounts.start = lambda _account: None

    def tearDown(self):
        self.accounts.database.close()
        self.environment.stop()
        self.directory.cleanup()

    def create_user(self, name='Guest', price=1200, months=1):
        return self.accounts.create(str(uuid.uuid4()), name, price, months)

    def install_fake_publisher(self, publisher=None):
        self.accounts.subscription_publisher = publisher or FakeSubscriptionPublisher()
        return self.accounts.subscription_publisher

    def reopen_accounts(self, publisher):
        self.accounts.database.close()
        self.accounts = Accounts()
        self.accounts.start = lambda _account: None
        self.accounts.subscription_publisher = publisher

    def test_calendar_month_extension_clamps_month_end(self):
        timezone = ZoneInfo('Asia/Shanghai')
        start = int(datetime(2026, 1, 31, 9, 30, tzinfo=timezone).timestamp())
        expected = int(datetime(2026, 2, 28, 9, 30, tzinfo=timezone).timestamp())

        self.assertEqual(add_calendar_months(start, 1), expected)

    def test_legacy_accounts_migrate_without_expiring_active_users(self):
        self.accounts.database.close()
        database_path = Path(os.environ['STATE_DIRECTORY']) / 'accounts.sqlite3'
        database = sqlite3.connect(database_path)
        database.execute('DROP TABLE accounts')
        database.execute('''
            CREATE TABLE accounts (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL,
                port INTEGER UNIQUE, password TEXT, token TEXT UNIQUE
            )
        ''')
        database.execute(
            'INSERT INTO accounts VALUES (?, ?, ?, ?, ?, ?)',
            ('legacy-id', 'Existing user', 100, 8400, 'credential', 'legacy-token'),
        )
        database.commit()
        database.close()

        self.accounts = Accounts()
        self.accounts.start = lambda _account: None
        migrated = self.accounts.database.execute(
            'SELECT status, enabled_at, expires_at, quic_username, quic_password, vless_uuid FROM accounts WHERE id = ?',
            ('legacy-id',),
        ).fetchone()

        self.assertEqual(migrated['status'], 'active')
        self.assertEqual(migrated['enabled_at'], 100)
        self.assertIsNone(migrated['expires_at'])
        self.assertEqual(migrated['quic_username'], 'guest_legacyid')
        self.assertTrue(migrated['quic_password'])
        uuid.UUID(migrated['vless_uuid'])

    def test_vless_uuid_is_created_rotated_and_cleared_with_account_lifecycle(self):
        user = self.create_user()
        original = self.accounts.database.execute(
            'SELECT vless_uuid FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()['vless_uuid']
        uuid.UUID(original)

        self.accounts.disable(user['id'])
        disabled = self.accounts.database.execute(
            'SELECT vless_uuid FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        self.assertIsNone(disabled['vless_uuid'])

        self.accounts.enable(user['id'])
        enabled = self.accounts.database.execute(
            'SELECT vless_uuid FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()['vless_uuid']
        uuid.UUID(enabled)
        self.assertNotEqual(enabled, original)

    def test_create_records_price_and_calendar_expiration(self):
        before = int(datetime.now(ZoneInfo('Asia/Shanghai')).timestamp())

        user = self.create_user(price=2599, months=2)
        account = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()

        self.assertEqual(account['status'], 'active')
        self.assertEqual(account['monthly_price_cents'], 2599)
        self.assertGreaterEqual(account['enabled_at'], before)
        self.assertEqual(account['expires_at'], add_calendar_months(account['enabled_at'], 2))
        self.assertEqual(current_period(account['enabled_at']), current_period())

    def test_disable_enable_and_renew_preserve_lifecycle_history(self):
        user = self.create_user()
        original_token = self.accounts.database.execute(
            'SELECT token FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()['token']
        original_expiration = user['expiresAt']

        self.accounts.disable(user['id'])
        disabled = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        self.assertEqual(disabled['status'], 'disabled')
        self.assertIsNotNone(disabled['disabled_at'])
        self.assertIsNone(disabled['port'])
        self.assertIsNotNone(disabled['token'])

        self.accounts.enable(user['id'])
        enabled = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        self.assertEqual(enabled['status'], 'active')
        self.assertNotEqual(enabled['token'], original_token)
        self.assertEqual(enabled['disabled_at'], disabled['disabled_at'])

        renewed = self.accounts.renew(user['id'], 1)
        self.assertEqual(renewed['expiresAt'], add_calendar_months(original_expiration, 1))
        events = [row['event'] for row in self.accounts.database.execute(
            'SELECT event FROM account_events WHERE account_id = ? ORDER BY id', (user['id'],),
        )]
        self.assertEqual(events, ['created', 'disabled', 'enabled', 'renewed'])

    def test_subscription_publish_failure_retries_after_process_restart(self):
        publisher = self.install_fake_publisher()
        publisher.publish_failures = 1

        user = self.create_user()
        token = self.accounts.database.execute(
            'SELECT token FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()['token']
        pending = self.accounts.database.execute(
            'SELECT next_attempt_at FROM subscription_outbox WHERE token = ?', (token,),
        ).fetchone()

        self.assertIsNone(user['invite'])
        self.assertEqual(user['subscriptionStatus'], 'pending')
        self.assertIsNotNone(pending)
        self.reopen_accounts(publisher)

        self.accounts.process_subscription_outbox(now=pending['next_attempt_at'])
        retried = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()

        self.assertEqual(retried['published_token'], token)
        self.assertEqual(self.accounts.invite(retried), publisher.invite_url(token))
        self.assertIsNone(self.accounts.database.execute(
            'SELECT 1 FROM subscription_outbox WHERE token = ?', (token,),
        ).fetchone())

    def test_subscription_delete_failure_retries_after_process_restart(self):
        publisher = self.install_fake_publisher()
        user = self.create_user()
        token = user['invite'].rsplit('/', 1)[-1]
        publisher.delete_failures = 1

        self.accounts.delete(user['id'])
        pending = self.accounts.database.execute(
            'SELECT next_attempt_at FROM subscription_outbox WHERE token = ?', (token,),
        ).fetchone()
        self.assertIn(token, publisher.objects)
        self.assertIsNotNone(pending)
        self.reopen_accounts(publisher)

        self.accounts.process_subscription_outbox(now=pending['next_attempt_at'])

        self.assertNotIn(token, publisher.objects)
        self.assertIsNone(self.accounts.database.execute(
            'SELECT 1 FROM subscription_outbox WHERE token = ?', (token,),
        ).fetchone())

    def test_subscription_token_rotation_expiry_and_delete_remove_remote_profiles(self):
        publisher = self.install_fake_publisher()
        user = self.create_user()
        old_token = user['invite'].rsplit('/', 1)[-1]

        self.accounts.disable(user['id'])
        self.assertNotIn(old_token, publisher.objects)
        enabled = self.accounts.enable(user['id'])
        new_token = enabled['invite'].rsplit('/', 1)[-1]
        self.assertNotEqual(new_token, old_token)
        self.assertNotIn(old_token, publisher.objects)
        self.assertIn(new_token, publisher.objects)

        now = int(time.time()) + 1
        with self.accounts.database:
            self.accounts.database.execute(
                'UPDATE accounts SET expires_at = ? WHERE id = ?', (now - 1, user['id']),
            )
        self.accounts.expire_due(now)
        self.assertNotIn(new_token, publisher.objects)

        second = self.create_user(name='Delete me')
        deleted_token = second['invite'].rsplit('/', 1)[-1]
        self.accounts.delete(second['id'])
        self.assertNotIn(deleted_token, publisher.objects)

    def test_subscription_reconciliation_removes_stale_remote_tokens(self):
        publisher = self.install_fake_publisher()
        publisher.objects['z' * 43] = {'subscription.txt': ('text/plain', 'old')}
        user = self.create_user()

        self.accounts.reconcile()

        current_token = user['invite'].rsplit('/', 1)[-1]
        self.assertEqual(set(publisher.objects), {current_token})
        self.assertEqual(publisher.list_calls, 1)

    def test_subscription_reconciliation_republishes_when_release_changes(self):
        publisher = self.install_fake_publisher()
        user = self.create_user()
        initial_publishes = publisher.publish_calls
        self.accounts.release = 'four-protocol-release'
        self.accounts.subscription_objects_reconciled = False
        account = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        self.assertEqual(self.accounts.subscription_status(account), 'pending')
        self.assertIsNone(self.accounts.invite(account))

        self.accounts.reconcile()

        account = self.accounts.database.execute(
            'SELECT published_release FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        self.assertEqual(publisher.publish_calls, initial_publishes + 1)
        self.assertEqual(account['published_release'], 'four-protocol-release')

    def test_failed_subscription_publish_does_not_log_credentials(self):
        publisher = self.install_fake_publisher()
        publisher.publish_failures = 1

        with patch('builtins.print') as log:
            user = self.create_user()

        self.assertIsNone(user['invite'])
        log.assert_called_once_with(
            'Subscription publication failed; retry scheduled', flush=True,
        )

    def test_usage_snapshots_accumulate_once_across_worker_restarts(self):
        user = self.create_user()
        usage_file = self.accounts.usage_path(user['id'])

        def write_snapshot(boot_id, tx, rx, updated):
            usage_file.write_text(
                f'{{"bootId":"{boot_id}","tx":{tx},"rx":{rx},"updated":{updated}}}'
            )

        now = int(datetime.now(ZoneInfo('Asia/Shanghai')).timestamp())
        write_snapshot('worker-a', 100, 200, now)
        self.accounts.collect_usage(user['id'])
        self.accounts.collect_usage(user['id'])
        write_snapshot('worker-a', 150, 225, now + 1)
        self.accounts.collect_usage(user['id'])
        write_snapshot('worker-b', 20, 30, now + 2)
        self.accounts.collect_usage(user['id'])

        usage = self.accounts.usage(user['id'])
        self.assertEqual(usage['uploadBytes'], 170)
        self.assertEqual(usage['downloadBytes'], 255)
        self.assertEqual(usage['totalBytes'], 425)

    def test_xray_usage_cumulative_snapshot_is_added_to_monthly_usage_once(self):
        user = self.create_user()
        observed = Path(os.environ['STATE_DIRECTORY']) / 'observed.json'
        self.accounts.metrics_file = str(observed)

        def write_snapshot(tx, rx):
            observed.write_text(json.dumps({'xrayTraffic': {
                user['id']: {'tx': tx, 'rx': rx, 'updated': int(time.time())},
            }}))

        write_snapshot(100, 200)
        self.accounts.collect_usage(user['id'])
        self.accounts.collect_usage(user['id'])
        write_snapshot(150, 260)
        self.accounts.collect_usage(user['id'])

        self.assertEqual(self.accounts.usage(user['id'])['uploadBytes'], 150)
        self.assertEqual(self.accounts.usage(user['id'])['downloadBytes'], 260)
        cursor = self.accounts.database.execute(
            'SELECT tx, rx FROM xray_usage_cursors WHERE account_id = ?', (user['id'],),
        ).fetchone()
        self.assertEqual(tuple(cursor), (150, 260))

    def test_usage_deltas_are_assigned_to_the_snapshot_month(self):
        user = self.create_user()
        usage_file = self.accounts.usage_path(user['id'])
        timezone = ZoneInfo('Asia/Shanghai')

        def write_snapshot(tx, rx, updated):
            usage_file.write_text(json.dumps({
                'bootId': 'worker-a', 'tx': tx, 'rx': rx, 'updated': updated,
            }))

        june = int(datetime(2026, 6, 30, 23, 59, tzinfo=timezone).timestamp())
        july = int(datetime(2026, 7, 1, 0, 1, tzinfo=timezone).timestamp())
        write_snapshot(100, 200, june)
        self.accounts.collect_usage(user['id'])
        write_snapshot(150, 260, july)
        self.accounts.collect_usage(user['id'])

        self.assertEqual(self.accounts.usage(user['id'], '2026-06')['totalBytes'], 300)
        self.assertEqual(self.accounts.usage(user['id'], '2026-07')['totalBytes'], 110)

    def test_admin_users_api_supports_the_frontend_path_for_get_and_post(self):
        server = Server(('127.0.0.1', 0), Handler)
        server.accounts = self.accounts
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
        try:
            connection.request('GET', '/admin-test-path/users.json')
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())['users'], [])

            payload = json.dumps({
                'action': 'create', 'id': str(uuid.uuid4()), 'name': 'Routed user',
                'monthlyPriceCents': 1999, 'months': 1,
            })
            connection.request(
                'POST', '/admin-test-path/users.json', payload,
                {'Origin': self.accounts.origin, 'Content-Type': 'application/json'},
            )
            response = connection.getresponse()
            body = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertEqual(body['monthlyPriceCents'], 1999)
            self.assertIsNotNone(body['expiresAt'])

            delete_payload = json.dumps({'action': 'delete', 'id': body['id']})
            connection.request(
                'POST', '/admin-test-path/users.json', delete_payload,
                {'Origin': self.accounts.origin, 'Content-Type': 'application/json'},
            )
            response = connection.getresponse()
            deleted = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertTrue(deleted['deleted'])
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_reconcile_expires_due_accounts_and_revokes_the_worker(self):
        user = self.create_user()
        now = int(datetime(2026, 7, 1, 0, 0, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp())
        with self.accounts.database:
            self.accounts.database.execute(
                'UPDATE accounts SET expires_at = ? WHERE id = ?', (now - 1, user['id']),
            )

        with patch('panel.guests.time.time', return_value=now):
            self.accounts.reconcile()

        account = self.accounts.database.execute(
            'SELECT status, port, password, token, vless_uuid, disabled_at FROM accounts WHERE id = ?',
            (user['id'],),
        ).fetchone()
        self.assertEqual(account['status'], 'expired')
        self.assertIsNone(account['port'])
        self.assertIsNone(account['password'])
        self.assertIsNone(account['vless_uuid'])
        self.assertIsNotNone(account['token'])
        self.assertEqual(account['disabled_at'], now)

    def test_vless_subscription_and_clash_profile_use_only_modern_proxy_entries(self):
        user = self.create_user(name='VLESS user')
        account = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        self.accounts.database.close()
        with patch.dict(os.environ, {
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_VLESS_PUBLIC_PORT': '28443',
            'VPS_GUEST_VLESS_PUBLIC_KEY': 'public-key',
            'VPS_GUEST_VLESS_SHORT_ID': 'abcd1234',
            'VPS_GUEST_VLESS_SNI': 'www.example.com',
        }):
            self.accounts = Accounts()
            self.accounts.start = lambda _account: None
            account = self.accounts.database.execute(
                'SELECT * FROM accounts WHERE id = ?', (user['id'],),
            ).fetchone()
            content_type, subscription = self.accounts.render_invite(account, 'subscription.txt')
            decoded = base64.b64decode(subscription).decode().strip()
            parsed = urlsplit(decoded)
            params = dict(parse_qsl(parsed.query))

            self.assertEqual(content_type, 'text/plain')
            self.assertEqual(parsed.scheme, 'vless')
            self.assertEqual(parsed.username, account['vless_uuid'])
            self.assertEqual(parsed.hostname, self.accounts.host)
            self.assertEqual(parsed.port, 28443)
            self.assertEqual(params['encryption'], 'none')
            self.assertEqual(params['flow'], 'xtls-rprx-vision')
            self.assertEqual(params['security'], 'reality')
            self.assertEqual(params['sni'], 'www.example.com')
            self.assertEqual(params['pbk'], 'public-key')
            self.assertEqual(params['sid'], 'abcd1234')

            content_type, profile = self.accounts.render_invite(account, 'clash.yaml')
            parsed_profile = yaml.safe_load(profile)
            proxies = parsed_profile['proxies']
            self.assertEqual(content_type, 'text/yaml')
            self.assertEqual([proxy['type'] for proxy in proxies], ['vless', 'hysteria2'])
            self.assertEqual(proxies[0]['uuid'], account['vless_uuid'])
            self.assertEqual(proxies[0]['flow'], 'xtls-rprx-vision')
            self.assertEqual(proxies[0]['reality-opts']['public-key'], 'public-key')
            self.assertFalse(any(proxy['type'] in {'ss', 'ssr', 'vmess'} for proxy in proxies))
            groups = {group['name']: group for group in parsed_profile['proxy-groups']}
            self.assertEqual(groups['VPS-EXIT']['type'], 'fallback')
            self.assertEqual(groups['VPS-EXIT']['proxies'], [proxies[0]['name'], proxies[1]['name']])

    def test_wss_subscription_uses_cloudflare_hostname_without_direct_origin_fallback(self):
        user = self.create_user(name='WSS user')
        self.accounts.database.close()
        with patch.dict(os.environ, {
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_VLESS_TRANSPORT': 'ws',
            'VPS_GUEST_VLESS_HOST': 'edge.example.net',
            'VPS_GUEST_VLESS_PORT': '443',
            'VPS_GUEST_VLESS_PATH': '/connect',
            'VPS_GUEST_VLESS_SNI': 'edge.example.net',
            'VPS_GUEST_QUIC_ENABLED': '1',
        }):
            self.accounts = Accounts()
            account = self.accounts.database.execute(
                'SELECT * FROM accounts WHERE id = ?', (user['id'],),
            ).fetchone()
            content_type, subscription = self.accounts.render_invite(account, 'subscription.txt')
            parsed = urlsplit(base64.b64decode(subscription).decode().strip())
            params = dict(parse_qsl(parsed.query))

            self.assertEqual(content_type, 'text/plain')
            self.assertEqual(parsed.scheme, 'vless')
            self.assertEqual(parsed.hostname, 'edge.example.net')
            self.assertEqual(parsed.port, 443)
            self.assertEqual(params['security'], 'tls')
            self.assertEqual(params['type'], 'ws')
            self.assertEqual(params['host'], 'edge.example.net')
            self.assertEqual(params['sni'], 'edge.example.net')
            self.assertEqual(params['path'], '/connect')
            self.assertNotIn('flow', params)
            self.assertNotIn('pbk', params)
            decoded_subscription = base64.b64decode(subscription).decode()
            self.assertNotIn(self.accounts.host, decoded_subscription)

            content_type, profile = self.accounts.render_invite(account, 'clash.yaml')
            parsed_profile = yaml.safe_load(profile)
            self.assertEqual(content_type, 'text/yaml')
            self.assertNotIn(self.accounts.host, profile)
            self.assertEqual(len(parsed_profile['proxies']), 1)
            proxy = parsed_profile['proxies'][0]
            self.assertEqual(proxy['type'], 'vless')
            self.assertEqual(proxy['server'], 'edge.example.net')
            self.assertEqual(proxy['port'], 443)
            self.assertEqual(proxy['network'], 'ws')
            self.assertTrue(proxy['tls'])
            self.assertEqual(proxy['servername'], 'edge.example.net')
            self.assertEqual(proxy['ws-opts'], {
                'path': '/connect', 'headers': {'Host': 'edge.example.net'},
            })
            self.assertNotIn('flow', proxy)
            self.assertNotIn('reality-opts', proxy)
            self.assertNotIn('hysteria2', [item['type'] for item in parsed_profile['proxies']])
            self.assertFalse(any(self.accounts.host in rule for rule in parsed_profile['rules']))

            observed = Path(os.environ['STATE_DIRECTORY']) / 'observed.json'
            self.accounts.metrics_file = str(observed)

            def write_xray_usage(tx, rx):
                observed.write_text(json.dumps({'xrayTraffic': {
                    user['id']: {'tx': tx, 'rx': rx, 'updated': int(time.time())},
                }}))

            write_xray_usage(100, 200)
            self.accounts.collect_usage(user['id'])
            self.accounts.collect_usage(user['id'])
            write_xray_usage(140, 260)
            self.accounts.collect_usage(user['id'])
            usage = self.accounts.usage(user['id'])
            self.assertEqual(usage['uploadBytes'], 140)
            self.assertEqual(usage['downloadBytes'], 260)

    def test_dual_subscription_keeps_wss_before_xhttp(self):
        user = self.create_user(name='Dual user')
        self.accounts.database.close()
        wss_host = 'edge.example.net'
        xhttp_sni = 'www.apple.com'
        with patch.dict(os.environ, {
            'VPS_GUEST_HOST': wss_host,
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_VLESS_TRANSPORT': 'ws',
            'VPS_GUEST_VLESS_HOST': wss_host,
            'VPS_GUEST_VLESS_PORT': '443',
            'VPS_GUEST_VLESS_PATH': '/ws',
            'VPS_GUEST_VLESS_SNI': wss_host,
            'VPS_GUEST_XHTTP_ENABLED': '1',
            'VPS_GUEST_XHTTP_HOST': TEST_NODE_IPV4,
            'VPS_GUEST_XHTTP_PORT': '22443',
            'VPS_GUEST_XHTTP_SNI': xhttp_sni,
            'VPS_GUEST_XHTTP_PUBLIC_KEY': 'public-key',
            'VPS_GUEST_XHTTP_SHORT_ID': 'abcd1234',
            'VPS_GUEST_XHTTP_PATH': '/',
            'VPS_GUEST_XHTTP_MODE': 'auto',
        }):
            self.accounts = Accounts()
            account = self.accounts.database.execute(
                'SELECT * FROM accounts WHERE id = ?', (user['id'],),
            ).fetchone()
            content_type, subscription = self.accounts.render_invite(account, 'subscription.txt')
            uris = base64.b64decode(subscription).decode().strip().splitlines()
            wss_uri, xhttp_uri = (urlsplit(uri) for uri in uris)
            xhttp_params = dict(parse_qsl(xhttp_uri.query))
            wss_params = dict(parse_qsl(wss_uri.query))

            self.assertEqual(content_type, 'text/plain')
            self.assertEqual(len(uris), 2)
            self.assertEqual(wss_uri.port, 443)
            self.assertEqual(xhttp_uri.port, 22443)
            self.assertEqual(xhttp_params['type'], 'xhttp')
            self.assertEqual(xhttp_params['security'], 'reality')
            self.assertEqual(xhttp_params['mode'], 'auto')
            self.assertEqual(xhttp_params['path'], '/')
            self.assertEqual(xhttp_params['support-x25519mlkem768'], 'true')
            self.assertEqual(xhttp_params['sni'], xhttp_sni)
            self.assertNotIn('flow', xhttp_params)
            self.assertEqual(wss_uri.hostname, wss_host)
            self.assertEqual(wss_params['type'], 'ws')
            self.assertNotIn('flow', wss_params)

            content_type, profile = self.accounts.render_invite(account, 'clash.yaml')
            parsed_profile = yaml.safe_load(profile)
            proxies = parsed_profile['proxies']
            self.assertEqual(content_type, 'text/yaml')
            self.assertEqual([proxy['network'] for proxy in proxies], ['ws', 'xhttp'])
            self.assertEqual(proxies[1]['xhttp-opts'], {'path': '/', 'mode': 'auto'})
            self.assertIs(proxies[1]['reality-opts']['support-x25519mlkem768'], True)
            self.assertNotIn('flow', proxies[1])
            groups = {group['name']: group for group in parsed_profile['proxy-groups']}
            self.assertEqual(groups['VPS-EXIT']['proxies'], [proxy['name'] for proxy in proxies])
            self.assertIn(
                f'IP-CIDR,{TEST_NODE_IPV4}/32,DIRECT,no-resolve',
                parsed_profile['rules'],
            )
            self.assertNotIn(f'IP-CIDR,{wss_host}/32,DIRECT,no-resolve', parsed_profile['rules'])

    def test_four_protocol_subscription_includes_vision_and_hysteria_port_hopping(self):
        user = self.create_user(name='Four protocol user')
        wss_host = 'edge.example.net'
        node_host = TEST_NODE_IPV4
        reality_sni = 'reality.example.test'
        password_file = Path(self.directory.name) / 'salamander.password'
        password_file.write_text('private-obfs-fixture')
        self.accounts.database.close()
        with patch.dict(os.environ, {
            'VPS_GUEST_HOST': wss_host,
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_VLESS_TRANSPORT': 'ws',
            'VPS_GUEST_VLESS_HOST': wss_host,
            'VPS_GUEST_VLESS_PORT': '443',
            'VPS_GUEST_VLESS_PATH': '/ws',
            'VPS_GUEST_VLESS_SNI': wss_host,
            'VPS_GUEST_XHTTP_ENABLED': '1',
            'VPS_GUEST_XHTTP_HOST': node_host,
            'VPS_GUEST_XHTTP_PORT': '22443',
            'VPS_GUEST_XHTTP_SNI': reality_sni,
            'VPS_GUEST_XHTTP_PUBLIC_KEY': 'xhttp-public-key',
            'VPS_GUEST_XHTTP_SHORT_ID': 'abcd1234',
            'VPS_GUEST_XHTTP_PATH': '/',
            'VPS_GUEST_XHTTP_MODE': 'auto',
            'VPS_GUEST_XHTTP_REUSE_MAX_CONCURRENCY': '16-32',
            'VPS_GUEST_VISION_ENABLED': '1',
            'VPS_GUEST_VISION_HOST': node_host,
            'VPS_GUEST_VISION_PORT': '24443',
            'VPS_GUEST_VISION_SNI': reality_sni,
            'VPS_GUEST_VISION_PUBLIC_KEY': 'vision-public-key',
            'VPS_GUEST_VISION_SHORT_ID': 'abcd1234',
            'VPS_GUEST_HYSTERIA_PUBLIC_PORTS': '28443-28452',
            'VPS_GUEST_HYSTERIA_SNI': reality_sni,
            'VPS_GUEST_HYSTERIA_OBFS': 'salamander',
            'VPS_GUEST_HYSTERIA_OBFS_PASSWORD_FILE': str(password_file),
            'VPS_GUEST_QUIC_ENABLED': '1',
        }):
            self.accounts = Accounts()
            account = self.accounts.database.execute(
                'SELECT * FROM accounts WHERE id = ?', (user['id'],),
            ).fetchone()

            content_type, subscription = self.accounts.render_invite(account, 'subscription.txt')
            uris = base64.b64decode(subscription).decode().strip().splitlines()
            self.assertEqual(content_type, 'text/plain')
            self.assertEqual(len(uris), 4)
            self.assertEqual([urlsplit(uri).scheme for uri in uris],
                             ['vless', 'vless', 'vless', 'hysteria2'])
            self.assertEqual(urlsplit(uris[0]).hostname, wss_host)
            self.assertEqual(urlsplit(uris[1]).hostname, node_host)
            self.assertEqual(urlsplit(uris[2]).hostname, node_host)
            hysteria_uri = urlsplit(uris[3])
            hysteria_params = dict(parse_qsl(hysteria_uri.query))
            self.assertTrue(hysteria_uri.netloc.endswith(':28443-28452'))
            self.assertEqual(hysteria_params['sni'], reality_sni)
            self.assertEqual(hysteria_params['insecure'], '0')
            self.assertEqual(hysteria_params['obfs'], 'salamander')
            self.assertEqual(hysteria_params['obfs-password'], 'private-obfs-fixture')

            content_type, profile = self.accounts.render_invite(account, 'clash.yaml')
            parsed_profile = yaml.safe_load(profile)
            proxies = parsed_profile['proxies']
            self.assertEqual(content_type, 'text/yaml')
            self.assertEqual([proxy['type'] for proxy in proxies],
                             ['vless', 'vless', 'vless', 'hysteria2'])
            self.assertEqual([proxy['network'] for proxy in proxies[:3]],
                             ['ws', 'xhttp', 'tcp'])
            self.assertEqual(proxies[2]['flow'], 'xtls-rprx-vision')
            self.assertEqual(proxies[1]['xhttp-opts']['reuse-settings'],
                             {'max-concurrency': '16-32'})
            hysteria = proxies[3]
            self.assertEqual(hysteria['ports'], '28443-28452')
            self.assertEqual(hysteria['hop-interval'], '15-45')
            self.assertEqual(hysteria['sni'], reality_sni)
            self.assertNotIn('servername', hysteria)
            self.assertIs(hysteria['skip-cert-verify'], False)
            self.assertNotIn('private-obfs-fixture', subscription)

    def test_delete_removes_account_worker_and_usage_history(self):
        user = self.create_user()
        with self.accounts.database:
            self.accounts.database.execute(
                'INSERT INTO account_usage VALUES (?, ?, ?, ?)',
                (user['id'], current_period(), 10, 20),
            )
            self.accounts.database.execute(
                'INSERT INTO usage_cursors VALUES (?, ?, ?, ?)',
                (user['id'], 'worker-a', 10, 20),
            )
            self.accounts.database.execute(
                'INSERT INTO xray_usage_cursors VALUES (?, ?, ?)',
                (user['id'], 10, 20),
            )

        result = self.accounts.delete(user['id'])

        self.assertEqual(result, {'id': user['id'], 'name': user['name'], 'deleted': True})
        self.assertIsNone(self.accounts.database.execute(
            'SELECT id FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone())
        self.assertIsNone(self.accounts.database.execute(
            'SELECT account_id FROM account_usage WHERE account_id = ?', (user['id'],),
        ).fetchone())
        self.assertIsNone(self.accounts.database.execute(
            'SELECT account_id FROM usage_cursors WHERE account_id = ?', (user['id'],),
        ).fetchone())
        self.assertIsNone(self.accounts.database.execute(
            'SELECT account_id FROM quic_usage_cursors WHERE account_id = ?', (user['id'],),
        ).fetchone())
        self.assertIsNone(self.accounts.database.execute(
            'SELECT account_id FROM xray_usage_cursors WHERE account_id = ?', (user['id'],),
        ).fetchone())
        self.assertIsNone(self.accounts.database.execute(
            'SELECT account_id FROM account_events WHERE account_id = ?', (user['id'],),
        ).fetchone())

    def test_vless_account_delete_does_not_stop_a_nonexistent_ss_worker(self):
        self.accounts.database.close()
        with patch.dict(os.environ, {
            'VPS_WORKER_MODE': 'systemd',
            'VPS_GUEST_VLESS_ENABLED': '1',
            'VPS_GUEST_VLESS_SNI': 'www.example.com',
            'VPS_GUEST_VLESS_PUBLIC_KEY': 'public-key',
            'VPS_GUEST_VLESS_SHORT_ID': 'abcd1234',
        }):
            self.accounts = Accounts()
            self.accounts.refresh_vless_accounts = lambda: None
            user = self.create_user()

            with patch('panel.guests.SystemdWorker') as worker:
                self.accounts.delete(user['id'])

        worker.assert_not_called()

    def test_removed_panel_routes_return_404_and_subscription_routes_still_work(self):
        user = self.create_user()
        server = Server(('127.0.0.1', 0), Handler)
        server.accounts = self.accounts
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
        token = user['invite'].rsplit('/', 1)[-1]
        try:
            removed_resources = (
                '', '/node.txt', '/traffic.json', '/latency.json', '/monitor.json',
                '/console.js', '/console.css',
            )
            for suffix in removed_resources:
                connection.request('GET', f'/invite/{token}{suffix}')
                response = connection.getresponse()
                response.read()
                self.assertEqual(response.status, 404, suffix)

            with patch('panel.guests.read_shared_traffic', return_value=None):
                for resource, expected_type in (
                    ('subscription.txt', 'text/plain'),
                    ('clash.yaml', 'text/yaml'),
                ):
                    connection.request('GET', f'/invite/{token}/{resource}')
                    response = connection.getresponse()
                    body = response.read()
                    self.assertEqual(response.status, 200, resource)
                    self.assertIn(expected_type, response.getheader('Content-Type'))
                    self.assertTrue(body)
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_clash_subscription_uses_a_distinct_proxy_group_name(self):
        user = self.create_user(name='Clash user')
        account = self.accounts.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        content_type, config = self.accounts.render_invite(account, 'clash.yaml')
        node_name = f"{PROXY_NAME} · {user['name']} · 剩余 {user['remainingDays']} 天"
        group_name = f'{PROXY_NAME} · 线路选择'

        self.assertEqual(content_type, 'text/yaml')
        parsed = yaml.safe_load(config)
        proxies = {proxy['name']: proxy for proxy in parsed['proxies']}
        self.assertIn(node_name, proxies)
        self.assertEqual(proxies[node_name]['type'], 'ss')
        self.assertEqual(proxies['美国 · QUIC']['type'], 'hysteria2')
        self.assertEqual(proxies['美国 · QUIC']['port'], 28443)
        groups = {group['name']: group for group in parsed['proxy-groups']}
        self.assertEqual(groups[group_name]['proxies'], [node_name])
        self.assertEqual(groups['VPS-EXIT']['proxies'], [group_name, '美国 · QUIC'])

    def test_clash_subscription_reads_salamander_profile_from_release_environment(self):
        user = self.create_user(name='Canary user')
        password_file = Path(self.directory.name) / 'salamander.password'
        password_file.write_text('private-canary-password\n')
        self.accounts.database.close()
        with patch.dict(os.environ, {
            'VPS_GUEST_HYSTERIA_PUBLIC_PORT': '29443',
            'VPS_HYSTERIA_OBFS': 'salamander',
            'VPS_HYSTERIA_OBFS_PASSWORD_FILE': str(password_file),
        }):
            self.accounts = Accounts()
            content_type, config = self.accounts.render_invite(
                self.accounts.database.execute(
                    'SELECT * FROM accounts WHERE id = ?', (user['id'],),
                ).fetchone(), 'clash.yaml',
            )

        self.assertEqual(content_type, 'text/yaml')
        parsed = yaml.safe_load(config)
        hysteria = next(proxy for proxy in parsed['proxies'] if proxy['type'] == 'hysteria2')
        self.assertEqual(hysteria['port'], 29443)
        self.assertEqual(hysteria['obfs'], 'salamander')
        self.assertEqual(hysteria['obfs-password'], 'private-canary-password')
        self.assertEqual(parsed['rules'][-1], 'MATCH,VPS-EXIT')
        self.assertIn('GEOSITE,cn,DIRECT', parsed['rules'])
        self.assertIn('GEOIP,CN,DIRECT,no-resolve', parsed['rules'])
        self.assertIn('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve', parsed['rules'])
        self.assertEqual(parsed['dns']['enhanced-mode'], 'fake-ip')

    def test_canary_subscription_is_served_by_a_standby_guest_listener(self):
        user = self.create_user(name='Canary listener user')
        password_file = Path(self.directory.name) / 'salamander.password'
        password_file.write_text('private-canary-password\n')
        self.accounts.database.close()
        with patch.dict(os.environ, {
            'VPS_GUEST_STANDBY': '1',
            'VPS_GUEST_ACTIVE_FILE': str(Path(self.directory.name) / 'inactive-release'),
            'VPS_GUEST_HYSTERIA_PUBLIC_PORT': '29443',
            'VPS_HYSTERIA_OBFS': 'salamander',
            'VPS_HYSTERIA_OBFS_PASSWORD_FILE': str(password_file),
        }):
            self.accounts = Accounts()
            server = Server(('127.0.0.1', 0), Handler)
            server.accounts = self.accounts
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            connection = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
            try:
                token = user['invite'].rsplit('/', 1)[-1]
                connection.request('GET', f'/invite/{token}/subscription.txt')
                uri_response = connection.getresponse()
                self.assertEqual(uri_response.status, 200)
                self.assertEqual(uri_response.getheader('Cache-Control'), 'no-store')
                uri_response.read()

                connection.request('GET', f'/invite/{token}/clash.yaml')
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader('Cache-Control'), 'no-store')
                config = yaml.safe_load(response.read())
            finally:
                connection.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

        hysteria = next(proxy for proxy in config['proxies'] if proxy['type'] == 'hysteria2')
        self.assertEqual(hysteria['port'], 29443)
        self.assertEqual(hysteria['obfs'], 'salamander')
        self.assertEqual(hysteria['skip-cert-verify'], False)

    def test_guest_hysteria_credentials_are_unique_and_authenticated(self):
        first = self.create_user(name='First QUIC user')
        second = self.create_user(name='Second QUIC user')
        credentials = [self.accounts.database.execute(
            'SELECT quic_username, quic_password FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone() for user in (first, second)]

        self.assertTrue(credentials[0]['quic_username'] != credentials[1]['quic_username'])
        self.assertTrue(credentials[0]['quic_password'] != credentials[1]['quic_password'])
        self.assertEqual(
            self.accounts.authenticate_hysteria(
                f"{credentials[0]['quic_username']}:{credentials[0]['quic_password']}"
            ),
            credentials[0]['quic_username'],
        )

    def test_legacy_hysteria_authentication_remains_compatible(self):
        auth = 'mac:old-device-password'
        auth_hash = hashlib.sha256(auth.encode()).hexdigest()

        with patch.dict(os.environ, {
            'VPS_HYSTERIA_LEGACY_AUTH_SHA256': f'{auth_hash}:mac',
        }):
            self.assertEqual(self.accounts.authenticate_hysteria(auth), 'mac')

    def test_hysteria_http_auth_endpoint_uses_the_server_protocol(self):
        user = self.create_user(name='HTTP auth user')
        account = self.accounts.database.execute(
            'SELECT quic_username, quic_password FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        server = Server(('127.0.0.1', 0), Handler)
        server.accounts = self.accounts
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
        try:
            connection.request(
                'POST', '/hysteria-auth',
                json.dumps({'addr': '127.0.0.1:12345', 'auth': f"{account['quic_username']}:{account['quic_password']}", 'tx': 0}),
                {'Content-Type': 'application/json'},
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read()), {'ok': True, 'id': account['quic_username']})
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_quic_usage_is_accumulated_once_and_included_in_user_monthly_usage(self):
        user = self.create_user(name='QUIC usage user')
        account = self.accounts.database.execute(
            'SELECT quic_username FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()
        username = account['quic_username']
        snapshots = [
            {username: {'tx': 100, 'rx': 250}},
            {username: {'tx': 160, 'rx': 330}},
            {username: {'tx': 5, 'rx': 9}},
        ]
        with patch.object(self.accounts, 'read_quic_usage_snapshot', side_effect=snapshots):
            self.accounts.collect_usage(user['id'])
            self.accounts.collect_usage(user['id'])
            usage = self.accounts.collect_usage(user['id'])

        self.assertEqual(usage['uploadBytes'], 165)
        self.assertEqual(usage['downloadBytes'], 339)
        self.assertEqual(usage['totalBytes'], 504)

    def test_guest_hysteria_credential_is_unique_and_authenticated_by_username(self):
        user = self.create_user(name='QUIC user')
        account = self.accounts.database.execute(
            'SELECT quic_username, quic_password FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()

        self.assertTrue(account['quic_username'].startswith('guest_'))
        self.assertEqual(
            self.accounts.authenticate_hysteria(
                f"{account['quic_username']}:{account['quic_password']}"
            ),
            account['quic_username'],
        )
        self.assertIsNone(self.accounts.authenticate_hysteria(
            f"{account['quic_username']}:incorrect-password"
        ))

    def test_disabled_guest_hysteria_credential_is_rejected(self):
        user = self.create_user(name='Disabled QUIC user')
        account = self.accounts.database.execute(
            'SELECT quic_username, quic_password FROM accounts WHERE id = ?', (user['id'],),
        ).fetchone()

        self.accounts.disable(user['id'])

        self.assertIsNone(self.accounts.authenticate_hysteria(
            f"{account['quic_username']}:{account['quic_password']}"
        ))

    def test_disabled_subscription_is_unavailable_and_invite_page_is_removed(self):
        user = self.create_user()
        self.accounts.disable(user['id'])
        token = user['invite'].rsplit('/', 1)[-1]
        server = Server(('127.0.0.1', 0), Handler)
        server.accounts = self.accounts
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
        try:
            connection.request('GET', f'/invite/{token}')
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 404)

            connection.request('GET', f'/invite/{token}/subscription.txt')
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 410)
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == '__main__':
    unittest.main()
