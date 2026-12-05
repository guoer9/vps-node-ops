"""Manage independent proxy accounts and their browser subscription pages."""

import base64
import calendar
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from zoneinfo import ZoneInfo

try:
    import fcntl
except ImportError:
    fcntl = None

if __package__:
    from .subscription_publisher import from_environment as subscription_publisher_from_environment
    from .workers import SystemdWorker, refresh_vless as refresh_vless_helper
else:
    from subscription_publisher import from_environment as subscription_publisher_from_environment
    from workers import SystemdWorker, refresh_vless as refresh_vless_helper


METHOD = 'aes-256-gcm'
PORTS = range(8400, 8432)
XHTTP_MODES = ('auto', 'packet-up', 'stream-up', 'stream-one')
RECENT_SECONDS = 300
TIMEZONE = ZoneInfo('Asia/Shanghai')
PROXY_NAME = '小果的美区原味 IP'
HYSTERIA_PORT = int(os.environ.get('VPS_HYSTERIA_PUBLIC_PORT', '28443'))
HYSTERIA_AUTH_PATH = '/hysteria-auth'
ACCOUNT_ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
PERIOD = re.compile(r'\d{4}-(?:0[1-9]|1[0-2])')
INVITE = re.compile(
    r'/invite/([A-Za-z0-9_-]{43})/(clash\.yaml|subscription\.txt)'
)


def add_calendar_months(timestamp, months):
    current = datetime.fromtimestamp(timestamp, TIMEZONE)
    month_index = current.year * 12 + current.month - 1 + months
    year, month_index = divmod(month_index, 12)
    month = month_index + 1
    day = min(current.day, calendar.monthrange(year, month)[1])
    return int(current.replace(year=year, month=month, day=day).timestamp())


def current_period(timestamp=None):
    current = datetime.now(TIMEZONE) if timestamp is None else datetime.fromtimestamp(timestamp, TIMEZONE)
    return current.strftime('%Y-%m')


def read_shared_traffic():
    connection = HTTPConnection('127.0.0.1', 19091, timeout=4)
    try:
        connection.request('GET', '/traffic.json')
        response = connection.getresponse()
        if response.status == 200:
            data = json.load(response)
            return {key: data[key] for key in ('today', 'month', 'quotaBytes', 'updated')}
    except (OSError, HTTPException, ValueError, KeyError, TypeError):
        pass
    finally:
        connection.close()
    return None


def read_obfs_password(path):
    try:
        value = Path(path).read_text().strip()
    except (OSError, UnicodeError):
        raise RuntimeError('Hysteria obfs password is unavailable') from None
    if not value or '\n' in value or '\r' in value or len(value) > 4096:
        raise RuntimeError('Hysteria obfs password is invalid')
    return value


def parse_hysteria_ports(value):
    match = re.fullmatch(r'\s*(\d+)(?:\s*-\s*(\d+))?\s*', value)
    if not match:
        raise RuntimeError('Hysteria public port range is invalid')
    first = int(match.group(1))
    last = int(match.group(2) or match.group(1))
    if not 1 <= first <= last <= 65535 or last - first >= 256:
        raise RuntimeError('Hysteria public port range is invalid')
    return first, last


class AccountError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Accounts:
    def __init__(self):
        self.host = os.environ['VPS_GUEST_HOST']
        self.origin = os.environ.get('VPS_GUEST_SUBSCRIPTION_ORIGIN', f'https://{self.host}').rstrip('/')
        configured_admin_path = os.environ['VPS_GUEST_ADMIN_PATH'].rstrip('/')
        if configured_admin_path.endswith('/users.json'):
            configured_admin_path = configured_admin_path[:-len('/users.json')]
        self.admin_path = configured_admin_path.encode()
        self.users_path = configured_admin_path + '/users.json'
        self.state = Path(os.environ['STATE_DIRECTORY'])
        self.runtime = Path(os.environ['RUNTIME_DIRECTORY'])
        self.external_workers = os.environ.get('VPS_WORKER_MODE') == 'systemd'
        self.subscription_publisher = subscription_publisher_from_environment()
        self.subscription_objects_reconciled = False
        self.release = os.environ.get('VPS_RELEASE', '')
        self.standby = os.environ.get('VPS_GUEST_STANDBY') == '1'
        self.active_file = os.environ.get('VPS_GUEST_ACTIVE_FILE', '')
        self.metrics_file = os.environ.get('VPS_HYSTERIA_METRICS_FILE', '')
        try:
            self.hysteria_port = int(os.environ.get(
                'VPS_GUEST_HYSTERIA_PUBLIC_PORT', str(HYSTERIA_PORT),
            ))
        except ValueError:
            raise RuntimeError('Hysteria public port is invalid') from None
        if not 1 <= self.hysteria_port <= 65535:
            raise RuntimeError('Hysteria public port is invalid')
        self.hysteria_ports = os.environ.get('VPS_GUEST_HYSTERIA_PUBLIC_PORTS', '').strip()
        if self.hysteria_ports:
            first_port, last_port = parse_hysteria_ports(self.hysteria_ports)
            self.hysteria_port = first_port
            self.hysteria_ports = (
                str(first_port) if first_port == last_port
                else f'{first_port}-{last_port}'
            )
        self.hysteria_host = os.environ.get('VPS_GUEST_HYSTERIA_HOST', self.host)
        self.hysteria_sni = os.environ.get('VPS_GUEST_HYSTERIA_SNI', self.host).strip()
        if (not self.hysteria_host or not self.hysteria_sni
                or any(char.isspace() for char in self.hysteria_host + self.hysteria_sni)):
            raise RuntimeError('Hysteria server name is invalid')
        self.hysteria_obfs = os.environ.get(
            'VPS_GUEST_HYSTERIA_OBFS', os.environ.get('VPS_HYSTERIA_OBFS', ''),
        ).strip().lower()
        if self.hysteria_obfs not in ('', 'salamander'):
            raise RuntimeError('Hysteria obfs is unsupported')
        self.hysteria_obfs_password = None
        if self.hysteria_obfs == 'salamander':
            password_file = os.environ.get(
                'VPS_GUEST_HYSTERIA_OBFS_PASSWORD_FILE',
                os.environ.get('VPS_HYSTERIA_OBFS_PASSWORD_FILE', ''),
            )
            if not password_file:
                raise RuntimeError('Hysteria obfs password is unavailable')
            self.hysteria_obfs_password = read_obfs_password(password_file)
        self.vless_enabled = os.environ.get('VPS_GUEST_VLESS_ENABLED', '').lower() in (
            '1', 'true', 'yes', 'on',
        )
        self.vless_transport = os.environ.get('VPS_GUEST_VLESS_TRANSPORT', 'reality').strip().lower()
        if self.vless_transport not in ('reality', 'ws', 'xhttp'):
            raise RuntimeError('VLESS transport is unsupported')
        try:
            self.vless_port = int(os.environ.get(
                'VPS_GUEST_VLESS_PORT',
                os.environ.get('VPS_GUEST_VLESS_PUBLIC_PORT', '28443'),
            ))
        except ValueError:
            raise RuntimeError('VLESS public port is invalid') from None
        if not 1 <= self.vless_port <= 65535:
            raise RuntimeError('VLESS public port is invalid')
        self.vless_host = os.environ.get('VPS_GUEST_VLESS_HOST', self.host)
        self.vless_sni = os.environ.get('VPS_GUEST_VLESS_SNI', '')
        self.vless_public_key = os.environ.get('VPS_GUEST_VLESS_PUBLIC_KEY', '')
        self.vless_short_id = os.environ.get('VPS_GUEST_VLESS_SHORT_ID', '')
        self.vless_path = os.environ.get('VPS_GUEST_VLESS_PATH', '')
        if self.vless_enabled and self.vless_transport == 'ws':
            if (not self.vless_host or not self.vless_sni or not self.vless_path.startswith('/')
                    or any(char in self.vless_path for char in '?#\\')):
                raise RuntimeError('VLESS WebSocket settings are incomplete')
        elif self.vless_enabled and not all((
            self.vless_sni, self.vless_public_key, self.vless_short_id,
        )):
            raise RuntimeError('VLESS public settings are incomplete')
        self.xhttp_enabled = (
            self.vless_transport == 'xhttp'
            or os.environ.get('VPS_GUEST_XHTTP_ENABLED', '').lower() in ('1', 'true', 'yes', 'on')
        )
        self.xhttp_host = os.environ.get('VPS_GUEST_XHTTP_HOST', self.vless_host)
        self.xhttp_sni = os.environ.get('VPS_GUEST_XHTTP_SNI', self.vless_sni)
        self.xhttp_public_key = os.environ.get('VPS_GUEST_XHTTP_PUBLIC_KEY', self.vless_public_key)
        self.xhttp_short_id = os.environ.get('VPS_GUEST_XHTTP_SHORT_ID', self.vless_short_id)
        self.xhttp_path = os.environ.get('VPS_GUEST_XHTTP_PATH', '/')
        self.xhttp_mode = os.environ.get('VPS_GUEST_XHTTP_MODE', 'auto').strip().lower()
        try:
            self.xhttp_port = int(os.environ.get('VPS_GUEST_XHTTP_PORT', str(self.vless_port)))
        except ValueError:
            raise RuntimeError('XHTTP public port is invalid') from None
        if self.xhttp_enabled:
            if not self.vless_enabled:
                raise RuntimeError('XHTTP settings require VLESS to be enabled')
            if (not 1 <= self.xhttp_port <= 65535
                    or not self.xhttp_host or not self.xhttp_sni
                    or not self.xhttp_public_key or not self.xhttp_short_id):
                raise RuntimeError('XHTTP public settings are incomplete')
            if (not self.xhttp_path.startswith('/') or len(self.xhttp_path) > 1024
                    or any(ord(char) < 0x21 or ord(char) > 0x7e for char in self.xhttp_path)
                    or any(char in self.xhttp_path for char in '?#\\')):
                raise RuntimeError('XHTTP path is invalid')
            if self.xhttp_mode not in XHTTP_MODES:
                raise RuntimeError('XHTTP mode is invalid')
        reuse_concurrency = os.environ.get('VPS_GUEST_XHTTP_REUSE_MAX_CONCURRENCY', '').strip()
        if reuse_concurrency:
            match = re.fullmatch(r'(\d+)(?:-(\d+))?', reuse_concurrency)
            if not match:
                raise RuntimeError('XHTTP reuse concurrency is invalid')
            first = int(match.group(1))
            last = int(match.group(2) or match.group(1))
            if not 1 <= first <= last <= 65535:
                raise RuntimeError('XHTTP reuse concurrency is invalid')
            self.xhttp_reuse_max_concurrency = reuse_concurrency
        else:
            self.xhttp_reuse_max_concurrency = ''
        self.vision_enabled = os.environ.get('VPS_GUEST_VISION_ENABLED', '').lower() in (
            '1', 'true', 'yes', 'on',
        )
        self.vision_host = os.environ.get('VPS_GUEST_VISION_HOST', self.vless_host)
        self.vision_sni = os.environ.get('VPS_GUEST_VISION_SNI', self.vless_sni)
        self.vision_public_key = os.environ.get('VPS_GUEST_VISION_PUBLIC_KEY', self.vless_public_key)
        self.vision_short_id = os.environ.get('VPS_GUEST_VISION_SHORT_ID', self.vless_short_id)
        try:
            self.vision_port = int(os.environ.get('VPS_GUEST_VISION_PORT', '0'))
        except ValueError:
            raise RuntimeError('Vision public port is invalid') from None
        if self.vision_enabled and (
            not self.vless_enabled or not 1 <= self.vision_port <= 65535
            or not all((self.vision_host, self.vision_sni,
                        self.vision_public_key, self.vision_short_id))
        ):
            raise RuntimeError('Vision public settings are incomplete')
        quic_default = 'true' if self.vless_transport != 'ws' else 'false'
        quic_requested = os.environ.get(
            'VPS_GUEST_QUIC_ENABLED', quic_default,
        ).lower() in (
            '1', 'true', 'yes', 'on',
        )
        self.quic_enabled = quic_requested and (
            self.vless_transport != 'ws' or bool(self.hysteria_ports)
        )
        self.hysteria_subscription_enabled = os.environ.get(
            'VPS_GUEST_QUIC_ENABLED', '',
        ).lower() in ('1', 'true', 'yes', 'on') and bool(self.hysteria_ports)
        self.lock = threading.RLock()
        self._controller_lock_held = False
        self.workers = {}
        self.database = sqlite3.connect(
            self.state / 'accounts.sqlite3', check_same_thread=False, timeout=10,
        )
        self.database.row_factory = sqlite3.Row
        self.database.execute('PRAGMA secure_delete = ON')
        # Serialize schema inspection and migration using SQLite, not the controller lock.
        self.database.execute('BEGIN IMMEDIATE')
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL,
                port INTEGER UNIQUE, password TEXT, token TEXT UNIQUE
            )
        ''')
        columns = {row['name'] for row in self.database.execute('PRAGMA table_info(accounts)')}
        migrations = {
            'monthly_price_cents': 'INTEGER NOT NULL DEFAULT 0',
            'expires_at': 'INTEGER',
            'enabled_at': 'INTEGER',
            'disabled_at': 'INTEGER',
            'status': "TEXT NOT NULL DEFAULT 'disabled'",
            'quic_username': 'TEXT',
            'quic_password': 'TEXT',
            'vless_uuid': 'TEXT',
            'published_token': 'TEXT',
            'published_release': 'TEXT',
        }
        with self.database:
            for name, definition in migrations.items():
                if name not in columns:
                    self.database.execute(f'ALTER TABLE accounts ADD COLUMN {name} {definition}')
            self.database.execute('''
                CREATE UNIQUE INDEX IF NOT EXISTS accounts_quic_username
                ON accounts(quic_username) WHERE quic_username IS NOT NULL
            ''')
            self.database.execute('''
                UPDATE accounts
                SET status = CASE WHEN port IS NULL THEN 'disabled' ELSE 'active' END
                WHERE status IS NULL OR status = '' OR status = 'disabled' AND port IS NOT NULL
            ''')
            self.database.execute('''
                UPDATE accounts SET enabled_at = created
                WHERE port IS NOT NULL AND enabled_at IS NULL
            ''')
            legacy_accounts = list(self.database.execute('''
                SELECT id FROM accounts
                WHERE status = 'active' AND port IS NOT NULL AND quic_username IS NULL
            '''))
            for row in legacy_accounts:
                self.database.execute('''
                    UPDATE accounts SET quic_username = ?, quic_password = ? WHERE id = ?
                ''', (self.quic_username(row['id']), secrets.token_urlsafe(32), row['id']))
            active_accounts = list(self.database.execute('''
                SELECT id FROM accounts
                WHERE status = 'active' AND port IS NOT NULL AND vless_uuid IS NULL
            '''))
            for row in active_accounts:
                self.database.execute(
                    'UPDATE accounts SET vless_uuid = ? WHERE id = ?',
                    (str(uuid.uuid4()), row['id']),
                )
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS account_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL, event TEXT NOT NULL, event_at INTEGER NOT NULL,
                amount_cents INTEGER, months INTEGER, expires_at INTEGER
            )
        ''')
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS account_usage (
                account_id TEXT NOT NULL, period TEXT NOT NULL,
                upload_bytes INTEGER NOT NULL DEFAULT 0,
                download_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account_id, period)
            )
        ''')
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS usage_cursors (
                account_id TEXT PRIMARY KEY, boot_id TEXT NOT NULL,
                tx INTEGER NOT NULL, rx INTEGER NOT NULL
            )
        ''')
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS quic_usage_cursors (
                account_id TEXT PRIMARY KEY, tx INTEGER NOT NULL, rx INTEGER NOT NULL
            )
        ''')
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS xray_usage_cursors (
                account_id TEXT PRIMARY KEY, tx INTEGER NOT NULL, rx INTEGER NOT NULL
            )
        ''')
        self.database.execute('''
            CREATE TABLE IF NOT EXISTS subscription_outbox (
                token TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action IN ('publish', 'delete')),
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            )
        ''')
        self.database.commit()
        self.quic_usage_snapshot = {}
        self.quic_usage_snapshot_at = 0

    def is_active(self):
        if not self.standby:
            return True
        if not self.release or not self.active_file:
            return False
        try:
            return Path(self.active_file).read_text().strip() == self.release
        except (OSError, UnicodeError):
            return False

    def refresh_vless_accounts(self):
        if self.external_workers:
            refresh_vless_helper()

    def _queue_subscription_operation(self, account_id, token, action, now=None):
        if self.subscription_publisher is None or not token:
            return
        now = int(time.time()) if now is None else now
        self.database.execute('''
            INSERT INTO subscription_outbox (
                token, account_id, action, attempts, next_attempt_at, created_at
            ) VALUES (?, ?, ?, 0, ?, ?)
            ON CONFLICT(token) DO UPDATE SET
                account_id = excluded.account_id,
                action = excluded.action,
                attempts = 0,
                next_attempt_at = excluded.next_attempt_at,
                created_at = excluded.created_at
        ''', (token, account_id, action, now, now))

    def _queue_subscription_publish(self, account_id, token, now=None):
        if self.subscription_publisher is None or not token:
            return
        self.database.execute(
            'UPDATE accounts SET published_token = NULL, published_release = NULL WHERE id = ?',
            (account_id,),
        )
        self._queue_subscription_operation(account_id, token, 'publish', now)

    def process_subscription_outbox(self, now=None, limit=10):
        if self.subscription_publisher is None or not self.is_active():
            return
        now = int(time.time()) if now is None else now
        with self.controller_lock():
            if not self.is_active():
                return
            rows = list(self.database.execute('''
                SELECT * FROM subscription_outbox
                WHERE next_attempt_at <= ?
                ORDER BY created_at, token LIMIT ?
            ''', (now, limit)))
            for task in rows:
                try:
                    if task['action'] == 'publish':
                        account = self.database.execute(
                            'SELECT * FROM accounts WHERE id = ?', (task['account_id'],),
                        ).fetchone()
                        if (account is None or account['status'] != 'active'
                                or account['port'] is None or account['token'] != task['token']):
                            with self.database:
                                self.database.execute('''
                                    UPDATE subscription_outbox
                                    SET action = 'delete', attempts = 0, next_attempt_at = ?
                                    WHERE token = ?
                                ''', (now, task['token']))
                            continue
                        resources = {
                            resource: self.render_invite(account, resource)
                            for resource in ('subscription.txt', 'clash.yaml')
                        }
                        self.subscription_publisher.publish(task['token'], resources)
                    else:
                        self.subscription_publisher.delete(task['token'])
                except Exception:
                    attempts = task['attempts'] + 1
                    delay = min(3600, 2 ** min(attempts, 12))
                    with self.database:
                        self.database.execute('''
                            UPDATE subscription_outbox
                            SET attempts = ?, next_attempt_at = ?
                            WHERE token = ?
                        ''', (attempts, now + delay, task['token']))
                    print('Subscription publication failed; retry scheduled', flush=True)
                    continue

                with self.database:
                    if task['action'] == 'publish':
                        self.database.execute('''
                            UPDATE accounts SET published_token = ?, published_release = ?
                            WHERE id = ? AND status = 'active' AND token = ?
                        ''', (task['token'], self.release, task['account_id'], task['token']))
                    self.database.execute(
                        'DELETE FROM subscription_outbox WHERE token = ?', (task['token'],),
                    )

    def reconcile_subscription_objects(self):
        if self.subscription_publisher is None or self.subscription_objects_reconciled:
            return
        try:
            remote_objects = self.subscription_publisher.list_objects()
        except Exception:
            print('Subscription object reconciliation failed; will retry', flush=True)
            return

        accounts = list(self.database.execute('''
            SELECT id, token, published_token, published_release FROM accounts
            WHERE status = 'active' AND port IS NOT NULL
        '''))
        active_tokens = {account['token'] for account in accounts if account['token']}
        now = int(time.time())
        with self.database:
            for account in accounts:
                expected = {
                    f"invite/{account['token']}/subscription.txt",
                    f"invite/{account['token']}/clash.yaml",
                }
                if (account['published_token'] != account['token']
                        or account['published_release'] != self.release
                        or not expected.issubset(remote_objects)):
                    self._queue_subscription_publish(account['id'], account['token'], now)
            remote_tokens = {key.split('/')[1] for key in remote_objects}
            for token in remote_tokens - active_tokens:
                self._queue_subscription_operation('reconcile', token, 'delete', now)
        self.subscription_objects_reconciled = True

    @contextmanager
    def controller_lock(self):
        """Serialize controller mutations, with reentrant locking within this instance."""
        with self.lock:
            if fcntl is None or self._controller_lock_held:
                yield
                return
            with (self.state / 'controller.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self._controller_lock_held = True
                try:
                    yield
                finally:
                    self._controller_lock_held = False
                    fcntl.flock(lock, fcntl.LOCK_UN)

    @staticmethod
    def quic_username(account_id):
        return f"guest_{account_id.replace('-', '')}"

    def authenticate_hysteria(self, auth):
        if not self.quic_enabled or not isinstance(auth, str) or not auth:
            return None
        legacy_auths = os.environ.get('VPS_HYSTERIA_LEGACY_AUTH_SHA256', '')
        auth_hash = hashlib.sha256(auth.encode()).hexdigest()
        for entry in legacy_auths.split(','):
            legacy_hash, separator, legacy_id = entry.rpartition(':')
            if separator and legacy_id and hmac.compare_digest(auth_hash, legacy_hash):
                return legacy_id
        username, separator, password = auth.partition(':')
        if not separator or not username or not password:
            return None
        with self.lock:
            account = self.database.execute('''
                SELECT quic_password FROM accounts
                WHERE quic_username = ? AND status = 'active' AND port IS NOT NULL
            ''', (username,)).fetchone()
        if account is not None and hmac.compare_digest(password, account['quic_password'] or ''):
            return username
        return None

    def read_quic_usage_snapshot(self):
        now = int(time.time())
        if now - self.quic_usage_snapshot_at < 5:
            return self.quic_usage_snapshot
        connection = HTTPConnection('127.0.0.1', 19091, timeout=2)
        try:
            connection.request('GET', '/quic-usage.json')
            response = connection.getresponse()
            if response.status != 200:
                return None
            snapshot = json.load(response)
            if not isinstance(snapshot, dict):
                return None
        except (OSError, HTTPException, ValueError, TypeError):
            return None
        finally:
            connection.close()
        self.quic_usage_snapshot = snapshot
        self.quic_usage_snapshot_at = now
        return snapshot

    def collect_quic_usage(self, account_id):
        account = self.database.execute(
            'SELECT quic_username FROM accounts WHERE id = ?', (account_id,),
        ).fetchone()
        if account is None or not account['quic_username']:
            return
        snapshot = self.read_quic_usage_snapshot()
        counters = snapshot.get(account['quic_username']) if snapshot else None
        if not isinstance(counters, dict):
            return
        tx, rx = counters.get('tx'), counters.get('rx')
        if type(tx) is not int or type(rx) is not int or min(tx, rx) < 0:
            return
        with self.lock:
            previous = self.database.execute(
                'SELECT tx, rx FROM quic_usage_cursors WHERE account_id = ?', (account_id,),
            ).fetchone()
            if previous is None:
                upload_delta, download_delta = tx, rx
            else:
                upload_delta = tx - previous['tx'] if tx >= previous['tx'] else tx
                download_delta = rx - previous['rx'] if rx >= previous['rx'] else rx
            with self.database:
                if upload_delta or download_delta:
                    self.database.execute('''
                        INSERT INTO account_usage (account_id, period, upload_bytes, download_bytes)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(account_id, period) DO UPDATE SET
                            upload_bytes = upload_bytes + excluded.upload_bytes,
                            download_bytes = download_bytes + excluded.download_bytes
                    ''', (account_id, current_period(), upload_delta, download_delta))
                self.database.execute('''
                    INSERT INTO quic_usage_cursors (account_id, tx, rx) VALUES (?, ?, ?)
                    ON CONFLICT(account_id) DO UPDATE SET tx = excluded.tx, rx = excluded.rx
                ''', (account_id, tx, rx))

    def kick_hysteria(self, username):
        if not username:
            return
        connection = HTTPConnection('127.0.0.1', 19091, timeout=2)
        try:
            connection.request(
                'POST', '/kick-quic.json', json.dumps([username]),
                {'Content-Type': 'application/json'},
            )
            response = connection.getresponse()
            response.read()
        except (OSError, HTTPException):
            pass
        finally:
            connection.close()

    def start(self, account):
        if self.vless_enabled:
            return
        config = self.runtime / f"{account['id']}.json"
        config.write_text(json.dumps({
            'server': self.host, 'server_port': account['port'],
            'password': account['password'], 'method': METHOD, 'mode': 'tcp_and_udp',
            'outbound_bind_addr': self.host,
        }))
        # The child needs only its config and presence path.
        child_env = {
            'VPS_PRESENCE_FILE': str(self.presence_path(account)),
            'VPS_PRESENCE_PORT': str(account['port']),
            'VPS_USAGE_FILE': str(self.usage_path(account['id'])),
        }
        try:
            if self.external_workers:
                worker = SystemdWorker.start(account['id'])
            else:
                worker = subprocess.Popen([
                    '/usr/local/bin/ssserver-guests', '-c', str(config),
                    '--acl', '/usr/local/lib/vps-guests/public-only.acl',
                ], env=child_env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
        except OSError:
            config.unlink(missing_ok=True)
            raise
        self.workers[account['id']] = worker
        try:
            for _ in range(40):
                if worker.poll() is not None:
                    break
                try:
                    with socket.create_connection((self.host, account['port']), timeout=0.05):
                        return
                except OSError:
                    time.sleep(0.05)
            raise OSError('proxy listener did not start')
        except OSError:
            self.stop(account)
            raise

    def stop(self, account):
        worker = self.workers.pop(account['id'], None)
        if self.external_workers and not self.vless_enabled:
            # Ownership is the helper's, even after a controller restart or PID reuse.
            worker = SystemdWorker(account['id'])
            worker.terminate()
        if worker is not None and worker.poll() is None:
            if not self.external_workers:
                worker.terminate()
            try:
                worker.wait(timeout=2)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait(timeout=2) if self.external_workers else worker.wait()
        (self.runtime / f"{account['id']}.json").unlink(missing_ok=True)

    def presence_path(self, account):
        return self.state / f"{account['id']}.presence"

    def usage_path(self, account_id):
        return self.state / f'{account_id}.usage'

    def read_observed_snapshot(self, group, account_id):
        if not self.metrics_file:
            return None
        try:
            observed = json.loads(Path(self.metrics_file).read_text())
            snapshot = observed[group][account_id]
            updated = snapshot['updated']
            if type(updated) is not int or not 0 <= time.time() - updated < 60:
                return None
            if group == 'guestUsage':
                if (not isinstance(snapshot['bootId'], str) or not snapshot['bootId']
                        or type(snapshot['tx']) is not int or type(snapshot['rx']) is not int
                        or min(snapshot['tx'], snapshot['rx']) < 0):
                    return None
            elif group == 'xrayTraffic':
                if (type(snapshot['tx']) is not int or type(snapshot['rx']) is not int
                        or min(snapshot['tx'], snapshot['rx']) < 0):
                    return None
            else:
                presence = snapshot['devices']['guest']
                seen = presence.get('lastSeen')
                if (type(presence['tcpConnections']) is not int or presence['tcpConnections'] < 0
                        or seen is not None and type(seen) is not int):
                    return None
            return snapshot
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None

    def ensure_running(self, account):
        worker = self.workers.get(account['id'])
        if self.external_workers and not isinstance(worker, SystemdWorker):
            worker = SystemdWorker(account['id'])
        if worker is None or worker.poll() is not None:
            self.start(account)
        else:
            self.workers[account['id']] = worker

    def expire_due(self, now):
        rows = list(self.database.execute('''
            SELECT * FROM accounts
            WHERE expires_at IS NOT NULL AND expires_at <= ? AND status != 'expired'
        ''', (now,)))
        for account in rows:
            self.collect_usage(account['id'])
            if account['port'] is not None:
                self.stop(account)
                self.collect_usage(account['id'])
                self.presence_path(account).unlink(missing_ok=True)
            disabled_at = now if account['status'] == 'active' else account['disabled_at']
            with self.database:
                self.database.execute('''
                    UPDATE accounts
                    SET status = 'expired', port = NULL, password = NULL,
                        quic_username = NULL, quic_password = NULL, vless_uuid = NULL,
                        disabled_at = ?, published_token = NULL
                    WHERE id = ?
                ''', (disabled_at, account['id']))
                self._queue_subscription_operation(
                    account['id'], account['token'], 'delete', now,
                )
                self.database.execute('''
                    INSERT INTO account_events (account_id, event, event_at, expires_at)
                    VALUES (?, 'expired', ?, ?)
                ''', (account['id'], now, account['expires_at']))
            self.kick_hysteria(account['quic_username'])
        if rows and self.external_workers:
            try:
                self.refresh_vless_accounts()
            except OSError:
                print('VLESS account synchronization failed', flush=True)
            for account in rows:
                self.collect_usage(account['id'])
        if rows:
            self.process_subscription_outbox(now)

    def reconcile(self):
        if not self.is_active():
            return
        with self.controller_lock():
            if not self.is_active():
                return
            now = int(time.time())
            self.expire_due(now)
            self.reconcile_subscription_objects()
            self.process_subscription_outbox(now)
            rows = list(self.database.execute(
                "SELECT * FROM accounts WHERE status = 'active' AND port IS NOT NULL"
            ))
            for account in rows:
                self.collect_usage(account['id'])
                try:
                    self.ensure_running(account)
                except OSError:
                    print(f"Proxy worker failed to start for port {account['port']}", flush=True)
            inactive = list(self.database.execute(
                "SELECT id FROM accounts WHERE status IN ('disabled', 'expired')"
            ))
            for account in inactive:
                self.collect_usage(account['id'])

    def describe(self, account):
        view = {key: account[key] for key in (
            'id', 'name', 'created', 'monthly_price_cents', 'expires_at', 'enabled_at', 'disabled_at',
        )}
        seen, connection_status = None, 'disabled'
        if account['status'] == 'active' and account['port'] is not None:
            connection_status = 'unavailable'
            try:
                observed = self.read_observed_snapshot('guestPresence', account['id'])
                snapshot = observed if observed is not None else json.loads(self.presence_path(account).read_text())
                state = snapshot['devices']['guest']
                seen = state.get('lastSeen')
                now = int(time.time())
                worker = self.workers.get(account['id'])
                live = observed is not None or worker and worker.poll() is None
                if live and 0 <= now - snapshot['updated'] <= (60 if observed is not None else 20):
                    if state['tcpConnections']:
                        connection_status = 'connected'
                    elif seen and 0 <= now - seen <= RECENT_SECONDS:
                        connection_status = 'recent'
                    else:
                        connection_status = 'inactive' if seen else 'unseen'
            except (OSError, ValueError, KeyError, TypeError):
                pass
        usage = self.collect_usage(account['id'])
        lifecycle = self.lifecycle(account)
        invite = self.invite(account)
        return {
            **view, 'monthlyPriceCents': account['monthly_price_cents'],
            'expiresAt': account['expires_at'], 'enabledAt': account['enabled_at'],
            'disabledAt': account['disabled_at'], 'status': account['status'],
            'remainingDays': lifecycle['remainingDays'], 'overdueDays': lifecycle['overdueDays'],
            'connectionStatus': connection_status, 'lastSeen': seen,
            'invite': invite, 'subscriptionStatus': self.subscription_status(account),
            'usage': usage,
        }

    def lifecycle(self, account, now=None):
        now = int(time.time()) if now is None else now
        expires_at = account['expires_at']
        if expires_at is None:
            return {
                'status': account['status'], 'expiresAt': None,
                'remainingDays': None, 'overdueDays': 0,
            }
        seconds = expires_at - now
        remaining_days = math.ceil(seconds / 86400) if seconds > 0 else 0
        overdue_days = math.ceil(-seconds / 86400) if seconds < 0 else 0
        return {
            'status': account['status'], 'expiresAt': expires_at,
            'remainingDays': remaining_days, 'overdueDays': overdue_days,
        }

    def invite(self, account):
        if self.subscription_publisher is not None:
            if (account['status'] != 'active' or account['port'] is None
                    or not account['token'] or account['published_token'] != account['token']
                    or account['published_release'] != self.release):
                return None
            return self.subscription_publisher.invite_url(account['token'])
        return f"{self.origin}/invite/{account['token']}"

    def subscription_status(self, account):
        if account['status'] != 'active' or account['port'] is None:
            return 'unavailable'
        if self.subscription_publisher is None:
            return 'ready'
        return (
            'ready' if account['published_token'] == account['token']
            and account['published_release'] == self.release else 'pending'
        )

    def vless_uri(self, account, node_name, *, transport=None):
        if not account['vless_uuid']:
            raise RuntimeError('active account has no VLESS UUID')
        transport = transport or self.vless_transport
        host, port = self.vless_host, self.vless_port
        if transport == 'ws':
            query = urlencode({
                'encryption': 'none',
                'security': 'tls',
                'sni': self.vless_sni,
                'fp': 'chrome',
                'type': 'ws',
                'host': self.vless_host,
                'path': self.vless_path,
            })
        elif transport == 'xhttp':
            host, port = self.xhttp_host, self.xhttp_port
            query = urlencode({
                'encryption': 'none',
                'security': 'reality',
                'sni': self.xhttp_sni,
                'fp': 'chrome',
                'pbk': self.xhttp_public_key,
                'sid': self.xhttp_short_id,
                'support-x25519mlkem768': 'true',
                'type': 'xhttp',
                'mode': self.xhttp_mode,
                'path': self.xhttp_path,
            })
        elif transport == 'vision':
            host, port = self.vision_host, self.vision_port
            query = urlencode({
                'encryption': 'none',
                'flow': 'xtls-rprx-vision',
                'security': 'reality',
                'sni': self.vision_sni,
                'fp': 'chrome',
                'pbk': self.vision_public_key,
                'sid': self.vision_short_id,
                'support-x25519mlkem768': 'true',
                'type': 'tcp',
            })
        else:
            query = urlencode({
                'encryption': 'none',
                'flow': 'xtls-rprx-vision',
                'security': 'reality',
                'sni': self.vless_sni,
                'fp': 'chrome',
                'pbk': self.vless_public_key,
                'sid': self.vless_short_id,
                'type': 'tcp',
            })
        return (
            f'vless://{quote(account["vless_uuid"], safe="")}@'
            f'{host}:{port}?{query}#{quote(node_name, safe="")}'
        )

    def hysteria_uri(self, account, node_name):
        auth = f"{quote(account['quic_username'], safe='')}:{quote(account['quic_password'], safe='')}"
        query = {
            'security': 'tls',
            'sni': self.hysteria_sni,
            'insecure': '0',
            'alpn': 'h3',
        }
        if self.hysteria_obfs == 'salamander':
            query.update({
                'obfs': 'salamander',
                'obfs-password': self.hysteria_obfs_password,
            })
        return (
            f'hysteria2://{auth}@{self.hysteria_host}:{self.hysteria_ports or self.hysteria_port}'
            f'?{urlencode(query)}#{quote(node_name, safe="")}'
        )

    def list(self):
        with self.controller_lock():
            if self.is_active():
                self.expire_due(int(time.time()))
            rows = list(self.database.execute('''
                SELECT * FROM accounts
                ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'disabled' THEN 1 ELSE 2 END,
                         created DESC
            '''))
            return {
                'users': [self.describe(row) for row in rows],
                'limit': len(PORTS),
                'updated': int(time.time()),
            }

    def validate_months(self, months):
        if type(months) is not int or not 1 <= months <= 36:
            raise AccountError(400, '月数需为 1–36 的整数。')

    def validate_price(self, monthly_price_cents):
        if type(monthly_price_cents) is not int or not 0 <= monthly_price_cents <= 100_000_000:
            raise AccountError(400, '月费金额无效，请以人民币分为单位填写。')

    def create(self, account_id, name, monthly_price_cents=0, months=1):
        if not isinstance(name, str):
            raise AccountError(400, '请输入用户名。')
        name = ' '.join(name.split())
        if not 1 <= len(name) <= 32 or any(not char.isprintable() for char in name):
            raise AccountError(400, '用户名需要 1–32 个可显示字符。')
        self.validate_price(monthly_price_cents)
        self.validate_months(months)
        existing = self.database.execute('SELECT * FROM accounts WHERE id = ?', (account_id,)).fetchone()
        if existing:
            if existing['name'] != name:
                raise AccountError(409, '该创建请求已处理，请刷新用户列表。')
            self.refresh_vless_accounts()
            return self.describe(existing)

        occupied = {row[0] for row in self.database.execute('SELECT port FROM accounts WHERE port IS NOT NULL')}
        port = next((port for port in PORTS if port not in occupied), None)
        if port is None:
            raise AccountError(409, '已经达到启用用户上限。')
        now = int(time.time())
        account = dict(
            id=account_id, name=name, created=now, port=port,
            password=secrets.token_urlsafe(32), token=secrets.token_urlsafe(32),
            quic_username=self.quic_username(account_id),
            quic_password=secrets.token_urlsafe(32),
            monthly_price_cents=monthly_price_cents, expires_at=add_calendar_months(now, months),
            enabled_at=now, disabled_at=None, status='active',
            vless_uuid=str(uuid.uuid4()), published_token=None,
        )
        persisted = False
        try:
            if not self.external_workers:
                self.start(account)
            with self.database:
                self.database.execute('''
                    INSERT INTO accounts (
                        id, name, created, port, password, token, monthly_price_cents,
                        expires_at, enabled_at, disabled_at, status, quic_username, quic_password,
                        vless_uuid, published_token
                    ) VALUES (
                        :id, :name, :created, :port, :password, :token, :monthly_price_cents,
                        :expires_at, :enabled_at, :disabled_at, :status, :quic_username, :quic_password,
                        :vless_uuid, :published_token
                    )
                ''', account)
                self.database.execute('''
                    INSERT INTO account_events (account_id, event, event_at, amount_cents, months, expires_at)
                    VALUES (?, 'created', ?, ?, ?, ?)
                ''', (account_id, now, monthly_price_cents * months, months, account['expires_at']))
                self._queue_subscription_publish(account_id, account['token'], now)
            persisted = True
            if self.external_workers:
                self.start(account)
        except (OSError, sqlite3.Error):
            try:
                self.stop(account)
            except OSError:
                pass
            if self.external_workers and persisted:
                with self.database:
                    self.database.execute('DELETE FROM account_events WHERE account_id = ?', (account_id,))
                    self.database.execute('DELETE FROM accounts WHERE id = ?', (account_id,))
                    self.database.execute('DELETE FROM subscription_outbox WHERE account_id = ?', (account_id,))
            self.presence_path(account).unlink(missing_ok=True)
            raise
        self.refresh_vless_accounts()
        self.process_subscription_outbox(now)
        return self.describe(self.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (account_id,),
        ).fetchone())

    def disable(self, account_id):
        account = self.database.execute('SELECT * FROM accounts WHERE id = ?', (account_id,)).fetchone()
        if not account:
            raise AccountError(404, '用户不存在。')
        if account['status'] == 'active' and account['port'] is not None:
            self.collect_usage(account_id)
            self.stop(account)
            self.collect_usage(account_id)
            now = int(time.time())
            with self.database:
                self.database.execute('''
                    UPDATE accounts
                    SET status = 'disabled', port = NULL, password = NULL,
                        quic_username = NULL, quic_password = NULL, vless_uuid = NULL,
                        disabled_at = ?, published_token = NULL
                    WHERE id = ?
                ''', (now, account_id))
                self._queue_subscription_operation(account_id, account['token'], 'delete', now)
                self.database.execute('''
                    INSERT INTO account_events (account_id, event, event_at, expires_at)
                    VALUES (?, 'disabled', ?, ?)
                ''', (account_id, now, account['expires_at']))
            self.presence_path(account).unlink(missing_ok=True)
            self.kick_hysteria(account['quic_username'])
        self.refresh_vless_accounts()
        self.collect_usage(account_id)
        self.process_subscription_outbox()

    def enable(self, account_id):
        account = self.database.execute('SELECT * FROM accounts WHERE id = ?', (account_id,)).fetchone()
        if not account:
            raise AccountError(404, '用户不存在。')
        now = int(time.time())
        if account['status'] == 'active' and account['port'] is not None:
            self.refresh_vless_accounts()
            return self.describe(account)
        if account['expires_at'] is not None and account['expires_at'] <= now:
            raise AccountError(409, '账号已到期，请先续费。')
        occupied = {row[0] for row in self.database.execute('SELECT port FROM accounts WHERE port IS NOT NULL')}
        port = next((candidate for candidate in PORTS if candidate not in occupied), None)
        if port is None:
            raise AccountError(409, '已经达到启用用户上限。')
        previous = dict(account)
        account = dict(account)
        account.update(
            port=port, password=secrets.token_urlsafe(32), token=secrets.token_urlsafe(32),
            quic_username=self.quic_username(account_id), quic_password=secrets.token_urlsafe(32),
            vless_uuid=str(uuid.uuid4()), status='active', enabled_at=now,
            published_token=None,
        )
        event_id = None
        try:
            if not self.external_workers:
                self.start(account)
            with self.database:
                self.database.execute('''
                    UPDATE accounts
                    SET status = 'active', port = ?, password = ?, token = ?, enabled_at = ?,
                        quic_username = ?, quic_password = ?, vless_uuid = ?, published_token = NULL
                    WHERE id = ?
                ''', (
                    port, account['password'], account['token'], now,
                        account['quic_username'], account['quic_password'], account['vless_uuid'], account_id,
                ))
                event = self.database.execute('''
                    INSERT INTO account_events (account_id, event, event_at, expires_at)
                    VALUES (?, 'enabled', ?, ?)
                ''', (account_id, now, account['expires_at']))
                self._queue_subscription_operation(account_id, previous['token'], 'delete', now)
                self._queue_subscription_publish(account_id, account['token'], now)
            event_id = event.lastrowid
            if self.external_workers:
                self.start(account)
        except (OSError, sqlite3.Error):
            try:
                self.stop(account)
            except OSError:
                pass
            if self.external_workers and event_id is not None:
                with self.database:
                    self.database.execute('''
                        UPDATE accounts SET status = :status, port = :port, password = :password,
                            token = :token, enabled_at = :enabled_at,
                            quic_username = :quic_username, quic_password = :quic_password,
                            vless_uuid = :vless_uuid, published_token = :published_token
                        WHERE id = :id
                    ''', previous)
                    self.database.execute('DELETE FROM account_events WHERE id = ?', (event_id,))
                    self.database.execute(
                        'DELETE FROM subscription_outbox WHERE token = ?', (account['token'],),
                    )
            self.presence_path(account).unlink(missing_ok=True)
            raise
        self.refresh_vless_accounts()
        self.process_subscription_outbox(now)
        return self.describe(self.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (account_id,),
        ).fetchone())

    def renew(self, account_id, months):
        self.validate_months(months)
        account = self.database.execute('SELECT * FROM accounts WHERE id = ?', (account_id,)).fetchone()
        if not account:
            raise AccountError(404, '用户不存在。')
        now = int(time.time())
        base = max(account['expires_at'] or now, now)
        expires_at = add_calendar_months(base, months)
        with self.database:
            self.database.execute('UPDATE accounts SET expires_at = ? WHERE id = ?', (expires_at, account_id))
            self.database.execute('''
                INSERT INTO account_events (account_id, event, event_at, amount_cents, months, expires_at)
                VALUES (?, 'renewed', ?, ?, ?, ?)
            ''', (account_id, now, account['monthly_price_cents'] * months, months, expires_at))
            if account['status'] == 'active' and account['token']:
                self._queue_subscription_publish(account_id, account['token'], now)
        self.process_subscription_outbox(now)
        return self.describe(self.database.execute(
            'SELECT * FROM accounts WHERE id = ?', (account_id,),
        ).fetchone())

    def delete(self, account_id):
        account = self.database.execute('SELECT * FROM accounts WHERE id = ?', (account_id,)).fetchone()
        if not account:
            raise AccountError(404, '用户不存在。')
        if account['port'] is not None:
            self.collect_usage(account_id)
            self.stop(account)
            self.collect_usage(account_id)
        self.presence_path(account).unlink(missing_ok=True)
        self.usage_path(account_id).unlink(missing_ok=True)
        with self.database:
            self._queue_subscription_operation(account_id, account['token'], 'delete')
            self.database.execute('DELETE FROM account_events WHERE account_id = ?', (account_id,))
            self.database.execute('DELETE FROM account_usage WHERE account_id = ?', (account_id,))
            self.database.execute('DELETE FROM usage_cursors WHERE account_id = ?', (account_id,))
            self.database.execute('DELETE FROM quic_usage_cursors WHERE account_id = ?', (account_id,))
            self.database.execute('DELETE FROM xray_usage_cursors WHERE account_id = ?', (account_id,))
            self.database.execute('DELETE FROM accounts WHERE id = ?', (account_id,))
        self.kick_hysteria(account['quic_username'])
        self.refresh_vless_accounts()
        self.process_subscription_outbox()
        return {'id': account_id, 'name': account['name'], 'deleted': True}

    def usage(self, account_id, period=None):
        period = period or current_period()
        if not isinstance(period, str) or not PERIOD.fullmatch(period):
            raise AccountError(400, '月份格式无效。')
        with self.lock:
            row = self.database.execute('''
                SELECT upload_bytes, download_bytes FROM account_usage
                WHERE account_id = ? AND period = ?
            ''', (account_id, period)).fetchone()
        upload = row['upload_bytes'] if row else 0
        download = row['download_bytes'] if row else 0
        return {
            'period': period, 'uploadBytes': upload, 'downloadBytes': download,
            'totalBytes': upload + download,
        }

    def collect_usage(self, account_id):
        with self.controller_lock():
            if not self.is_active():
                return self.usage(account_id)
            return self._collect_usage(account_id)

    def _collect_usage(self, account_id):
        snapshot = None
        try:
            snapshot = self.read_observed_snapshot('guestUsage', account_id)
            if snapshot is None:
                snapshot = json.loads(self.usage_path(account_id).read_text())
            boot_id, tx, rx, updated = (
                snapshot['bootId'], snapshot['tx'], snapshot['rx'], snapshot['updated'],
            )
            if (not isinstance(boot_id, str) or not boot_id or type(tx) is not int
                    or type(rx) is not int or type(updated) is not int or min(tx, rx) < 0):
                raise ValueError('invalid usage snapshot')
        except (OSError, ValueError, KeyError, TypeError):
            snapshot = None

        if snapshot is not None:
            period = current_period(updated)
            with self.lock:
                previous = self.database.execute(
                    'SELECT * FROM usage_cursors WHERE account_id = ?', (account_id,),
                ).fetchone()
                if previous is not None and previous['boot_id'] == boot_id:
                    upload_delta = max(0, tx - previous['tx'])
                    download_delta = max(0, rx - previous['rx'])
                else:
                    upload_delta, download_delta = tx, rx
                with self.database:
                    self.database.execute('''
                        INSERT INTO account_usage (account_id, period, upload_bytes, download_bytes)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(account_id, period) DO UPDATE SET
                            upload_bytes = upload_bytes + excluded.upload_bytes,
                            download_bytes = download_bytes + excluded.download_bytes
                    ''', (account_id, period, upload_delta, download_delta))
                    self.database.execute('''
                        INSERT INTO usage_cursors (account_id, boot_id, tx, rx)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(account_id) DO UPDATE SET
                            boot_id = excluded.boot_id, tx = excluded.tx, rx = excluded.rx
                    ''', (account_id, boot_id, tx, rx))
        self.collect_quic_usage(account_id)
        self.collect_xray_usage(account_id)
        return self.usage(account_id)

    def collect_xray_usage(self, account_id):
        snapshot = self.read_observed_snapshot('xrayTraffic', account_id)
        if snapshot is None:
            return
        tx, rx = snapshot['tx'], snapshot['rx']
        with self.lock:
            previous = self.database.execute(
                'SELECT tx, rx FROM xray_usage_cursors WHERE account_id = ?', (account_id,),
            ).fetchone()
            if previous is None:
                upload_delta, download_delta = tx, rx
            else:
                upload_delta = max(0, tx - previous['tx'])
                download_delta = max(0, rx - previous['rx'])
            with self.database:
                if upload_delta or download_delta:
                    self.database.execute('''
                        INSERT INTO account_usage (account_id, period, upload_bytes, download_bytes)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(account_id, period) DO UPDATE SET
                            upload_bytes = upload_bytes + excluded.upload_bytes,
                            download_bytes = download_bytes + excluded.download_bytes
                    ''', (account_id, current_period(snapshot['updated']), upload_delta, download_delta))
                self.database.execute('''
                    INSERT INTO xray_usage_cursors (account_id, tx, rx) VALUES (?, ?, ?)
                    ON CONFLICT(account_id) DO UPDATE SET tx = excluded.tx, rx = excluded.rx
                ''', (account_id, tx, rx))
    def change(self, data):
        if not isinstance(data, dict):
            raise AccountError(400, '请求格式无效。')
        account_id = data.get('id')
        if not isinstance(account_id, str) or not ACCOUNT_ID.fullmatch(account_id):
            raise AccountError(400, '用户标识无效。')
        with self.controller_lock():
            if not self.is_active():
                raise AccountError(503, '服务准备中，请稍后重试。')
            if data.get('action') == 'create':
                return self.create(
                    account_id, data.get('name'), data.get('monthlyPriceCents', 0), data.get('months', 1),
                )
            if data.get('action') == 'disable':
                self.disable(account_id)
                return self.describe(self.database.execute(
                    'SELECT * FROM accounts WHERE id = ?', (account_id,),
                ).fetchone())
            if data.get('action') == 'enable':
                return self.enable(account_id)
            if data.get('action') == 'renew':
                return self.renew(account_id, data.get('months'))
            if data.get('action') == 'delete':
                return self.delete(account_id)
        raise AccountError(400, '操作无效。')

    def find_invite(self, token):
        with self.controller_lock():
            if self.is_active():
                self.expire_due(int(time.time()))
            return self.database.execute('''
                SELECT * FROM accounts WHERE token = ?
            ''', (token,)).fetchone()

    def render_invite(self, account, resource):
        lifecycle = self.lifecycle(account)
        active = account['status'] == 'active' and account['port'] is not None and account['password']
        if not active:
            raise AccountError(410, '订阅已停用或已到期，请联系管理员续费后重新获取配置。')
        credential = base64.urlsafe_b64encode(f"{METHOD}:{account['password']}".encode()).decode().rstrip('=')
        node_name = f"{PROXY_NAME} · {account['name']} · 剩余 {lifecycle['remainingDays']} 天"
        group_name = f'{PROXY_NAME} · 线路选择'
        if self.vless_enabled:
            nodes = []
            if self.vless_transport == 'ws':
                endpoint_name = f'{node_name} · WSS' if self.xhttp_enabled else node_name
                nodes.append(self.vless_uri(account, endpoint_name, transport='ws'))
            if self.xhttp_enabled:
                nodes.append(self.vless_uri(account, f'{node_name} · XHTTP', transport='xhttp'))
            if self.vision_enabled:
                nodes.append(self.vless_uri(account, f'{node_name} · Vision', transport='vision'))
            if self.vless_transport not in ('ws', 'xhttp') and not self.vision_enabled:
                nodes.append(self.vless_uri(account, node_name))
            node = '\n'.join(nodes)
        else:
            node = f"ss://{credential}@{self.host}:{account['port']}#{quote(node_name, safe='')}"
        if self.hysteria_subscription_enabled:
            node = '\n'.join(filter(None, (
                node,
                self.hysteria_uri(account, f'{node_name} · Hysteria 2'),
            )))
        if resource == 'subscription.txt':
            return 'text/plain', base64.b64encode(node.encode()).decode() + '\n'
        if resource == 'clash.yaml':
            hysteria = {
                'name': (
                    f'{node_name} · Hysteria 2' if self.hysteria_ports
                    else '美国 · QUIC'
                ), 'type': 'hysteria2',
                'server': self.hysteria_host,
                'password': f"{account['quic_username']}:{account['quic_password']}",
                'alpn': ['h3'], 'udp': True, 'sni': self.hysteria_sni,
                'skip-cert-verify': False,
            }
            if '-' in self.hysteria_ports:
                hysteria.update({
                    'ports': self.hysteria_ports,
                    'hop-interval': '15-45',
                })
            else:
                hysteria['port'] = self.hysteria_port
            if self.hysteria_obfs == 'salamander':
                hysteria.update({
                    'obfs': 'salamander',
                    'obfs-password': self.hysteria_obfs_password,
                })
            if self.vless_enabled:
                proxies = []
                if self.vless_transport == 'ws':
                    endpoint_name = f'{node_name} · WSS' if self.xhttp_enabled else node_name
                    proxies.append({
                        'name': endpoint_name, 'type': 'vless', 'server': self.vless_host,
                        'port': self.vless_port, 'uuid': account['vless_uuid'], 'tls': True,
                        'servername': self.vless_sni, 'client-fingerprint': 'chrome',
                        'network': 'ws',
                        'ws-opts': {
                            'path': self.vless_path,
                            'headers': {'Host': self.vless_host},
                        },
                    })
                if self.xhttp_enabled:
                    xhttp_options = {'path': self.xhttp_path, 'mode': self.xhttp_mode}
                    if self.xhttp_reuse_max_concurrency:
                        xhttp_options['reuse-settings'] = {
                            'max-concurrency': self.xhttp_reuse_max_concurrency,
                        }
                    proxies.append({
                        'name': f'{node_name} · XHTTP', 'type': 'vless',
                        'server': self.xhttp_host, 'port': self.xhttp_port,
                        'uuid': account['vless_uuid'], 'tls': True,
                        'servername': self.xhttp_sni, 'client-fingerprint': 'chrome',
                        'network': 'xhttp',
                        'reality-opts': {
                            'public-key': self.xhttp_public_key,
                            'short-id': self.xhttp_short_id,
                            'support-x25519mlkem768': True,
                        },
                        'xhttp-opts': xhttp_options,
                    })
                if self.vision_enabled:
                    proxies.append({
                        'name': f'{node_name} · Vision', 'type': 'vless',
                        'server': self.vision_host, 'port': self.vision_port,
                        'uuid': account['vless_uuid'], 'tls': True,
                        'servername': self.vision_sni, 'client-fingerprint': 'chrome',
                        'network': 'tcp', 'flow': 'xtls-rprx-vision',
                        'reality-opts': {
                            'public-key': self.vision_public_key,
                            'short-id': self.vision_short_id,
                            'support-x25519mlkem768': True,
                        },
                    })
                if self.vless_transport not in ('ws', 'xhttp') and not self.vision_enabled:
                    endpoint_name = (
                        f'{node_name} · WSS'
                        if self.xhttp_enabled and self.vless_transport == 'ws'
                        else node_name
                    )
                    vless = {
                        'name': endpoint_name, 'type': 'vless', 'server': self.vless_host,
                        'port': self.vless_port, 'uuid': account['vless_uuid'], 'tls': True,
                        'servername': self.vless_sni, 'client-fingerprint': 'chrome',
                    }
                    if self.vless_transport == 'ws':
                        vless.update({
                            'network': 'ws',
                            'ws-opts': {
                                'path': self.vless_path,
                                'headers': {'Host': self.vless_host},
                            },
                        })
                    else:
                        vless.update({
                            'network': 'tcp',
                            'flow': 'xtls-rprx-vision',
                            'reality-opts': {
                                'public-key': self.vless_public_key,
                                'short-id': self.vless_short_id,
                            },
                        })
                    proxies.append(vless)
                if self.quic_enabled:
                    proxies.append(hysteria)
                exit_proxies = [proxy['name'] for proxy in proxies]
                proxy_block = ''.join(
                    f'  - {json.dumps(proxy, ensure_ascii=False)}\n' for proxy in proxies
                )
                group_block = (
                    '  - name: VPS-EXIT\n'
                    '    type: fallback\n'
                    '    url: https://www.gstatic.com/generate_204\n'
                    '    interval: 300\n'
                    f'    proxies: {json.dumps(exit_proxies, ensure_ascii=False)}\n'
                )
            else:
                shadowsocks = {
                    'name': node_name, 'type': 'ss', 'server': self.host,
                    'port': account['port'], 'cipher': METHOD, 'password': account['password'],
                    'udp': True,
                }
                quic_proxy = f'  - {json.dumps(hysteria)}\n' if self.quic_enabled else ''
                exit_proxies = [group_name, '美国 · QUIC'] if self.quic_enabled else [group_name]
                proxy_block = f'  - {json.dumps(shadowsocks)}\n{quic_proxy}'
                group_block = (
                    '  - name: ' + json.dumps(group_name, ensure_ascii=False) + '\n'
                    '    type: select\n'
                    f'    proxies: [{json.dumps(node_name, ensure_ascii=False)}]\n'
                    '  - name: VPS-EXIT\n'
                    '    type: select\n'
                    f'    proxies: {json.dumps(exit_proxies, ensure_ascii=False)}\n'
                )
            local_dns_filter = [
                '*.lan', '*.local', '*.arpa', 'time.*.com', 'ntp.*.com',
                'time.*.com', '+.market.xiaomi.com', 'localhost.ptlogin2.qq.com',
                '*.msftncsi.com', 'www.msftconnecttest.com',
            ]
            dns = (
                '  enable: true\n'
                '  listen: ":53"\n'
                '  enhanced-mode: fake-ip\n'
                '  fake-ip-range: 198.18.0.1/16\n'
                '  fake-ip-filter-mode: blacklist\n'
                f'  fake-ip-filter: {json.dumps(local_dns_filter)}\n'
                '  prefer-h3: false\n'
                '  respect-rules: false\n'
                '  use-hosts: false\n'
                '  use-system-hosts: false\n'
                '  default-nameserver: ["system", "223.6.6.6", "8.8.8.8", "2400:3200::1", "2001:4860:4860::8888"]\n'
                '  nameserver: ["8.8.8.8", "https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"]\n'
                '  fallback: []\n'
                '  nameserver-policy: {}\n'
                '  proxy-server-nameserver: ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query", "tls://223.5.5.5"]\n'
                '  direct-nameserver: []\n'
                '  direct-nameserver-follow-policy: false\n'
                '  fallback-filter: {"geoip": true, "geoip-code": "CN", "ipcidr": ["240.0.0.0/4", "0.0.0.0/32"], "domain": ["+.google.com", "+.facebook.com", "+.youtube.com"]}\n'
            )
            rules = []
            direct_host = self.xhttp_host if self.xhttp_enabled else self.vless_host
            if self.xhttp_enabled or self.vless_transport != 'ws':
                try:
                    direct_address = ipaddress.ip_address(direct_host)
                except ValueError:
                    rules.append(f'DOMAIN,{direct_host},DIRECT')
                else:
                    rule_type = 'IP-CIDR' if direct_address.version == 4 else 'IP-CIDR6'
                    prefix_length = 32 if direct_address.version == 4 else 128
                    rules.append(
                        f'{rule_type},{direct_address}/{prefix_length},DIRECT,no-resolve',
                    )
            rules.extend([
                'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
                'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
                'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
                'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
                'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve',
                'GEOSITE,cn,DIRECT',
                'GEOIP,CN,DIRECT,no-resolve',
                'MATCH,VPS-EXIT',
            ])
            profile = (
                'mode: rule\nipv6: false\nallow-lan: false\nmixed-port: 7890\nlog-level: warning\n'
                f'dns:\n{dns}'
                f'proxies:\n{proxy_block}'
                'proxy-groups:\n'
                f'{group_block}'
                'rules:\n'
                + ''.join(f'  - {json.dumps(rule, ensure_ascii=False)}\n' for rule in rules)
            )
            return 'text/yaml', profile
        raise ValueError('unsupported subscription resource')


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args):
        pass

    def send_body(self, status, content_type, value, refresh=False, userinfo=None, cache_control=None):
        body = value.encode()
        self.send_response_only(status)
        self.send_header('Content-Type', f'{content_type}; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        if cache_control:
            self.send_header('Cache-Control', cache_control)
        if refresh:
            self.send_header('Profile-Update-Interval', '1')
        if userinfo:
            self.send_header('Subscription-Userinfo', userinfo)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def send_json(self, status, data):
        self.send_body(status, 'application/json', json.dumps(data))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        accounts = self.server.accounts
        if path == '/healthz':
            self.send_json(200, {'ok': True, 'release': accounts.release})
            return
        if path in (accounts.admin_path.decode(), accounts.users_path):
            self.send_json(200, accounts.list())
            return
        match = INVITE.fullmatch(path)
        if match:
            token, resource = match.groups()
            account = accounts.find_invite(token)
            if account is not None:
                active = account['status'] == 'active' and account['port'] is not None
                if not active:
                    self.send_body(410, 'text/plain', '订阅已停用或已到期，请联系管理员续费后重新获取配置。')
                    return
                userinfo = None
                stats = read_shared_traffic()
                if stats:
                    month = stats['month']
                    userinfo = f"upload={month['tx']}; download={month['rx']}; total={stats['quotaBytes']}"
                self.send_body(
                    200, *accounts.render_invite(account, resource),
                    refresh=resource == 'clash.yaml', userinfo=userinfo,
                    cache_control='no-store',
                )
                return
        self.send_body(404, 'text/plain', '链接无效或已停用。')

    def do_POST(self):
        accounts = self.server.accounts
        path = urlsplit(self.path).path
        if path == HYSTERIA_AUTH_PATH:
            if not accounts.quic_enabled:
                self.send_json(404, {'error': '路径无效。'})
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 4096:
                    raise ValueError
                payload = json.loads(self.rfile.read(length))
                auth = payload.get('auth') if isinstance(payload, dict) else None
                account_id = accounts.authenticate_hysteria(auth)
            except (ValueError, TypeError, json.JSONDecodeError):
                account_id = None
            self.send_json(200, {'ok': account_id is not None, 'id': account_id or ''})
            return
        if path != accounts.users_path:
            self.send_json(404, {'error': '路径无效。'})
            return
        if not accounts.is_active():
            self.send_json(503, {'error': '服务准备中，请稍后重试。'})
            return
        if self.headers.get('Origin') != accounts.origin:
            self.send_json(403, {'error': '请从管理员面板操作。'})
            return
        if self.headers.get_content_type() != 'application/json':
            self.send_json(415, {'error': '请求格式无效。'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096:
                raise ValueError
            data = json.loads(self.rfile.read(length))
            self.send_json(200, accounts.change(data))
        except ValueError:
            self.send_json(400, {'error': '请求格式无效。'})
        except AccountError as error:
            self.send_json(error.status, {'error': str(error)})
        except (OSError, sqlite3.Error):
            self.send_json(503, {'error': '服务暂时不可用，请稍后重试。'})


class Server(ThreadingHTTPServer):
    def __init__(self, server_address=None, RequestHandlerClass=Handler, bind_and_activate=True):
        if server_address is None:
            server_address = ('127.0.0.1', int(os.environ.get('VPS_GUEST_PORT', '19092')))
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    def handle_error(self, _request, _address):
        print('Subscription request failed', flush=True)


if __name__ == '__main__':
    accounts = Accounts()

    def supervise():
        while True:
            accounts.reconcile()
            time.sleep(5)

    threading.Thread(target=supervise, daemon=True).start()
    with Server() as server:
        server.accounts = accounts
        server.serve_forever()
