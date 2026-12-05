import json
import os
import re
import subprocess
from datetime import date, datetime, timedelta
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from time import time
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo


TIMEZONE = ZoneInfo('Asia/Shanghai')
DIRECTORY = Path('/var/lib/vps-subscription')
QUIC_KEY_FILE = Path('/etc/vps-hysteria/api-key')
# Dedicated metrics ports, the legacy kick alias, and the pre-observer fallback.
QUIC_METRICS_PORTS = {19093, 19094} | {39093 + slot * 10 for slot in range(20)}
QUIC_LOCK = Lock()
SUBSCRIPTIONS = {'/subscription.txt': (DIRECTORY / 'www/subscription.txt', 'text/plain')}
for device in ('mac', 'phone', 'spare'):
    filename = f'clash-{device}.yaml'
    SUBSCRIPTIONS[f'/{filename}'] = (DIRECTORY / 'panel' / filename, 'text/yaml')


def observed_metrics():
    filename = os.environ.get('VPS_HYSTERIA_METRICS_FILE')
    if not filename:
        return None
    try:
        value = json.loads(Path(filename).read_text())
        if not isinstance(value, dict) or type(value.get('updated')) not in (int, float):
            return None
        return value if 0 <= time() - value['updated'] < 90 else None
    except (OSError, ValueError, OverflowError):
        return None


def read_traffic():
    report = subprocess.run(
        ['/usr/bin/vnstat', '-i', os.environ['TRAFFIC_INTERFACE'], '--json', 'a', '2'],
        check=True, capture_output=True, timeout=3,
    )
    interface = json.loads(report.stdout)['interfaces'][0]
    created = date(**interface['created']['date'])
    updated = interface['updated']
    timestamp = datetime(**updated['date'], **updated['time'], tzinfo=TIMEZONE)
    now = datetime.now(TIMEZONE)
    if now - timestamp > timedelta(minutes=12):
        raise ValueError('vnStat database is stale')

    values = {}
    for period, bucket, calendar in (
        ('today', 'day', {'year': now.year, 'month': now.month, 'day': now.day}),
        ('month', 'month', {'year': now.year, 'month': now.month}),
    ):
        entry = next(
            (row for row in interface['traffic'][bucket] if row['date'] == calendar),
            {'rx': 0, 'tx': 0},
        )
        values[period] = {'rx': entry['rx'], 'tx': entry['tx']}

    return {
        **values, 'quotaBytes': int(os.environ['TRAFFIC_QUOTA_BYTES']),
        'started': created.isoformat(), 'updated': timestamp.isoformat(),
    }


def read_quic_traffic():
    observed = observed_metrics()
    if observed is not None:
        return observed.get('quicTraffic', {})
    with QUIC_LOCK:
        connection = HTTPConnection('127.0.0.1', 19093, timeout=2)
        try:
            connection.request(
                'GET', '/traffic', headers={'Authorization': QUIC_KEY_FILE.read_text().strip()},
            )
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError('QUIC traffic unavailable')
            payload = json.load(response)
        except (OSError, HTTPException, ValueError, TypeError):
            return None
        finally:
            connection.close()
    if not isinstance(payload, dict):
        return None
    traffic = {}
    for username, counters in payload.items():
        if not isinstance(username, str) or not isinstance(counters, dict):
            continue
        tx, rx = counters.get('tx'), counters.get('rx')
        if type(tx) is int and type(rx) is int and min(tx, rx) >= 0:
            traffic[username] = {'tx': tx, 'rx': rx}
    return traffic


def kick_quic_users(usernames):
    if not usernames or any(
            not isinstance(username, str)
            or not re.fullmatch(r'guest_[0-9a-f]{32}', username)
            for username in usernames):
        return False
    observed = observed_metrics()
    has_endpoints = observed is not None and 'quicEndpoints' in observed
    endpoints = observed['quicEndpoints'] if has_endpoints else [19093]
    if not isinstance(endpoints, list):
        return False
    ports, ok = set(), True
    for port in endpoints:
        if type(port) is int and port in QUIC_METRICS_PORTS:
            ports.add(port)
        else:
            ok = False
    if not ports:
        # An empty fresh list means the observer confirmed there are no live targets.
        return ok
    try:
        key = QUIC_KEY_FILE.read_text().strip()
    except OSError:
        return False
    if not key:
        return False
    body = json.dumps(usernames)
    headers = {'Authorization': key, 'Content-Type': 'application/json'}
    for port in sorted(ports):
        connection = None
        try:
            connection = HTTPConnection('127.0.0.1', port, timeout=2)
            connection.request('POST', '/kick', body, headers)
            response = connection.getresponse()
            response.read()
            if response.status != 200:
                ok = False
        except (OSError, HTTPException, ValueError):
            ok = False
        finally:
            if connection is not None:
                connection.close()
    return ok


class TrafficHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == '/healthz':
            self.send_body(200, 'application/json', json.dumps({
                'ok': True, 'release': os.environ.get('VPS_RELEASE', 'legacy'),
            }).encode(), cache_control='no-store')
            return
        if path == '/quic-usage.json':
            traffic = read_quic_traffic()
            status = 200 if traffic is not None else 503
            self.send_body(status, 'application/json', json.dumps(traffic or {}).encode())
            return
        subscription = SUBSCRIPTIONS.get(path)
        if path != '/traffic.json' and subscription is None:
            self.send_response_only(404)
            self.end_headers()
            return

        try:
            stats = read_traffic()
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
            stats = None

        userinfo = None
        if subscription:
            file, content_type = subscription
            try:
                body = file.read_bytes()
            except OSError:
                self.send_response_only(503)
                self.end_headers()
                return
            status = 200
            if stats is not None:
                month = stats['month']
                userinfo = f"upload={month['tx']}; download={month['rx']}; total={stats['quotaBytes']}"
        else:
            content_type = 'application/json'
            status = 200 if stats is not None else 503
            body = json.dumps(stats).encode()

        self.send_body(status, content_type, body, userinfo)

    def do_POST(self):
        if urlsplit(self.path).path != '/kick-quic.json':
            self.send_response_only(404)
            self.end_headers()
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 2048:
                raise ValueError
            usernames = json.loads(self.rfile.read(length))
            if not isinstance(usernames, list) or len(usernames) > 32:
                raise ValueError
        except (ValueError, TypeError, json.JSONDecodeError):
            self.send_body(400, 'application/json', b'{"ok":false}')
            return
        ok = kick_quic_users(usernames)
        self.send_body(200 if ok else 503, 'application/json', json.dumps({'ok': ok}).encode())

    def send_body(self, status, content_type, body, userinfo=None, cache_control=None):
        self.send_response_only(status)
        self.send_header('Content-Type', f'{content_type}; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        if cache_control:
            self.send_header('Cache-Control', cache_control)
        if userinfo:
            self.send_header('Subscription-Userinfo', userinfo)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', int(os.environ.get('TRAFFIC_PORT', '19091'))), TrafficHandler) as server:
        server.serve_forever()
