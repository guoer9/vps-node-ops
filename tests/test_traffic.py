import json
import threading
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from panel import traffic
from panel.traffic import TrafficHandler
from panel.guests import Server


class QuicTrafficApiTests(unittest.TestCase):
    def setUp(self):
        self.server = Server(('127.0.0.1', 0), TrafficHandler)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=2)

    def tearDown(self):
        self.connection.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_quic_usage_endpoint_returns_private_per_user_counters(self):
        snapshot = {'guest_' + 'a' * 32: {'tx': 125, 'rx': 350}}
        with patch('panel.traffic.read_quic_traffic', return_value=snapshot):
            self.connection.request('GET', '/quic-usage.json')
            response = self.connection.getresponse()

        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read()), snapshot)

    def test_removed_device_and_latency_pages_return_not_found(self):
        for path in ('/devices.json', '/latency.json'):
            self.connection.request('GET', path)
            response = self.connection.getresponse()
            response.read()
            self.assertEqual(response.status, 404, path)

    def test_quic_kick_endpoint_limits_requests_to_guest_accounts(self):
        username = 'guest_' + 'b' * 32
        with patch('panel.traffic.kick_quic_users', return_value=True) as kick:
            self.connection.request(
                'POST', '/kick-quic.json', json.dumps([username]),
                {'Content-Type': 'application/json'},
            )
            response = self.connection.getresponse()
            body = json.loads(response.read())

        self.assertEqual(response.status, 200)
        self.assertEqual(body, {'ok': True})
        kick.assert_called_once_with([username])

        self.connection.request(
            'POST', '/kick-quic.json', json.dumps(['mac']),
            {'Content-Type': 'application/json'},
        )
        response = self.connection.getresponse()
        body = json.loads(response.read())

        self.assertEqual(response.status, 503)
        self.assertEqual(body, {'ok': False})


if __name__ == '__main__':
    unittest.main()


def test_health_is_independent_of_vnstat():
    server = Server(('127.0.0.1', 0), TrafficHandler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        connection=HTTPConnection('127.0.0.1',server.server_port,timeout=2)
        connection.request('GET','/healthz')
        response=connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())['ok'] is True
        connection.close()
    finally:
        server.shutdown();server.server_close();thread.join()


def test_versioned_metrics_include_draining_generation(tmp_path, monkeypatch):
    from panel import traffic
    import time
    snapshot=tmp_path/'observed.json'
    snapshot.write_text(json.dumps({
        'updated': int(time.time()), 'quicTraffic': {'guest_a': {'tx': 55, 'rx': 88}},
    }))
    monkeypatch.setenv('VPS_HYSTERIA_METRICS_FILE',str(snapshot))
    assert traffic.read_quic_traffic() == {'guest_a':{'tx':55,'rx':88}}


@pytest.fixture
def kick_servers(tmp_path, monkeypatch):
    requests, attempts, replies, failures = [], [], {}, {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            port = int(self.headers['X-Test-Port'])
            self.send_response(replies.get(port, 200))
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'{}')

        def do_POST(self):
            port = int(self.headers['X-Test-Port'])
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            requests.append((port, self.path, body, self.headers.get('Authorization')))
            self.send_response(replies.get(port, 200))
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
    thread.start()

    class Connection(HTTPConnection):
        def __init__(self, host, port, timeout):
            assert host == '127.0.0.1'
            attempts.append(port)
            self.source_port = port
            super().__init__(host, server.server_port, timeout=timeout)

        def request(self, method, url, body=None, headers=None):
            if self.source_port in failures:
                raise failures[self.source_port]
            super().request(method, url, body, {**(headers or {}), 'X-Test-Port': str(self.source_port)})

    key = tmp_path / 'api-key'
    key.write_text('test-kick-key\n')
    snapshot = tmp_path / 'observed.json'
    monkeypatch.setattr(traffic, 'HTTPConnection', Connection)
    monkeypatch.setattr(traffic, 'QUIC_KEY_FILE', key)
    monkeypatch.setattr(traffic, 'time', lambda: 100)
    monkeypatch.setattr(traffic.os, 'geteuid', lambda: 0)
    monkeypatch.setenv('VPS_HYSTERIA_METRICS_FILE', str(snapshot))
    try:
        yield SimpleNamespace(snapshot=snapshot, key=key, requests=requests,
                              attempts=attempts, replies=replies, failures=failures)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_kick_reaches_each_generation_once_with_guest_payload_and_key(kick_servers):
    kick_servers.snapshot.write_text(json.dumps({
        'updated': 100, 'quicEndpoints': [39103, 39093, 39103, 39283],
    }))
    users = ['guest_' + 'a' * 32, 'guest_' + 'b' * 32]

    assert traffic.kick_quic_users(users) is True
    assert sorted(kick_servers.requests) == [
        (39093, '/kick', users, 'test-kick-key'),
        (39103, '/kick', users, 'test-kick-key'),
        (39283, '/kick', users, 'test-kick-key'),
    ]


@pytest.mark.parametrize('failure', [401, 503, TimeoutError(), ConnectionRefusedError()])
def test_failed_generation_does_not_prevent_kicking_the_rest(kick_servers, failure):
    kick_servers.snapshot.write_text(json.dumps({
        'updated': 100, 'quicEndpoints': [39093, 39103, 39113],
    }))
    if isinstance(failure, int):
        kick_servers.replies[39093] = failure
    else:
        kick_servers.failures[39093] = failure

    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is False
    assert kick_servers.attempts == [39093, 39103, 39113]
    assert {row[0] for row in kick_servers.requests} >= {39103, 39113}


@pytest.mark.parametrize('snapshot', [
    None, '{broken', '[]', 'null', '{"updated":null}', '{"updated":"100"}',
    '{"updated":100}', '{"updated":10,"quicEndpoints":[39093]}',
    '{"updated":101,"quicEndpoints":[39093]}',
])
def test_missing_or_unusable_observation_keeps_19093_fallback(kick_servers, snapshot, monkeypatch):
    monkeypatch.setattr(traffic.os, 'geteuid', lambda: 1000)
    if snapshot is not None:
        kick_servers.snapshot.write_text(snapshot)

    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is True
    assert kick_servers.attempts == [19093]


@pytest.mark.parametrize('invalid', [0, -1, 65536, 80, 39094, True, '39103',
                                    'http://example.com:39103', {'port': 39103}])
def test_unsafe_endpoint_is_rejected_without_skipping_valid_generations(kick_servers, invalid):
    kick_servers.snapshot.write_text(json.dumps({
        'updated': 100, 'quicEndpoints': [39093, invalid, 39103],
    }))

    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is False
    assert kick_servers.attempts == [39093, 39103]


@pytest.mark.parametrize('endpoints', [None, {}, '39093'])
def test_invalid_endpoint_list_fails_closed(kick_servers, endpoints):
    kick_servers.snapshot.write_text(json.dumps({'updated': 100, 'quicEndpoints': endpoints}))
    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is False
    assert kick_servers.attempts == []


def test_no_running_generations_need_no_kick(kick_servers):
    kick_servers.snapshot.write_text('{"updated":100,"quicEndpoints":[]}')
    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is True
    assert kick_servers.attempts == []


def test_observer_refresh_removes_dead_generation_from_subsequent_kicks(kick_servers,
                                                                      tmp_path, monkeypatch):
    from ops import observe

    root = tmp_path / 'node'
    root.mkdir()
    (root / 'state.json').write_text(json.dumps({'active': 'green', 'releases': {
        'blue': {'ports': {'metrics': 39093}},
        'green': {'ports': {'metrics': 39103}},
    }}))
    states = {}

    def systemctl(args, **kwargs):
        return SimpleNamespace(stdout=states.get(args[2], 'active') + '\n')

    monkeypatch.setattr(observe, 'HTTPConnection', traffic.HTTPConnection)
    monkeypatch.setattr(observe, 'process_identity', lambda unit: None)
    monkeypatch.setattr(observe.subprocess, 'run', systemctl)
    monkeypatch.setattr(traffic.os, 'geteuid', lambda: 1000)
    monkeypatch.setenv('VPS_HYSTERIA_METRICS_FILE', str(root / 'observed.json'))
    observer = observe.Observer(root, key_file=kick_servers.key,
                                legacy_root=tmp_path / 'legacy')
    users = ['guest_' + 'a' * 32]
    assert observer.collect(now=100)['quicEndpoints'] == [19094, 39093, 39103]
    kick_servers.attempts.clear()
    assert traffic.kick_quic_users(users) is True
    assert kick_servers.attempts == [19094, 39093, 39103]

    # A refusal alone must not hide a possibly live generation.
    kick_servers.failures[39093] = ConnectionRefusedError()
    assert traffic.kick_quic_users(users) is False
    assert observer.collect(now=100)['quicEndpoints'] == [19094, 39093, 39103]

    # An explicit stop removes the dead target on the next snapshot.
    states['vps-node-hysteria-blue.service'] = 'inactive'
    states['vps-hysteria.service'] = 'inactive'
    kick_servers.failures[19093] = ConnectionRefusedError()
    assert observer.collect(now=100)['quicEndpoints'] == [39103]
    kick_servers.attempts.clear()
    assert traffic.kick_quic_users(users) is True
    assert kick_servers.attempts == [39103]


@pytest.mark.parametrize('uid', [0, 1000])
def test_legacy_kick_alias_works_for_root_and_nonroot(kick_servers, monkeypatch, uid):
    kick_servers.snapshot.write_text('{"updated":100,"quicEndpoints":[19094,39093,19094]}')
    monkeypatch.setattr(traffic.os, 'geteuid', lambda: uid)

    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is True
    assert kick_servers.attempts == [19094, 39093]


@pytest.mark.parametrize('failure', [503, TimeoutError()])
def test_legacy_kick_failure_still_kicks_new_generations(kick_servers, failure):
    kick_servers.snapshot.write_text('{"updated":100,"quicEndpoints":[19094,39093,39103]}')
    if isinstance(failure, int):
        kick_servers.replies[19094] = failure
    else:
        kick_servers.failures[19094] = failure

    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is False
    assert kick_servers.attempts == [19094, 39093, 39103]
    assert {row[0] for row in kick_servers.requests} >= {39093, 39103}


def test_missing_key_fails_without_sending_requests(kick_servers):
    kick_servers.snapshot.write_text('{"updated":100,"quicEndpoints":[39093,39103]}')
    kick_servers.key.unlink()
    assert traffic.kick_quic_users(['guest_' + 'a' * 32]) is False
    assert kick_servers.attempts == []


@pytest.mark.parametrize('users', [[], ['mac'], ['guest_' + 'a' * 31], [None]])
def test_invalid_guest_names_never_contact_metrics(kick_servers, users):
    assert traffic.kick_quic_users(users) is False
    assert kick_servers.attempts == []
