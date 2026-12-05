import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / 'ops/probe_hysteria.py'
SECRET = 'test-password-never-log-this'


@pytest.fixture
def probe():
    assert SCRIPT.is_file(), 'the Hysteria probe implementation is missing'
    spec = importlib.util.spec_from_file_location('hysteria_probe_under_test', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def rig(tmp_path):
    """Exercise the real CLI/process lifecycle with a local SOCKS client double."""
    credentials = tmp_path / 'credentials.json'
    credentials.write_text(json.dumps({'auth': {'type': 'userpass', 'userpass': {
        'mac': SECRET, 'phone': 'phone-secret', 'spare': 'spare-secret',
        'shadowrocket': 'shadowrocket-secret'}}}))
    audit = tmp_path / 'audit.jsonl'
    binary = tmp_path / 'fake-hysteria'
    binary.write_text('#!/usr/bin/env python3\n' + r'''
import json, os, signal, socket, stat, sys, threading, time
from pathlib import Path
config_path = Path(sys.argv[sys.argv.index('-c') + 1])
config = json.loads(config_path.read_text())
lock = threading.Lock()
def record(**data):
    with lock, open(os.environ['PROBE_AUDIT'], 'a') as output:
        output.write(json.dumps(data) + '\n')
record(event='start', pid=os.getpid(), pgid=os.getpgrp(), path=str(config_path),
       mode=stat.S_IMODE(config_path.stat().st_mode), server=config['server'],
       tls=config['tls'], auth_ok=config['auth'] == 'mac:test-password-never-log-this',
       argv_ok=sys.argv[1] == 'client')
print(config['auth'], flush=True)
print(config['auth'], file=sys.stderr, flush=True)
def stopped(signum, frame):
    record(event='stop')
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stopped)
if os.environ.get('PROBE_MODE') == 'exit':
    sys.exit(9)
if os.environ.get('PROBE_MODE') == 'stubborn':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(float(os.environ.get('PROBE_DELAY', '0')))
listener = socket.socket()
listener.bind(('127.0.0.1', int(config['socks5']['listen'].rsplit(':', 1)[1])))
listener.listen()
def exact(conn, size):
    data = b''
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data
def serve(conn, number):
    with conn:
        try:
            assert exact(conn, 3) == b'\x05\x01\x00'
            conn.sendall(b'\x05\x00')
            assert exact(conn, 4) == b'\x05\x01\x00\x03'
            size = exact(conn, 1)[0]
            assert exact(conn, size + 2) == b'example.com\x00P'
            conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x12\x34')
            requests = 0
            while True:
                request = b''
                while not request.endswith(b'\r\n\r\n'):
                    request += exact(conn, 1)
                requests += 1
                record(event='head', connection=number, request=request.decode())
                mode = os.environ.get('PROBE_MODE')
                if mode == 'drop' and requests > 1:
                    return
                status = b'503 Unavailable' if mode == 'recover' and requests == 2 else b'200 OK'
                headers = b'Connection\r\n' if mode == 'bad-header' and requests == 2 else b'Content-Length: 1234\r\n'
                conn.sendall(b'HTTP/1.1 ' + status + b'\r\n' + headers + b'\r\n')
        except (EOFError, OSError):
            pass
number = 0
while True:
    conn, _ = listener.accept()
    number += 1
    threading.Thread(target=serve, args=(conn, number), daemon=True).start()
''')
    binary.chmod(0o700)
    env = dict(os.environ, PROBE_AUDIT=str(audit))

    class Rig:
        def command(self, *args):
            return [sys.executable, str(SCRIPT), '--binary', str(binary),
                    '--credential-source', str(credentials), *args]

        def run(self, *args, **extra_env):
            return subprocess.run(self.command(*args), env={**env, **extra_env},
                                  capture_output=True, text=True, timeout=12)

        def records(self):
            return [json.loads(line) for line in audit.read_text().splitlines()]

    result = Rig()
    result.env, result.credentials = env, credentials
    return result


def events(result):
    assert SECRET not in result.stdout + result.stderr
    assert result.stderr == ''
    values = [json.loads(line) for line in result.stdout.splitlines()]
    assert [v['sequence'] for v in values] == list(range(1, len(values) + 1))
    assert all(v['timestamp'].endswith('Z') for v in values)
    return values


def test_cli_keeps_one_connection_then_checks_fresh_and_cleans_up(rig, probe):
    result = rig.run('--port', '18443', '--seconds', '.15', '--fresh')
    assert result.returncode == 0, result.stdout + result.stderr
    values = events(result)
    assert [v['phase'] for v in values] == ['availability', 'hold', 'fresh', 'summary']
    assert values[-1]['checks'] == 3
    assert values[-1]['failures'] == 0
    records = rig.records()
    start = records[0]
    assert start['mode'] == 0o600
    assert start['server'] == f'{probe.SERVER}:18443'
    assert start['tls'] == {'sni': probe.SERVER, 'insecure': False}
    assert start['auth_ok'] and start['argv_ok']
    assert start['pgid'] == start['pid']
    heads = [r for r in records if r['event'] == 'head']
    assert [r['connection'] for r in heads] == [1, 1, 2]
    assert all(r['request'] == 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n' for r in heads)
    assert not Path(start['path']).exists()
    assert not Path(start['path']).parent.exists()
    with pytest.raises(ProcessLookupError):
        os.kill(start['pid'], 0)


def test_availability_retries_until_delayed_client_is_ready(rig):
    result = rig.run('--seconds', '0', PROBE_DELAY='.25')
    assert result.returncode == 0, result.stdout + result.stderr
    assert events(result)[-1]['checks'] == 1


def test_hold_reports_failure_and_recovery_without_reconnecting(rig):
    result = rig.run('--seconds', '1.1', PROBE_MODE='recover')
    assert result.returncode == 1
    values = events(result)
    assert [v['ok'] for v in values] == [True, False, True, False]
    assert values[-1]['checks'] == 3
    assert values[-1]['failures'] == 1
    assert {r['connection'] for r in rig.records() if r['event'] == 'head'} == {1}


def test_dead_connection_counts_failures_without_silent_reconnect(rig):
    result = rig.run('--seconds', '1.1', '--fresh', PROBE_MODE='drop')
    assert result.returncode == 1
    values = events(result)
    assert values[-1]['failures'] == 2
    assert values[-2]['phase'] == 'fresh' and values[-2]['ok']
    assert [r['connection'] for r in rig.records() if r['event'] == 'head'] == [1, 1, 2]


def test_malformed_http_header_counts_failure_and_keeps_monitoring(rig):
    result = rig.run('--seconds', '1.1', PROBE_MODE='bad-header')
    assert result.returncode == 1
    values = events(result)
    assert [v['phase'] for v in values] == ['availability', 'hold', 'hold', 'summary']
    assert values[1]['error'] == 'http_headers'
    assert values[2]['ok']
    assert values[-1]['failures'] == 1


def test_uncooperative_client_is_killed_and_reaped(rig):
    result = rig.run('--seconds', '0', PROBE_MODE='stubborn')
    assert result.returncode == 0, result.stdout + result.stderr
    assert events(result)[-1]['failures'] == 0
    start = rig.records()[0]
    assert not Path(start['path']).exists()
    with pytest.raises(ProcessLookupError):
        os.kill(start['pid'], 0)


def test_client_exit_is_reported_without_raw_output(rig):
    result = rig.run('--seconds', '0', PROBE_MODE='exit')
    assert result.returncode == 1
    values = events(result)
    assert values[-1]['failures'] == 1
    assert values[-1]['error'] == 'client_exited'
    assert not Path(rig.records()[0]['path']).exists()


def test_invalid_credentials_do_not_leak_parser_input(rig):
    rig.credentials.write_text('malformed ' + SECRET)
    result = rig.run('--seconds', '0')
    assert result.returncode == 1
    assert events(result)[-1]['error'] == 'credentials'


def test_sigterm_flushes_summary_and_terminates_child(rig):
    process = subprocess.Popen(rig.command('--seconds', '300'), env=rig.env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        first = json.loads(process.stdout.readline())
        assert first['phase'] == 'availability' and first['ok']
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=8)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    assert process.returncode == 130
    assert SECRET not in stdout + stderr
    assert json.loads(stdout.splitlines()[-1])['interrupted']
    start = rig.records()[0]
    assert not Path(start['path']).exists()
    with pytest.raises(ProcessLookupError):
        os.kill(start['pid'], 0)


@pytest.mark.parametrize('option,value', [('--port', '0'), ('--port', '65536'),
                                          ('--seconds', '-1'), ('--seconds', 'nan'),
                                          ('--seconds', 'inf'), ('--username', 'other')])
def test_cli_rejects_invalid_arguments(rig, option, value):
    assert rig.run(option, value).returncode == 2


@pytest.mark.parametrize('username,password', [('mac', SECRET), ('phone', 'phone-secret'),
                                               ('spare', 'spare-secret'),
                                               ('shadowrocket', 'shadowrocket-secret')])
def test_credential_selection(probe, rig, username, password):
    assert probe.load_password(rig.credentials, username) == password


@pytest.mark.parametrize('value', [{}, {'auth': []}, {'auth': {'userpass': {}}},
                                   {'auth': {'userpass': {'mac': ''}}},
                                   {'auth': {'userpass': {'mac': 123}}}])
def test_invalid_credential_structure_is_rejected(probe, rig, value):
    rig.credentials.write_text(json.dumps(value))
    with pytest.raises(probe.ProbeError, match='^credentials$'):
        probe.load_password(rig.credentials, 'mac')


@pytest.mark.parametrize('reply', [b'\x01\x7f\x00\x00\x01\x12\x34',
                                  b'\x03\x09localhost\x12\x34',
                                  b'\x04' + bytes(16) + b'\x12\x34'])
def test_fragmented_socks_and_http_headers_on_same_socket(probe, monkeypatch, reply):
    client, peer = socket.socketpair()
    errors = []

    def exact(size):
        data = b''
        while len(data) < size:
            part = peer.recv(size - len(data))
            if not part:
                raise EOFError()
            data += part
        return data

    def server():
        try:
            assert exact(3) == b'\x05\x01\x00'
            for byte in b'\x05\x00':
                peer.sendall(bytes([byte]))
            assert exact(18) == b'\x05\x01\x00\x03\x0bexample.com\x00P'
            for byte in b'\x05\x00\x00' + reply:
                peer.sendall(bytes([byte]))
            for status in (b'200 OK', b'302 Found'):
                request = b''
                while not request.endswith(b'\r\n\r\n'):
                    request += exact(1)
                response = b'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 ' + status + b'\r\nContent-Length: 987\r\n\r\n'
                for byte in response:
                    peer.sendall(bytes([byte]))
        except BaseException as exc:
            errors.append(exc)
        finally:
            peer.close()

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    monkeypatch.setattr(probe.socket, 'create_connection', lambda *a, **kw: client)
    try:
        with probe.Stream(12345, timeout=2) as stream:
            assert stream.check() == 'HTTP/1.1 200'
            assert stream.check() == 'HTTP/1.1 302'
    finally:
        client.close()
        thread.join(timeout=3)
    assert not thread.is_alive()
    assert errors == []


@pytest.mark.parametrize('response', [b'\x04\x00', b'\x05\xff', b'\x05\x02', b''])
def test_bad_socks_greeting_closes_socket(probe, monkeypatch, response):
    client, peer = socket.socketpair()
    peer.sendall(response)
    peer.shutdown(socket.SHUT_WR)
    monkeypatch.setattr(probe.socket, 'create_connection', lambda *a, **kw: client)
    try:
        with pytest.raises(probe.ProbeError):
            probe.Stream(12345, timeout=.1)
        assert client.fileno() == -1
    finally:
        client.close()
        peer.close()


def test_availability_has_a_bounded_deadline(probe):
    class Running:
        def poll(self):
            return None

    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        started = time.monotonic()
        with pytest.raises(probe.ProbeError, match='availability_timeout'):
            probe.wait_available(Running(), reserved.getsockname()[1], timeout=.12)
        assert time.monotonic() - started < 1


def test_unresponsive_socks_handshake_obeys_deadline_and_closes(probe, monkeypatch):
    client, peer = socket.socketpair()
    monkeypatch.setattr(probe.socket, 'create_connection', lambda *a, **kw: client)
    started = time.monotonic()
    try:
        with pytest.raises(probe.ProbeError):
            probe.Stream(12345, timeout=.1)
        assert time.monotonic() - started < 1
        assert client.fileno() == -1
    finally:
        client.close()
        peer.close()
