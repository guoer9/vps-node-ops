#!/usr/bin/env python3
"""Probe Hysteria through an isolated client; never reconnect the held stream.

Only Python's standard library and a Hysteria client binary are required.
JSON lines are flushed immediately. Exit codes: 0 healthy, 1 failed checks,
2 invalid arguments, 130 interrupted. --fresh opens one extra stream at the end.
The held TCP stream belongs to one client/QUIC session; its failure is counted,
not hidden by reconnecting. This does not inspect QUIC connection IDs directly.
"""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from node_target import load_node_target

SERVER = load_node_target()['node']['ipv4']
DEFAULT_BINARY = '/usr/local/bin/vps-hysteria'
REQUEST = b'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n'
CHECK_INTERVAL = 1.0
CHECK_TIMEOUT = 10.0
STOP_TIMEOUT = 3.0


class ProbeError(Exception):
    """A fixed, credential-free error code suitable for structured output."""


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise ProbeError('timeout')
    return value


class Stream:
    """One SOCKS CONNECT and one TCP stream for every subsequent HEAD."""

    def __init__(self, port, timeout=CHECK_TIMEOUT):
        self.socket = None
        self.buffer = b''
        self.peer_closed = False
        deadline = time.monotonic() + timeout
        try:
            self.socket = socket.create_connection(('127.0.0.1', port), timeout=remaining(deadline))
            self._send(b'\x05\x01\x00', deadline)
            if self._read(2, deadline) != b'\x05\x00':
                raise ProbeError('socks_auth')
            target = os.environ.get('VPS_PROBE_TARGET', 'example.com').encode()
            target_port = int(os.environ.get('VPS_PROBE_TARGET_PORT', '80'))
            self._send(b'\x05\x01\x00\x03' + bytes([len(target)]) + target + struct.pack('!H', target_port), deadline)
            version, status, reserved, address_type = self._read(4, deadline)
            if version != 5 or status != 0 or reserved != 0:
                raise ProbeError('socks_connect')
            if address_type == 1:
                size = 4
            elif address_type == 4:
                size = 16
            elif address_type == 3:
                size = self._read(1, deadline)[0]
                if not size:
                    raise ProbeError('socks_address')
            else:
                raise ProbeError('socks_address')
            self._read(size + 2, deadline)
        except BaseException as exc:
            self.close()
            if isinstance(exc, OSError):
                raise ProbeError('socks_io') from None
            raise

    def _send(self, data, deadline):
        self.socket.settimeout(remaining(deadline))
        self.socket.sendall(data)

    def _recv(self, size, deadline):
        self.socket.settimeout(remaining(deadline))
        data = self.socket.recv(size)
        if not data:
            raise ProbeError('connection_closed')
        return data

    def _read(self, size, deadline):
        result = b''
        while len(result) < size:
            result += self._recv(size - len(result), deadline)
        return result

    def check(self, timeout=CHECK_TIMEOUT):
        deadline = time.monotonic() + timeout
        try:
            if self.peer_closed:
                raise ProbeError('connection_closed')
            self._send(REQUEST, deadline)
            total = 0
            while True:
                while b'\r\n\r\n' not in self.buffer:
                    if total + len(self.buffer) >= 65536:
                        raise ProbeError('http_headers')
                    self.buffer += self._recv(min(4096, 65536 - total - len(self.buffer)), deadline)
                headers, self.buffer = self.buffer.split(b'\r\n\r\n', 1)
                total += len(headers) + 4
                if total > 65536:
                    raise ProbeError('http_headers')
                lines = headers.split(b'\r\n')
                match = re.fullmatch(rb'HTTP/(1\.[01]) ([0-9]{3})(?: [\x20-\x7e]*)?', lines[0])
                if not match:
                    raise ProbeError('http_status')
                status = int(match[2])
                if 100 <= status < 200 and status != 101:
                    continue
                connection = []
                for line in lines[1:]:
                    name, separator, value = line.partition(b':')
                    if not separator or not name:
                        raise ProbeError('http_headers')
                    if name.lower() == b'connection':
                        connection.extend(token.strip().lower() for token in value.split(b','))
                self.peer_closed = b'close' in connection
                if match[1] == b'1.0' and b'keep-alive' not in connection:
                    self.peer_closed = True
                if status not in (200, 301, 302):
                    raise ProbeError('http_status')
                return 'HTTP/' + match[1].decode('ascii') + ' ' + str(status)
        except OSError:
            raise ProbeError('stream_io') from None

    def close(self):
        if self.socket is not None:
            self.socket.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def load_password(path, username):
    try:
        config = json.loads(Path(path).read_text())
        password = config['auth']['userpass'][username]
        if not isinstance(password, str) or not password:
            raise ValueError()
        return password
    except (OSError, ValueError, TypeError, KeyError):
        raise ProbeError('credentials') from None


def free_port():
    # The client has to bind this port itself; a bind race fails the probe safely.
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def stop_client(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=STOP_TIMEOUT)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


@contextmanager
def client_process(config, binary=DEFAULT_BINARY):
    with tempfile.TemporaryDirectory(prefix='vps-hysteria-probe-') as directory:
        path = Path(directory) / 'client.json'
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            os.fchmod(output.fileno(), 0o600)
            json.dump(config, output)
        try:
            process = subprocess.Popen([binary, 'client', '-c', str(path), '--disable-update-check'],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            raise ProbeError('client_start') from None
        try:
            yield process
        finally:
            stop_client(process)


def wait_available(process, port, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise ProbeError('client_exited')
        stream = None
        try:
            stream = Stream(port, timeout=remaining(deadline))
            status = stream.check(timeout=remaining(deadline))
            return stream, status
        except ProbeError:
            if stream is not None:
                stream.close()
        except BaseException:
            if stream is not None:
                stream.close()
            raise
        time.sleep(min(.1, max(0, deadline - time.monotonic())))
    raise ProbeError('availability_timeout')


class Reporter:
    def __init__(self):
        self.sequence = self.checks = self.failures = 0

    def emit(self, **data):
        self.sequence += 1
        print(json.dumps({'timestamp': datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                          'sequence': self.sequence, **data}), flush=True)

    def check(self, phase, status=None, error=None):
        self.checks += 1
        self.failures += int(error is not None)
        self.emit(ok=error is None, phase=phase, checks=self.checks, failures=self.failures,
                  same_connection=phase != 'fresh', **({'error': error} if error else {'status': status}))

    def summary(self, error=None, interrupted=False):
        if error is not None:
            self.failures += 1
        self.emit(ok=not (self.failures or interrupted), phase='summary', checks=self.checks,
                  successes=self.checks - self.failures + int(error is not None),
                  failures=self.failures, interrupted=interrupted,
                  **({'error': error} if error else {}))


def run_probe(process, port, seconds, fresh=False, reporter=None, stop_file=None):
    reporter = reporter if reporter is not None else Reporter()
    stream, status = wait_available(process, port)
    with stream:
        reporter.check('availability', status=status)
        end = time.monotonic() + seconds
        while time.monotonic() < end and not (stop_file and Path(stop_file).exists()):
            time.sleep(min(CHECK_INTERVAL, max(0, end - time.monotonic())))
            try:
                if process.poll() is not None:
                    raise ProbeError('client_exited')
                reporter.check('hold', status=stream.check())
            except ProbeError as exc:
                reporter.check('hold', error=str(exc))
    if fresh:
        try:
            new_stream, status = wait_available(process, port)
            with new_stream:
                reporter.check('fresh', status=status)
        except ProbeError as exc:
            reporter.check('fresh', error=str(exc))
    return reporter


def duration(value):
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError('must be a finite nonnegative duration')
    return number


def server_port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError('must be between 1 and 65535')
    return number


def interrupt(signum, frame):
    raise KeyboardInterrupt()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=server_port, default=28443, metavar='SERVER_BACKEND_PORT')
    parser.add_argument('--seconds', type=duration, default=0, help='hold duration; e.g. 300')
    parser.add_argument('--credential-source', default='/etc/vps-hysteria/server.json')
    parser.add_argument('--username', choices=('mac', 'phone', 'spare', 'shadowrocket'), default='mac')
    parser.add_argument('--fresh', action='store_true', help='also check a new TCP stream after the hold')
    parser.add_argument('--binary', default=DEFAULT_BINARY)
    parser.add_argument('--stop-file', type=Path)
    args = parser.parse_args(argv)
    reporter = Reporter()
    previous = signal.signal(signal.SIGTERM, interrupt)
    error, interrupted = None, False
    try:
        password = load_password(args.credential_source, args.username)
        port = free_port()
        config = {'server': '{}:{}'.format(SERVER, args.port), 'auth': args.username + ':' + password,
                  'tls': {'sni': SERVER, 'insecure': False},
                  'socks5': {'listen': '127.0.0.1:{}'.format(port)}}
        with client_process(config, binary=args.binary) as process:
            run_probe(process, port, args.seconds, args.fresh, reporter, args.stop_file)
    except ProbeError as exc:
        error = str(exc)
    except KeyboardInterrupt:
        interrupted = True
    except Exception:
        # Never print arbitrary exception text: parsers/clients may include secrets.
        error = 'internal_error'
    finally:
        signal.signal(signal.SIGTERM, previous)
    reporter.summary(error=error, interrupted=interrupted)
    return 130 if interrupted else int(error is not None or reporter.failures > 0)


if __name__ == '__main__':
    raise SystemExit(main())
