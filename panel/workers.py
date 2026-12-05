"""Process-like handles for guest workers owned by the privileged helper."""

import json
import re
import subprocess
import time


WORKERCTL = '/usr/local/sbin/vps-workerctl'
ACCOUNT_ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def workerctl(action, account_id):
    if action not in ('start', 'status', 'stop') or not ACCOUNT_ID.fullmatch(account_id):
        raise ValueError('invalid worker command')
    try:
        result = subprocess.run(
            ['sudo', '-n', WORKERCTL, action, account_id],
            check=True, capture_output=True, text=True, timeout=10,
        )
        status = json.loads(result.stdout)
        if not isinstance(status, dict) or type(status.get('alive')) is not bool:
            raise ValueError('invalid worker status')
        pid = status.get('pid')
        if status['alive'] and (type(pid) is not int or pid <= 0):
            raise ValueError('invalid worker PID')
        return status
    except (OSError, subprocess.SubprocessError, ValueError):
        # Helper output must never be copied into HTTP responses or controller logs.
        raise OSError('guest worker helper failed') from None


def refresh_vless():
    try:
        result = subprocess.run(
            ['sudo', '-n', WORKERCTL, 'refresh-vless'],
            check=True, capture_output=True, text=True, timeout=30,
        )
        response = json.loads(result.stdout)
        if (not isinstance(response, dict) or not isinstance(response.get('synced'), list)
                or any(not isinstance(item, dict) for item in response['synced'])):
            raise ValueError('invalid VLESS sync result')
        return response
    except (OSError, subprocess.SubprocessError, ValueError):
        raise OSError('VLESS account synchronization failed') from None


class SystemdWorker:
    def __init__(self, account_id):
        self.account_id = account_id
        self.pid = None
        self.returncode = None

    def _update(self, status):
        self.pid = status.get('pid') or None
        self.returncode = None if status['alive'] else 0
        return self.returncode

    @classmethod
    def start(cls, account_id):
        worker = cls(account_id)
        if worker._update(workerctl('start', account_id)) is not None:
            raise OSError('guest worker did not start')
        return worker

    def poll(self):
        return self._update(workerctl('status', self.account_id))

    def terminate(self):
        self._update(workerctl('stop', self.account_id))

    def kill(self):
        self.terminate()

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            result = self.poll()
            if result is not None:
                return result
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired([WORKERCTL, 'status', self.account_id], timeout)
            time.sleep(0.05)
