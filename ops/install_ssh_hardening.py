#!/usr/bin/env python3
"""Install and validate the SSH hardening drop-in without losing access."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


DEFAULT_TARGET = Path('/etc/ssh/sshd_config.d/99-vps-node-hardening.conf')
DROPIN = """# Managed by vps-node. Keep public-key-only SSH access.
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
LoginGraceTime 20
MaxAuthTries 3
MaxStartups 10:30:60
X11Forwarding no
"""


def validate(sshd='/usr/sbin/sshd'):
    subprocess.run([sshd, '-t'], check=True, capture_output=True, text=True, timeout=10)


def _restore(target, previous):
    if previous is None:
        target.unlink(missing_ok=True)
        return
    fd, temporary = tempfile.mkstemp(prefix='.' + target.name + '.', dir=target.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(previous)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def install(*, target=DEFAULT_TARGET, sshd='/usr/sbin/sshd', reload_unit='ssh'):
    target = Path(target)
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    previous = target.read_bytes() if target.exists() else None
    desired = DROPIN.encode()
    if previous == desired:
        validate(sshd)
        return {'changed': False, 'reloaded': False}

    temporary = target.with_name('.' + target.name + '.tmp')
    try:
        with temporary.open('xb') as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(desired)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
        validate(sshd)
        subprocess.run(['systemctl', 'reload', reload_unit], check=True,
                       capture_output=True, text=True, timeout=20)
    except Exception:
        temporary.unlink(missing_ok=True)
        _restore(target, previous)
        raise
    return {'changed': True, 'reloaded': True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    parser.add_argument('--sshd', default='/usr/sbin/sshd')
    parser.add_argument('--reload-unit', default='ssh')
    args = parser.parse_args(argv)
    try:
        result = install(target=args.target, sshd=args.sshd, reload_unit=args.reload_unit)
    except (OSError, subprocess.SubprocessError) as error:
        print(f'ssh hardening: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
