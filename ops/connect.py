#!/usr/bin/env python3
"""Open an interactive SSH session using the local target configuration."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from node_target import load_node_target, validate_node_target


def build_ssh_command(target):
    target = validate_node_target(target)
    ssh = target['ssh']
    if not ssh['host_key_verified']:
        raise ValueError('SSH host key for this target has not been verified')

    identity_file = Path(ssh['identity_file']).expanduser()
    if not identity_file.is_file():
        raise ValueError('configured SSH identity file was not found')

    return [
        'ssh',
        '-F', '/dev/null',
        '-p', str(ssh['port']),
        '-i', str(identity_file),
        '-o', 'BatchMode=yes',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', 'UpdateHostKeys=no',
        '-o', f"HostKeyAlias={ssh['host_key_alias']}",
        f"{ssh['user']}@{target['node']['ipv4']}",
    ]


def main():
    try:
        command = build_ssh_command(load_node_target())
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    return subprocess.run(command, check=False).returncode


if __name__ == '__main__':
    raise SystemExit(main())
