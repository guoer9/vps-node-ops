#!/usr/bin/env python3
"""Restore managed DNAT rules after UFW loads its rules, preserving other hooks."""
import os
from pathlib import Path

MARKER = '# vps-node: restore managed routes after UFW starts'
END_MARKER = '# vps-node: end managed route restore'
LEGACY_BLOCK = '''# vps-node: restore managed routes after UFW starts
if [ "$1" = start ] && [ -f /var/lib/vps-node/state.json ]; then
    /usr/local/sbin/vpsctl restore >/dev/null
fi'''
BLOCK = '''
# vps-node: restore managed routes after UFW starts
if [ "$1" = start ] && [ -f /var/lib/vps-node/state.json ]; then
    /usr/local/sbin/vpsctl restore-routes >/dev/null
fi
# vps-node: end managed route restore
'''


def install(path=Path('/etc/ufw/after.init')):
    content = path.read_text() if path.exists() else '#!/bin/sh\nset -e\n'
    managed_block = BLOCK.strip('\n')
    if MARKER not in content:
        content = content.rstrip('\n') + '\n' + managed_block + '\n'
    else:
        if content.count(MARKER) != 1:
            raise ValueError('multiple managed UFW hook blocks found')
        start = content.index(MARKER)
        end = content.find(END_MARKER, start)
        if end >= 0:
            end += len(END_MARKER)
        else:
            legacy_end = content.find('\nfi', start)
            if legacy_end < 0:
                raise ValueError('managed UFW hook block is incomplete')
            end = legacy_end + len('\nfi')
        if content[start:end] not in (LEGACY_BLOCK, managed_block):
            raise ValueError('managed UFW hook block has unexpected contents')
        content = content[:start] + managed_block + content[end:]
    path.write_text(content)
    path.chmod(0o750)


if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('run as root')
    install()
    print('UFW route restoration hook installed')
