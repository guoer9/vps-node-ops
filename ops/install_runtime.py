#!/usr/bin/env python3
"""Install the observer, daily backups, Tunnel units, and boot-time route restoration.

Run from any directory: sudo python3 /path/to/checkout/ops/install_runtime.py.
Use --dry-run to print the install actions without privileges or side effects.
This script starts the observer and backup timer, enables cloudflared for boot,
and never runs vpsctl, starts the Tunnel connector or proxies, or disables services.
"""

import argparse
import grp
import os
from pathlib import Path
import pwd
import shlex
import shutil
import subprocess
import sys


SOURCE = Path(__file__).resolve().parents[1]
STATE = Path('/var/lib/vps-node')
LIBRARY = Path('/usr/local/lib/vps-node')
UNITS = Path('/etc/systemd/system')
OBSERVER = 'vps-node-observer.service'
RESTORE = 'vps-node-restore.service'
BACKUP_TIMER = 'vps-node-backup.timer'
BACKUP_UNITS = ('vps-node-backup.service', BACKUP_TIMER)
CERT_SYNC_TIMER = 'vps-node-hysteria-cert.timer'
CERT_SYNC_UNITS = ('vps-node-hysteria-cert.service', CERT_SYNC_TIMER)
CERT_SYNC_HOOK = Path('/etc/letsencrypt/renewal-hooks/deploy/vps-node-hysteria-cert')
TUNNEL_UNITS = (
    'vps-tunnel-origin.socket',
    'vps-tunnel-origin.service',
    'cloudflared.service',
)


def install_commands(source):
    """Keep the preview and actual installation on the same command path."""
    commands = [
        ['install', '-d', '-o', 'root', '-g', 'root', '-m', '0755', str(LIBRARY)],
        # TLS and personal workers use other service users. Keep the state root
        # traversable; sensitive files and service-owned children enforce access.
        ['install', '-d', '-o', 'root', '-g', 'root', '-m', '0755', str(STATE)],
        ['install', '-d', '-o', 'root', '-g', 'vps-hysteria', '-m', '0750',
         '/var/lib/vps-node/tls'],
        ['install', '-o', 'root', '-g', 'root', '-m', '0644',
         str(source / 'ops/observe.py'), str(LIBRARY / 'observe.py')],
        ['install', '-o', 'root', '-g', 'root', '-m', '0644',
         str(source / 'ops/tunnel_origin.py'), str(LIBRARY / 'tunnel_origin.py')],
        ['install', '-o', 'root', '-g', 'root', '-m', '0644',
         str(source / 'ops/backup.py'), str(LIBRARY / 'backup.py')],
        ['install', '-o', 'root', '-g', 'root', '-m', '0755',
         str(source / 'ops/cert_sync.py'), str(LIBRARY / 'cert_sync.py')],
        ['install', '-D', '-o', 'root', '-g', 'root', '-m', '0755',
         str(source / 'ops/cert_sync_hook.py'), str(CERT_SYNC_HOOK)],
    ]
    for unit in (OBSERVER, RESTORE, *BACKUP_UNITS, *CERT_SYNC_UNITS, *TUNNEL_UNITS):
        commands.append(['install', '-o', 'root', '-g', 'root', '-m', '0644',
                         str(source / 'panel' / unit), str(UNITS / unit)])
    # Append, never replace existing supplementary groups. Running guests keep
    # their current group list until their next scheduled restart or reboot.
    commands.append(['usermod', '--append', '--groups', 'vpssub', 'vpsguests'])
    for name, group, mode in (
        ('observed.json', 'vpssub', '0640'),
        ('observer-cursors.json', 'root', '0600'),
        ('observer.lock', 'root', '0600'),
    ):
        path = STATE / name
        if path.exists():
            commands.extend([['chown', 'root:' + group, str(path)], ['chmod', mode, str(path)]])
    commands.extend([
        ['systemctl', 'daemon-reload'],
        ['systemctl', 'enable', RESTORE, OBSERVER],
        ['systemctl', 'enable', BACKUP_TIMER],
        ['systemctl', 'enable', CERT_SYNC_TIMER],
        ['systemctl', 'enable', 'cloudflared.service'],
        ['systemctl', 'start', BACKUP_TIMER],
        ['systemctl', 'start', CERT_SYNC_TIMER],
        ['systemctl', 'start', OBSERVER],
    ])
    return commands


def preflight(source, commands, dry_run):
    sources = [
        source / 'ops/observe.py', source / 'ops/tunnel_origin.py',
        source / 'ops/backup.py', source / 'ops/cert_sync.py',
        source / 'ops/cert_sync_hook.py',
    ]
    sources.extend(source / 'panel' / unit for unit in (
        OBSERVER, RESTORE, *BACKUP_UNITS, *CERT_SYNC_UNITS, *TUNNEL_UNITS,
    ))
    for path in sources:
        if not path.is_file():
            raise ValueError('missing source file: ' + str(path))
    compile((source / 'ops/observe.py').read_bytes(), 'observe.py', 'exec')
    compile((source / 'ops/tunnel_origin.py').read_bytes(), 'tunnel_origin.py', 'exec')
    compile((source / 'ops/cert_sync.py').read_bytes(), 'cert_sync.py', 'exec')
    compile((source / 'ops/cert_sync_hook.py').read_bytes(), 'cert_sync_hook.py', 'exec')
    if dry_run:
        return
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise ValueError('installation requires root on Linux; use --dry-run for a preview')
    if not Path('/run/systemd/system').is_dir():
        raise ValueError('installation requires a running systemd system manager')
    for executable in {command[0] for command in commands} | {'iptables', 'iptables-restore'}:
        if shutil.which(executable) is None:
            raise ValueError('missing command: ' + executable)
    if not os.access('/usr/bin/python3', os.X_OK):
        raise ValueError('missing /usr/bin/python3')
    if not os.access('/usr/local/sbin/vpsctl', os.X_OK):
        raise ValueError('install /usr/local/sbin/vpsctl before installing this runtime')
    try:
        grp.getgrnam('vpssub')
        grp.getgrnam('vps-hysteria')
        pwd.getpwnam('vpsguests')
        pwd.getpwnam('cloudflared')
    except KeyError:
        raise ValueError(
            'existing groups vpssub and vps-hysteria and users vpsguests/cloudflared are required',
        ) from None
    managed_paths = [
        LIBRARY / 'observe.py', LIBRARY / 'tunnel_origin.py',
        LIBRARY / 'cert_sync.py', CERT_SYNC_HOOK,
    ]
    managed_paths.extend(UNITS / unit for unit in (
        OBSERVER, RESTORE, *BACKUP_UNITS, *CERT_SYNC_UNITS, *TUNNEL_UNITS,
    ))
    for path in managed_paths:
        if path.is_symlink():
            raise ValueError('refusing to overwrite a symlink or masked unit: ' + str(path))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true', help='print actions without changing the host')
    args = parser.parse_args(argv)
    try:
        commands = install_commands(SOURCE)
        preflight(SOURCE, commands, args.dry_run)
        for command in commands:
            print(shlex.join(command), flush=True)
            if not args.dry_run:
                subprocess.run(command, check=True)
    except (OSError, ValueError, SyntaxError, subprocess.CalledProcessError) as error:
        print('runtime install failed: ' + str(error), file=sys.stderr)
        return 1
    if not args.dry_run:
        print('Observer started; route restoration and Hysteria certificate renewal enabled.')
        print('Running guests acquire vpssub membership only after their next restart or reboot.')
        print('An already running observer keeps its loaded code; restart only the observer to update it.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
