#!/usr/bin/env python3
"""Install release tooling without restarting any existing proxy process."""
import hashlib
import grp
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parent))
from node_target import load_node_target, runtime_node_config


CLOUDFLARED_VERSION = '2026.11.2'
CLOUDFLARED_URL = (
    'https://github.com/cloudflare/cloudflared/releases/download/'
    + CLOUDFLARED_VERSION + '/cloudflared-linux-amd64'
)
CLOUDFLARED_SHA256 = '56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'


def ensure_persistent_identity(name):
    """Create a persistent service identity, or reject a live NSS-only one."""
    def local_record(database):
        for line in Path(database).read_text().splitlines():
            fields = line.split(':')
            if fields[0] == name:
                return fields
        return None

    user = local_record('/etc/passwd')
    group = local_record('/etc/group')
    for local, lookup, database in (
        (user, pwd.getpwnam, '/etc/passwd'),
        (group, grp.getgrnam, '/etc/group'),
    ):
        if local is not None:
            continue
        try:
            lookup(name)
        except KeyError:
            continue
        raise RuntimeError(
            f'{name} exists in NSS but not {database}; possible active '
            'DynamicUser. Arrange an explicit maintenance migration to a '
            'persistent account, then rerun bootstrap. No service was stopped.'
        )
    if group is None:
        subprocess.run(['groupadd', '--system', name],
                       check=True, capture_output=True)
        group = local_record('/etc/group')
    if group is None:
        raise RuntimeError(f'{name} persistent group was not created in /etc/group')
    if user is None:
        subprocess.run([
            'useradd', '--system', '--gid', name, '--no-create-home',
            '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin',
            name,
        ], check=True, capture_output=True)
        user = local_record('/etc/passwd')
    if user is None:
        raise RuntimeError(f'{name} persistent user was not created in /etc/passwd')
    gid = int(group[2])
    if int(user[3]) != gid:
        raise RuntimeError(
            f'{name} primary group does not match its persistent group; '
            'correct the account explicitly, then rerun bootstrap. No service was stopped.'
        )
    return gid


def ensure_hysteria_identity():
    return ensure_persistent_identity('vps-hysteria')


def ensure_xray_identity():
    return ensure_persistent_identity('vps-xray')


def ensure_cloudflared():
    if os.uname().machine != 'x86_64':
        raise RuntimeError('pinned cloudflared binary requires x86_64')
    destination = Path('/usr/local/bin/cloudflared')
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise RuntimeError('cloudflared binary destination is a symlink')
    if destination.is_file() and hashlib.sha256(destination.read_bytes()).hexdigest() == CLOUDFLARED_SHA256:
        return
    temporary = destination.with_name(destination.name + '.tmp')
    try:
        with urlopen(CLOUDFLARED_URL, timeout=30) as response, temporary.open('wb') as output:
            shutil.copyfileobj(response, output)
            output.flush()
            os.fsync(output.fileno())
        actual = hashlib.sha256(temporary.read_bytes()).hexdigest()
        if actual != CLOUDFLARED_SHA256:
            raise RuntimeError('pinned cloudflared download checksum mismatch')
        os.chmod(temporary, 0o755)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def repair_hysteria_groups(gid):
    """Repair existing TLS generations and release configs without reading secrets."""
    targets = []
    tls = Path('/var/lib/vps-node/tls')
    if tls.is_dir() and not tls.is_symlink():
        generations = [tls, *(path for path in tls.iterdir()
                              if path.is_dir() and not path.is_symlink())]
        for directory in generations:
            targets.extend([directory, directory / 'tls.crt', directory / 'tls.key'])
    runtime = Path('/etc/vps-node/runtime')
    if runtime.is_dir() and not runtime.is_symlink():
        targets.extend(path / 'hysteria.json' for path in runtime.iterdir()
                       if path.is_dir() and not path.is_symlink())
    for path in targets:
        if not path.is_symlink() and path.exists() and path.stat().st_gid != gid:
            os.chown(path, -1, gid, follow_symlinks=False)


def main():
    hysteria_config = Path('/etc/vps-hysteria/server.json')
    hysteria_gid = ensure_hysteria_identity()
    ensure_xray_identity()
    ensure_persistent_identity('vpsguests')
    ensure_persistent_identity('vpssub')
    ensure_persistent_identity('cloudflared')
    subprocess.run(
        ['apt-get', 'install', '--yes', 'iptables', 'python3-boto3'],
        check=True,
        capture_output=True,
    )
    ensure_cloudflared()
    if hysteria_gid is not None:
        repair_hysteria_groups(hysteria_gid)
    source=Path(__file__).resolve().parent
    for path in ['/opt/vps-node/releases','/etc/vps-node','/var/lib/vps-node']:
        Path(path).mkdir(parents=True,exist_ok=True)
        os.chmod(path,0o755)
    library = Path('/usr/local/lib/vps-node')
    library.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source/'node.py','/usr/local/sbin/vpsctl');os.chmod('/usr/local/sbin/vpsctl',0o755)
    shutil.copy2(source/'node_target.py','/usr/local/sbin/node_target.py')
    shutil.copy2(source/'node_target.py','/usr/local/lib/vps-node/node_target.py')
    target_source = source / 'node-target.json'
    target_document = runtime_node_config(load_node_target(target_source))
    target_config = Path('/etc/vps-node/node-target.json')
    temporary_config = target_config.with_name(target_config.name + '.tmp')
    temporary_config.write_text(
        json.dumps(target_document, indent=2, ensure_ascii=False) + '\n'
    )
    os.chmod(temporary_config, 0o644)
    os.replace(temporary_config, target_config)
    worker=Path('/usr/local/sbin/vps-workerctl')
    if not worker.exists():worker.symlink_to('/usr/local/sbin/vpsctl')
    shutil.copy2(source / 'install_ssh_hardening.py', library / 'install_ssh_hardening.py')
    os.chmod(library / 'install_ssh_hardening.py', 0o755)
    sudoers=Path('/etc/sudoers.d/vps-node-workers')
    sudoers.write_text('vpsguests ALL=(root) NOPASSWD: /usr/local/sbin/vps-workerctl *\n');sudoers.chmod(0o440)
    subprocess.run(['visudo','-cf',str(sudoers)],check=True,capture_output=True)
    credentials = {}
    if hysteria_config.is_file():
        config = json.loads(hysteria_config.read_text())
        credentials = config.get('auth', {}).get('userpass', {})
    legacy = Path('/etc/vps-node/legacy.env')
    if credentials:
        encoded = ','.join(
            hashlib.sha256((user + ':' + password).encode()).hexdigest() + ':' + user
            for user, password in credentials.items()
        )
        legacy.write_text('VPS_HYSTERIA_LEGACY_AUTH_SHA256=' + encoded + '\n')
    else:
        legacy.write_text('')
    legacy.chmod(0o600)
    subprocess.run(['usermod', '--append', '--groups', 'vpssub', 'vpsguests'],
                   check=True, capture_output=True)
    preserve=Path('/etc/systemd/system/vps-guests.service.d');preserve.mkdir(exist_ok=True)
    (preserve/'runtime.conf').write_text('[Service]\nRuntimeDirectoryPreserve=yes\n')
    subprocess.run(['systemctl','daemon-reload'],check=True)
    print(json.dumps({'installed':True,'legacy_identities':len(credentials),'services_restarted':False}))


if __name__=='__main__':main()
