#!/usr/bin/env python3
"""Root-only daily configuration/state backups; no proxy binaries or services.

SQLite is copied with its online backup API, including committed WAL data.
Other inputs are copied while existing controller/operation locks are held.
Each archive contains manifest.json; its sibling .sha256 checks the archive.
Only complete auto-vps-node-* pairs are subject to retention. Baselines and
manual backups are never candidates. --root provides an isolated filesystem
for tests; the production default is /.
"""

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tarfile
import tempfile
import time
import uuid


FORMAT = 'vps-node-backup-v1'
DATABASE = 'var/lib/vps-guests/accounts.sqlite3'
NODE = 'var/lib/vps-node'
AUTOMATIC = re.compile(r'auto-vps-node-\d{8}T\d{12}Z-[0-9a-f]{8}\.tar\.gz')
DIRECTORIES = (
    'etc/vps-node', 'etc/vps-hysteria', 'etc/vps-shadowsocks',
    NODE + '/worker-data', NODE + '/personal',
)
FILES = (
    'etc/vps-subscription/guests.env',
    'etc/vps-subscription/r2.env',
    'etc/cloudflared/tunnel-token', 'etc/systemd/system/cloudflared.service',
    'etc/systemd/system/multi-user.target.wants/cloudflared.service',
    'etc/ufw/after.init',
    'usr/local/lib/vps-guests/public-only.acl',
    NODE + '/state.json', NODE + '/workers.json', NODE + '/active',
    NODE + '/observer-cursors.json', NODE + '/observed.json',
    'var/lib/vps-shadowsocks-presence/latest.json',
)


class BackupError(ValueError):
    """A complete, usable snapshot cannot be produced."""


def _digest(path):
    result = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def _private(path, mode=0o600):
    os.chown(path, 0, 0)
    path.chmod(mode)


def _database(source, destination):
    if not source.is_file():
        raise BackupError('Required SQLite database is missing')
    deadline = time.monotonic() + 60

    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise BackupError('SQLite online backup timed out')

    with closing(sqlite3.connect(source.resolve().as_uri() + '?mode=ro', uri=True, timeout=5)) as original:
        with closing(sqlite3.connect(destination)) as snapshot:
            original.backup(snapshot, pages=128, progress=progress, sleep=0.05)
            if snapshot.execute('PRAGMA quick_check').fetchone() != ('ok',):
                raise BackupError('SQLite snapshot integrity check failed')
    _private(destination)


def _active_version(root):
    state_file = root / NODE / 'state.json'
    state = json.loads(state_file.read_text()) if state_file.exists() else {}
    if not isinstance(state, dict):
        raise BackupError('Release state must be a JSON object')
    marker_file = root / NODE / 'active'
    marker = marker_file.read_text().strip() if marker_file.exists() else ''
    selected = state.get('active')
    if selected and marker and selected != marker:
        raise BackupError('Active release marker disagrees with state.json')
    version = selected or marker or 'legacy'
    if not isinstance(version, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', version):
        raise BackupError('Invalid active release identifier')
    return version


def _inputs(root, version):
    names = set(DIRECTORIES + FILES)
    names.update((
        f'opt/vps-node/releases/{version}/manifest.json',
        f'opt/vps-node/releases/{version}/pinned-binaries.json',
    ))
    for pattern in (
        NODE + '/*.candidate.json', 'var/lib/vps-guests/*.usage',
        'var/lib/vps-guests/*.presence', 'etc/systemd/system/vps-*',
        'etc/systemd/system/*.wants/vps-*', 'etc/systemd/system/*.requires/vps-*',
    ):
        names.update(str(path.relative_to(root)) for path in root.glob(pattern))
    return sorted(names)


def _copy_input(root, name, workspace, entries, missing):
    if name in entries:
        return
    source = root / name
    try:
        info = source.lstat()
    except FileNotFoundError:
        missing.append(name)
        return
    record = {'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid,
              'gid': info.st_gid, 'mtime': int(info.st_mtime)}
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(source)
        record.update(type='symlink', target=target,
                      sha256=hashlib.sha256(os.fsencode(target)).hexdigest())
    elif stat.S_ISDIR(info.st_mode):
        record['type'] = 'directory'
        entries[name] = record
        for child in sorted(source.iterdir()):
            _copy_input(root, str(child.relative_to(root)), workspace, entries, missing)
        return
    elif stat.S_ISREG(info.st_mode):
        destination = workspace / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        with source.open('rb') as original, destination.open('xb') as snapshot:
            shutil.copyfileobj(original, snapshot, length=1024 * 1024)
        _private(destination)
        record.update(type='file', size=destination.stat().st_size, sha256=_digest(destination))
    else:
        raise BackupError('Special files cannot be included in a configuration backup')
    entries[name] = record


def _snapshot(root, workspace, created):
    entries, missing = {}, []
    with ExitStack() as locks:
        # Same order as the controller. Do not create or change its lock files.
        for name in ('var/lib/vps-guests/controller.lock', NODE + '/operation.lock'):
            try:
                lock = locks.enter_context((root / name).open('rb'))
            except FileNotFoundError:
                continue
            fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
        version = _active_version(root)
        if version != 'legacy' and not (root / f'opt/vps-node/releases/{version}/manifest.json').is_file():
            raise BackupError('Active release source manifest is missing')
        destination = workspace / DATABASE
        destination.parent.mkdir(parents=True, exist_ok=True)
        _database(root / DATABASE, destination)
        info = (root / DATABASE).stat()
        entries[DATABASE] = {
            'type': 'file', 'size': destination.stat().st_size,
            'sha256': _digest(destination), 'mode': stat.S_IMODE(info.st_mode),
            'uid': info.st_uid, 'gid': info.st_gid, 'mtime': int(info.st_mtime),
        }
        for name in _inputs(root, version):
            _copy_input(root, name, workspace, entries, missing)
    return {'format': FORMAT, 'created_at': created, 'active_version': version,
            'files': entries, 'missing_optional': sorted(missing)}


def _archive(path, workspace, manifest):
    metadata = workspace / 'manifest.json'
    metadata.write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')
    _private(metadata)
    with tarfile.open(path, 'w:gz', dereference=False) as archive:
        for name, record in sorted(manifest['files'].items()):
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid = record['mode'], record['uid'], record['gid']
            info.mtime = record['mtime']
            if record['type'] == 'symlink':
                info.type, info.linkname = tarfile.SYMTYPE, record['target']
                archive.addfile(info)
            elif record['type'] == 'directory':
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = record['size']
                with (workspace / name).open('rb') as source:
                    archive.addfile(info, source)
        archive.add(metadata, arcname='manifest.json', recursive=False)
    _private(path)
    with path.open('rb') as stream:
        os.fsync(stream.fileno())


def _prune(directory, keep):
    complete = []
    for archive in directory.iterdir():
        if not AUTOMATIC.fullmatch(archive.name) or archive.is_symlink() or not archive.is_file():
            continue
        checksum = directory / (archive.name + '.sha256')
        if checksum.is_symlink() or not checksum.is_file():
            continue
        # Only our completed, correctly labelled pairs count toward retention.
        if re.fullmatch(r'[0-9a-f]{64}  ' + re.escape(archive.name) + r'\n', checksum.read_text()):
            complete.append(archive)
    for archive in sorted(complete, key=lambda path: path.name)[:-keep]:
        archive.unlink()
        (directory / (archive.name + '.sha256')).unlink()


def create_backup(*, root=Path('/'), backup_dir=None, keep=7, now=None):
    """Return public archive metadata; all input paths are relative to root."""
    if os.geteuid() != 0:
        raise BackupError('Backup must run as root')
    if not isinstance(keep, int) or isinstance(keep, bool) or keep < 1:
        raise BackupError('Retention must be at least one backup')
    root = Path(root).resolve()
    directory = Path(backup_dir) if backup_dir is not None else root / 'var/backups/vps-node'
    directory = directory.absolute()
    if directory.is_symlink():
        raise BackupError('Backup directory must not be a symlink')
    for name in DIRECTORIES:
        if directory.resolve().is_relative_to((root / name).resolve()):
            raise BackupError('Backup destination overlaps an input directory')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _private(directory, 0o700)
    with (directory / '.backup.lock').open('a+b') as lock:
        _private(directory / '.backup.lock')
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        moment = now or datetime.now(timezone.utc)
        moment = moment.astimezone(timezone.utc)
        name = 'auto-vps-node-' + moment.strftime('%Y%m%dT%H%M%S%fZ') + '-' + uuid.uuid4().hex[:8] + '.tar.gz'
        destination = directory / name
        checksum = directory / (name + '.sha256')
        if destination.exists() or checksum.exists():
            raise BackupError('Backup filename already exists')
        published = False
        try:
            with tempfile.TemporaryDirectory(prefix='.backup-', dir=directory) as temporary:
                workspace = Path(temporary)
                manifest = _snapshot(root, workspace, moment.isoformat().replace('+00:00', 'Z'))
                archive = workspace / 'archive.tar.gz'
                _archive(archive, workspace, manifest)
                digest = _digest(archive)
                label = workspace / 'archive.sha256'
                with label.open('x') as stream:
                    stream.write(digest + '  ' + name + '\n')
                    stream.flush()
                    os.fsync(stream.fileno())
                _private(label)
                os.replace(archive, destination)
                published = True
                os.replace(label, checksum)
        except Exception:
            if published:
                destination.unlink(missing_ok=True)
            raise
        _prune(directory, keep)
    return {'archive': str(destination), 'checksum': str(checksum), 'sha256': digest,
            'files': sum(item['type'] != 'directory' for item in manifest['files'].values()),
            'active_version': manifest['active_version']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('/'))
    parser.add_argument('--backup-dir', type=Path)
    parser.add_argument('--keep', type=int, default=7)
    args = parser.parse_args(argv)
    try:
        result = create_backup(root=args.root, backup_dir=args.backup_dir, keep=args.keep)
    except (BackupError, OSError, sqlite3.Error, ValueError):
        # Input JSON and paths can contain credentials; do not print exceptions.
        print('Backup failed; check root permissions, inputs, and free space', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
