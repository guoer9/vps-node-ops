import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import stat
import tarfile
from datetime import datetime, timedelta, timezone

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / 'ops/backup.py'


@pytest.fixture
def filesystem(tmp_path):
    def write(name, data='configuration\n'):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    database = tmp_path / 'var/lib/vps-guests/accounts.sqlite3'
    database.parent.mkdir(parents=True)
    connection = sqlite3.connect(database)
    connection.execute('PRAGMA journal_mode=WAL')
    connection.execute('CREATE TABLE accounts (id INTEGER PRIMARY KEY, value TEXT)')
    connection.execute('INSERT INTO accounts VALUES (1, ?)', ('fixture-only',))
    connection.commit()
    write('etc/vps-node/runtime/blue/hysteria.json')
    write('etc/vps-node/legacy.env')
    write('etc/vps-node/legacy/original.json')
    write('etc/vps-hysteria/server.json')
    write('etc/vps-hysteria/api-key', 'fixture-key-not-for-output')
    write('etc/vps-shadowsocks/server.json')
    write('etc/vps-subscription/guests.env')
    write('etc/cloudflared/tunnel-token', 'synthetic-tunnel-token-fixture\n').chmod(0o600)
    write('etc/systemd/system/cloudflared.service', '[Service]\nUser=cloudflared\n')
    write('usr/local/lib/vps-guests/public-only.acl')
    write('var/lib/vps-node/state.json', json.dumps({'active': 'blue', 'releases': {'blue': {'slot': 0}}}))
    write('var/lib/vps-node/workers.json', '{}')
    write('var/lib/vps-node/active', 'blue')
    write('var/lib/vps-node/blue.candidate.json', '{}')
    write('var/lib/vps-node/observer-cursors.json', '{}')
    write('var/lib/vps-node/worker-data/blue/example.usage', '{}')
    write('var/lib/vps-node/personal/blue/latest.json', '{}')
    write('var/lib/vps-guests/example.usage', '{}')
    write('etc/systemd/system/vps-node-guests-blue.service', '[Service]\nUser=vpsguests\n')
    write('etc/systemd/system/vps-hysteria.service.d/runtime.conf', '[Service]\n')
    write('etc/systemd/system/not-vps.service', '[Service]\n')
    wants = tmp_path / 'etc/systemd/system/multi-user.target.wants'
    wants.mkdir()
    (wants / 'vps-node-guests-blue.service').symlink_to('../vps-node-guests-blue.service')
    (wants / 'cloudflared.service').symlink_to('../cloudflared.service')
    write('opt/vps-node/releases/blue/manifest.json', json.dumps({'version': 'blue', 'git_commit': 'abcdef', 'files': {}}))
    write('opt/vps-node/releases/blue/pinned-binaries.json', '{"files": {}}')
    write('opt/vps-node/releases/blue/bin/vps-hysteria', 'big binary must not be copied')
    write('opt/vps-node/releases/blue/panel/guests.py', 'source is outside the metadata backup')
    write('opt/vps-node/cores/vps-hysteria', 'another excluded binary')
    yield tmp_path, connection, write
    connection.close()


@pytest.fixture
def backup_module(monkeypatch):
    def load():
        assert SCRIPT.is_file(), 'the requested backup helper is not implemented'
        spec = importlib.util.spec_from_file_location('backup_under_test', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        uid, gid, real_chown = os.getuid(), os.getgid(), os.chown

        def chown(path, owner, group, **kwargs):
            assert (owner, group) == (0, 0)
            real_chown(path, uid, gid, **kwargs)

        monkeypatch.setattr(module.os, 'chown', chown)
        monkeypatch.setattr(module.os, 'geteuid', lambda: 0)
        return module

    return load


def contents(result):
    with tarfile.open(result['archive'], 'r:gz') as archive:
        return {entry.name: archive.extractfile(entry).read()
                for entry in archive.getmembers() if entry.isfile()}


def test_online_database_backup_includes_committed_wal_but_not_uncommitted_rows(filesystem, backup_module, tmp_path):
    module = backup_module()
    root, connection, _ = filesystem
    connection.execute('INSERT INTO accounts VALUES (2, ?)', ('committed-in-wal',))
    connection.commit()
    connection.execute('INSERT INTO accounts VALUES (3, ?)', ('not-committed',))

    result = module.create_backup(root=root)

    snapshot = tmp_path / 'restored.sqlite3'
    snapshot.write_bytes(contents(result)['var/lib/vps-guests/accounts.sqlite3'])
    with sqlite3.connect(snapshot) as restored:
        assert restored.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert [row[0] for row in restored.execute('SELECT id FROM accounts ORDER BY id')] == [1, 2]
    assert connection.in_transaction


def test_archive_covers_configuration_state_units_and_active_metadata_without_binaries(filesystem, backup_module):
    module = backup_module()
    root, _, _ = filesystem
    files = contents(module.create_backup(root=root))
    expected = {
        'etc/vps-node/runtime/blue/hysteria.json', 'etc/vps-node/legacy.env',
        'etc/vps-node/legacy/original.json', 'etc/vps-hysteria/server.json',
        'etc/vps-hysteria/api-key', 'etc/vps-shadowsocks/server.json',
        'etc/vps-subscription/guests.env', 'usr/local/lib/vps-guests/public-only.acl',
        'etc/cloudflared/tunnel-token', 'etc/systemd/system/cloudflared.service',
        'var/lib/vps-node/state.json', 'var/lib/vps-node/workers.json',
        'var/lib/vps-node/active', 'var/lib/vps-node/blue.candidate.json',
        'var/lib/vps-node/observer-cursors.json',
        'var/lib/vps-node/worker-data/blue/example.usage',
        'var/lib/vps-node/personal/blue/latest.json',
        'var/lib/vps-guests/example.usage',
        'etc/systemd/system/vps-node-guests-blue.service',
        'etc/systemd/system/vps-hysteria.service.d/runtime.conf',
        'opt/vps-node/releases/blue/manifest.json',
        'opt/vps-node/releases/blue/pinned-binaries.json',
    }
    assert expected <= files.keys()
    assert not any('/bin/' in name or '/cores/' in name or name.endswith(('-wal', '-shm')) for name in files)
    assert 'opt/vps-node/releases/blue/panel/guests.py' not in files
    assert 'etc/systemd/system/not-vps.service' not in files


def test_r2_publisher_configuration_is_preserved_in_private_backup(filesystem, backup_module):
    module = backup_module()
    root, _, write = filesystem
    secret_config = write(
        'etc/vps-subscription/r2.env',
        'AWS_SECRET_ACCESS_KEY=fixture-only-secret\n',
    )
    secret_config.chmod(0o600)

    result = module.create_backup(root=root)
    files = contents(result)

    assert 'etc/vps-subscription/r2.env' in files
    assert files['etc/vps-subscription/r2.env'] == b'AWS_SECRET_ACCESS_KEY=fixture-only-secret\n'
    with tarfile.open(result['archive']) as archive:
        assert archive.getmember('etc/vps-subscription/r2.env').mode == 0o600


def test_hash_manifest_and_archive_sidecar_match_actual_bytes(filesystem, backup_module):
    module = backup_module()
    root, _, _ = filesystem
    result = module.create_backup(root=root)
    files = contents(result)
    manifest = json.loads(files['manifest.json'])
    assert manifest['active_version'] == 'blue'
    assert manifest['format'] == 'vps-node-backup-v1'
    for name, data in files.items():
        if name != 'manifest.json':
            assert manifest['files'][name]['sha256'] == hashlib.sha256(data).hexdigest()
    archive = Path(result['archive'])
    expected = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert result['sha256'] == expected
    assert Path(result['checksum']).read_text() == expected + '  ' + archive.name + '\n'


def test_archives_checksums_and_backup_directory_are_private(filesystem, backup_module):
    module = backup_module()
    root, _, _ = filesystem
    result = module.create_backup(root=root)
    assert stat.S_IMODE(Path(result['archive']).stat().st_mode) == 0o600
    assert stat.S_IMODE(Path(result['checksum']).stat().st_mode) == 0o600
    assert stat.S_IMODE(Path(result['archive']).parent.stat().st_mode) == 0o700
    with tarfile.open(result['archive']) as archive:
        assert archive.getmember('etc/vps-hysteria/api-key').mode == 0o644
        assert archive.getmember('etc/cloudflared/tunnel-token').mode == 0o600


def test_retention_keeps_last_seven_automatic_pairs_and_never_baseline(filesystem, backup_module):
    module = backup_module()
    root, _, write = filesystem
    baseline = write('var/backups/vps-node/20261128-013300/original.txt', 'baseline')
    manual = write('var/backups/vps-node/manual.tar.gz', 'manual backup')
    foreign = write('var/backups/vps-node/auto-vps-node-important.tar.gz', 'not managed')
    results = [module.create_backup(root=root, now=datetime(2026, 11, 28, tzinfo=timezone.utc) + timedelta(days=i))
               for i in range(9)]
    for result in results[:2]:
        assert not Path(result['archive']).exists()
        assert not Path(result['checksum']).exists()
    assert all(Path(r['archive']).exists() and Path(r['checksum']).exists() for r in results[2:])
    assert baseline.read_text() == 'baseline'
    assert manual.read_text() == 'manual backup'
    assert foreign.read_text() == 'not managed'


def test_symlinks_are_preserved_without_reading_their_targets(filesystem, backup_module):
    module = backup_module()
    root, _, write = filesystem
    secret = write('outside-not-selected', 'must not be read')
    link = root / 'etc/vps-node/external'
    link.symlink_to(secret)
    result = module.create_backup(root=root)
    with tarfile.open(result['archive']) as archive:
        entry = archive.getmember('etc/vps-node/external')
        assert entry.issym()
        assert entry.linkname == str(secret)
        enabled = archive.getmember('etc/systemd/system/multi-user.target.wants/vps-node-guests-blue.service')
        assert enabled.issym()
        assert enabled.linkname == '../vps-node-guests-blue.service'
        cloudflared = archive.getmember('etc/systemd/system/multi-user.target.wants/cloudflared.service')
        assert cloudflared.issym()
        assert cloudflared.linkname == '../cloudflared.service'
        assert 'outside-not-selected' not in archive.getnames()


@pytest.mark.parametrize('failure', ['database', 'archive', 'checksum'])
def test_failure_does_not_publish_partial_backup_or_prune_existing(filesystem, backup_module, monkeypatch, failure):
    module = backup_module()
    root, connection, _ = filesystem
    old = module.create_backup(root=root, keep=1)
    if failure == 'database':
        connection.close()
        (root / 'var/lib/vps-guests/accounts.sqlite3').write_bytes(b'not sqlite')
    elif failure == 'archive':
        monkeypatch.setattr(module.tarfile, 'open', lambda *args, **kwargs: (_ for _ in ()).throw(OSError('injected write failure')))
    else:
        real_replace = module.os.replace

        def fail_checksum(source, destination):
            if str(destination).endswith('.sha256'):
                raise OSError('injected checksum publication failure')
            return real_replace(source, destination)

        monkeypatch.setattr(module.os, 'replace', fail_checksum)
    with pytest.raises((sqlite3.Error, OSError, module.BackupError)):
        module.create_backup(root=root, keep=1)
    directory = Path(old['archive']).parent
    assert set(directory.glob('auto-vps-node-*.tar.gz')) == {Path(old['archive'])}
    assert Path(old['checksum']).exists()
    assert not list(directory.glob('.backup-*'))


def test_active_marker_mismatch_or_path_traversal_fails_closed(filesystem, backup_module):
    module = backup_module()
    root, _, write = filesystem
    for value in ('green', '../../escape'):
        write('var/lib/vps-node/active', value)
        with pytest.raises(module.BackupError):
            module.create_backup(root=root)
    assert not list((root / 'var/backups/vps-node').glob('auto-vps-node-*.tar.gz'))


def test_legacy_installation_without_release_state_can_be_backed_up(filesystem, backup_module):
    module = backup_module()
    root, _, _ = filesystem
    (root / 'var/lib/vps-node/state.json').unlink()
    (root / 'var/lib/vps-node/active').unlink()
    result = module.create_backup(root=root)
    manifest = json.loads(contents(result)['manifest.json'])
    assert manifest['active_version'] == 'legacy'
    assert 'opt/vps-node/releases/legacy/manifest.json' in manifest['missing_optional']


def test_active_release_requires_its_source_manifest(filesystem, backup_module):
    module = backup_module()
    root, _, _ = filesystem
    (root / 'opt/vps-node/releases/blue/manifest.json').unlink()
    with pytest.raises(module.BackupError):
        module.create_backup(root=root)
    assert not list((root / 'var/backups/vps-node').glob('auto-vps-node-*.tar.gz'))


@pytest.mark.parametrize('state', ['[]', 'null'])
def test_cli_rejects_non_object_state_without_traceback(filesystem, backup_module, capsys, state):
    module = backup_module()
    root, _, write = filesystem
    write('var/lib/vps-node/state.json', state)
    assert module.main(['--root', str(root)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ''
    assert 'Traceback' not in captured.err


def test_missing_database_cannot_report_success(filesystem, backup_module):
    module = backup_module()
    root, connection, _ = filesystem
    connection.close()
    (root / 'var/lib/vps-guests/accounts.sqlite3').unlink()
    with pytest.raises((module.BackupError, sqlite3.Error, FileNotFoundError)):
        module.create_backup(root=root)


def test_cli_reports_only_archive_metadata_and_sanitizes_errors(filesystem, backup_module, capsys):
    module = backup_module()
    root, _, _ = filesystem
    assert module.main(['--root', str(root)]) == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert set(output) == {'archive', 'checksum', 'sha256', 'files', 'active_version'}
    assert captured.err == ''
    assert 'fixture-' not in captured.out
    (root / 'var/lib/vps-node/state.json').write_text('{"secret": fixture-only-private-text}')
    assert module.main(['--root', str(root)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ''
    assert captured.err.strip()
    assert 'fixture-only-private-text' not in captured.err
    assert 'Traceback' not in captured.err


def test_nonroot_cli_is_rejected_before_any_backup(filesystem, backup_module, monkeypatch, capsys):
    module = backup_module()
    root, _, _ = filesystem
    monkeypatch.setattr(module.os, 'geteuid', lambda: 12345)
    assert module.main(['--root', str(root)]) == 1
    assert not (root / 'var/backups/vps-node').exists()
    assert 'root' in capsys.readouterr().err.lower()


def test_zero_retention_is_rejected_before_creating_archives(filesystem, backup_module):
    module = backup_module()
    root, _, _ = filesystem
    with pytest.raises(module.BackupError):
        module.create_backup(root=root, keep=0)
    assert not (root / 'var/backups/vps-node').exists()


def test_systemd_backup_runs_as_root_daily_with_private_umask():
    panel = SCRIPT.parents[1] / 'panel'
    service_path = panel / 'vps-node-backup.service'
    timer_path = panel / 'vps-node-backup.timer'
    assert service_path.is_file() and timer_path.is_file(), 'backup units are not implemented'
    import configparser
    service = configparser.ConfigParser(interpolation=None)
    service.read(service_path)
    timer = configparser.ConfigParser(interpolation=None)
    timer.read(timer_path)
    assert service['Service']['Type'] == 'oneshot'
    assert service['Service']['User'] == 'root'
    assert service['Service']['Group'] == 'root'
    assert service['Service']['UMask'] == '0077'
    assert service['Service']['ExecStart'] == '/usr/bin/python3 /usr/local/lib/vps-node/backup.py'
    assert timer['Timer']['OnCalendar'] == 'daily'
    assert timer['Timer'].getboolean('Persistent')
    assert timer['Install']['WantedBy'] == 'timers.target'
