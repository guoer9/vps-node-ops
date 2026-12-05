"""Exercise certificate publication using disposable, real OpenSSL IP certificates."""

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


MODULE_PATH = Path(__file__).resolve().parents[1] / 'ops' / 'cert_sync.py'
HOST = '203.0.113.17'
TLS_NAME = 'reality.example.test'


def digest(path):
    # Compare digests so assertion failures cannot print private key material.
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pair(directory):
    return tuple(digest(directory / name) for name in ('tls.crt', 'tls.key'))


def snapshot(root):
    return {
        str(path.relative_to(root)): (
            path.lstat().st_ino, path.lstat().st_mtime_ns,
            os.readlink(path) if path.is_symlink() else
            digest(path) if path.is_file() else None,
        )
        for path in (root, *sorted(root.rglob('*')))
    }


@pytest.fixture
def openssl(monkeypatch):
    candidates = [shutil.which('openssl'),
                  '/opt/homebrew/opt/openssl@3/bin/openssl',
                  '/usr/local/opt/openssl@3/bin/openssl']
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            result = subprocess.run([candidate, 'version'], capture_output=True, text=True)
            if result.returncode == 0 and result.stdout.startswith('OpenSSL '):
                monkeypatch.setenv('PATH', str(Path(candidate).parent) + os.pathsep + os.environ['PATH'])
                return candidate
    pytest.fail('These integration tests require OpenSSL with x509 -checkip support')


@pytest.fixture
def certificate(tmp_path, openssl):
    count = 0

    def create(*, host=HOST, hours=160, starts_in_hours=-1 / 60, san='IP'):
        nonlocal count
        count += 1
        directory = tmp_path / f'certificate-{count}'
        directory.mkdir(mode=0o700)
        key = directory / f'{HOST}.key'
        cert = directory / f'{HOST}.crt'
        request = directory / 'request.csr'
        (directory / 'index').touch()
        (directory / 'serial').write_text('01\n')
        extension = f'subjectAltName = {san}:{host}\n' if san else ''
        config = directory / 'ca.cnf'
        config.write_text(
            '[ca]\ndefault_ca = test\n[test]\n'
            f'database = {directory}/index\nserial = {directory}/serial\n'
            f'new_certs_dir = {directory}\n'
            'default_md = sha256\npolicy = policy\nx509_extensions = extensions\n'
            '[policy]\ncommonName = supplied\n'
            '[extensions]\nbasicConstraints = critical,CA:FALSE\n' + extension
        )
        now = datetime.now(timezone.utc)
        start = now + timedelta(hours=starts_in_hours)
        end = now + timedelta(hours=hours)
        commands = [
            [openssl, 'req', '-new', '-newkey', 'ec', '-pkeyopt',
             'ec_paramgen_curve:P-256', '-nodes', '-subj', f'/CN={host}',
             '-keyout', str(key), '-out', str(request)],
            [openssl, 'ca', '-selfsign', '-batch', '-notext', '-config', str(config),
             '-keyfile', str(key), '-in', str(request), '-out', str(cert),
             '-startdate', start.strftime('%Y%m%d%H%M%SZ'),
             '-enddate', end.strftime('%Y%m%d%H%M%SZ')],
        ]
        for command in commands:
            result = subprocess.run(command, capture_output=True)
            assert result.returncode == 0, 'Temporary OpenSSL certificate generation failed'
        return directory

    return create


@pytest.fixture
def harness(tmp_path, monkeypatch, openssl):
    def load():
        assert MODULE_PATH.is_file(), 'The requested certificate sync helper is not implemented'
        spec = importlib.util.spec_from_file_location('cert_sync_under_test', MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        root = tmp_path / 'tls'
        real_chown = os.chown
        ownership = []

        def local_chown(path, uid, gid):
            ownership.append((Path(path), uid, gid))
            # The production operation must request root ownership; the fixture
            # performs real filesystem operations as the unprivileged test user.
            assert uid == 0
            assert gid == os.getgid()
            real_chown(path, os.getuid(), gid)

        monkeypatch.setattr(module.os, 'chown', local_chown)

        def sync(source, **overrides):
            options = dict(
                root=root, source=source, host=HOST, group=os.getgid(),
                certificate_name=f'{HOST}.crt', private_key_name=f'{HOST}.key',
            )
            options.update(overrides)
            return module.sync_cert(**options)

        return module, root, sync, ownership

    return load


def test_publishes_real_160_hour_ip_certificate(harness, certificate, openssl):
    module, root, sync, ownership = harness()
    source = certificate()
    result = sync(source)

    der = subprocess.run(
        [openssl, 'x509', '-in', str(source / f'{HOST}.crt'), '-outform', 'DER'],
        check=True, capture_output=True,
    ).stdout
    expected_fingerprint = hashlib.sha256(der).hexdigest()
    assert set(result) == {'changed', 'fingerprint', 'expires_at'}
    assert result['changed'] is True
    assert result['fingerprint'] == expected_fingerprint
    expires = datetime.fromisoformat(result['expires_at'].replace('Z', '+00:00'))
    remaining = expires - datetime.now(timezone.utc)
    assert timedelta(hours=159) < remaining <= timedelta(hours=160)
    assert (root / 'current').is_symlink()
    generation = (root / 'current').resolve()
    assert generation.parent == root
    assert generation.name.startswith(expected_fingerprint)
    assert pair(generation) == (digest(source / f'{HOST}.crt'), digest(source / f'{HOST}.key'))
    assert ownership


def test_publishes_a_valid_dns_certificate_for_hysteria_sni(harness, certificate):
    module, root, sync, _ = harness()
    source = certificate(host=TLS_NAME, san='DNS')

    result = sync(source, host=TLS_NAME)

    assert result['changed'] is True
    assert (root / 'current').is_symlink()
    assert pair(root / 'current') == (
        digest(source / f'{HOST}.crt'), digest(source / f'{HOST}.key'),
    )


def test_identical_source_is_a_filesystem_noop(harness, certificate):
    _, root, sync, _ = harness()
    source = certificate()
    first = sync(source)
    before = snapshot(root)

    second = sync(source)

    assert second == dict(first, changed=False)
    assert snapshot(root) == before


def test_same_fingerprint_and_key_ignore_pem_whitespace(harness, certificate):
    _, root, sync, _ = harness()
    source = certificate()
    first = sync(source)
    before = snapshot(root)
    cert = source / f'{HOST}.crt'
    cert.write_bytes(cert.read_bytes() + b'\n')

    assert sync(source) == dict(first, changed=False)
    assert snapshot(root) == before


def test_files_and_directories_have_restricted_permissions(harness, certificate):
    _, root, sync, ownership = harness()
    sync(certificate())
    generation = (root / 'current').resolve()
    for path in (root, generation):
        assert stat.S_IMODE(path.stat().st_mode) == 0o750
        assert path.stat().st_gid == os.getgid()
    for name in ('tls.crt', 'tls.key'):
        path = generation / name
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
        assert path.stat().st_gid == os.getgid()
        assert any(p.name == name and uid == 0 and gid == os.getgid()
                   for p, uid, gid in ownership)


def test_one_atomic_symlink_swap_exposes_only_complete_generations(harness, certificate, monkeypatch):
    module, root, sync, _ = harness()
    sync(certificate())
    old_generation = (root / 'current').resolve()
    old_pair = pair(old_generation)
    source = certificate()
    new_pair = (digest(source / f'{HOST}.crt'), digest(source / f'{HOST}.key'))
    real_replace = os.replace
    swaps = []

    def observe(source_path, destination):
        if Path(destination) == root / 'current':
            assert Path(source_path).is_symlink()
            assert (root / 'current').resolve() == old_generation
            assert pair(root / 'current') == old_pair
            candidate = Path(source_path).resolve()
            assert pair(candidate) == new_pair
            assert stat.S_IMODE(candidate.stat().st_mode) == 0o750
            assert all(stat.S_IMODE((candidate / name).stat().st_mode) == 0o640
                       for name in ('tls.crt', 'tls.key'))
            swaps.append(candidate)
        real_replace(source_path, destination)

    monkeypatch.setattr(module.os, 'replace', observe)
    assert sync(source)['changed'] is True
    assert len(swaps) == 1
    assert pair(root / 'current') == new_pair
    assert pair(old_generation) == old_pair


def test_retains_at_least_two_previous_generations(harness, certificate):
    _, root, sync, _ = harness()
    generations = []
    for _ in range(4):
        sync(certificate())
        generation = (root / 'current').resolve()
        generations.append((generation, pair(generation)))
    assert len({generation for generation, _ in generations}) == 4
    assert all(pair(generation) == expected for generation, expected in generations)


@pytest.mark.parametrize('invalid', [
    'wrong-ip', 'dns-san', 'cn-only', 'mismatched-key', 'expires-soon',
    'exactly-24-hours', 'expired', 'not-yet-valid', 'malformed', 'missing-key',
])
def test_invalid_source_preserves_current(harness, certificate, invalid):
    module, root, sync, _ = harness()
    sync(certificate())
    before = snapshot(root)
    if invalid == 'wrong-ip':
        source = certificate(host='203.0.113.18')
    elif invalid == 'dns-san':
        source = certificate(san='DNS')
    elif invalid == 'cn-only':
        source = certificate(san=None)
    elif invalid == 'expires-soon':
        source = certificate(hours=23)
    elif invalid == 'exactly-24-hours':
        source = certificate(hours=24)
    elif invalid == 'expired':
        source = certificate(hours=-1, starts_in_hours=-48)
    elif invalid == 'not-yet-valid':
        source = certificate(starts_in_hours=1)
    else:
        source = certificate()
        if invalid == 'mismatched-key':
            shutil.copyfile(certificate() / f'{HOST}.key', source / f'{HOST}.key')
        elif invalid == 'malformed':
            (source / f'{HOST}.crt').write_text('not a certificate\n')
        elif invalid == 'missing-key':
            (source / f'{HOST}.key').unlink()

    with pytest.raises((module.CertSyncError, OSError)):
        sync(source)
    assert snapshot(root) == before


def test_identical_current_certificate_must_still_pass_expiry_check(harness, certificate):
    module, root, sync, _ = harness()
    source = certificate(hours=23)
    generation = root / 'already-installed'
    generation.mkdir(parents=True)
    shutil.copyfile(source / f'{HOST}.crt', generation / 'tls.crt')
    shutil.copyfile(source / f'{HOST}.key', generation / 'tls.key')
    (root / 'current').symlink_to(generation.name)
    before = snapshot(root)

    with pytest.raises(module.CertSyncError):
        sync(source)
    assert snapshot(root) == before


def test_accepts_just_over_24_hours(harness, certificate):
    _, _, sync, _ = harness()
    assert sync(certificate(hours=24 + 2 / 60))['changed'] is True


def test_corrupt_current_key_is_replaced_without_editing_old_generation(harness, certificate):
    _, root, sync, _ = harness()
    source = certificate()
    sync(source)
    old_generation = (root / 'current').resolve()
    shutil.copyfile(certificate() / f'{HOST}.key', old_generation / 'tls.key')
    old_pair = pair(old_generation)

    assert sync(source)['changed'] is True
    assert (root / 'current').resolve() != old_generation
    assert pair(old_generation) == old_pair
    assert pair(root / 'current') == (digest(source / f'{HOST}.crt'), digest(source / f'{HOST}.key'))


def test_source_rotation_during_validation_publishes_validated_snapshot(harness, certificate, monkeypatch):
    module, root, sync, _ = harness()
    source = certificate()
    expected = (digest(source / f'{HOST}.crt'), digest(source / f'{HOST}.key'))
    replacement = certificate(host='203.0.113.18')
    real_run = module.subprocess.run
    changed = False

    def rotate_after_read(*args, **kwargs):
        nonlocal changed
        if not changed:
            changed = True
            shutil.copyfile(replacement / f'{HOST}.crt', source / f'{HOST}.crt')
            shutil.copyfile(replacement / f'{HOST}.key', source / f'{HOST}.key')
        return real_run(*args, **kwargs)

    monkeypatch.setattr(module.subprocess, 'run', rotate_after_read)
    assert sync(source)['changed'] is True
    assert pair(root / 'current') == expected


@pytest.mark.parametrize('failure', ['write', 'ownership', 'swap'])
def test_publication_failure_preserves_current(harness, certificate, monkeypatch, failure):
    module, root, sync, _ = harness()
    sync(certificate())
    old_generation = (root / 'current').resolve()
    old_pair = pair(old_generation)
    original_entries = set(root.iterdir())
    source = certificate()

    def fail(*args, **kwargs):
        raise OSError('injected publication failure')

    if failure == 'write':
        monkeypatch.setattr(module.os, 'fsync', fail)
    elif failure == 'ownership':
        real_chown = module.os.chown

        def fail_key(path, uid, gid):
            if Path(path).name == 'tls.key':
                fail()
            real_chown(path, uid, gid)

        monkeypatch.setattr(module.os, 'chown', fail_key)
    else:
        monkeypatch.setattr(module.os, 'replace', fail)

    with pytest.raises(OSError):
        sync(source)
    assert (root / 'current').resolve() == old_generation
    assert pair(root / 'current') == old_pair
    assert set(root.iterdir()) == original_entries


def test_generation_name_collision_does_not_delete_an_existing_generation(
    harness, certificate, monkeypatch, openssl,
):
    module, root, sync, _ = harness()
    sync(certificate())
    current_before = (root / 'current').resolve()
    source = certificate()
    der = subprocess.run(
        [openssl, 'x509', '-in', str(source / f'{HOST}.crt'), '-outform', 'DER'],
        check=True, capture_output=True,
    ).stdout
    existing = root / (hashlib.sha256(der).hexdigest() + '-collision')
    existing.mkdir()
    shutil.copyfile(current_before / 'tls.crt', existing / 'tls.crt')
    shutil.copyfile(current_before / 'tls.key', existing / 'tls.key')
    previous = pair(existing)

    def staging_collision(*, prefix, dir):
        staging = Path(dir) / (prefix + 'collision')
        staging.mkdir(mode=0o700)
        return str(staging)

    monkeypatch.setattr(module.tempfile, 'mkdtemp', staging_collision)
    with pytest.raises(OSError):
        sync(source)
    assert existing.is_dir()
    assert pair(existing) == previous
    assert (root / 'current').resolve() == current_before


def test_cli_accepts_injected_paths_and_group_name_and_emits_only_metadata(harness, certificate, capsys):
    import grp

    module, root, _, _ = harness()
    source = certificate()
    args = ['--root', str(root), '--source', str(source), '--host', HOST,
            '--group', grp.getgrgid(os.getgid()).gr_name,
            '--certificate-name', f'{HOST}.crt',
            '--private-key-name', f'{HOST}.key']
    assert module.main(args) == 0
    first = capsys.readouterr()
    result = json.loads(first.out)
    assert set(result) == {'changed', 'fingerprint', 'expires_at'}
    assert result['changed'] is True
    assert first.err == ''
    assert 'PRIVATE KEY' not in first.out
    assert str(source) not in first.out
    assert module.main(args) == 0
    assert json.loads(capsys.readouterr().out) == dict(result, changed=False)


def test_cli_rejects_invalid_source_without_json_or_key_leak(harness, certificate, capsys):
    module, root, _, _ = harness()
    source = certificate(hours=23)
    assert module.main(['--root', str(root), '--source', str(source),
                        '--host', HOST, '--group', str(os.getgid()),
                        '--certificate-name', f'{HOST}.crt',
                        '--private-key-name', f'{HOST}.key']) == 1
    captured = capsys.readouterr()
    assert captured.out == ''
    assert captured.err.strip()
    assert 'PRIVATE KEY' not in captured.err
    assert 'Traceback' not in captured.err
    assert not (root / 'current').exists()


def test_unknown_group_does_not_publish(harness, certificate):
    module, root, sync, _ = harness()
    source = certificate()
    with pytest.raises(module.CertSyncError):
        sync(source, group='cert-sync-no-such-group-9e73c2')
    assert not (root / 'current').exists()


def test_invalid_host_cannot_escape_source_directory(harness, certificate):
    module, root, sync, _ = harness()
    with pytest.raises(module.CertSyncError):
        sync(certificate(), host='../not-an-ip')
    assert not root.exists()


def test_script_entrypoint_help_is_available_without_credentials(openssl):
    assert MODULE_PATH.is_file(), 'The requested certificate sync helper is not implemented'
    result = subprocess.run([sys.executable, '-B', str(MODULE_PATH), '--help'],
                            capture_output=True, text=True)
    assert result.returncode == 0
    assert all(option in result.stdout for option in (
        '--root', '--source', '--host', '--group', '--certificate-name',
        '--private-key-name', '--restart-active',
    ))
