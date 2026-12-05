"""Bootstrap regressions: temporary files, simulated accounts and system calls."""

import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def rig(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        'bootstrap_under_test', Path(__file__).parents[1] / 'ops/bootstrap.py',
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def local_path(value):
        path = Path(value)
        if path.is_absolute() and str(path).startswith(('/etc/', '/var/lib/', '/opt/', '/usr/local/')):
            return tmp_path / str(path).lstrip('/')
        return path

    def write(name, data):
        path = local_path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    passwd = write('/etc/passwd', 'root:x:0:0:root:/root:/bin/sh\n')
    group = write('/etc/group', 'root:x:0:\n')
    for directory in ('/usr/local/sbin', '/etc/sudoers.d', '/etc/systemd/system'):
        local_path(directory).mkdir(parents=True)
    calls, ownership = [], []

    def absent(name):
        raise KeyError(name)

    # These are the only allowed external commands. Unexpected service or
    # network commands fail before they can reach the host.
    def run(args, **kwargs):
        calls.append(args)
        assert kwargs['check']
        if args[0] != 'systemctl':
            assert kwargs['capture_output']
        if args[:2] == ['groupadd', '--system']:
            name = args[2]
            gid = {'vps-hysteria': 994, 'vps-xray': 996,
                   'vpsguests': 1000, 'vpssub': 1001, 'cloudflared': 990}[name]
            group.write_text(group.read_text() + f'{name}:x:{gid}:\n')
        elif args[:2] == ['useradd', '--system']:
            name = args[-1]
            gid = {'vps-hysteria': 994, 'vps-xray': 996,
                   'vpsguests': 1000, 'vpssub': 1001, 'cloudflared': 990}[name]
            uid = {'vps-hysteria': 995, 'vps-xray': 997,
                   'vpsguests': 1002, 'vpssub': 1003, 'cloudflared': 991}[name]
            assert args[3] == name
            passwd.write_text(
                passwd.read_text()
                + f'{name}:x:{uid}:{gid}::/nonexistent:/usr/sbin/nologin\n'
            )
        elif args == ['usermod', '--append', '--groups', 'vpssub', 'vpsguests']:
            assert 'vpsguests:' in passwd.read_text()
            group.write_text(group.read_text().replace('vpssub:x:1001:\n', 'vpssub:x:1001:vpsguests\n'))
        elif args == ['apt-get', 'install', '--yes', 'iptables', 'python3-boto3']:
            pass
        elif args[0] == 'visudo':
            assert args == ['visudo', '-cf', str(local_path('/etc/sudoers.d/vps-node-workers'))]
        elif args == ['systemctl', 'daemon-reload']:
            assert 'vps-xray:x:997:996:' in passwd.read_text()
            assert 'vpsguests:' in passwd.read_text()
            assert 'vpssub:' in passwd.read_text()
        else:
            pytest.fail(f'Unexpected external command: {args[:2]}')
        return subprocess.CompletedProcess(args, 0, '', '')

    def chown(path, uid, gid, **kwargs):
        assert Path(path).is_relative_to(tmp_path)
        assert uid == -1 and kwargs == {'follow_symlinks': False}
        ownership.append((Path(path), gid))

    monkeypatch.setattr(module, 'Path', local_path)
    monkeypatch.setattr(module.subprocess, 'run', run)
    monkeypatch.setattr(module.os, 'chown', chown)
    real_chmod = os.chmod
    monkeypatch.setattr(module.os, 'chmod', lambda path, mode, **kwargs: real_chmod(local_path(path), mode, **kwargs))
    # The implementation imports these modules; keep red tests focused on the
    # missing behavior even before the imports have been added.
    import pwd
    import grp
    monkeypatch.setattr(pwd, 'getpwnam', absent)
    monkeypatch.setattr(grp, 'getgrnam', absent)
    monkeypatch.setattr(module.shutil, 'copy2', lambda source, target: local_path(target).write_text('test executable\n'))
    return SimpleNamespace(module=module, root=tmp_path, path=local_path, write=write,
                           passwd=passwd, group=group, calls=calls, ownership=ownership)


def persistent(rig, gid=994):
    rig.passwd.write_text(f'vps-hysteria:x:995:{gid}::/nonexistent:/usr/sbin/nologin\n')
    rig.group.write_text('vps-hysteria:x:994:\n')


def test_creates_persistent_identity_and_second_run_is_a_noop(rig):
    assert rig.module.ensure_hysteria_identity() == 994
    assert 'vps-hysteria:x:995:994:' in rig.passwd.read_text()
    assert 'vps-hysteria:x:994:' in rig.group.read_text()
    rig.calls.clear()
    assert rig.module.ensure_hysteria_identity() == 994
    assert rig.calls == []


def test_existing_group_only_creates_user(rig):
    rig.group.write_text('vps-hysteria:x:994:\n')
    assert rig.module.ensure_hysteria_identity() == 994
    assert [args[0] for args in rig.calls] == ['useradd']


@pytest.mark.parametrize('kind', ['user', 'group', 'both'])
def test_nss_only_identity_fails_before_any_mutation(rig, monkeypatch, kind):
    import pwd
    import grp
    if kind in ('user', 'both'):
        monkeypatch.setattr(pwd, 'getpwnam', lambda name: SimpleNamespace(pw_uid=62197, pw_gid=62197))
    if kind in ('group', 'both'):
        monkeypatch.setattr(grp, 'getgrnam', lambda name: SimpleNamespace(gr_gid=62197))
    before = (rig.passwd.read_bytes(), rig.group.read_bytes())
    with pytest.raises(RuntimeError, match='NSS.*DynamicUser'):
        rig.module.ensure_hysteria_identity()
    assert (rig.passwd.read_bytes(), rig.group.read_bytes()) == before
    assert rig.calls == rig.ownership == []


def test_primary_group_mismatch_fails_without_rewriting_account(rig):
    persistent(rig, gid=62197)
    before = rig.passwd.read_bytes()
    with pytest.raises(RuntimeError, match='primary group'):
        rig.module.ensure_hysteria_identity()
    assert rig.passwd.read_bytes() == before
    assert rig.calls == []


def test_creates_separate_persistent_xray_identity(rig):
    assert rig.module.ensure_xray_identity() == 996
    assert 'vps-xray:x:997:996:' in rig.passwd.read_text()
    assert 'vps-xray:x:996:' in rig.group.read_text()


def test_cloudflared_installer_verifies_the_download_before_atomic_install(rig, monkeypatch):
    payload = b'pinned cloudflared binary fixture'
    calls = []
    monkeypatch.setattr(rig.module, 'CLOUDFLARED_SHA256', hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(rig.module, 'CLOUDFLARED_URL', 'https://example.invalid/cloudflared')
    monkeypatch.setattr(rig.module.os, 'uname', lambda: SimpleNamespace(machine='x86_64'))
    monkeypatch.setattr(
        rig.module, 'urlopen',
        lambda url, timeout: calls.append((url, timeout)) or io.BytesIO(payload),
    )

    rig.module.ensure_cloudflared()

    binary = rig.path('/usr/local/bin/cloudflared')
    assert binary.read_bytes() == payload
    assert stat.S_IMODE(binary.stat().st_mode) == 0o755
    assert calls == [('https://example.invalid/cloudflared', 30)]
    assert not rig.path('/usr/local/bin/cloudflared.tmp').exists()


def test_cloudflared_installer_rejects_bad_digest_without_replacing_existing_binary(rig, monkeypatch):
    payload = b'tampered cloudflared binary fixture'
    monkeypatch.setattr(rig.module, 'CLOUDFLARED_SHA256', '0' * 64)
    monkeypatch.setattr(rig.module, 'CLOUDFLARED_URL', 'https://example.invalid/cloudflared')
    monkeypatch.setattr(rig.module.os, 'uname', lambda: SimpleNamespace(machine='x86_64'))
    monkeypatch.setattr(rig.module, 'urlopen', lambda *_args, **_kwargs: io.BytesIO(payload))
    binary = rig.write('/usr/local/bin/cloudflared', 'existing binary')

    with pytest.raises(RuntimeError, match='checksum'):
        rig.module.ensure_cloudflared()

    assert binary.read_text() == 'existing binary'
    assert not rig.path('/usr/local/bin/cloudflared.tmp').exists()


def test_cloudflared_installer_rejects_a_symlink_at_the_binary_destination(rig, monkeypatch):
    payload = b'pinned cloudflared binary fixture'
    monkeypatch.setattr(rig.module, 'CLOUDFLARED_SHA256', hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(rig.module.os, 'uname', lambda: SimpleNamespace(machine='x86_64'))
    target = rig.write('/usr/local/bin/operator-binary', payload.decode())
    destination = rig.path('/usr/local/bin/cloudflared')
    destination.symlink_to(target)

    with pytest.raises(RuntimeError, match='symlink'):
        rig.module.ensure_cloudflared()

    assert destination.is_symlink()
    assert target.read_bytes() == payload


@pytest.mark.parametrize('missing', ['user', 'group'])
def test_successful_commands_must_really_persist_the_identity(rig, monkeypatch, missing):
    if missing == 'user':
        rig.group.write_text('vps-hysteria:x:994:\n')
    monkeypatch.setattr(rig.module.subprocess, 'run',
                        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, '', ''))
    with pytest.raises(RuntimeError, match='persistent'):
        rig.module.ensure_hysteria_identity()


def test_repairs_all_tls_generations_and_runtime_json_without_changing_content(rig, capsys):
    tls = rig.path('/var/lib/vps-node/tls')
    files = [rig.write(f'/var/lib/vps-node/tls/{generation}/{name}', 'synthetic secret\n')
             for generation in ('old-generation', 'new-generation')
             for name in ('tls.crt', 'tls.key')]
    files += [rig.write(f'/etc/vps-node/runtime/{version}/hysteria.json', '{"auth":"synthetic secret"}\n')
              for version in ('legacy', 'v2.1.2')]
    unrelated = rig.write('/etc/vps-node/runtime/v2.1.2/shadowsocks.json', '{}\n')
    link = tls / 'current'
    link.symlink_to('new-generation', target_is_directory=True)
    for path in files:
        path.chmod(0o640)

    def snapshot(path):
        info = path.stat()
        return (hashlib.sha256(path.read_bytes()).digest(), info.st_uid,
                stat.S_IMODE(info.st_mode), info.st_ino, info.st_mtime_ns)

    before = {path: snapshot(path) for path in files + [unrelated]}
    rig.module.repair_hysteria_groups(4242)
    assert set(rig.ownership) == {(path, 4242) for path in
                                  [tls, tls / 'old-generation', tls / 'new-generation', *files]}
    assert len(rig.ownership) == len(files) + 3
    assert {path: snapshot(path) for path in before} == before
    assert os.readlink(link) == 'new-generation'
    assert capsys.readouterr() == ('', '')
    assert rig.calls == []


def test_missing_paths_and_matching_groups_need_no_chown(rig):
    rig.module.repair_hysteria_groups(os.getgid())
    rig.write('/var/lib/vps-node/tls/gen/tls.key', 'synthetic secret\n')
    rig.write('/etc/vps-node/runtime/release/hysteria.json', '{}\n')
    rig.module.repair_hysteria_groups(os.getgid())
    assert rig.ownership == []


def test_does_not_follow_tls_or_runtime_symlinks_outside_managed_files(rig):
    target = rig.write('/etc/unrelated/private', 'synthetic secret\n')
    tls = rig.path('/var/lib/vps-node/tls')
    tls.mkdir(parents=True)
    (tls / 'foreign-generation').symlink_to(target.parent, target_is_directory=True)
    runtime = rig.path('/etc/vps-node/runtime/release')
    runtime.mkdir(parents=True)
    (runtime / 'hysteria.json').symlink_to(target)
    rig.module.repair_hysteria_groups(4242)
    assert rig.ownership == [(tls, 4242)]


def test_main_provisions_identity_and_repairs_groups_without_service_actions(rig, monkeypatch, capsys):
    rig.write('/etc/vps-hysteria/server.json', '{"auth":{"userpass":{"fixture":"synthetic secret"}}}')
    runtime = rig.write('/etc/vps-node/runtime/v2.1.2/hysteria.json', '{}\n')
    downloaded = []
    monkeypatch.setattr(rig.module, 'ensure_cloudflared', lambda: downloaded.append(True))
    rig.module.main()
    assert 'vps-hysteria:x:995:994:' in rig.passwd.read_text()
    assert (runtime, 994) in rig.ownership
    assert rig.calls[0][0] == 'groupadd'
    assert rig.calls[1][0] == 'useradd'
    assert [args for args in rig.calls if args[0] == 'systemctl'] == [['systemctl', 'daemon-reload']]
    output = capsys.readouterr()
    assert json.loads(output.out)['services_restarted'] is False
    assert 'synthetic secret' not in output.out + output.err
    assert rig.path('/usr/local/lib/vps-node/install_ssh_hardening.py').exists()
    assert downloaded == [True]
    installed_target = json.loads(
        rig.path('/etc/vps-node/node-target.json').read_text()
    )
    assert set(installed_target) == {'schema_version', 'node'}


def test_main_rejects_active_dynamic_identity_before_installing_files(rig, monkeypatch):
    import pwd
    monkeypatch.setattr(pwd, 'getpwnam', lambda name: SimpleNamespace(pw_uid=62197, pw_gid=62197))
    with pytest.raises(RuntimeError, match='NSS.*DynamicUser'):
        rig.module.main()
    assert rig.calls == rig.ownership == []
    assert not rig.path('/opt/vps-node/releases').exists()


def test_main_bootstraps_hysteria_identity_without_legacy_configuration(rig, monkeypatch, capsys):
    monkeypatch.setattr(rig.module, 'ensure_cloudflared', lambda: None)
    rig.module.main()

    assert 'vps-xray' in rig.passwd.read_text()
    assert 'vpsguests' in rig.passwd.read_text()
    assert 'vpssub' in rig.passwd.read_text()
    assert 'cloudflared:x:991:990:' in rig.passwd.read_text()
    assert 'vps-hysteria' in rig.passwd.read_text()
    assert 'vps-hysteria' in rig.group.read_text()
    assert rig.path('/etc/vps-node/legacy.env').read_text() == ''
    assert [args for args in rig.calls if args[0] == 'systemctl'] == [['systemctl', 'daemon-reload']]
    output = json.loads(capsys.readouterr().out)
    assert output['installed'] is True
    assert output['services_restarted'] is False


def test_main_installs_wss_runtime_dependencies(rig, monkeypatch, capsys):
    monkeypatch.setattr(rig.module, 'ensure_cloudflared', lambda: None)

    rig.module.main()

    assert ['apt-get', 'install', '--yes', 'iptables', 'python3-boto3'] in rig.calls
    assert 'vpssub:x:1001:vpsguests' in rig.group.read_text()
