import importlib.util
import subprocess
from pathlib import Path


def module():
    path = Path(__file__).parents[1] / 'ops/install_ssh_hardening.py'
    spec = importlib.util.spec_from_file_location('ssh_hardening', path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def test_install_validates_and_reloads_atomically(tmp_path, monkeypatch):
    hardening = module()
    target = tmp_path / 'sshd_config.d' / '99-vps-node-hardening.conf'
    calls = []

    def run(args, **kwargs):
        calls.append((list(args), kwargs))
        return subprocess.CompletedProcess(args, 0, '', '')

    monkeypatch.setattr(hardening.subprocess, 'run', run)
    result = hardening.install(target=target, sshd='/tmp/sshd', reload_unit='ssh-test')

    assert result == {'changed': True, 'reloaded': True}
    assert target.read_text() == hardening.DROPIN
    assert calls[0][0] == ['/tmp/sshd', '-t']
    assert calls[1][0] == ['systemctl', 'reload', 'ssh-test']


def test_existing_dropin_is_not_reloaded_again(tmp_path, monkeypatch):
    hardening = module()
    target = tmp_path / 'sshd_config.d' / '99-vps-node-hardening.conf'
    target.parent.mkdir()
    target.write_text(hardening.DROPIN)
    calls = []
    monkeypatch.setattr(hardening, 'validate', lambda sshd: calls.append(sshd))

    assert hardening.install(target=target, sshd='/tmp/sshd') == {
        'changed': False, 'reloaded': False,
    }
    assert calls == ['/tmp/sshd']
