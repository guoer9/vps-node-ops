import importlib
from pathlib import Path

import pytest


def probe_module():
    return importlib.import_module('ops.probe_mihomo')


def test_hysteria_canary_probe_uses_private_auth_and_salamander_files(tmp_path):
    probe = probe_module()
    auth_file = tmp_path / 'canary.auth'
    obfs_file = tmp_path / 'salamander.password'
    auth_file.write_text('guest-id:guest-secret\n')
    obfs_file.write_text('private-obfs-secret\n')

    proxy = probe.build_proxy(
        'hysteria', 29443, hysteria_auth_file=auth_file,
        salamander_password_file=obfs_file,
    )

    assert proxy['password'] == 'guest-id:guest-secret'
    assert proxy['obfs'] == 'salamander'
    assert proxy['obfs-password'] == 'private-obfs-secret'
    assert proxy['skip-cert-verify'] is False


def test_hysteria_probe_keeps_server_json_auth_compatibility(tmp_path):
    probe = probe_module()
    credentials = tmp_path / 'hysteria-server.json'
    credentials.write_text('{"auth":{"userpass":{"mac":"legacy-secret"}}}')

    proxy = probe.build_proxy('hysteria', 28443, credentials)

    assert proxy['password'] == 'mac:legacy-secret'
    assert proxy['skip-cert-verify'] is False
    assert 'obfs' not in proxy


def test_hysteria_canary_probe_rejects_invalid_obfs_password_file(tmp_path):
    probe = probe_module()
    auth_file = tmp_path / 'canary.auth'
    obfs_file = tmp_path / 'salamander.password'
    auth_file.write_text('guest-id:guest-secret')
    obfs_file.write_text('')

    with pytest.raises(probe.probe.ProbeError, match='obfs_credentials'):
        probe.build_proxy(
            'hysteria', 29443, hysteria_auth_file=auth_file,
            salamander_password_file=obfs_file,
        )


def test_salamander_probe_option_is_rejected_for_non_hysteria(tmp_path):
    probe = probe_module()
    obfs_file = tmp_path / 'salamander.password'
    obfs_file.write_text('private-obfs-secret')

    with pytest.raises(probe.probe.ProbeError, match='hysteria_options_kind'):
        probe.build_proxy(
            'ss', 8400, salamander_password_file=obfs_file,
        )
