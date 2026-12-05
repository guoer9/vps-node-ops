import importlib.util
from pathlib import Path


ROOT = Path(__file__).parents[1]


def load_firewall_hook():
    path = ROOT / 'ops/install_firewall_hook.py'
    spec = importlib.util.spec_from_file_location('firewall_hook_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ufw_hook_restores_routes_without_running_full_node_restore(tmp_path):
    target = tmp_path / 'after.init'
    target.write_text('#!/bin/sh\nset -e\n')

    load_firewall_hook().install(target)

    content = target.read_text()
    assert '/usr/local/sbin/vpsctl restore-routes >/dev/null' in content
    assert '/usr/local/sbin/vpsctl restore >/dev/null' not in content


def test_ufw_hook_upgrade_replaces_only_its_old_block(tmp_path):
    target = tmp_path / 'after.init'
    target.write_text(
        '#!/bin/sh\nset -e\n\n'
        '# vps-node: restore managed routes after UFW starts\n'
        'if [ "$1" = start ] && [ -f /var/lib/vps-node/state.json ]; then\n'
        '    /usr/local/sbin/vpsctl restore >/dev/null\n'
        'fi\n\n'
        '# operator hook\necho keep-this-hook\n'
    )

    load_firewall_hook().install(target)

    content = target.read_text()
    assert content.count('# vps-node: restore managed routes after UFW starts') == 1
    assert '/usr/local/sbin/vpsctl restore-routes >/dev/null' in content
    assert '/usr/local/sbin/vpsctl restore >/dev/null' not in content
    assert '# operator hook\necho keep-this-hook' in content


def test_boot_restore_unit_uses_boot_safe_mode():
    unit = (ROOT / 'panel/vps-node-restore.service').read_text()

    assert 'ExecStart=/usr/local/sbin/vpsctl restore --boot' in unit


def test_static_guest_service_loads_optional_r2_environment():
    unit = (ROOT / 'panel/vps-guests.service').read_text()

    assert 'EnvironmentFile=-/etc/vps-subscription/r2.env' in unit


def test_tunnel_origin_units_use_a_stable_loopback_listener():
    socket_unit = (ROOT / 'panel/vps-tunnel-origin.socket').read_text()
    service_unit = (ROOT / 'panel/vps-tunnel-origin.service').read_text()
    cloudflared_unit = (ROOT / 'panel/cloudflared.service').read_text()

    assert 'ListenStream=127.0.0.1:2443' in socket_unit
    assert 'ExecStart=/usr/bin/python3 /usr/local/lib/vps-node/tunnel_origin.py' in service_unit
    assert 'User=cloudflared' in cloudflared_unit
    assert 'Type=notify' in cloudflared_unit
    assert 'ConditionPathExists=/etc/vps-node/tunnel-origin-enabled' in cloudflared_unit
    assert 'Requires=vps-tunnel-origin.socket' not in cloudflared_unit
    unit_section, service_section = cloudflared_unit.split('[Service]', 1)
    assert 'LoadCredential=tunnel-token:/etc/cloudflared/tunnel-token' not in unit_section
    assert 'LoadCredential=tunnel-token:/etc/cloudflared/tunnel-token' in service_section
    assert '--token-file=%d/tunnel-token' in cloudflared_unit
    assert 'ExecStart=/usr/local/bin/cloudflared tunnel --no-autoupdate run --token-file=%d/tunnel-token' in cloudflared_unit
    assert '127.0.0.1:2443' not in cloudflared_unit


def test_runtime_installer_copies_tunnel_proxy_and_cloudflared_units():
    import importlib.util

    script = ROOT / 'ops/install_runtime.py'
    spec = importlib.util.spec_from_file_location('install_runtime_under_test', script)
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    commands = installer.install_commands(ROOT)
    installed = {command[-1] for command in commands if command[0] == 'install'}

    assert [
        'install', '-d', '-o', 'root', '-g', 'vps-hysteria', '-m', '0750',
        '/var/lib/vps-node/tls',
    ] in commands
    assert '/usr/local/lib/vps-node/tunnel_origin.py' in installed
    assert '/etc/systemd/system/vps-tunnel-origin.socket' in installed
    assert '/etc/systemd/system/vps-tunnel-origin.service' in installed
    assert '/etc/systemd/system/cloudflared.service' in installed
    assert '/usr/local/lib/vps-node/cert_sync.py' in installed
    assert '/etc/systemd/system/vps-node-hysteria-cert.service' in installed
    assert '/etc/systemd/system/vps-node-hysteria-cert.timer' in installed


def test_runtime_installer_copies_and_enables_daily_backup():
    import importlib.util

    script = ROOT / 'ops/install_runtime.py'
    spec = importlib.util.spec_from_file_location('install_runtime_backup_under_test', script)
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    commands = installer.install_commands(ROOT)
    installed = {command[-1] for command in commands if command[0] == 'install'}

    assert '/usr/local/lib/vps-node/backup.py' in installed
    assert '/etc/systemd/system/vps-node-backup.service' in installed
    assert '/etc/systemd/system/vps-node-backup.timer' in installed
    assert ['systemctl', 'enable', 'vps-node-backup.timer'] in commands
    assert ['systemctl', 'start', 'vps-node-backup.timer'] in commands
    assert ['systemctl', 'enable', 'vps-node-hysteria-cert.timer'] in commands
    assert ['systemctl', 'start', 'vps-node-hysteria-cert.timer'] in commands


def test_runtime_installer_enables_cloudflared_connector_after_install():
    import importlib.util

    script = ROOT / 'ops/install_runtime.py'
    spec = importlib.util.spec_from_file_location('install_runtime_under_test', script)
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)

    assert ['systemctl', 'enable', 'cloudflared.service'] in installer.install_commands(ROOT)


def test_cloudflared_service_is_enabled_for_system_startup():
    unit = (ROOT / 'panel/cloudflared.service').read_text()

    assert '[Install]' in unit
    assert 'WantedBy=multi-user.target' in unit
