import json
from pathlib import Path
import subprocess
import sys
import tarfile

from ops import package


ROOT = Path(__file__).resolve().parents[1]


def test_bundle_target_config_drops_ssh_and_cloud_access_data():
    target_path = ROOT / 'ops' / 'node-target.json'
    source = target_path.read_bytes()

    bundled = package.bundle_file_content('ops/node-target.json', source)

    assert json.loads(bundled) == {
        'schema_version': 1,
        'node': json.loads(source)['node'],
    }


def test_local_ssh_connector_is_excluded_from_release_bundles():
    assert not package.include_in_release('ops/connect.py')
    assert package.include_in_release('ops/node.py')
    assert package.include_in_release('panel/vps-tunnel-origin.socket')
    assert package.include_in_release('ops/cert_sync.py')
    assert package.include_in_release('panel/vps-node-hysteria-cert.service')
    assert package.include_in_release('panel/vps-node-hysteria-cert.timer')
    assert not package.include_in_release('panel/vps-hysteria.service')


def test_release_bundle_excludes_retired_routes_and_jobs(tmp_path):
    output = tmp_path / 'releases'
    subprocess.run(
        [sys.executable, str(ROOT / 'ops/package.py'), 'wss-check', '--output', str(output)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    with tarfile.open(output / 'wss-check.tar.gz', 'r:gz') as archive:
        names = set(archive.getnames())
        manifest = json.load(archive.extractfile('manifest.json'))

    assert 'ops/connect.py' not in names
    assert 'panel/vps-hysteria.service' not in names
    for retired_file in package.RETIRED_FILES:
        assert retired_file not in names
        assert retired_file not in manifest['files']
    for runtime_file in (
        'ops/node.py', 'panel/guests.py', 'panel/subscription_publisher.py',
        'ops/cert_sync.py', 'panel/vps-node-hysteria-cert.service',
        'panel/vps-node-hysteria-cert.timer', 'panel/cloudflared.service',
        'panel/vps-tunnel-origin.socket',
    ):
        assert runtime_file in names
        assert runtime_file in manifest['files']
