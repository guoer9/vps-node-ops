"""Fetch official client releases and publish an atomic local download mirror."""

import hashlib
import html
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen


ROOT = Path(os.environ.get('SOFTWARE_ROOT', '/var/lib/vps-subscription/software'))
DOWNLOADS = ROOT / 'downloads'
SITE = ROOT / 'site'
METADATA = ROOT / 'metadata.json'
MAX_ASSET_BYTES = 400 * 1024 * 1024
USER_AGENT = 'vps-subscription-software-mirror/1.0'

REPOSITORIES = {
    'verge': 'clash-verge-rev/clash-verge-rev',
    'android': 'MetaCubeX/ClashMetaForAndroid',
}

ASSET_SPECS = (
    ('Clash Verge', 'Windows x64', 'verge', r'^Clash\.Verge_.*_x64-setup\.exe$'),
    ('Clash Verge', 'Windows ARM64', 'verge', r'^Clash\.Verge_.*_arm64-setup\.exe$'),
    ('Clash Verge', 'macOS Apple Silicon', 'verge', r'^Clash\.Verge_.*_aarch64\.dmg$'),
    ('Clash Verge', 'macOS Intel', 'verge', r'^Clash\.Verge_.*_x64\.dmg$'),
    ('Clash Verge', 'Linux x64 Debian/Ubuntu', 'verge', r'^Clash\.Verge_.*_amd64\.deb$'),
    ('Clash Verge', 'Linux ARM64 Debian/Ubuntu', 'verge', r'^Clash\.Verge_.*_arm64\.deb$'),
    ('Clash Verge', 'Linux x64 Fedora/RHEL', 'verge', r'^Clash\.Verge-.*\.x86_64\.rpm$'),
    ('Clash Meta for Android', 'Android 通用版', 'android', r'^cmfa-.*-universal-release\.apk$'),
    ('Clash Meta for Android', 'Android ARM64', 'android', r'^cmfa-.*-arm64-v8a-release\.apk$'),
)


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def fetch_json(url):
    request = Request(url, headers={'Accept': 'application/vnd.github+json', 'User-Agent': USER_AGENT})
    with urlopen(request, timeout=45) as response:
        return json.load(response)


def latest_release(repository):
    release = fetch_json(f'https://api.github.com/repos/{repository}/releases/latest')
    if not isinstance(release, dict) or not isinstance(release.get('assets'), list):
        raise ValueError(f'invalid release response for {repository}')
    return release


def select_asset(release, pattern):
    matcher = re.compile(pattern)
    matches = [asset for asset in release['assets'] if matcher.fullmatch(asset.get('name', ''))]
    if len(matches) != 1:
        raise ValueError(f'expected one asset matching {pattern}, found {len(matches)}')
    asset = matches[0]
    if not asset.get('browser_download_url', '').startswith('https://github.com/'):
        raise ValueError(f'untrusted asset URL for {asset.get("name", "unknown")}')
    return asset


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def download_asset(asset, previous):
    filename = Path(asset['name']).name
    if filename != asset['name'] or not filename:
        raise ValueError(f'invalid asset filename {asset["name"]!r}')
    destination = DOWNLOADS / filename
    previous_hash = previous.get('sha256') if previous else None
    if (
        previous
        and previous.get('sourceUrl') == asset['browser_download_url']
        and previous.get('size') == asset.get('size')
        and previous_hash
        and destination.is_file()
    ):
        os.chmod(destination, 0o644)
        return {
            **previous,
            'filename': filename,
            'size': destination.stat().st_size,
        }

    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkstemp(prefix=f'.{filename}.', suffix='.part', dir=DOWNLOADS)[1])
    try:
        request = Request(asset['browser_download_url'], headers={'User-Agent': USER_AGENT})
        total = 0
        with urlopen(request, timeout=120) as response, temporary.open('wb') as output:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ASSET_BYTES:
                    raise ValueError(f'asset too large: {filename}')
                output.write(chunk)
        digest = sha256(temporary)
        os.replace(temporary, destination)
        os.chmod(destination, 0o644)
    finally:
        temporary.unlink(missing_ok=True)
    return {
        'filename': filename,
        'size': total,
        'sha256': digest,
        'sourceUrl': asset['browser_download_url'],
    }


def load_json(path, fallback):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError, TypeError):
        return fallback


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f'{path.suffix}.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    os.replace(temporary, path)


def format_size(size):
    value = float(size)
    for unit in ('B', 'KB', 'MB', 'GB'):
        if value < 1000 or unit == 'GB':
            return f'{value:.1f} {unit}' if unit != 'B' else f'{int(value)} B'
        value /= 1000


def asset_row(asset, version):
    filename = html.escape(asset['filename'])
    url = f'/downloads/{quote(asset["filename"])}'
    return (
        '<li class="download-row">'
        f'<div><strong>{html.escape(asset["label"])}</strong>'
        f'<small>{html.escape(version)} · {format_size(asset["size"])} · SHA-256 {html.escape(asset["sha256"])}</small></div>'
        f'<a class="download" href="{url}" download="{filename}">下载</a>'
        '</li>'
    )


def render_page(manifest, status):
    template = Path(__file__).with_name('apps-template.html').read_text()
    releases = manifest.get('releases', {})
    rows = {'verge': [], 'android': []}
    for asset in manifest.get('assets', []):
        release = releases.get(asset['release'], {})
        rows[asset['release']].append(asset_row(asset, release.get('tag', '官方版本')))
    values = {
        'STATUS': html.escape(status),
        'UPDATED': html.escape(manifest.get('updatedAt', '尚未成功同步')),
        'VERGE_ROWS': ''.join(rows['verge']) or '<li class="empty">暂未同步到可用安装包。</li>',
        'ANDROID_ROWS': ''.join(rows['android']) or '<li class="empty">暂未同步到可用安装包。</li>',
    }
    for key, value in values.items():
        template = template.replace(f'@@{key}@@', value)
    return template


def publish_site(manifest, status):
    SITE.mkdir(parents=True, exist_ok=True)
    index = SITE / 'index.html'
    temporary = index.with_suffix('.html.tmp')
    temporary.write_text(render_page(manifest, status))
    os.replace(temporary, index)
    guide = Path(__file__).with_name('software-guide.html')
    if guide.is_file():
        shutil.copyfile(guide, SITE / 'tutorial.html')


def update():
    previous_manifest = load_json(METADATA, {})
    previous_assets = {item.get('sourceUrl'): item for item in previous_manifest.get('assets', [])}
    releases = {}
    assets = []
    for product, label, repository_key, pattern in ASSET_SPECS:
        if repository_key not in releases:
            release = latest_release(REPOSITORIES[repository_key])
            releases[repository_key] = {
                'repository': REPOSITORIES[repository_key],
                'tag': release.get('tag_name', 'unknown'),
                'name': release.get('name', ''),
                'publishedAt': release.get('published_at', ''),
                '_raw': release,
            }
        release_info = releases[repository_key]
        asset = select_asset(release_info['_raw'], pattern)
        record = download_asset(asset, previous_assets.get(asset['browser_download_url']))
        record.update({'product': product, 'label': label, 'release': repository_key})
        assets.append(record)
    releases = {key: {field: value for field, value in info.items() if field != '_raw'} for key, info in releases.items()}
    manifest = {'updatedAt': now_iso(), 'releases': releases, 'assets': assets}
    write_json(METADATA, manifest)
    publish_site(manifest, f'已同步官方版本 · {manifest["updatedAt"]}')
    return manifest


def main():
    try:
        update()
    except Exception as error:
        previous = load_json(METADATA, {'releases': {}, 'assets': []})
        status = f'本次同步失败，继续提供上一版 · {type(error).__name__}: {error}'
        publish_site(previous, status)
        raise


if __name__ == '__main__':
    main()
