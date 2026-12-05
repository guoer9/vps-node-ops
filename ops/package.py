#!/usr/bin/env python3
"""Package committed source and SHA256 hashes; runtime secrets never enter releases."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

if __package__:
    from .node_target import runtime_node_config
else:
    from node_target import runtime_node_config


RELEASE_SUFFIXES = {
    '.py', '.html', '.js', '.css', '.rs', '.conf', '.caddy', '.service', '.socket', '.timer',
}
LOCAL_ONLY_FILES = {'ops/connect.py'}
RETIRED_FILES = {
    'panel/apps-template.html',
    'panel/panel-routes.caddy',
    'panel/refresh-cert.py',
    'panel/software-guide.html',
    'panel/software-routes.caddy',
    'panel/software_update.py',
    'panel/vps-hysteria.service',
    'panel/vps-hysteria-cert.service',
    'panel/vps-hysteria-cert.timer',
    'panel/vps-software-update.service',
    'panel/vps-software-update.timer',
}


def include_in_release(name):
    return name not in LOCAL_ONLY_FILES and name not in RETIRED_FILES and (
        Path(name).suffix in RELEASE_SUFFIXES or name == 'ops/node-target.json'
    )


def bundle_file_content(name, content):
    if name != 'ops/node-target.json':
        return content
    target = json.loads(content)
    runtime_target = runtime_node_config(target)
    return (json.dumps(runtime_target, indent=2, ensure_ascii=False) + '\n').encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('version')
    parser.add_argument('--output', type=Path, default=Path('output/releases'))
    args = parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}', args.version):
        raise SystemExit('invalid version')
    root = Path(__file__).resolve().parents[1]
    def git(*arguments):
        return subprocess.check_output(['git', *arguments], cwd=root)
    commit = git('rev-parse', 'HEAD').decode().strip()
    names = git('ls-tree', '-r', '--name-only', commit, '--', 'panel', 'ops').decode().splitlines()
    files = {}
    for name in sorted(names):
        if include_in_release(name):
            content = git('show', f'{commit}:{name}')
            files[name] = bundle_file_content(name, content)
    manifest = {'version': args.version, 'git_commit': commit,
                'files': {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}
    files['manifest.json'] = (json.dumps(manifest, indent=2) + '\n').encode()
    args.output.mkdir(parents=True, exist_ok=True)
    destination = args.output / (args.version + '.tar.gz')
    if destination.exists():
        raise SystemExit('release bundle already exists')
    with tarfile.open(destination, 'x:gz') as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(data))
    print(json.dumps({'bundle': str(destination.resolve()),
                      'sha256': hashlib.sha256(destination.read_bytes()).hexdigest(),
                      'files': len(manifest['files']), 'git_commit': commit}))


if __name__ == '__main__':
    main()
