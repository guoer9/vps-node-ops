#!/usr/bin/env python3
"""Resolve the stable local TCP target for the persisted active WSS release."""

import json
import os
from pathlib import Path
import sys


STATE = Path('/var/lib/vps-node/state.json')
SOCKET_PROXY = '/usr/lib/systemd/systemd-socket-proxyd'


def resolve_origin(state):
    if not isinstance(state, dict):
        raise ValueError('node state is invalid')
    active = state.get('active')
    releases = state.get('releases')
    if not isinstance(active, str) or not active or not isinstance(releases, dict):
        raise ValueError('active WSS release is missing')
    release = releases.get(active)
    if not isinstance(release, dict):
        raise ValueError('active WSS release is missing')
    ports = release.get('ports')
    if not isinstance(ports, dict):
        raise ValueError('active WSS ports are invalid')
    xray_port = ports.get('xray')
    websocket = release.get('websocket')
    if websocket is not None:
        if (not isinstance(websocket, dict) or websocket.get('enabled') is not True
                or websocket.get('transport') != 'ws'):
            raise ValueError('active release does not provide WSS')
        backend = xray_port
    else:
        vless = release.get('vless')
        if (not isinstance(vless, dict) or vless.get('enabled') is not True
                or vless.get('transport') != 'ws'):
            raise ValueError('active release does not provide WSS')
        backend = vless.get('backend')
    if type(backend) is not int or not 1 <= backend <= 65535 or backend != xray_port:
        raise ValueError('active WSS backend is invalid')
    return f'127.0.0.1:{backend}'


def main():
    try:
        origin = resolve_origin(json.loads(STATE.read_text()))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        print('Unable to resolve active WSS origin', file=sys.stderr)
        return 1
    os.execv(SOCKET_PROXY, [SOCKET_PROXY, origin])


if __name__ == '__main__':
    raise SystemExit(main())
