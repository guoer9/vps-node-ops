#!/usr/bin/env python3
"""Observe all proxy generations without resetting the panel's billing cursors.

Run as root: python3 ops/observe.py [--root /var/lib/vps-node] [--once].
The root is the node state directory, not a filesystem prefix. Registry paths
are read verbatim. /online and /traffic are read without clearing counters.
The OUTPUT owner bypass must keep root's 127.0.0.1:19093 on legacy Hysteria.
quicEndpoints publishes loopback metrics ports allocated by node.py, using its
19094 kick alias for legacy while root sampling stays on 19093. Unavailable
endpoints remain kick targets unless systemd confirms inactive/failed;
historical billing cursors are retained either way.

collect() returns the same snapshot written atomically to observed.json (0640,
group vpssub when installed). observer-cursors.json (0600) is saved first and
retains retired sources. Guest bootId is a persistent billing identity, seeded
from the read-only accounts DB or legacy usage; it is not the current worker PID.
Timestamps are integer Unix seconds. Failed metrics contribute no live sessions;
presence older than 20 seconds contributes no live connections. Historical byte
totals and lastSeen survive missing sources. No credentials or payloads are logged.
"""

import argparse
import fcntl
import grp
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time


ROOT = Path('/var/lib/vps-node')
RELEASES = Path('/opt/vps-node/releases')
VPSCTL = Path('/usr/local/sbin/vpsctl')
LEGACY_ROOT = Path('/var/lib/vps-guests')
KEY_FILE = Path('/etc/vps-hysteria/api-key')
PRESENCE_SECONDS = 20
QUIC_METRICS_PORTS = {19093} | {39093 + slot * 10 for slot in range(20)}


def nonnegative(value):
    return type(value) is int and value >= 0


def read_json(path):
    """A missing or partially written source is an unavailable sample."""
    try:
        value = json.loads(Path(path).read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def atomic_json(path, value, mode, gid=None):
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as output:
            os.fchmod(output.fileno(), mode)
            if gid is not None:
                os.fchown(output.fileno(), -1, gid)
            json.dump(value, output, separators=(',', ':'), sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def process_identity(unit, proc_root=Path('/proc')):
    """PID start ticks plus host boot ID avoid PID reuse, with a safe fallback."""
    try:
        result = subprocess.run(
            ['systemctl', 'show', unit, '--property=MainPID', '--value'],
            capture_output=True, text=True, timeout=1, check=True,
        )
        pid = int(result.stdout.strip())
        if pid <= 0:
            return None
        stat = (proc_root / str(pid) / 'stat').read_text()
        start = stat[stat.rfind(')') + 2:].split()[19]
        boot = (proc_root / 'sys/kernel/random/boot_id').read_text().strip()
        return f'{boot}:{pid}:{start}' if boot else None
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


def service_stopped(unit):
    """Only an explicit terminal state proves an unreachable target is dead."""
    try:
        result = subprocess.run(
            ['systemctl', 'show', unit, '--property=ActiveState', '--value'],
            capture_output=True, text=True, timeout=1, check=True,
        )
        return result.stdout.strip() in ('inactive', 'failed')
    except (OSError, subprocess.SubprocessError):
        return False


def advance(cursor, sample, reset=False):
    """Persist a high water total and the raw counters for one source/user."""
    old = cursor.get('raw', {'tx': 0, 'rx': 0})
    reset = reset or any(sample[k] < old[k] for k in ('tx', 'rx'))
    totals = cursor.setdefault('total', {'tx': 0, 'rx': 0})
    for key in ('tx', 'rx'):
        totals[key] += sample[key] if reset else sample[key] - old[key]
    cursor['raw'] = {key: sample[key] for key in ('tx', 'rx')}


def presence(paths, previous, now):
    """Retain last-seen history, but never retain live connection counts."""
    devices = {name: {'tcpConnections': 0, 'lastSeen': row.get('lastSeen')}
               for name, row in previous.get('devices', {}).items()}
    updated = previous.get('updated', 0)
    for path in sorted(set(paths)):
        snapshot = read_json(path)
        stamp, states = snapshot.get('updated'), snapshot.get('devices')
        if not nonnegative(stamp) or stamp > now or not isinstance(states, dict):
            continue
        updated = max(updated, stamp)
        for name, state in states.items():
            if not isinstance(state, dict):
                continue
            device = devices.setdefault(name, {'tcpConnections': 0, 'lastSeen': None})
            seen = state.get('lastSeen')
            if nonnegative(seen) and seen <= now:
                device['lastSeen'] = max(device['lastSeen'] or 0, seen) or None
            connections = state.get('tcpConnections')
            if now - stamp <= PRESENCE_SECONDS and nonnegative(connections):
                device['tcpConnections'] += connections
    return {'updated': updated, 'devices': devices}


class Observer:
    def __init__(self, root=ROOT, *, key_file=KEY_FILE, legacy_root=LEGACY_ROOT,
                 releases=RELEASES):
        self.root = Path(root)
        self.key_file = Path(key_file)
        self.legacy_root = Path(legacy_root)
        self.releases = Path(releases)

    def xray_endpoints(self):
        state = read_json(self.root / 'state.json')
        releases = state.get('releases', {})
        records = dict(releases) if isinstance(releases, dict) else {}
        for path in sorted(self.root.glob('*.candidate.json')):
            records.setdefault(path.name.removesuffix('.candidate.json'), read_json(path))

        endpoints = {}
        for version, record in records.items():
            vless = record.get('vless') if isinstance(record, dict) else None
            if (not isinstance(version, str)
                    or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}', version)
                    or not isinstance(record, dict) or not isinstance(vless, dict)
                    or not vless.get('enabled')):
                continue
            ports = record.get('ports', {})
            api_port = ports.get('xray_api') if isinstance(ports, dict) else None
            if type(api_port) is not int or not 1 <= api_port <= 65535:
                continue
            endpoints[version] = {
                'api_port': api_port,
                'binary': self.releases / version / 'bin' / 'vps-xray',
                'unit': f'vps-node-xray-{version}.service',
            }
        return endpoints

    @staticmethod
    def xray_samples(output):
        payload = json.loads(output)
        if not isinstance(payload, dict):
            raise ValueError('invalid Xray stats response')
        records = payload.get('stat', [])
        if records is None:
            return {}
        if not isinstance(records, list):
            raise ValueError('invalid Xray stats response')
        samples = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            name = record.get('name')
            if not isinstance(name, str):
                continue
            parts = name.split('>>>')
            if (len(parts) != 4 or parts[0] != 'user' or parts[2] != 'traffic'
                    or parts[3] not in ('uplink', 'downlink')):
                continue
            value = record.get('value')
            if type(value) is int and value >= 0:
                counter = value
            elif isinstance(value, str) and re.fullmatch(r'\d+', value):
                counter = int(value)
            else:
                continue
            account = samples.setdefault(parts[1], {'tx': 0, 'rx': 0})
            account['tx' if parts[3] == 'uplink' else 'rx'] += counter
        return samples

    def observe_xray(self, cursors, endpoints, now):
        for version, endpoint in sorted(endpoints.items()):
            before = process_identity(endpoint['unit'])
            try:
                result = subprocess.run(
                    [str(endpoint['binary']), 'api', 'statsquery',
                     f"--server=127.0.0.1:{endpoint['api_port']}", '-pattern', 'user>>>'],
                    capture_output=True, text=True, timeout=2, check=True,
                )
                samples = self.xray_samples(result.stdout)
            except (OSError, ValueError, TypeError, subprocess.SubprocessError):
                continue
            after = process_identity(endpoint['unit'])
            if before and after and before != after:
                continue

            source = cursors['xraySources'].setdefault(
                version, {'identity': None, 'updated': 0, 'users': {}},
            )
            identity = after or before
            reset = bool(identity and source.get('identity') and identity != source['identity'])
            if reset:
                for user in source['users'].values():
                    user['raw'] = {'tx': 0, 'rx': 0}
            if identity:
                source['identity'] = identity
            source['updated'] = now
            for account_id, sample in samples.items():
                advance(source['users'].setdefault(account_id, {}), sample)

        totals = {}
        for source in cursors['xraySources'].values():
            for account_id, user in source['users'].items():
                total = totals.setdefault(account_id, {'tx': 0, 'rx': 0, 'updated': 0})
                for kind in ('tx', 'rx'):
                    total[kind] += user['total'][kind]
                total['updated'] = max(total['updated'], source.get('updated', 0))
        return {account_id: total for account_id, total in totals.items() if total['updated']}

    def sync_xray_accounts(self):
        if not self.xray_endpoints():
            return
        subprocess.run(
            [str(VPSCTL), 'sync-vless'],
            capture_output=True, text=True, timeout=30, check=True,
        )

    def sources(self):
        state = read_json(self.root / 'state.json')
        releases = state.get('releases', {})
        releases = releases if isinstance(releases, dict) else {}
        records = list(sorted(releases.items()))
        records.extend((p.name.removesuffix('.candidate.json'), read_json(p))
                       for p in sorted(self.root.glob('*.candidate.json')))
        endpoints = {19093: 'vps-hysteria.service'}
        for version, record in records:
            if not isinstance(record, dict):
                continue
            hysteria = record.get('hysteria')
            if isinstance(hysteria, dict) and hysteria.get('enabled') is False:
                continue
            ports = record.get('ports', {})
            port = ports.get('metrics') if isinstance(ports, dict) else None
            if type(port) is int and port in QUIC_METRICS_PORTS:
                endpoints.setdefault(port, f'vps-node-hysteria-{version}.service')
        workers = {}
        for account, rows in read_json(self.root / 'workers.json').items():
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for kind in ('usage', 'presence'):
                    path = row.get(kind)
                    if isinstance(path, str) and path:
                        workers.setdefault(account, {'usage': set(), 'presence': set()})[kind].add(path)
        # Existing deployments can be observed before adoption creates workers.json.
        for kind in ('usage', 'presence'):
            for path in self.legacy_root.glob('*.' + kind):
                workers.setdefault(path.stem, {'usage': set(), 'presence': set()})[kind].add(str(path))
        return endpoints, workers

    def baselines(self):
        path = self.legacy_root / 'accounts.sqlite3'
        if not path.exists():
            return {}
        try:
            with sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=1) as db:
                rows = db.execute('SELECT account_id, boot_id, tx, rx FROM usage_cursors').fetchall()
            return {account: {'bootId': boot, 'tx': tx, 'rx': rx}
                    for account, boot, tx, rx in rows
                    if isinstance(boot, str) and boot and nonnegative(tx) and nonnegative(rx)}
        except sqlite3.Error:
            # Silently ignoring a migration baseline could bill all old bytes again.
            raise ValueError('billing baseline unavailable') from None

    def cursors(self):
        path = self.root / 'observer-cursors.json'
        if not path.exists():
            return {'version': 1, 'guestSources': {}, 'guestAccounts': {},
                    'quicSources': {}, 'guestPresence': {}, 'xraySources': {}}
        value = read_json(path)
        if value.get('version') != 1 or any(not isinstance(value.get(key), dict) for key in (
                'guestSources', 'guestAccounts', 'quicSources', 'guestPresence')):
            raise ValueError('invalid observer cursors')
        value.pop('personalPresence', None)
        value.setdefault('xraySources', {})
        if not isinstance(value['xraySources'], dict):
            raise ValueError('invalid observer cursors')
        return value

    def metrics(self, port, path, key):
        if not key:
            return None
        connection = HTTPConnection('127.0.0.1', port, timeout=1)
        try:
            connection.request('GET', path, headers={'Authorization': key})
            response = connection.getresponse()
            if response.status != 200:
                return None
            payload = json.load(response)
            return payload if isinstance(payload, dict) else None
        except (OSError, HTTPException, ValueError):
            return None
        finally:
            connection.close()

    def observe_quic(self, cursors, endpoints):
        try:
            key = self.key_file.read_text().strip()
        except OSError:
            key = ''
        kick_endpoints = []
        for port, unit in sorted(endpoints.items()):
            before = process_identity(unit) if key else None
            traffic = self.metrics(port, '/traffic', key)
            identity = process_identity(unit) if traffic is not None else None
            # Do not label an old response with a process that restarted in flight.
            if before and identity and before != identity:
                traffic = None
            if traffic is not None:
                samples = {name: row for name, row in traffic.items()
                           if isinstance(row, dict) and nonnegative(row.get('tx')) and nonnegative(row.get('rx'))}
                source = cursors['quicSources'].setdefault(str(port), {'identity': None, 'users': {}})
                reset = bool(identity and source['identity'] and identity != source['identity'])
                # A lower counter is a fallback signal for an entire server restart.
                reset = reset or any(
                    name in source['users'] and any(row[k] < source['users'][name]['raw'][k]
                                                   for k in ('tx', 'rx'))
                    for name, row in samples.items())
                if reset:
                    for user in source['users'].values():
                        user['raw'] = {'tx': 0, 'rx': 0}
                if identity:
                    source['identity'] = identity
                for name, sample in samples.items():
                    advance(source['users'].setdefault(name, {}), sample)
            online = self.metrics(port, '/online', key)
            # Failed HTTP alone cannot prove that authenticated sessions are gone.
            if traffic is not None or online is not None or not service_stopped(unit):
                kick_endpoints.append(19094 if port == 19093 else port)
        totals = {}
        for source in cursors['quicSources'].values():
            for name, user in source['users'].items():
                total = totals.setdefault(name, {'tx': 0, 'rx': 0})
                for kind in ('tx', 'rx'):
                    total[kind] += user['total'][kind]
        return totals, kick_endpoints

    def observe_guests(self, cursors, workers, now):
        baselines = self.baselines()
        for account, paths in sorted(workers.items()):
            samples = {}
            # Prefer the legacy identity even if workers.json lists new workers first.
            ordered = sorted(paths['usage'], key=lambda p: (Path(p).parent != self.legacy_root, p))
            for path in ordered:
                sample = read_json(path)
                if (isinstance(sample.get('bootId'), str) and sample['bootId']
                        and all(nonnegative(sample.get(k)) for k in ('tx', 'rx', 'updated'))
                        and sample['updated'] <= now):
                    samples[str(Path(path).resolve())] = sample
            if account not in cursors['guestAccounts'] and samples:
                first = next(iter(samples.values()))
                baseline = baselines.get(account)
                base = {'tx': 0, 'rx': 0}
                if baseline:
                    matching = next((s for s in samples.values() if s['bootId'] == baseline['bootId']), None)
                    base = {k: max(0, baseline[k] - (matching[k] if matching else 0)) for k in ('tx', 'rx')}
                cursors['guestAccounts'][account] = {
                    'bootId': (baseline or first)['bootId'], 'base': base, 'updated': 0}
            for path, sample in samples.items():
                cursor = cursors['guestSources'].setdefault(path, {'account': account})
                if sample['updated'] < cursor.get('updated', 0):
                    continue
                reset = bool(cursor.get('bootId') and sample['bootId'] != cursor['bootId'])
                advance(cursor, sample, reset)
                cursor.update(bootId=sample['bootId'], updated=sample['updated'])
                state = cursors['guestAccounts'][account]
                state['updated'] = max(state['updated'], sample['updated'])
        totals = {account: {'bootId': state['bootId'], **state['base'], 'updated': state['updated']}
                  for account, state in cursors['guestAccounts'].items()}
        for source in cursors['guestSources'].values():
            for kind in ('tx', 'rx'):
                totals[source['account']][kind] += source['total'][kind]
        # Recompute even retired accounts so removed workers cannot stay connected.
        for account in set(workers) | set(cursors['guestPresence']):
            paths = workers.get(account, {}).get('presence', set())
            cursors['guestPresence'][account] = presence(paths, cursors['guestPresence'].get(account, {}), now)
        return totals

    def collect(self, now=None):
        now = int(time.time()) if now is None else int(now)
        self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.root / 'observer.lock', os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            cursors = self.cursors()
            endpoints, workers = self.sources()
            traffic, kick_endpoints = self.observe_quic(cursors, endpoints)
            usage = self.observe_guests(cursors, workers, now)
            xray_traffic = self.observe_xray(cursors, self.xray_endpoints(), now)
            snapshot = {'updated': now, 'quicTraffic': traffic,
                        'quicEndpoints': kick_endpoints,
                        'guestUsage': usage, 'xrayTraffic': xray_traffic,
                        'guestPresence': cursors['guestPresence']}
            try:
                gid = grp.getgrnam('vpssub').gr_gid
            except KeyError:
                gid = None
            atomic_json(self.root / 'observer-cursors.json', cursors, 0o600)
            atomic_json(self.root / 'observed.json', snapshot, 0o640, gid)
            return snapshot


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT, help='node state directory')
    parser.add_argument('--once', action='store_true', help='write one snapshot and exit')
    parser.add_argument('--skip-xray-sync', action='store_true',
                        help='collect counters without reconciling Xray accounts')
    args = parser.parse_args(argv)
    observer = Observer(args.root)
    try:
        while True:
            try:
                observer.collect()
            except (OSError, ValueError, KeyError, TypeError):
                print('observer: collection failed', file=sys.stderr, flush=True)
                if args.once:
                    return 1
            else:
                if not args.skip_xray_sync:
                    try:
                        observer.sync_xray_accounts()
                    except (OSError, subprocess.SubprocessError):
                        print('observer: Xray account sync failed', file=sys.stderr, flush=True)
                        if args.once:
                            return 1
            if args.once:
                return 0
            time.sleep(5)
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
