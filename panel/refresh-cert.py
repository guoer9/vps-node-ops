from pathlib import Path
from subprocess import DEVNULL, check_output, run
import sys

sys.path.insert(0, '/usr/local/lib/vps-node')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ops'))
from node_target import load_node_target

SERVICE = 'vps-hysteria.service'
HOST = load_node_target()['node']['ipv4']
STORE = Path('/var/lib/vps-subscription/data/caddy/certificates')
SOURCE = STORE / 'acme-v02.api.letsencrypt.org-directory' / HOST
LOADED = Path('/run/credentials') / SERVICE / 'tls.crt'


def main():
    if run(['systemctl', 'is-active', '--quiet', SERVICE]).returncode:
        return
    cert = SOURCE / (HOST + '.crt')
    if cert.read_bytes() == LOADED.read_bytes():
        return
    run(['openssl', 'x509', '-in', cert, '-noout', '-checkend', '86400'],
        stdout=DEVNULL, check=True)
    matched = check_output(['openssl', 'x509', '-in', cert, '-noout', '-checkip', HOST], text=True)
    if 'does match certificate' not in matched:
        raise ValueError('Subscription certificate does not match the VPS IP')
    cert_public_key = check_output(['openssl', 'x509', '-in', cert, '-noout', '-pubkey'])
    key_public_key = check_output(['openssl', 'pkey', '-in', SOURCE / (HOST + '.key'), '-pubout'])
    if cert_public_key != key_public_key:
        raise ValueError('Subscription certificate and key do not match')
    run(['systemctl', 'try-restart', SERVICE], check=True)


if __name__ == '__main__':
    main()
