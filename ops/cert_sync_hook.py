#!/usr/bin/env python3
"""Run the managed Hysteria TLS sync immediately after Certbot renewal."""

import subprocess


if __name__ == '__main__':
    subprocess.run(
        ['systemctl', 'start', 'vps-node-hysteria-cert.service'],
        check=True,
    )
