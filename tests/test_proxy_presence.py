"""Exercise the production Rust port mapper without Cargo dependencies.

Run with ``python3 tests/test_proxy_presence.py`` (or pytest). Set RUSTC to
the compiler path if it is not on PATH. Each probe is a fresh process so the
production OnceLock values cannot leak between environment configurations.
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


def mapping_harness():
    source = (Path(__file__).resolve().parents[1] / 'panel/proxy-presence.rs').read_text()
    # Compile the actual mapping and port initialization, not a Python model.
    declarations = '\n'.join(re.findall(r'^static \w+: OnceLock<u16> = .*;$', source, re.M))
    mapper = source[source.index('fn device_id('):source.index('\npub(super) fn start()')]
    guest_init = re.search(
        r'    if let Ok\(port\) = std::env::var\("VPS_PRESENCE_PORT"\).*?\n    }',
        source, re.S,
    ).group()
    return f'''use std::sync::OnceLock;
{declarations}
{mapper}
fn main() {{
{guest_init}
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = args[1].parse().unwrap();
    let user = if args[2] == "-" {{ None }} else {{ Some(args[2].as_str()) }};
    println!("{{}}", device_id(port, user).unwrap_or("-"));
}}
'''


class ProxyPresenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = os.environ.get('RUSTC') or shutil.which('rustc')
        if not compiler:
            raise unittest.SkipTest('rustc is required; set RUSTC or run on the build host')
        temporary = tempfile.TemporaryDirectory(prefix='proxy-presence-test-')
        cls.addClassCleanup(temporary.cleanup)
        source = Path(temporary.name) / 'mapping.rs'
        source.write_text(mapping_harness())
        cls.binary = Path(temporary.name) / 'mapping'
        result = subprocess.run(
            [compiler, '--edition=2024', str(source), '-o', str(cls.binary)],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode:
            raise AssertionError(f'Rust mapping harness failed to compile:\n{result.stderr}')

    def assert_mapping(self, port, user, expected, *, offset=None, guest=None):
        env = os.environ.copy()
        env.pop('VPS_PUBLIC_PORT_OFFSET', None)
        env.pop('VPS_PRESENCE_PORT', None)
        if offset is not None:
            env['VPS_PUBLIC_PORT_OFFSET'] = str(offset)
        if guest is not None:
            env['VPS_PRESENCE_PORT'] = str(guest)
        result = subprocess.run(
            [str(self.binary), str(port), user if user is not None else '-'],
            env=env, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), expected if expected is not None else '-')

    def test_legacy_ports_without_offset(self):
        for offset in (None, 0):
            for user in ('mac', 'phone', 'spare'):
                with self.subTest(offset=offset, user=user):
                    self.assert_mapping(8388, user, user, offset=offset)
            self.assert_mapping(8389, None, 'shadowrocket', offset=offset)

    def test_first_release_backend_ports(self):
        for user in ('mac', 'phone', 'spare'):
            with self.subTest(user=user):
                self.assert_mapping(18388, user, user, offset=10000)
        self.assert_mapping(18389, None, 'shadowrocket', offset=10000)

    def test_later_release_slots(self):
        for offset, port in ((11000, 19388), (29000, 37388)):
            for user in ('mac', 'phone', 'spare'):
                with self.subTest(offset=offset, user=user):
                    self.assert_mapping(port, user, user, offset=offset)
            self.assert_mapping(port + 1, None, 'shadowrocket', offset=offset)

    def test_wrong_port_or_identity_is_not_attributed(self):
        for port, user in ((8388, 'mac'), (8389, None), (18388, None),
                           (18388, 'unknown'), (18389, 'mac'), (18390, 'phone')):
            with self.subTest(port=port, user=user):
                self.assert_mapping(port, user, None, offset=10000)
        self.assert_mapping(18388, 'mac', None)

    def test_subtraction_does_not_underflow_or_wrap(self):
        self.assert_mapping(8388, 'mac', None, offset=10000)
        # Wrapping 8387 - 65535 in u16 would incorrectly become 8388.
        self.assert_mapping(8387, 'mac', None, offset=65535)
        self.assert_mapping(0, None, None, offset=10000)
        self.assert_mapping(65535, 'mac', 'mac', offset=57147)

    def test_invalid_offset_defaults_to_legacy_mapping(self):
        for offset in ('', 'invalid', '-1', '65536', '100000000000000000000', ' 10000 '):
            with self.subTest(offset=offset):
                self.assert_mapping(8388, 'mac', 'mac', offset=offset)
                self.assert_mapping(18388, 'mac', None, offset=offset)

    def test_guest_matches_raw_backend_port(self):
        for port, offset in ((8400, None), (18400, 10000), (19400, 11000)):
            with self.subTest(port=port, offset=offset):
                self.assert_mapping(port, None, 'guest', offset=offset, guest=port)

    def test_guest_lookup_precedes_subtraction(self):
        self.assert_mapping(8400, None, 'guest', offset=10000, guest=8400)
        self.assert_mapping(18389, None, 'guest', offset=10000, guest=18389)

    def test_guest_port_is_not_normalized(self):
        self.assert_mapping(18400, None, None, offset=10000, guest=8400)
        self.assert_mapping(18400, 'mac', None, offset=10000, guest=18400)

    def test_invalid_or_missing_guest_port_does_not_match(self):
        for guest in (None, '', 'invalid', '-1', '65536'):
            with self.subTest(guest=guest):
                self.assert_mapping(18400, None, None, offset=10000, guest=guest)


if __name__ == '__main__':
    unittest.main()
