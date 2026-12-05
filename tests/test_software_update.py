import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from panel import software_update


class SoftwareUpdateTests(unittest.TestCase):
    def test_select_asset_requires_one_official_github_asset(self):
        release = {
            'assets': [
                {
                    'name': 'Clash.Verge_2.5.10_x64.dmg',
                    'browser_download_url': 'https://github.com/example/release/download/x/file.dmg',
                },
            ],
        }

        asset = software_update.select_asset(release, r'^Clash\.Verge_.*_x64\.dmg$')

        self.assertEqual(asset['name'], 'Clash.Verge_2.5.10_x64.dmg')

    def test_render_page_escapes_status_and_renders_download_metadata(self):
        manifest = {
            'updatedAt': '2026-11-27T00:00:00Z',
            'releases': {'verge': {'tag': 'v2.5.10'}},
            'assets': [{
                'release': 'verge', 'label': 'Windows x64',
                'filename': 'Clash.Verge_2.5.10_x64-setup.exe',
                'size': 123456, 'sha256': 'a' * 64,
                'sourceUrl': 'https://github.com/example/release/download/x/file.exe',
            }],
        }

        with patch.object(software_update.Path, 'read_text', return_value=(
            '<p>@@STATUS@@</p><p>@@UPDATED@@</p><ul>@@VERGE_ROWS@@</ul><ul>@@ANDROID_ROWS@@</ul>'
        )):
            page = software_update.render_page(manifest, '<script>blocked</script>')

        self.assertIn('&lt;script&gt;blocked&lt;/script&gt;', page)
        self.assertIn('Windows x64', page)
        self.assertIn('/downloads/Clash.Verge_2.5.10_x64-setup.exe', page)
        self.assertIn('a' * 64, page)

    def test_download_asset_replaces_file_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'downloads'
            asset = {
                'name': 'client.apk',
                'browser_download_url': 'https://github.com/example/release/download/x/client.apk',
                'size': 5,
            }
            response = type('Response', (), {
                '__enter__': lambda self: self,
                '__exit__': lambda self, *args: None,
                'read': lambda self, size: b'hello' if not getattr(self, 'done', False) and not setattr(self, 'done', True) else b'',
            })()
            with patch.object(software_update, 'DOWNLOADS', destination), patch.object(
                software_update, 'urlopen', return_value=response,
            ):
                result = software_update.download_asset(asset, None)

            self.assertEqual((destination / 'client.apk').read_bytes(), b'hello')
            self.assertEqual(result['size'], 5)
            self.assertEqual(len(result['sha256']), 64)


if __name__ == '__main__':
    unittest.main()
