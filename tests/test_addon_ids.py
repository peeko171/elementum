import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] /
                         'plugin.video.elementum' / 'resources' / 'lib'))

from elementum_py.backend import Backend
from elementum_py.catalog import plugin_url


class AddonIdTest(unittest.TestCase):
    class Kodi:
        def addons(self):
            return [
                {'addonid': 'script.elementum.burst', 'enabled': True},
                {'addonid': 'peeko171.burst', 'enabled': True},
                {'addonid': 'peeko171.other', 'enabled': True},
            ]

    def test_search_uses_only_peeko171_burst(self):
        backend = Backend.__new__(Backend)
        backend.kodi = self.Kodi()
        self.assertEqual([addon['addonid'] for addon in backend.providers()], ['peeko171.burst'])

    def test_plugin_urls_target_peeko171_elementum(self):
        self.assertEqual(plugin_url('/search'), 'plugin://peeko171.elementum/search')


if __name__ == '__main__':
    unittest.main()
