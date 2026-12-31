import hashlib
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'plugin.video.elementum', 'resources', 'lib'))

from elementum_py.core import Metainfo, bencode
from elementum_py.engine import TorrentEngine
from elementum_py import peers

PIECE = 16384


def build_torrent(payload, name='video.mp4'):
    pieces = b''.join(hashlib.sha1(payload[offset:offset + PIECE]).digest()
                      for offset in range(0, len(payload), PIECE))
    info = {b'name': name.encode(), b'piece length': PIECE, b'pieces': pieces, b'length': len(payload)}
    return bencode({b'announce': b'udp://tracker.example:80/announce', b'info': info})


class PexPayloadTest(unittest.TestCase):
    class FakePeer:
        def __init__(self, address, encrypted=False, closed=False):
            self.address = address
            self.encrypted = encrypted
            self.closed = closed

    def test_builds_bep11_dictionary(self):
        from elementum_py.core import bdecode
        first = self.FakePeer(('1.2.3.4', 6881))
        second = self.FakePeer(('2001:db8::1', 6882), encrypted=True)
        payload = peers.pex_payload([first, second, first])
        decoded = bdecode(payload, strict=False)
        self.assertEqual(len(decoded[b'added']), 6)
        self.assertEqual(decoded[b'added'], bytes([1, 2, 3, 4]) + (6881).to_bytes(2, 'big'))
        self.assertEqual(len(decoded[b'added6']), 18)
        self.assertEqual(decoded[b'added.f'], b'\x01')       # plaintext flag

    def test_skips_closed_and_self(self):
        first = self.FakePeer(('1.2.3.4', 6881))
        closed = self.FakePeer(('5.6.7.8', 6882), closed=True)
        self.assertIsNone(peers.pex_payload([closed]))
        payload = peers.pex_payload([first, closed], exclude=first)
        self.assertIsNone(payload)
        payload = peers.pex_payload([first, closed], exclude=closed)
        self.assertIsNotNone(payload)

    def test_encryption_flag_is_reported(self):
        from elementum_py.core import bdecode
        payload = peers.pex_payload([self.FakePeer(('1.2.3.4', 6881), encrypted=True)])
        self.assertEqual(bdecode(payload, strict=False)[b'added.f'], b'\x02')


class LocalCopyTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix='elementum-test-')
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.payload = os.urandom(PIECE * 3 + 100)
        self.meta = Metainfo(build_torrent(self.payload))
        self.engine = TorrentEngine(self.folder, lambda key: '')
        self.addCleanup(self.engine.stop)

    def _pieces_dir(self):
        directory = os.path.join(self.folder, 'pieces')
        os.makedirs(directory, exist_ok=True)
        return directory

    def test_incomplete_cache_is_not_a_local_copy(self):
        self.assertFalse(self.engine.local_pieces(self.meta, self.folder, 0, lambda: 100))

    def test_verified_cache_plays_without_peers(self):
        directory = self._pieces_dir()
        for index in range(len(self.payload) // PIECE + 1):
            data = self.payload[index * PIECE:(index + 1) * PIECE]
            with open(os.path.join(directory, str(index) + '.piece'), 'wb') as handle:
                handle.write(data)
        self.assertTrue(self.engine.local_pieces(self.meta, self.folder, 0, lambda: 100))

    def test_corrupt_cache_is_rejected(self):
        directory = self._pieces_dir()
        for index in range(len(self.payload) // PIECE + 1):
            data = bytearray(self.payload[index * PIECE:(index + 1) * PIECE])
            if index == 1:
                data[0] ^= 0xFF
            with open(os.path.join(directory, str(index) + '.piece'), 'wb') as handle:
                handle.write(bytes(data))
        self.assertFalse(self.engine.local_pieces(self.meta, self.folder, 0, lambda: 100))

    def test_no_budget_means_no_scan(self):
        self.assertFalse(self.engine.local_pieces(self.meta, self.folder, 0, lambda: 0))


if __name__ == '__main__':
    unittest.main()
