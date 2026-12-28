"""Unit tests for the standalone BEP 52 metainfo primitives."""

import hashlib
import pathlib
import sys
import unittest

LIB = pathlib.Path(__file__).resolve().parents[1] / "plugin.video.elementum" / "resources" / "lib"
sys.path.insert(0, str(LIB))

from elementum_py.bep52 import V2Metainfo, merkle_root, parse_btmh
from elementum_py.core import bencode, TorrentError


class Bep52Tests(unittest.TestCase):
    def test_parse_sha256_btmh(self):
        digest = bytes(range(32))
        self.assertEqual(parse_btmh("urn:btmh:1220" + digest.hex()), digest)

    def test_reject_unsupported_multihash(self):
        with self.assertRaises(TorrentError):
            parse_btmh("urn:btmh:1114" + ("00" * 20))

    def test_merkle_root(self):
        left = hashlib.sha256(b"left").digest()
        right = hashlib.sha256(b"right").digest()
        self.assertEqual(merkle_root([left, right]), hashlib.sha256(left + right).digest())

    def test_parse_and_verify_single_piece_v2_file(self):
        payload = b"hello v2"
        root_hash = hashlib.sha256(payload).digest()
        info = {
            b"file tree": {
                b"video.bin": {b"": {b"length": len(payload), b"pieces root": root_hash}}
            },
            b"meta version": 2,
            b"name": b"sample",
            b"piece length": 16384,
        }
        torrent = V2Metainfo(bencode({b"info": info}))
        self.assertEqual(torrent.info_hash, hashlib.sha256(bencode(info)).digest())
        self.assertEqual(torrent.files[0]["path"], ("video.bin",))
        self.assertEqual(torrent.verify_piece(0, 0, payload), payload)

    def test_parse_and_verify_piece_layer(self):
        first = b"a" * 16384
        second = b"b" * 16384
        first_hash = hashlib.sha256(first).digest()
        second_hash = hashlib.sha256(second).digest()
        root_hash = hashlib.sha256(first_hash + second_hash).digest()
        info = {
            b"file tree": {
                b"video.bin": {b"": {
                    b"length": len(first) + len(second),
                    b"pieces root": root_hash,
                }}
            },
            b"meta version": 2,
            b"name": b"sample",
            b"piece length": 16384,
        }
        torrent = V2Metainfo(bencode({
            b"info": info,
            b"piece layers": {root_hash: first_hash + second_hash},
        }))
        self.assertEqual(torrent.verify_piece(0, 0, first), first)
        self.assertEqual(torrent.verify_piece(0, 1, second), second)

    def test_reject_tampered_piece_layer(self):
        first_hash = hashlib.sha256(b"a" * 16384).digest()
        second_hash = hashlib.sha256(b"b" * 16384).digest()
        root_hash = hashlib.sha256(first_hash + second_hash).digest()
        info = {
            b"file tree": {
                b"video.bin": {b"": {
                    b"length": 32768,
                    b"pieces root": root_hash,
                }}
            },
            b"meta version": 2,
            b"name": b"sample",
            b"piece length": 16384,
        }
        with self.assertRaises(TorrentError):
            V2Metainfo(bencode({
                b"info": info,
                b"piece layers": {root_hash: first_hash + bytes(32)},
            }))


if __name__ == "__main__":
    unittest.main()
