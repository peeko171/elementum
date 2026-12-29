"""Unit tests for the standalone BEP 52 metainfo primitives."""

import hashlib
import pathlib
import sys
import unittest

LIB = pathlib.Path(__file__).resolve().parents[1] / "plugin.video.elementum" / "resources" / "lib"
sys.path.insert(0, str(LIB))

from elementum_py.bep52 import V2Metainfo, merkle_root, parse_btmh
from elementum_py.core import bencode, TorrentError, Metainfo
from elementum_py.discovery import parse_magnet, _piece_layer_request_length


class Bep52Tests(unittest.TestCase):
    def test_parse_sha256_btmh(self):
        digest = bytes(range(32))
        self.assertEqual(parse_btmh("urn:btmh:1220" + digest.hex()), digest)

    def test_reject_unsupported_multihash(self):
        with self.assertRaises(TorrentError):
            parse_btmh("urn:btmh:1114" + ("00" * 20))

    def test_piece_layer_ranges_do_not_overrun_odd_layers(self):
        self.assertEqual(_piece_layer_request_length(0, 3), 2)
        self.assertEqual(_piece_layer_request_length(2, 1), 1)
        self.assertEqual(_piece_layer_request_length(5, 3), 1)
        with self.assertRaises(TorrentError):
            _piece_layer_request_length(0, 0)

    def test_merkle_root(self):
        left = hashlib.sha256(b"left").digest()
        right = hashlib.sha256(b"right").digest()
        self.assertEqual(merkle_root([left, right]), hashlib.sha256(left + right).digest())

    def test_v2_webseed_and_tracker_urls(self):
        payload = b"webseed test"
        info = {
            b"file tree": {
                b"video.bin": {b"": {b"length": len(payload), b"pieces root": hashlib.sha256(payload).digest()}}
            },
            b"meta version": 2,
            b"name": b"sample",
            b"piece length": 16384,
        }
        torrent = V2Metainfo(bencode({
            b"info": info,
            b"url-list": [b"https://seed.example/video.bin"],
            b"announce": b"https://tracker.example/announce",
        }))
        self.assertEqual(torrent.webseeds, ["https://seed.example/video.bin"])
        self.assertEqual(torrent.trackers, ["https://tracker.example/announce"])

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

    def test_core_dispatches_v2_metainfo_and_aligns_files(self):
        first = b"first file"
        second = b"second file"
        info = {
            b"file tree": {
                b"a.bin": {b"": {b"length": len(first), b"pieces root": hashlib.sha256(first).digest()}},
                b"b.bin": {b"": {b"length": len(second), b"pieces root": hashlib.sha256(second).digest()}},
            },
            b"meta version": 2,
            b"name": b"sample",
            b"piece length": 16384,
        }
        meta = Metainfo(bencode({b"info": info}))
        self.assertIsInstance(meta, V2Metainfo)
        self.assertEqual(meta.files[0]["offset"], 0)
        self.assertEqual(meta.files[1]["offset"], 16384)
        self.assertEqual(meta.piece_size(0), len(first))
        self.assertEqual(meta.piece_size(1), len(second))
        self.assertEqual(meta.verify(0, first), first)
        self.assertEqual(meta.verify(1, second), second)

    def test_hybrid_torrent_checks_both_hash_formats(self):
        payload = b"hybrid payload"
        info = {
            b"file tree": {
                b"video.bin": {b"": {
                    b"length": len(payload),
                    b"pieces root": hashlib.sha256(payload).digest(),
                }}
            },
            b"length": len(payload),
            b"meta version": 2,
            b"name": b"video.bin",
            b"piece length": 16384,
            b"pieces": hashlib.sha1(payload).digest(),
        }
        meta = Metainfo(bencode({b"info": info}))
        self.assertTrue(meta.is_hybrid)
        self.assertEqual(meta.info_hash, hashlib.sha1(bencode(info)).digest())
        self.assertEqual(meta.v2_info_hash, hashlib.sha256(bencode(info)).digest())
        self.assertEqual(meta.verify(0, payload), payload)

    def test_parse_v2_magnet(self):
        digest = bytes(range(32))
        parsed = parse_magnet("magnet:?xt=urn:btmh:1220" + digest.hex())
        self.assertTrue(parsed["is_v2"])
        self.assertEqual(parsed["info_hash"], digest)
        self.assertEqual(parsed["wire_hash"], digest[:20])

    def test_parse_hybrid_magnet_hashes(self):
        v1 = bytes(range(20))
        v2 = bytes(range(32))
        parsed = parse_magnet("magnet:?xt=urn:btih:" + v1.hex()
                              + "&xt=urn:btmh:1220" + v2.hex())
        self.assertTrue(parsed["is_hybrid"])
        self.assertEqual(parsed["info_hash"], v1)
        self.assertEqual(parsed["v2_info_hash"], v2)
        self.assertEqual(parsed["wire_hash"], v1)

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
