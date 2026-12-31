"""Unit tests for BEP 14 local discovery and the BEP 5 inbound DHT node."""

import os
import pathlib
import socket
import sys
import threading
import unittest

LIB = pathlib.Path(__file__).resolve().parents[1] / "plugin.video.elementum" / "resources" / "lib"
sys.path.insert(0, str(LIB))

from elementum_py.core import bdecode, bencode
from elementum_py.dhtnode import DHTNode, validate_address
from elementum_py.lsd import (LSD_GROUP, LSD_PORT, build_search, discover,
                              parse_search)

HASH = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
COOKIE = "abcd1234"


class LsdTests(unittest.TestCase):
    def test_build_and_parse_round_trip(self):
        payload = build_search(HASH, 6881, COOKIE)
        self.assertIsInstance(payload, bytes)
        self.assertTrue(payload.startswith(b"BT-SEARCH * HTTP/1.1\r\n"))
        self.assertTrue(payload.endswith(b"\r\n\r\n"))
        self.assertIn(b"Host: 239.192.152.143:6771\r\n", payload)
        parsed = parse_search(payload)
        self.assertEqual(parsed, {"info_hash": HASH, "port": 6881, "cookie": COOKIE})

    def test_build_generates_distinct_cookies(self):
        cookies = {parse_search(build_search(HASH))["cookie"] for _ in range(32)}
        self.assertEqual(len(cookies), 32)
        self.assertTrue(all(len(cookie) == 8 for cookie in cookies))

    def test_build_rejects_bad_infohash(self):
        for bad in (b"", b"x" * 19, b"x" * 21, "0" * 40, None, 12345):
            with self.assertRaises(ValueError):
                build_search(bad)

    def test_parse_rejects_wrong_group(self):
        payload = build_search(HASH, 6881, COOKIE).replace(b"239.192.152.143:6771", b"239.192.152.144:6771")
        self.assertIsNone(parse_search(payload))

    def test_parse_rejects_bad_ports(self):
        for port in (b"0", b"65536", b"", b"abc", b"-1", b"99999999999999999999"):
            payload = build_search(HASH, 6881, COOKIE).replace(b"Port: 6881\r\n", b"Port: " + port + b"\r\n")
            self.assertIsNone(parse_search(payload), port)

    def test_parse_rejects_bad_infohash(self):
        for digest in (b"00" * 19, b"00" * 21, b"z" * 40, b""):
            payload = build_search(HASH, 6881, COOKIE).replace(HASH.hex().encode("ascii"), digest)
            self.assertIsNone(parse_search(payload), digest)

    def test_parse_rejects_missing_headers(self):
        headers = [b"Host: 239.192.152.143:6771", b"Port: 6881",
                   b"Infohash: " + HASH.hex().encode("ascii")]
        for index in range(len(headers)):
            kept = [line for position, line in enumerate(headers) if position != index]
            payload = b"BT-SEARCH * HTTP/1.1\r\n" + b"\r\n".join(kept) + b"\r\n\r\n"
            self.assertIsNone(parse_search(payload), headers[index])

    def test_parse_rejects_garbage(self):
        for payload in (b"", b"\x00" * 64, b"GET / HTTP/1.1\r\n\r\n",
                        b"BT-SEARCH * HTTP/1.1\r\n" + os.urandom(64),
                        b"BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nif-garbage\r\n\r\n",
                        "BT-SEARCH * HTTP/1.1\r\n\r\n", None, 12345, b"x" * 9000):
            self.assertIsNone(parse_search(payload))

    def test_discover_never_raises_on_bad_input(self):
        self.assertEqual(discover(b"short"), [])
        self.assertEqual(discover(None), [])

    def test_discover_survives_missing_multicast(self):
        # One short attempt: on hosts without a multicast route this must be
        # an empty list, never an exception.
        cancel = threading.Event()
        cancel.set()
        result = discover(HASH, 6881, timeout=0.1, cancel=cancel, want=2)
        self.assertIsInstance(result, list)
        self.assertTrue(all(isinstance(item[0], str) and isinstance(item[1], int) for item in result))
        self.assertLessEqual(len(result), 2)

    def test_constants(self):
        self.assertEqual(LSD_GROUP, "239.192.152.143")
        self.assertEqual(LSD_PORT, 6771)


class AddressTests(unittest.TestCase):
    def test_validate_address_bounds(self):
        self.assertEqual(validate_address("8.8.8.8", 6881), ("8.8.8.8", 6881))
        self.assertIsNone(validate_address("127.0.0.1", 6881))
        self.assertEqual(validate_address("127.0.0.1", 6881, allow_local=True), ("127.0.0.1", 6881))
        for host, port in (("8.8.8.8", 0), ("8.8.8.8", 70000), ("8.8.8.8", "6881"),
                           ("example.com", 6881), ("::1", 6881), (None, 6881)):
            self.assertIsNone(validate_address(host, port, allow_local=False), (host, port))


class DhtNodeTests(unittest.TestCase):
    def setUp(self):
        self.node = DHTNode(cancel=None, port=0, allow_local=True)
        self.node.start()
        self.client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client.settimeout(3.0)
        self.peer_id = os.urandom(20)

    def tearDown(self):
        self.client.close()
        self.node.stop(timeout=2.0)
        self.node.join(timeout=1.0)

    def query(self, name, arguments, transaction=b"aa"):
        fields = dict(arguments)
        fields[b"id"] = self.peer_id
        payload = bencode({b"t": transaction, b"y": b"q", b"q": name, b"a": fields})
        self.client.sendto(payload, ("127.0.0.1", self.node.port))
        data, _ = self.client.recvfrom(65536)
        self.assertLessEqual(len(data), 65536)
        return bdecode(data, strict=False)

    def test_ping_reply(self):
        reply = self.query(b"ping", {}, transaction=b"p1")
        self.assertEqual(reply[b"y"], b"r")
        self.assertEqual(reply[b"t"], b"p1")
        self.assertEqual(reply[b"r"][b"id"], self.node.node_id)
        self.assertEqual(self.node.stats()["ping"], 1)

    def test_get_peers_reply_with_token(self):
        info_hash = os.urandom(20)
        reply = self.query(b"get_peers", {b"info_hash": info_hash}, transaction=b"g2")
        self.assertEqual(reply[b"y"], b"r")
        self.assertEqual(reply[b"t"], b"g2")
        response = reply[b"r"]
        self.assertEqual(response[b"id"], self.node.node_id)
        self.assertIsInstance(response[b"token"], bytes)
        self.assertEqual(len(response[b"token"]), 8)
        self.assertTrue(b"values" in response or b"nodes" in response)
        stats = self.node.stats()
        self.assertEqual(stats["queries"], 1)
        self.assertGreaterEqual(stats["get_peers"], 1)
        self.assertEqual(stats["port"], self.node.port)

    def test_announce_peer_with_bad_token(self):
        info_hash = os.urandom(20)
        reply = self.query(b"announce_peer", {b"info_hash": info_hash, b"port": 6881,
                                             b"token": b"bad"}, transaction=b"a3")
        self.assertEqual(reply[b"y"], b"e")
        self.assertEqual(reply[b"t"], b"a3")
        self.assertEqual(reply[b"e"][0], 203)
        self.assertEqual(self.node.known_peers(info_hash), [])

    def test_announce_peer_with_issued_token(self):
        info_hash = os.urandom(20)
        token = self.query(b"get_peers", {b"info_hash": info_hash})[b"r"][b"token"]
        reply = self.query(b"announce_peer", {b"info_hash": info_hash, b"port": 6881,
                                              b"token": token}, transaction=b"a4")
        self.assertEqual(reply[b"y"], b"r")
        self.assertEqual(reply[b"r"][b"id"], self.node.node_id)
        self.assertEqual(self.node.known_peers(info_hash), [("127.0.0.1", 6881)])
        values = self.query(b"get_peers", {b"info_hash": info_hash})[b"r"][b"values"]
        self.assertIsInstance(values, list)
        self.assertIn(socket.inet_aton("127.0.0.1") + b"\x1a\xe1", values)

    def test_malformed_packets_are_dropped(self):
        for payload in (b"", b"garbage", bencode({b"t": b"aa", b"y": b"q"}),
                        bencode({b"t": b"aa", b"y": b"q", b"q": b"ping", b"a": {b"id": b"x" * 5}}),
                        bencode({b"t": b"toolong", b"y": b"q", b"q": b"ping", b"a": {b"id": self.peer_id}})):
            self.client.sendto(payload, ("127.0.0.1", self.node.port))
        # The node is still alive and answering after all of that.
        self.assertEqual(self.query(b"ping", {}, transaction=b"zz")[b"y"], b"r")

    def test_stop_is_clean_and_idempotent(self):
        cancel = threading.Event()
        node = DHTNode(cancel=cancel, port=0, allow_local=True)
        node.start()
        cancel.set()
        node.join(timeout=2.0)
        self.assertFalse(node._thread.is_alive())
        node.stop()
        node.stop()
        self.assertEqual(node.stats()["queries"], 0)


if __name__ == "__main__":
    unittest.main()
