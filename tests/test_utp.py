import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'plugin.video.elementum', 'resources', 'lib'))

from elementum_py import utp


def read_exactly(connection, count, timeout=3.0):
    import time
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) < count and time.monotonic() < deadline:
        connection.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            chunk = connection.recv(count - len(data))
        except Exception:
            break
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class PacketTest(unittest.TestCase):
    def test_round_trip(self):
        packet = utp._packet(utp.ST_DATA, 1234, 55, 54, 70000, 0.5)
        kind, connection_id, _, difference, window, sequence, acknowledge = utp.parse_packet(packet)
        self.assertEqual((kind, connection_id, sequence, acknowledge), (utp.ST_DATA, 1234, 55, 54))
        self.assertEqual(window, 70000)
        self.assertAlmostEqual(difference / 1000000.0, 0.5, places=3)

    def test_rejects_junk(self):
        self.assertIsNone(utp.parse_packet(b''))
        self.assertIsNone(utp.parse_packet(b'\x00' * 19))
        self.assertIsNone(utp.parse_packet(b'\xff' * 20))
        self.assertIsNone(utp.parse_packet(None))
        # Version 2 and an unknown segment type are not ours.
        self.assertIsNone(utp.parse_packet(utp.PACKET.pack(0x20, 0, 1, 0, 0, 0, 0, 0)))
        self.assertIsNone(utp.parse_packet(utp.PACKET.pack(0x1F, 0, 1, 0, 0, 0, 0, 0)))

    def test_sequence_wraparound(self):
        self.assertTrue(utp._seq_less(0xFFFE, 0x0002))
        self.assertFalse(utp._seq_less(0x0002, 0xFFFE))
        self.assertFalse(utp._seq_less(5, 5))


class LoopbackTest(unittest.TestCase):
    def setUp(self):
        self.listener = utp.UTPListener(('127.0.0.1', 0)).start()
        self.addCleanup(self.listener.close)

    def test_handshake_and_bulk_data(self):
        client = utp.connect(self.listener.address, timeout=2)
        self.addCleanup(client.close)
        payload = os.urandom(20000)
        client.sendall(payload)
        self.assertEqual(len(self.listener.accepted), 1)
        server = self.listener.accepted[0]
        self.assertEqual(read_exactly(server, len(payload)), payload)
        reply = b'hello back' * 20
        server.sendall(reply)
        self.assertEqual(read_exactly(client, len(reply)), reply)

    def test_receive_window_delivers_in_order(self):
        client = utp.connect(self.listener.address, timeout=2)
        self.addCleanup(client.close)
        payload = bytes(range(256)) * 16
        for offset in range(0, len(payload), 512):
            client.sendall(payload[offset:offset + 512])
        server = self.listener.accepted[0]
        self.assertEqual(read_exactly(server, len(payload)), payload)

    def test_connect_to_nowhere_times_out(self):
        import socket
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(('127.0.0.1', 0))
        address = dead.getsockname()
        dead.close()
        with self.assertRaises(utp.UTPError):
            utp.connect(address, timeout=0.6)

    def test_stats_are_reported(self):
        client = utp.connect(self.listener.address, timeout=2)
        self.addCleanup(client.close)
        client.sendall(b'x' * 5000)
        server = self.listener.accepted[0]
        self.assertEqual(len(read_exactly(server, 5000)), 5000)
        stats = client.stats()
        self.assertGreaterEqual(stats['segments'], 0)
        self.assertIn('congestion_window', stats)


if __name__ == '__main__':
    unittest.main()
