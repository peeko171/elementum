import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'plugin.video.elementum', 'resources', 'lib'))

from elementum_py import mse

INFO_HASH = bytes(range(20))


class RC4Test(unittest.TestCase):
    def test_rfc_vector(self):
        # RFC 6229 style check: RC4 with key b'Key' over b'Plaintext'.
        stream = mse.RC4(b'Key')
        self.assertEqual(stream.update(b'Plaintext').hex(), 'bbf316e8d940af0ad3')

    def test_stream_is_chunk_independent(self):
        first = mse.RC4(b'secret')
        whole = first.update(b'abcdefghij')
        second = mse.RC4(b'secret')
        pieces = second.update(b'abc') + second.update(b'defg') + second.update(b'hij')
        self.assertEqual(whole, pieces)

    def test_discard_matches_manual_advance(self):
        first, second = mse.RC4(b'k'), mse.RC4(b'k')
        first.discard(1024)
        second.update(bytes(1024))
        self.assertEqual(first.update(b'x' * 32), second.update(b'x' * 32))

    def test_rejects_empty_key(self):
        with self.assertRaises(mse.MSEError):
            mse.RC4(b'')


class HandshakeTest(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()

    def tearDown(self):
        for channel in (self.left, self.right):
            try:
                channel.close()
            except OSError:
                pass

    def _both(self, timeout=5.0):
        result = {}

        def client():
            try:
                result['client'] = mse.negotiate(self.left, INFO_HASH, initiator=True, timeout=timeout)
            except Exception as error:
                result['client_error'] = error

        def server():
            try:
                result['server'] = mse.negotiate(self.right, INFO_HASH, initiator=False, timeout=timeout)
            except Exception as error:
                result['server_error'] = error

        threads = [threading.Thread(target=client), threading.Thread(target=server)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout)
        return result

    def test_encrypted_round_trip(self):
        result = self._both()
        self.assertNotIn('client_error', result, result.get('client_error'))
        self.assertNotIn('server_error', result, result.get('server_error'))
        client, server = result['client'], result['server']
        self.assertTrue(client.encrypted)

        payload = os.urandom(30000)

        def send():
            for offset in range(0, len(payload), 7000):
                client.sendall(payload[offset:offset + 7000])

        writer = threading.Thread(target=send)
        writer.start()
        received = bytearray()
        deadline = time.monotonic() + 10
        while len(received) < len(payload) and time.monotonic() < deadline:
            chunk = server.recv(4096)
            if not chunk:
                break
            received.extend(chunk)
        writer.join(5)
        self.assertEqual(bytes(received), payload)

    def test_wire_bytes_are_not_plaintext(self):
        result = self._both()
        self.assertNotIn('server_error', result)
        marker = b'THIS-SHOULD-NEVER-APPEAR-ON-THE-WIRE' * 4
        result['client'].sendall(marker)
        # Nothing reads the server channel, so the raw socket still holds the
        # encrypted bytes exactly as they crossed the wire.
        self.right.settimeout(2)
        raw = self.right.recv(4096)
        self.assertEqual(len(raw), len(marker))
        self.assertNotIn(b'THIS-SHOULD', raw)
        self.assertEqual(result['server'].receiver.update(raw), marker)

    def test_plaintext_peer_fails_fast(self):
        # A peer that answers with a BitTorrent handshake, not MSE.
        def answer():
            try:
                self.right.recv(608)
                self.right.sendall(b'\x13BitTorrent protocol' + bytes(48))
            except OSError:
                pass

        talker = threading.Thread(target=answer)
        talker.start()
        with self.assertRaises(mse.MSEError):
            mse.negotiate(self.left, INFO_HASH, initiator=True, timeout=0.4)
        talker.join(2)

    def test_garbage_peer_is_rejected(self):
        def answer():
            try:
                self.right.recv(608)
                self.right.sendall(os.urandom(96))
            except OSError:
                pass

        talker = threading.Thread(target=answer)
        talker.start()
        with self.assertRaises(mse.MSEError):
            mse.negotiate(self.left, INFO_HASH, initiator=True, timeout=0.4)
        talker.join(2)

    def test_bad_info_hash(self):
        with self.assertRaises(mse.MSEError):
            mse.key_from_hash(b'short')
        with self.assertRaises(mse.MSEError):
            mse.negotiate(self.left, INFO_HASH, initiator=True, crypto_provide=0x08)


if __name__ == '__main__':
    unittest.main()
