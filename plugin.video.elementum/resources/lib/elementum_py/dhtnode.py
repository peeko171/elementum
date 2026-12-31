"""BEP 5 inbound KRPC responder for the local DHT.

The node answers ping, find_node, get_peers and announce_peer from one daemon
thread and keeps only small bounded in-memory state: a routing table of nodes
we heard from, one reusable token per info hash, and recently announced peers.
Whatever arrives on the socket is untrusted input and is dropped unless it is a
well-formed bencoded query.
"""

import ipaddress
import os
import select
import socket
import struct
import threading
import time
from collections import OrderedDict

from .core import TorrentError, bdecode, bencode

MAX_PACKET = 65536
MAX_ROUTING_NODES = 64
MAX_REPLY_NODES = 8
MAX_TOKEN_HASHES = 64
MAX_PEER_HASHES = 64
MAX_PEERS_PER_HASH = 32
MAX_REPLY_PEERS = 12
PEER_TTL = 900.0
LOOP_TIMEOUT = 0.2
QUERY_NAMES = {b'ping': 'ping', b'find_node': 'find_node',
               b'get_peers': 'get_peers', b'announce_peer': 'announce_peer'}


def validate_address(host, port, allow_local=False):
    """Return ``(host, port)`` for a usable IPv4 peer endpoint, else None."""
    if not isinstance(host, str) or type(port) is not int or not 1 <= port <= 65535:
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if address.version != 4 or address.is_unspecified or address.is_multicast:
        return None
    if not allow_local and not address.is_global:
        return None
    return str(address), port


class DHTNode:
    """A tiny BEP 5 responder; it never contacts anybody by itself."""

    def __init__(self, cancel=None, port=0, allow_local=False, node_id=None, max_queries=256):
        if isinstance(node_id, bytes) and len(node_id) == 20:
            self.node_id = node_id
        else:
            self.node_id = os.urandom(20)
        self.cancel = cancel
        self.allow_local = bool(allow_local)
        self.max_queries = max(1, int(max_queries))
        self.port = 0
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._thread = None
        self._counters = {'queries': 0, 'ping': 0, 'find_node': 0, 'get_peers': 0,
                          'announce_peer': 0, 'errors': 0}
        self._routing = OrderedDict()
        self._tokens = OrderedDict()
        self._peers = OrderedDict()
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            except OSError:
                pass   # A small receive buffer is a courtesy, not a requirement.
            self._socket.bind(('', port))
            self._socket.setblocking(False)
            self.port = self._socket.getsockname()[1]
        except OSError:
            self._socket.close()
            raise

    def start(self):
        if self._stopped.is_set() or (self._thread is not None and self._thread.is_alive()):
            return
        self._thread = threading.Thread(target=self._serve, name='elementum-dht-node', daemon=True)
        self._thread.start()

    def stop(self, timeout=2.0):
        self._stopped.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(max(0.0, float(timeout)))
        try:
            self._socket.close()
        except OSError:
            pass

    def join(self, timeout=1.0):
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(max(0.0, float(timeout)))

    def stats(self):
        with self._lock:
            result = dict(self._counters)
            result['port'] = self.port
            result['peers'] = sum(len(stored) for stored in self._peers.values())
        return result

    def known_peers(self, info_hash, limit=64):
        if not isinstance(info_hash, bytes) or len(info_hash) != 20:
            return []
        limit = max(1, min(int(limit), MAX_PEERS_PER_HASH))
        now = time.monotonic()
        result = []
        with self._lock:
            stored = self._peers.get(info_hash)
            if not stored:
                return result
            for address, stamp in list(stored.items()):
                if now - stamp > PEER_TTL or validate_address(address[0], address[1], self.allow_local) is None:
                    stored.pop(address, None)
                    continue
                result.append(address)
            if not stored:
                self._peers.pop(info_hash, None)
        return result[:limit]

    def _serve(self):
        channel = self._socket
        while not self._stopped.is_set():
            if self.cancel is not None and self.cancel.is_set():
                break
            with self._lock:
                exhausted = self._counters['queries'] >= self.max_queries
            if exhausted:
                break
            try:
                readable, _, _ = select.select([channel], [], [], LOOP_TIMEOUT)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            try:
                packet, sender = channel.recvfrom(MAX_PACKET)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                break
            try:
                self._handle(packet, sender)
            except Exception:
                self._bump('errors')   # No packet may ever end the loop.

    def _bump(self, name):
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + 1

    def _handle(self, packet, sender):
        if not isinstance(packet, bytes) or not packet or len(packet) > MAX_PACKET:
            return
        try:
            message = bdecode(packet, strict=False)
        except (TorrentError, ValueError, TypeError):
            self._bump('errors')
            return
        if not isinstance(message, dict) or message.get(b'y') != b'q':
            return
        transaction = message.get(b't')
        if not isinstance(transaction, bytes) or len(transaction) not in (2, 4):
            return
        arguments = message.get(b'a')
        if not isinstance(arguments, dict):
            return
        queried_id = arguments.get(b'id')
        if not isinstance(queried_id, bytes) or len(queried_id) != 20:
            return
        name = QUERY_NAMES.get(message.get(b'q'))
        if name is None:
            return
        self._remember_node(queried_id, sender)
        self._bump('queries')
        self._bump(name)
        if name == 'ping':
            self._send({b't': transaction, b'y': b'r', b'r': {b'id': self.node_id}}, sender)
        elif name == 'find_node':
            response = {b'id': self.node_id, b'nodes': self._closest_nodes(arguments.get(b'target'))}
            self._send({b't': transaction, b'y': b'r', b'r': response}, sender)
        elif name == 'get_peers':
            self._get_peers(transaction, arguments, sender)
        else:
            self._announce_peer(transaction, arguments, sender)

    def _get_peers(self, transaction, arguments, sender):
        info_hash = arguments.get(b'info_hash')
        if not isinstance(info_hash, bytes) or len(info_hash) != 20:
            return
        response = {b'id': self.node_id, b'token': self._token(info_hash)}
        values = self._peer_values(info_hash)
        if values:
            response[b'values'] = values
        else:
            response[b'nodes'] = self._closest_nodes(info_hash)
        self._send({b't': transaction, b'y': b'r', b'r': response}, sender)

    def _announce_peer(self, transaction, arguments, sender):
        info_hash = arguments.get(b'info_hash')
        port = arguments.get(b'port')
        token = arguments.get(b'token')
        if not isinstance(info_hash, bytes) or len(info_hash) != 20:
            return
        if type(port) is not int or not 1 <= port <= 65535:
            self._send_error(transaction, sender)
            return
        with self._lock:
            expected = self._tokens.get(info_hash)
        if not isinstance(token, bytes) or expected is None or token != expected:
            self._send_error(transaction, sender)
            return
        self._remember_peer(info_hash, sender[0], port)
        self._send({b't': transaction, b'y': b'r', b'r': {b'id': self.node_id}}, sender)

    def _send_error(self, transaction, sender):
        self._bump('errors')
        self._send({b't': transaction, b'y': b'e', b'e': [203, b'Protocol Error']}, sender)

    def _send(self, message, address):
        try:
            payload = bencode(message)
        except (TorrentError, TypeError):
            return
        if len(payload) > MAX_PACKET:
            return
        try:
            self._socket.sendto(payload, address)
        except OSError:
            self._bump('errors')

    def _token(self, info_hash):
        with self._lock:
            token = self._tokens.get(info_hash)
            if token is None:
                token = os.urandom(8)
                self._tokens[info_hash] = token
            self._tokens.move_to_end(info_hash)
            while len(self._tokens) > MAX_TOKEN_HASHES:
                self._tokens.popitem(last=False)
            return token

    def _remember_node(self, node_id, sender):
        try:
            endpoint = validate_address(sender[0], int(sender[1]), self.allow_local)
        except (TypeError, ValueError, IndexError):
            endpoint = None
        if endpoint is None:
            return
        with self._lock:
            self._routing[endpoint] = node_id
            self._routing.move_to_end(endpoint)
            while len(self._routing) > MAX_ROUTING_NODES:
                self._routing.popitem(last=False)

    def _closest_nodes(self, target, limit=MAX_REPLY_NODES):
        wanted = int.from_bytes(target, 'big') if isinstance(target, bytes) and len(target) == 20 else None
        with self._lock:
            entries = list(self._routing.items())
        if wanted is not None:
            entries.sort(key=lambda item: int.from_bytes(item[1], 'big') ^ wanted)
        parts = []
        for endpoint, node_id in entries[:limit]:
            try:
                parts.append(node_id + socket.inet_aton(endpoint[0]) + struct.pack('!H', endpoint[1]))
            except (OSError, struct.error):
                continue
        return b''.join(parts)

    def _peer_values(self, info_hash, limit=MAX_REPLY_PEERS):
        values = []
        for host, port in self.known_peers(info_hash, limit):
            try:
                values.append(socket.inet_aton(host) + struct.pack('!H', port))
            except (OSError, struct.error):
                continue
        return values[:limit]

    def _remember_peer(self, info_hash, host, port):
        endpoint = validate_address(host, port, self.allow_local)
        if endpoint is None:
            return
        now = time.monotonic()
        with self._lock:
            stored = self._peers.get(info_hash)
            if stored is None:
                stored = OrderedDict()
                self._peers[info_hash] = stored
            stored[endpoint] = now
            stored.move_to_end(endpoint)
            while len(stored) > MAX_PEERS_PER_HASH:
                stored.popitem(last=False)
            self._peers.move_to_end(info_hash)
            while len(self._peers) > MAX_PEER_HASHES:
                self._peers.popitem(last=False)
