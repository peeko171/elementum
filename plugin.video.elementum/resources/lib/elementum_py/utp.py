"""BEP 29 uTP transport for peers that do not answer on TCP.

The transport exposes the small socket-like surface the peer session needs
(``sendall``/``recv``/``recv_into``/``settimeout``/``close``), so a uTP peer
and a TCP peer are interchangeable to everything above it. Every buffer,
window, retransmission and thread lifetime is bounded: a swarm that answers
with garbage costs one connection attempt, never the session.
"""

import random
import select
import socket
import struct
import threading
import time

ST_DATA, ST_FIN, ST_STATE, ST_RESET, ST_SYN = 0, 1, 2, 3, 4
PACKET = struct.Struct('!BBHIIIHH')
HEADER_SIZE = 20
VERSION = 1

MTU = 1400
MIN_MTU = 512
START_WINDOW = 8 * MTU
MAX_WINDOW = 1024 * 1024
RECV_WINDOW = 512 * 1024
RECV_BUFFER_LIMIT = 4 * 1024 * 1024   # A peer that ignores our advertised window.
SYN_TIMEOUT = 5.0
RTO = 0.6
RTO_MAX = 4.0
MAX_RETRIES = 8
IDLE_TIMEOUT = 60.0
LOOP_TICK = 0.05
MAX_SEGMENTS = 256

clock = time.monotonic


class UTPError(Exception):
    """Any uTP failure the caller can treat like a closed TCP socket."""


def _timestamp():
    return int(time.time() * 1000000) & 0xFFFFFFFF


def _seq_less(first, second):
    """16-bit serial comparison: is *first* older than *second*?"""
    return ((first - second) & 0xFFFF) > 0x8000


def _packet(kind, connection_id, sequence, acknowledge, window, difference=0):
    return PACKET.pack(
        (VERSION << 4) | kind, 0, connection_id & 0xFFFF, _timestamp(),
        max(0, int(difference * 1000000)) & 0xFFFFFFFF,
        max(0, min(window, 0xFFFFFFFF)), sequence & 0xFFFF, acknowledge & 0xFFFF)


def parse_packet(payload):
    """Return (kind, connection_id, timestamp, difference, window, seq, ack) or None."""
    if not isinstance(payload, (bytes, bytearray, memoryview)) or len(payload) < HEADER_SIZE:
        return None
    extension, version, connection_id, timestamp, difference, window, sequence, acknowledge = \
        PACKET.unpack_from(payload, 0)
    if (extension >> 4) != VERSION:
        return None
    kind = extension & 0x0F
    if kind > ST_SYN:
        return None
    return kind, connection_id, timestamp, difference, window, sequence, acknowledge


class UTPConnection:
    """One uTP association over a connected UDP socket.

    A single daemon thread owns every socket operation and every timer, so no
    caller thread ever waits for another one to give up.
    """

    def __init__(self, channel, address, accepting=False, cancel=None, mtu=MTU, window=RECV_WINDOW,
                 shared=False):
        self.channel = channel
        self.address = address
        # A shared socket belongs to a listener: replies must leave from the
        # port the peer sent its SYN to, and the listener routes what arrives.
        self.shared = shared
        self.connection_id = random.randint(1, 0xFFFF)
        self.peer_id = None
        self.cancel = cancel if cancel is not None else threading.Event()
        self.mtu = max(MIN_MTU, min(int(mtu), MTU))
        self.window = max(MTU, int(window))
        self.closed = False
        self.eof = False
        self.error = None
        self.timeout = IDLE_TIMEOUT
        self.connected = threading.Event()
        self.lock = threading.RLock()   # _pump and _receive call back into guarded helpers.
        self.condition = threading.Condition(self.lock)
        self.outbox = bytearray()
        self.unacked = {}             # sequence -> [packet bytes, sent time, retries]
        self.in_flight = 0
        self.next_sequence = random.randint(0, 0xFFFF)
        self.acknowledge = 0
        self.fin_sequence = None
        self.fin_sent = False
        self.fin_acked = False
        self.receive = bytearray()
        self.expected_sequence = 0
        self.pending = {}
        self.congestion = START_WINDOW
        self.rtt = None
        self.duplicate_acknowledges = 0
        self.last_acknowledge = 0
        self.last_receive = clock()
        self.segments = 0
        self.retransmits = 0
        self.worker = None
        self.accepting = accepting

    # ---------------------------------------------------------------- helpers

    def _send(self, payload):
        try:
            if self.shared:
                self.channel.sendto(payload, self.address)
            else:
                self.channel.send(payload)
            self.last_receive = clock()
        except OSError as error:
            self.error = self.error or str(error) or type(error).__name__
            self.closed = True

    def _window_bytes(self):
        with self.lock:
            buffered = len(self.receive)
        return max(0, self.window - buffered)

    def _state(self):
        self._send(_packet(ST_STATE, self.connection_id, self.next_sequence,
                           self.expected_sequence, self._window_bytes()))

    # ------------------------------------------------------------ public face

    def connect(self, timeout=SYN_TIMEOUT):
        """Send ST_SYN and wait for the responder's ST_STATE."""
        deadline = clock() + timeout
        initial = self.next_sequence
        self._send(_packet(ST_SYN, self.connection_id, initial, 0xFFFF, self._window_bytes()))
        # A SYN consumes its sequence number, exactly as BEP 29 requires.
        self.next_sequence = (initial + 1) & 0xFFFF
        while clock() < deadline and not self.closed:
            if self._poll(0.1):
                if self.peer_id is not None and self.connected.is_set():
                    break
        if not self.connected.is_set():
            self.close()
            raise UTPError('uTP handshake failed')
        self._start()
        return self

    def _start(self):
        if self.worker is not None:
            return
        self.worker = threading.Thread(target=self._loop, daemon=True)
        self.worker.start()

    def setsockopt(self, *args, **kwargs):
        return None

    def settimeout(self, value):
        self.timeout = IDLE_TIMEOUT if value is None else max(0.01, float(value))

    def sendall(self, data):
        if self.closed:
            raise OSError(self.error or 'uTP connection is closed')
        with self.condition:
            if len(self.outbox) > self.window * 4:
                raise OSError('Peer does not read its socket')
            self.outbox.extend(data)
            self.condition.notify_all()
        self._start()

    def shutdown(self, how=None):
        with self.condition:
            self.fin_sent = True
            self.condition.notify_all()
        self._start()

    def close(self):
        with self.condition:
            already = self.closed
            self.closed = True
            self.condition.notify_all()
        if already or self.shared:
            return
        try:
            self.channel.close()
        except OSError:
            pass

    def recv(self, count):
        with self.lock:
            block = self._take(count)
            if block:
                return block
        budget = self.timeout
        deadline = clock() + budget
        while True:
            remaining = deadline - clock()
            if remaining <= 0:
                raise socket.timeout('timed out')
            with self.condition:
                if self._take_wait(min(remaining, 0.25)):
                    return bytes(self._consume(count))
                if self.closed or self.eof:
                    raise UTPError(self.error or 'uTP peer closed the stream')
                if self.error:
                    raise OSError(self.error)

    def _take(self, count):
        if self.receive:
            return bytes(self._consume(count))
        return b''

    def _consume(self, count):
        limit = min(count, len(self.receive))
        block = self.receive[:limit]
        del self.receive[:limit]
        return block

    def _take_wait(self, timeout):
        self.condition.wait(timeout)
        return bool(self.receive)

    def recv_into(self, view):
        block = self.recv(len(view))
        view[:len(block)] = block
        return len(block)

    def join(self, timeout=1.0):
        if self.worker is not None and self.worker is not threading.current_thread():
            self.worker.join(max(0.0, timeout))

    # ------------------------------------------------------------- internals

    def _loop(self):
        try:
            while not self.closed and not self.cancel.is_set():
                if self.shared:
                    time.sleep(LOOP_TICK)
                else:
                    try:
                        readable = select.select([self.channel], [], [], LOOP_TICK)[0]
                    except (OSError, ValueError):
                        break
                    if readable:
                        self._poll(0)
                now = clock()
                self._pump(now)
                self._retransmit(now)
                if now - self.last_receive > IDLE_TIMEOUT:
                    self.error = self.error or 'uTP peer timed out'
                    break
                if self.fin_acked or (self.eof and not self.unacked and not self.outbox and self.fin_sent):
                    break
        except Exception as error:      # The transport must never kill its owner.
            self.error = self.error or (str(error) or type(error).__name__)[:120]
        finally:
            self.close()

    def _poll(self, timeout):
        """Read one datagram. Returns True when something usable arrived."""
        try:
            readable = select.select([self.channel], [], [], max(0.0, timeout))[0]
        except (OSError, ValueError):
            return False
        if not readable:
            return False
        try:
            payload, sender = self.channel.recvfrom(65536)
        except OSError:
            return False
        return self.feed(payload, sender)

    def feed(self, payload, sender=None):
        """Handle one datagram, from a listener or from this connection's socket."""
        parsed = parse_packet(payload)
        if parsed is None:
            return False
        kind, connection_id, timestamp, difference, window, sequence, acknowledge = parsed
        now = clock()

        if kind == ST_SYN:
            if self.accepting:
                self.peer_id = connection_id
                self.expected_sequence = sequence + 1
                self.acknowledge = sequence
                self._state()
                self.connected.set()
            return True
        if self.peer_id is not None and connection_id != self.peer_id:
            return False            # Not for this association.
        if kind == ST_STATE:
            if self.peer_id is None:
                self.peer_id = connection_id
                self.expected_sequence = sequence
                self.acknowledge = sequence
                self.connected.set()
            self._acknowledge(acknowledge, difference, now)
            return True
        if kind == ST_RESET:
            self.error = self.error or 'uTP peer reset the connection'
            self.closed = True
            return True
        if kind == ST_FIN:
            self.eof = True
            self._acknowledge(acknowledge, difference, now)
            self._state()
            with self.condition:
                self.condition.notify_all()
            return True
        if kind == ST_DATA:
            self._acknowledge(acknowledge, difference, now)
            body = payload[HEADER_SIZE:]
            self._receive(sequence, body, window)
            return True
        return False

    def _acknowledge(self, acknowledge, difference, now):
        if difference > 0:
            sample = difference / 1000000.0
            self.rtt = sample if self.rtt is None else (self.rtt * 0.75 + sample * 0.25)
        freed = 0
        with self.lock:
            for sequence in list(self.unacked):
                if _seq_less(sequence, acknowledge):
                    del self.unacked[sequence]
                    freed += 1
            self.acknowledge = acknowledge
        if freed:
            self.in_flight = max(0, self.in_flight - freed * self.mtu)
            self.congestion = min(MAX_WINDOW, self.congestion + freed * self.mtu)
            self.duplicate_acknowledges = 0
        elif acknowledge == self.last_acknowledge:
            self.duplicate_acknowledges += 1
            if self.duplicate_acknowledges >= 3:
                self.congestion = max(2 * self.mtu, self.congestion // 2)
                self.duplicate_acknowledges = 0
                self._resend_oldest(now)
        self.last_acknowledge = acknowledge

    def _resend_oldest(self, now):
        """Fast retransmit: the oldest unacknowledged segment goes out first."""
        with self.lock:
            if not self.unacked:
                return
            sequence = min(self.unacked, key=lambda value: (value - self.expected_sequence) & 0xFFFF)
            entry = self.unacked[sequence]
        entry[1] = now
        self.retransmits += 1
        self._send(entry[0])

    def _receive(self, sequence, body, window):
        with self.lock:
            if len(self.receive) + len(body) > RECV_BUFFER_LIMIT:
                self.error = self.error or 'uTP receive buffer overflow'
                self.closed = True
                return
            if _seq_less(sequence, self.expected_sequence):
                # Duplicate or overlapping retransmission: keep only what is new.
                skip = (self.expected_sequence - sequence) & 0xFFFF
                if skip >= len(body):
                    self._state()
                    return
                body = body[skip:]
                sequence = self.expected_sequence
            if sequence != self.expected_sequence:
                if len(self.pending) < MAX_SEGMENTS:
                    self.pending[sequence] = body
                self._state()
                return
            self.receive.extend(body)
            self.expected_sequence = (self.expected_sequence + 1) & 0xFFFF
            while self.pending:
                candidate = (self.expected_sequence + 0) & 0xFFFF
                chunk = self.pending.pop(candidate, None)
                if chunk is None:
                    break
                self.receive.extend(chunk)
                self.expected_sequence = (self.expected_sequence + 1) & 0xFFFF
            self._state()
        with self.condition:
            self.condition.notify_all()

    def _pump(self, now):
        with self.lock:
            while self.outbox and self.in_flight < min(self.congestion, MAX_WINDOW):
                chunk = bytes(self.outbox[:self.mtu])
                sequence = self.next_sequence
                packet = _packet(ST_DATA, self.connection_id, sequence, self.expected_sequence,
                                 self._window_bytes())
                del self.outbox[:len(chunk)]
                self.next_sequence = (sequence + 1) & 0xFFFF
                self.unacked[sequence] = [packet + chunk, now, 0]
                self.in_flight += len(chunk) + HEADER_SIZE
                self.segments += 1
                self._send(packet + chunk)
            if self.fin_sent and not self.outbox and not self.unacked and not self.fin_acked:
                self.fin_sequence = self.next_sequence
                self.next_sequence = (self.next_sequence + 1) & 0xFFFF
                self.unacked[self.fin_sequence] = [
                    _packet(ST_FIN, self.connection_id, self.fin_sequence,
                            self.expected_sequence, self._window_bytes()), now, 0]
                self._send(self.unacked[self.fin_sequence][0])

    def _retransmit(self, now):
        timeout = RTO if self.rtt is None else min(RTO_MAX, max(RTO, self.rtt * 4))
        with self.lock:
            expired = [sequence for sequence, entry in self.unacked.items()
                       if now - entry[1] >= timeout]
            for sequence in expired:
                entry = self.unacked[sequence]
                entry[2] += 1
                if entry[2] > MAX_RETRIES:
                    self.error = self.error or 'uTP peer stopped acknowledging'
                    self.closed = True
                    return
                entry[1] = now
                self.retransmits += 1
                self.congestion = max(2 * self.mtu, self.congestion // 2)
        for sequence in expired[:16]:
            with self.lock:
                entry = self.unacked.get(sequence)
            if entry:
                self._send(entry[0])

    def stats(self):
        with self.lock:
            return {'connection_id': self.connection_id, 'peer_id': self.peer_id,
                    'segments': self.segments, 'retransmits': self.retransmits,
                    'unacked': len(self.unacked), 'buffered': len(self.receive),
                    'congestion_window': self.congestion, 'rtt': self.rtt}


class UTPListener:
    """Accept uTP associations on one UDP port (used by tests and by peers).

    Every accepted peer talks to the listener's own socket, because a uTP
    responder must answer from the port the ST_SYN arrived on. Arriving
    datagrams are routed to the connection they belong to by peer address and
    connection id, so one socket serves every peer on the port.
    """

    def __init__(self, address=('0.0.0.0', 0), cancel=None, max_connections=8):
        self.cancel = cancel if cancel is not None else threading.Event()
        self.max_connections = max_connections
        self.channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.channel.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.channel.bind(address)
        self.channel.setblocking(False)
        self.address = self.channel.getsockname()
        self.connections = []
        self.accepted = []
        self.routes = {}
        self.unknown = 0
        self.closed = False
        self.worker = None

    def start(self):
        if self.worker is None:
            self.worker = threading.Thread(target=self._loop, daemon=True)
            self.worker.start()
        return self

    def _loop(self):
        while not self.closed and not self.cancel.is_set():
            try:
                readable = select.select([self.channel], [], [], LOOP_TICK)[0]
            except (OSError, ValueError):
                break
            if not readable:
                continue
            try:
                payload, sender = self.channel.recvfrom(65536)
            except OSError:
                continue
            parsed = parse_packet(payload)
            if parsed is None:
                self.unknown += 1
                continue
            kind, connection_id = parsed[0], parsed[1]
            connection = self.routes.get((sender, connection_id))
            if connection is not None and not connection.closed:
                connection.feed(payload, sender)
                continue
            if kind != ST_SYN or len(self.connections) >= self.max_connections:
                self.unknown += 1
                continue
            try:
                accepted = UTPConnection(self.channel, sender, accepting=True,
                                         cancel=self.cancel, shared=True)
                accepted.peer_id = connection_id
                accepted.expected_sequence = (parsed[5] + 1) & 0xFFFF
                accepted.acknowledge = parsed[5]
            except OSError:
                continue
            self.routes[(sender, connection_id)] = accepted
            self.connections.append(accepted)
            self.accepted.append(accepted)
            accepted.feed(payload, sender)
            accepted._start()

    def close(self):
        self.closed = True
        for connection in self.connections:
            connection.close()
        try:
            self.channel.close()
        except OSError:
            pass


def connect(address, timeout=SYN_TIMEOUT, cancel=None):
    """Open a uTP association to *address*; raises UTPError on failure."""
    family = socket.AF_INET6 if ':' in str(address[0]) else socket.AF_INET
    channel = socket.socket(family, socket.SOCK_DGRAM)
    try:
        channel.connect(tuple(address))
    except OSError as error:
        channel.close()
        raise UTPError(str(error) or type(error).__name__)
    connection = UTPConnection(channel, address, cancel=cancel)
    try:
        return connection.connect(timeout=timeout)
    except Exception:
        connection.close()
        raise
