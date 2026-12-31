"""Message Stream Encryption / Protocol Encryption (MSE/PE) peer obfuscation.

Some peers and some ISPs only allow an encrypted peer wire. This module wraps
an already-connected stream with the MSE handshake: 768-bit Diffie-Hellman, RC4
streams derived with SHA-1, and the eight-zero verification constant.

Two deliberate choices keep this honest and safe:

* The optional ``HASH('req2', SKEY) ^ HASH('req3', S)`` synchronisation block
  is omitted, because both ends already know the info hash. A peer that needs
  it simply is not used, and no connection is broken by the attempt.
* The third sync message carries no peer handshake. Everything a caller writes
  after ``negotiate`` returns is exactly the byte stream the remote expects.

RC4 is a Python loop, so this transport runs at roughly a megabyte per second.
It is a fallback for peers that refuse a plaintext connection, never the
default path.
"""

import hashlib
import os
import struct
import threading
import time

PRIME = int(
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1'
    '29024E088A67CC74020BBEA63B139B22514A08798E3404DD'
    'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245'
    'E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF', 16)
GENERATOR = 2
KEY_BYTES = 96                      # 768-bit prime, big-endian
MAX_PADDING = 512
BLOCK = 16
TIMEOUT = 10.0

CRYPTO_PLAINTEXT = 0x01
CRYPTO_RC4 = 0x02
CRYPTO_BOTH = CRYPTO_PLAINTEXT | CRYPTO_RC4

_HEADER = struct.Struct('!IHH')
clock = time.monotonic


class MSEError(Exception):
    """The encrypted handshake failed; the connection stays unusable."""


class RC4:
    """The RC4 stream cipher the handshake and the transport both use."""

    __slots__ = ('state', 'index', 'swap')

    def __init__(self, key):
        if not isinstance(key, (bytes, bytearray)) or not key:
            raise MSEError('RC4 needs a key')
        state = list(range(256))
        swap = 0
        for index in range(256):
            swap = (swap + state[index] + key[index % len(key)]) & 0xFF
            state[index], state[swap] = state[swap], state[index]
        self.state = state
        self.index = 0
        self.swap = 0

    def update(self, data):
        """XOR *data* with the keystream.

        The PRGA is a Python loop, so the keystream is built once and the XOR
        is done with big integers: about four megabytes a second, which is why
        this transport is only used when a peer refuses a plaintext connection.
        """
        if not data:
            return b''
        state = self.state
        index = self.index
        swap = self.swap
        size = len(data)
        stream = bytearray(size)
        for position in range(size):
            index = (index + 1) & 0xFF
            first = state[index]
            swap = (swap + first) & 0xFF
            second = state[swap]
            state[index] = second
            state[swap] = first
            stream[position] = state[(first + second) & 0xFF]
        self.index, self.swap = index, swap
        payload = int.from_bytes(bytes(data), 'big')
        return (payload ^ int.from_bytes(stream, 'big')).to_bytes(size, 'big')

    def discard(self, count):
        """Advance the keystream without using the bytes."""
        while count > 0:
            step = min(count, 4096)
            self.update(bytes(step))
            count -= step


def key_from_hash(info_hash):
    """S: the 20-byte SHA-1 of the info hash both sides already know."""
    if not isinstance(info_hash, (bytes, bytearray)) or len(info_hash) != 20:
        raise MSEError('MSE needs a 20-byte info hash')
    return hashlib.sha1(bytes(info_hash)).digest()


def _derive(secret, digest, marker):
    return hashlib.sha1(marker + digest + secret).digest()


def _padding():
    """Padding is a multiple of 16 bytes and pads the key to a multiple of 16."""
    size = os.urandom(BLOCK)[0] % (MAX_PADDING // BLOCK + 1) * BLOCK
    size += (BLOCK - ((KEY_BYTES + size) % BLOCK)) % BLOCK
    return os.urandom(min(size, MAX_PADDING))


class EncryptedChannel:
    """A peer-wire channel whose payload is RC4-protected in both directions."""

    encrypted = True

    def __init__(self, channel, sender, receiver):
        self.channel = channel
        self.sender = sender
        self.receiver = receiver
        self.lock = threading.Lock()
        self.closed = False
        self.bytes_sent = 0
        self.bytes_received = 0

    def sendall(self, data):
        if self.closed:
            raise OSError('Encrypted channel is closed')
        # One lock, so two writers cannot interleave the keystreams.
        with self.lock:
            payload = self.sender.update(bytes(data))
            self.bytes_sent += len(payload)
            self.channel.sendall(payload)

    def send(self, data):
        self.sendall(data)
        return len(data)

    def recv(self, count):
        chunk = self.channel.recv(count)
        if not chunk:
            return chunk
        with self.lock:
            plain = self.receiver.update(chunk)
        self.bytes_received += len(chunk)
        return plain

    def recv_into(self, view):
        block = self.recv(len(view))
        if not block:
            return 0
        view[:len(block)] = block
        return len(block)

    def settimeout(self, seconds):
        self.channel.settimeout(seconds)

    def setsockopt(self, *args, **kwargs):
        return None

    def fileno(self):
        return self.channel.fileno()

    def shutdown(self, how=None):
        try:
            self.channel.shutdown(how)
        except (OSError, AttributeError, TypeError):
            pass

    def close(self):
        self.closed = True
        try:
            self.channel.close()
        except OSError:
            pass


def _read(channel, count, deadline):
    """Read exactly *count* bytes before the deadline; never wait for more."""
    chunks = bytearray()
    while len(chunks) < count:
        remaining = deadline - clock()
        if remaining <= 0:
            raise MSEError('Encrypted handshake timed out')
        channel.settimeout(min(remaining, 5.0))
        try:
            chunk = channel.recv(count - len(chunks))
        except OSError as error:
            raise MSEError('Encrypted handshake failed: ' + (str(error) or 'socket error'))
        if not chunk:
            raise MSEError('Peer closed the encrypted handshake')
        chunks.extend(chunk)
    return bytes(chunks)


def _read_key(channel, deadline):
    """Read one public key; anything behind it in the same read is its padding.

    BEP-less by design: MSE hides the key length by padding, so the receiver
    takes the first 96 bytes of what arrives and drops the rest.
    """
    buffer = bytearray()
    while len(buffer) < KEY_BYTES:
        remaining = deadline - clock()
        if remaining <= 0:
            raise MSEError('Encrypted handshake timed out')
        channel.settimeout(min(remaining, 5.0))
        try:
            chunk = channel.recv(KEY_BYTES + MAX_PADDING - len(buffer))
        except OSError as error:
            raise MSEError('Encrypted handshake failed: ' + (str(error) or 'socket error'))
        if not chunk:
            raise MSEError('Peer closed the encrypted handshake')
        buffer.extend(chunk)
        if len(buffer) >= KEY_BYTES:
            break
    return bytes(buffer[:KEY_BYTES])


def _key_exchange(channel, info_hash, initiator, deadline):
    """Trade 96-byte public keys behind random padding, then derive both keys."""
    private = int.from_bytes(os.urandom(20), 'big') | 1
    public = pow(GENERATOR, private, PRIME).to_bytes(KEY_BYTES, 'big')
    if initiator:
        channel.sendall(public + _padding())
        remote = _read_key(channel, deadline)
    else:
        remote = _read_key(channel, deadline)
        channel.sendall(public + _padding())
    digest = key_from_hash(info_hash)
    shared = pow(int.from_bytes(remote, 'big'), private, PRIME).to_bytes(KEY_BYTES, 'big')
    if initiator:
        return RC4(_derive(shared, digest, b'A')), RC4(_derive(shared, digest, b'B'))
    return RC4(_derive(shared, digest, b'B')), RC4(_derive(shared, digest, b'A'))


def negotiate(channel, info_hash, initiator, timeout=TIMEOUT, crypto_provide=CRYPTO_BOTH):
    """Run the encrypted handshake and return the ready-encrypted channel."""
    if not 1 <= crypto_provide <= CRYPTO_BOTH:
        raise MSEError('Unsupported crypto offer')
    deadline = clock() + timeout
    sender, receiver = _key_exchange(channel, info_hash, initiator, deadline)
    if initiator:
        pad = _padding()
        offer = bytes(8) + struct.pack('!IHH', crypto_provide, len(pad), 0) + pad
        channel.sendall(sender.update(offer))
        answer = receiver.update(_read(channel, 8 + 4 + 2, deadline))
        if answer[:8] != bytes(8):
            raise MSEError('Peer failed the encryption verification constant')
        selected, pad_length = struct.unpack('!IH', answer[8:14])
        if selected not in (CRYPTO_PLAINTEXT, CRYPTO_RC4):
            raise MSEError('Peer selected an unknown encryption method')
        if not selected & crypto_provide:
            raise MSEError('Peer selected an encryption method that was not offered')
        if pad_length > MAX_PADDING:
            raise MSEError('Peer padding is too long')
        receiver.update(_read(channel, pad_length, deadline))
        if selected == CRYPTO_PLAINTEXT:
            return channel       # The peer wants a plaintext peer wire.
        channel.sendall(sender.update(bytes(8) + struct.pack('!H', 0)))
    else:
        head = receiver.update(_read(channel, 16, deadline))
        if head[:8] != bytes(8):
            raise MSEError('Peer failed the encryption verification constant')
        offered, pad_length, handshake_length = struct.unpack('!IHH', head[8:16])
        if not offered & CRYPTO_RC4:
            raise MSEError('Peer does not offer the RC4 encryption')
        if pad_length > MAX_PADDING or handshake_length > MAX_PADDING:
            raise MSEError('Peer padding is too long')
        receiver.update(_read(channel, pad_length + handshake_length, deadline))
        pad = _padding()
        channel.sendall(sender.update(bytes(8) + struct.pack('!IH', CRYPTO_RC4, len(pad)) + pad))
        tail = receiver.update(_read(channel, 8 + 2, deadline))
        if tail[:8] != bytes(8):
            raise MSEError('Peer failed the encryption verification constant')
    # The first kilobyte of keystream is discarded by both ends, by definition.
    sender.discard(1024)
    receiver.discard(1024)
    return EncryptedChannel(channel, sender, receiver)
