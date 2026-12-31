"""BEP 14 local service discovery over an IPv4 multicast datagram.

Every packet is small and every wait is bounded: one BT-SEARCH is sent, the
answers are read for at most ``timeout`` seconds, and the socket is always
closed. Multicast is unavailable on some mobile networks (iOS cannot receive
it at all), so any socket error here yields an empty peer list.
"""

import os
import re
import select
import socket
import struct
import time

LSD_GROUP = '239.192.152.143'
LSD_PORT = 6771
MAX_PACKET = 4096
MAX_PEERS = 32
MAX_READ_ATTEMPTS = 256
READ_SLICE = 0.2
REQUEST_LINE = b'BT-SEARCH * HTTP/1.1'
_HEX_HASH = re.compile(rb'^[0-9a-fA-F]{40}$')
_COOKIE = re.compile(rb'^[\x21-\x7e]{1,32}$')


def _cookie():
    """An 8-character cookie, the same width a qBittorrent/libtorrent peer sends."""
    return os.urandom(4).hex()


def build_search(info_hash, port=6881, cookie=None):
    """A BT-SEARCH datagram for one info hash; raises ValueError on bad input."""
    if not isinstance(info_hash, bytes) or len(info_hash) != 20:
        raise ValueError('info_hash must be 20 bytes')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('port must be 1..65535')
    if cookie is None:
        cookie = _cookie()
    elif not isinstance(cookie, str) or not _COOKIE.match(cookie.encode('ascii', 'replace')):
        raise ValueError('cookie must be short printable ASCII')
    return (b'BT-SEARCH * HTTP/1.1\r\n'
            b'Host: ' + LSD_GROUP.encode('ascii') + b':' + str(LSD_PORT).encode('ascii') + b'\r\n'
            b'Port: ' + str(port).encode('ascii') + b'\r\n'
            b'Infohash: ' + info_hash.hex().encode('ascii') + b'\r\n'
            b'cookie: ' + cookie.encode('ascii') + b'\r\n\r\n')


def parse_search(payload):
    """Return {'info_hash', 'port', 'cookie'} for a valid BT-SEARCH, else None."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_PACKET:
        return None
    head = payload.split(b'\r\n\r\n', 1)[0]
    lines = head.split(b'\r\n')
    if not lines or lines[0].strip() != REQUEST_LINE:
        return None
    expected = LSD_GROUP.encode('ascii') + b':' + str(LSD_PORT).encode('ascii')
    headers = {}
    for line in lines[1:65]:
        name, separator, value = line.partition(b':')
        if not separator:
            continue
        key = name.strip().lower()
        if key in headers:
            return None
        headers[key] = value.strip()
    if headers.get(b'host') != expected:
        return None
    port = headers.get(b'port')
    if port is None or not port.isdigit() or not 1 <= int(port) <= 65535:
        return None
    digest = headers.get(b'infohash')
    if digest is None or not _HEX_HASH.match(digest):
        return None
    try:
        info_hash = bytes.fromhex(digest.decode('ascii'))
    except (ValueError, UnicodeDecodeError):
        return None
    if len(info_hash) != 20:
        return None
    cookie = headers.get(b'cookie', b'')
    if not _COOKIE.match(cookie):
        return None
    return {'info_hash': info_hash, 'port': int(port), 'cookie': cookie.decode('ascii')}


def discover(info_hash, port=6881, timeout=2.0, cancel=None, want=8):
    """Listen for local peers announcing the same info hash.

    Any OSError means this network has no usable multicast group, which is a
    normal condition on mobile; the caller then simply gets no peers.
    """
    if not isinstance(info_hash, bytes) or len(info_hash) != 20:
        return []
    if type(want) is not int or want < 1:
        return []
    cookie = _cookie()
    try:
        payload = build_search(info_hash, port, cookie)
    except ValueError:
        return []
    channel = None
    joined = False
    try:
        channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        channel.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        channel.bind(('', LSD_PORT))
        channel.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                           struct.pack('4s4s', socket.inet_aton(LSD_GROUP), socket.inet_aton('0.0.0.0')))
        joined = True
        channel.setblocking(False)
        channel.sendto(payload, (LSD_GROUP, LSD_PORT))
        deadline = time.monotonic() + max(0.0, float(timeout))
        peers, seen = [], set()
        for _ in range(MAX_READ_ATTEMPTS):
            if len(peers) >= min(want, MAX_PEERS) or len(seen) >= MAX_PEERS:
                break
            if cancel is not None and cancel.is_set():
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                readable, _, _ = select.select([channel], [], [], min(READ_SLICE, remaining))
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
            parsed = parse_search(packet)
            if parsed is None or parsed['cookie'] == cookie or parsed['info_hash'] != info_hash:
                continue
            address = (sender[0], parsed['port'])
            if address in seen:
                continue
            seen.add(address)
            peers.append(address)
        return peers[:min(want, MAX_PEERS)]
    except (OSError, ValueError):
        return []   # Multicast is not available here.
    finally:
        if channel is not None:
            if joined:
                try:
                    channel.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP,
                                       struct.pack('4s4s', socket.inet_aton(LSD_GROUP),
                                                   socket.inet_aton('0.0.0.0')))
                except (OSError, ValueError):
                    pass
            try:
                channel.close()
            except OSError:
                pass
