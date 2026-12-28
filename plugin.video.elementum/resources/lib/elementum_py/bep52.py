"""BitTorrent v2 metainfo primitives (BEP 52).

This module deliberately keeps v2's 32-byte SHA-256 identity separate from
its 20-byte wire/tracker identity. It validates v2 file trees, piece layers,
and Merkle piece hashes for the existing streaming engine.
"""

import hashlib

from .core import TorrentError, bdecode, bencode, _component

BLOCK_SIZE = 16 * 1024
HASH_SIZE = 32
MAX_PIECES = 200000
MULTIHASH_SHA256 = b"\x12\x20"


def _sha256(data):
    return hashlib.sha256(data).digest()


def _pair(left, right):
    if len(left) != HASH_SIZE or len(right) != HASH_SIZE:
        raise TorrentError("Invalid SHA-256 Merkle node")
    return _sha256(left + right)


def merkle_root(hashes, pad=None):
    """Return the BEP 52 root, padding to a balanced tree with *pad*."""
    level = list(hashes)
    if not level:
        raise TorrentError("A Merkle tree needs at least one leaf")
    if any(not isinstance(item, bytes) or len(item) != HASH_SIZE for item in level):
        raise TorrentError("Invalid Merkle hash")
    if pad is None:
        pad = bytes(HASH_SIZE)
    if not isinstance(pad, bytes) or len(pad) != HASH_SIZE:
        raise TorrentError("Invalid Merkle padding hash")
    width = 1 << (len(level) - 1).bit_length()
    level.extend([pad] * (width - len(level)))
    while len(level) > 1:
        level = [_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _zero_piece_root(blocks_per_piece):
    return merkle_root([bytes(HASH_SIZE)] * blocks_per_piece)


def _validate_piece_layer(root, layer, expected_count, blocks_per_piece):
    if not isinstance(layer, bytes) or len(layer) != expected_count * HASH_SIZE:
        raise TorrentError("Invalid v2 piece-layer length")
    hashes = [layer[i:i + HASH_SIZE] for i in range(0, len(layer), HASH_SIZE)]
    pad = _zero_piece_root(blocks_per_piece)
    if merkle_root(hashes, pad) != root:
        raise TorrentError("V2 piece layer does not match its pieces root")
    return hashes


def parse_btmh(value):
    """Parse a BEP 9/52 btih multihash payload into a 32-byte SHA-256 hash."""
    if not isinstance(value, str):
        raise TorrentError("Invalid v2 magnet hash")
    value = value.lower()
    if not value.startswith("urn:btmh:"):
        raise TorrentError("Invalid v2 magnet topic")
    encoded = value[9:]
    try:
        raw = bytes.fromhex(encoded)
    except ValueError as error:
        raise TorrentError("Invalid v2 magnet hash encoding") from error
    if len(raw) != 34 or raw[:2] != MULTIHASH_SHA256:
        raise TorrentError("Only SHA-256 BitTorrent v2 multihashes are supported")
    return raw[2:]


class V2Metainfo:
    """Validated v2 info dictionary and its external piece layers."""

    def __init__(self, data):
        if not isinstance(data, bytes) or len(data) > 2 * 1024 * 1024:
            raise TorrentError("Metainfo must be bytes, at most 2 MiB")
        root = bdecode(data)
        if not isinstance(root, dict) or not isinstance(root.get(b"info"), dict):
            raise TorrentError("No info dictionary")
        info = root[b"info"]
        version = info.get(b"meta version")
        if version != 2:
            raise TorrentError("Torrent is not BitTorrent v2")
        self.raw = data
        self.info = info
        self.info_bytes = bencode(info)
        self.info_hash = _sha256(self.info_bytes)
        self.v2_info_hash = self.info_hash
        self.wire_hash = self.info_hash[:20]
        # Hybrid torrents carry the v1 fields in the same info dictionary.
        # Keep both identities: SHA-1 is the v1 swarm identity, while SHA-256
        # is the v2 identity. Never substitute one for the other.
        self.v1_info_hash = hashlib.sha1(self.info_bytes).digest() if b"pieces" in info else None
        v1_pieces = info.get(b"pieces")
        if v1_pieces is not None and (
                not isinstance(v1_pieces, bytes) or len(v1_pieces) % 20):
            raise TorrentError("Invalid hybrid v1 piece hashes")
        self.v1_piece_hashes = ([v1_pieces[i:i + 20] for i in range(0, len(v1_pieces), 20)]
                                if v1_pieces is not None else [])
        self.is_hybrid = self.v1_info_hash is not None
        self.name = _component(info.get(b"name"))
        self.piece_length = info.get(b"piece length")
        if (type(self.piece_length) is not int or
                not BLOCK_SIZE <= self.piece_length <= 64 * 1024 * 1024 or
                self.piece_length & (self.piece_length - 1)):
            raise TorrentError("V2 piece length must be a power of two from 16 KiB to 64 MiB")
        self.blocks_per_piece = self.piece_length // BLOCK_SIZE
        tree = info.get(b"file tree")
        if not isinstance(tree, dict) or not tree:
            raise TorrentError("Invalid v2 file tree")
        if b"" in tree:
            raise TorrentError("V2 file-tree root cannot be a file")
        self.files = []
        self.total_length = 0
        self._walk(tree, ())
        if not self.files:
            raise TorrentError("V2 torrent contains no files")
        if len(self.files) > 10000:
            raise TorrentError("Too many v2 files")
        if (self.total_length + self.piece_length - 1) // self.piece_length > MAX_PIECES:
            raise TorrentError("V2 torrent has too many pieces for this streaming client")
        layers = root.get(b"piece layers", {})
        if not isinstance(layers, dict):
            raise TorrentError("Invalid v2 piece layers")
        self.piece_layers = {}
        expected_roots = {}
        for item in self.files:
            length = item["length"]
            pieces_root = item["pieces_root"]
            if length == 0:
                if pieces_root is not None:
                    raise TorrentError("Empty v2 files must not have a pieces root")
                continue
            if pieces_root is None:
                raise TorrentError("Non-empty v2 file is missing pieces root")
            if length > self.piece_length:
                count = (length + self.piece_length - 1) // self.piece_length
                previous = expected_roots.get(pieces_root)
                if previous is not None and previous != count:
                    raise TorrentError("Conflicting v2 files share a pieces root")
                expected_roots[pieces_root] = count
        if set(layers) != set(expected_roots):
            raise TorrentError("V2 piece layers do not match file-tree roots")
        for pieces_root, count in expected_roots.items():
            self.piece_layers[pieces_root] = _validate_piece_layer(
                pieces_root, layers[pieces_root], count, self.blocks_per_piece
            )
        # Build the global peer-wire piece address space. Each non-empty file
        # starts on a piece boundary; alignment gaps are implicit padding pieces.
        self.hashes = [_zero_piece_root(self.blocks_per_piece)
                       for _ in range((self.total_length + self.piece_length - 1) // self.piece_length)]
        self._piece_files = {}
        for file_index, item in enumerate(self.files):
            if not item["length"]:
                continue
            first = item["offset"] // self.piece_length
            for local_index, piece_hash in enumerate(self.piece_hashes_for_file(file_index)):
                global_index = first + local_index
                if global_index >= len(self.hashes):
                    raise TorrentError("V2 file piece is outside the torrent address space")
                self.hashes[global_index] = piece_hash
                self._piece_files[global_index] = (file_index, local_index)
        self.multifile = len(self.files) > 1
        self.private = info.get(b"private") == 1
        self.webseeds = []
        urls = root.get(b"url-list", [])
        if isinstance(urls, bytes):
            urls = [urls]
        if isinstance(urls, list):
            for value in urls[:32]:
                if isinstance(value, bytes):
                    try:
                        url = value.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if urlsplit(url).scheme in ("http", "https"):
                        self.webseeds.append(url)
        self.trackers = []
        announce = root.get(b"announce")
        tiers = root.get(b"announce-list", [])
        candidates = [announce]
        if isinstance(tiers, list):
            candidates.extend(url for tier in tiers if isinstance(tier, list) for url in tier)
        for candidate in candidates[:64]:
            if isinstance(candidate, bytes):
                try:
                    url = candidate.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                from urllib.parse import urlsplit
                if urlsplit(url).scheme in ("http", "https", "udp") and url not in self.trackers:
                    self.trackers.append(url)

    def _walk(self, node, prefix):
        if not isinstance(node, dict) or not node:
            raise TorrentError("Invalid v2 file-tree node")
        leaf = node.get(b"")
        if leaf is not None:
            if len(node) != 1 or not isinstance(leaf, dict):
                raise TorrentError("A v2 file cannot also be a directory")
            length = leaf.get(b"length")
            if type(length) is not int or not 0 <= length <= 1024 ** 4:
                raise TorrentError("Invalid v2 file length")
            pieces_root = leaf.get(b"pieces root")
            if length and (not isinstance(pieces_root, bytes) or len(pieces_root) != HASH_SIZE):
                raise TorrentError("Invalid v2 pieces root")
            if not length and pieces_root is not None:
                raise TorrentError("Empty v2 file has a pieces root")
            if length:
                self.total_length += (-self.total_length) % self.piece_length
            self.files.append({
                "path": prefix,
                "length": length,
                "offset": self.total_length,
                "pieces_root": pieces_root,
                "attr": leaf.get(b"attr", b""),
            })
            self.total_length += length
            return
        for raw_name, child in sorted(node.items()):
            if not isinstance(raw_name, bytes) or not raw_name:
                raise TorrentError("Invalid v2 file-tree path")
            name = _component(raw_name)
            if len(prefix) >= 32:
                raise TorrentError("V2 file path is too deep")
            self._walk(child, prefix + (name,))

    def piece_hashes_for_file(self, file_index):
        """Return the piece-layer hashes, or the sole root for a one-piece file."""
        item = self.files[file_index]
        if item["length"] == 0:
            return []
        if item["length"] > self.piece_length:
            return list(self.piece_layers[item["pieces_root"]])
        return [item["pieces_root"]]

    def piece_size(self, index):
        if type(index) is not int or not 0 <= index < len(self.hashes):
            raise TorrentError("Piece index out of bounds")
        mapping = self._piece_files.get(index)
        if mapping is None:
            return self.piece_length
        file_index, local_index = mapping
        item = self.files[file_index]
        return min(self.piece_length, item["length"] - local_index * self.piece_length)

    def verify(self, index, content):
        mapping = self._piece_files.get(index)
        if mapping is None:
            if len(content) != self.piece_length or any(content):
                raise TorrentError("Invalid v2 alignment-padding piece")
            return content
        file_index, local_index = mapping
        return self.verify_piece(file_index, local_index, content)

    def verify_piece(self, file_index, piece_index, content):
        """Verify one complete logical v2 piece against its Merkle piece hash."""
        item = self.files[file_index]
        if not isinstance(content, bytes):
            raise TorrentError("Piece data must be bytes")
        piece_count = max(1, (item["length"] + self.piece_length - 1) // self.piece_length)
        if not 0 <= piece_index < piece_count:
            raise TorrentError("V2 piece index out of bounds")
        expected_size = min(self.piece_length, item["length"] - piece_index * self.piece_length)
        if len(content) != expected_size:
            raise TorrentError("V2 piece has the wrong size")
        blocks = [_sha256(content[i:i + BLOCK_SIZE]) for i in range(0, len(content), BLOCK_SIZE)]
        # A file contained in one piece uses the file's natural Merkle height.
        # Multi-piece files use a fixed-height tree for every logical piece,
        # including the final, short piece.
        if item["length"] > self.piece_length:
            blocks.extend([bytes(HASH_SIZE)] * (self.blocks_per_piece - len(blocks)))
        actual = merkle_root(blocks)
        hashes = self.piece_hashes_for_file(file_index)
        if actual != hashes[piece_index]:
            raise TorrentError("V2 Merkle piece verification failed")
        return content
