"""
Hash primitive.

This file is intentionally tiny:
- use SHA-256
- add domain separation strings
- hash Merkle node pairs

Domain separation means we tag what we are hashing.
This prevents accidentally using the same hash format for different purposes.
"""

from __future__ import annotations

import hashlib


BIT_COMMIT_DOMAIN = "HashMin-bit-commitment-v1"
NODE_DOMAIN = b"HashMin-merkle-node-v1"


def sha256_hex(data: bytes) -> str:
    """Return SHA-256(data) as a hex string."""
    return hashlib.sha256(data).hexdigest()


def hash_pair(left_hex: str, right_hex: str) -> str:
    """
    Hash two Merkle children together.

    Both children are hex strings.
    The output is also a hex string.
    """
    left = bytes.fromhex(left_hex)
    right = bytes.fromhex(right_hex)

    return sha256_hex(NODE_DOMAIN + left + right)
