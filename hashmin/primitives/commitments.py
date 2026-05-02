"""
Hash commitments.

A bit commitment hides one bit until the holder opens it.

For bit position i:

    C_i = H(bit_i || r_i)

In this demo we also include:
- credential_id
- attribute_name
- bit index
- bit length
- a domain tag

This prevents mixing commitments between different credentials or attributes.
"""

from __future__ import annotations

from hashmin.primitives.hashing import BIT_COMMIT_DOMAIN, sha256_hex
from hashmin.utils import canonical_json_bytes


def commit_bit(
    *,
    credential_id: str,
    attribute_name: str,
    nbits: int,
    bit_index: int,
    bit: int,
    salt_hex: str,
) -> str:
    """
    Commit to one bit.

    Important rules:
    - every bit must get its own fresh salt
    - opened bits reveal bit and salt
    - hidden bits reveal only the commitment, not the salt
    """
    if bit not in (0, 1):
        raise ValueError("bit must be 0 or 1")

    if bit_index < 0 or bit_index >= nbits:
        raise ValueError("bit_index out of range")

    # Validate that salt is valid hex.
    bytes.fromhex(salt_hex)

    preimage = {
        "domain": BIT_COMMIT_DOMAIN,
        "credential_id": credential_id,
        "attribute_name": attribute_name,
        "nbits": nbits,
        "bit_index": bit_index,
        "bit": bit,
        "salt_hex": salt_hex,
    }

    return sha256_hex(canonical_json_bytes(preimage))
