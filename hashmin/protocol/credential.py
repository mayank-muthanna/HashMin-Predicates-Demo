"""
Credential issuing for the primitive demo.

This creates:
- fixed width bits for the value
- one fresh salt per bit
- one commitment per bit
- one Merkle root over all commitments

Simplification:
- no real issuer signature
- verifier is assumed to trust the Merkle root

"""

from __future__ import annotations

import secrets
from typing import Any, Dict, List

from hashmin.primitives.commitments import commit_bit
from hashmin.primitives.merkle import merkle_root
from hashmin.utils import int_to_bits


SCHEME = "HashMin-Predicate-v1"


def issue_credential(
    value: int,
    nbits: int = 8,
    attribute_name: str = "age",
) -> Dict[str, Any]:
    """
    Create a holder-side credential for one numeric attribute.

    Each bit gets its own fresh 256-bit salt.
    """
    bits = int_to_bits(value, nbits)
    credential_id = secrets.token_hex(16)

    salts: List[str] = []
    commitments: List[str] = []

    for index, bit in enumerate(bits):
        # One unique random salt per bit.
        salt_hex = secrets.token_hex(32)
        salts.append(salt_hex)

        commitment = commit_bit(
            credential_id=credential_id,
            attribute_name=attribute_name,
            nbits=nbits,
            bit_index=index,
            bit=bit,
            salt_hex=salt_hex,
        )

        commitments.append(commitment)

    root = merkle_root(commitments)

    return {
        "scheme": SCHEME,
        "type": "holder_credential",
        "credential_id": credential_id,
        "attribute_name": attribute_name,
        "value": value,
        "nbits": nbits,
        "bits_msb_first": bits,
        "salts_hex": salts,
        "commitments": commitments,
        "merkle_root": root,
        "signature_note": (
            "No issuer signature in this zero-dependency primitive demo. "
            "Verification assumes the Merkle root is trusted."
        ),
    }
