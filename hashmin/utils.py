"""
Small utility helpers.

These are not cryptographic by themselves.
They just keep encoding and file handling consistent.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List


def canonical_json_bytes(value: Any) -> bytes:
    """
    Turn data into stable JSON bytes.

    This matters because both prover and verifier must hash the same bytes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def int_to_bits(value: int, nbits: int) -> List[int]:
    """
    Convert an integer to fixed-width bits.

    Bits are returned from most significant to least significant.

    Example:
      int_to_bits(13, 4) -> [1, 1, 0, 1]
    """
    if not isinstance(value, int):
        raise TypeError("value must be an integer")

    if not isinstance(nbits, int):
        raise TypeError("nbits must be an integer")

    if nbits <= 0:
        raise ValueError("nbits must be positive")

    if value < 0 or value >= (1 << nbits):
        raise ValueError(
            f"value must be in range 0..{(1 << nbits) - 1} for {nbits} bits"
        )

    return [(value >> shift) & 1 for shift in range(nbits - 1, -1, -1)]


def bits_to_string(bits: List[int]) -> str:
    """Turn [1, 0, 1] into '101'."""
    return "".join(str(bit) for bit in bits)


def load_json(path: str) -> Dict[str, Any]:
    """Load a JSON file."""
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def save_json(path: str, data: Dict[str, Any]) -> None:
    """Save a JSON file in a readable format."""
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, sort_keys=True)
        file.write("\n")
