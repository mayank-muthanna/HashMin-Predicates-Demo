"""
Merkle tree primitive.

A Merkle tree lets us compress many bit commitments into one root hash.

The issuer signs/trusts only the root.
The holder proves that a commitment is inside the tree using a Merkle path.
"""

from __future__ import annotations

from typing import List

from hashmin.primitives.hashing import hash_pair


def build_merkle_tree(leaves: List[str]) -> List[List[str]]:
    """
    Build Merkle tree levels.

    levels[0] is the leaf level.
    levels[-1][0] is the root.

    If a level has an odd number of nodes, the final node is duplicated.
    """
    if not leaves:
        raise ValueError("cannot build a Merkle tree with no leaves")

    for leaf in leaves:
        bytes.fromhex(leaf)

    levels: List[List[str]] = [list(leaves)]
    current = list(leaves)

    while len(current) > 1:
        next_level: List[str] = []

        for i in range(0, len(current), 2):
            left = current[i]
            right = current[i + 1] if i + 1 < len(current) else current[i]
            next_level.append(hash_pair(left, right))

        levels.append(next_level)
        current = next_level

    return levels


def merkle_root(leaves: List[str]) -> str:
    """Return the Merkle root for a list of leaves."""
    return build_merkle_tree(leaves)[-1][0]


def merkle_path(levels: List[List[str]], leaf_index: int) -> List[str]:
    """
    Return the sibling hashes needed to prove one leaf is in the tree.

    The verifier uses the leaf index to know left/right order.
    """
    if leaf_index < 0 or leaf_index >= len(levels[0]):
        raise ValueError("leaf_index out of range")

    path: List[str] = []
    index = leaf_index

    for level in levels[:-1]:
        if index % 2 == 0:
            sibling_index = index + 1
            sibling = level[sibling_index] if sibling_index < len(level) else level[index]
        else:
            sibling = level[index - 1]

        path.append(sibling)
        index //= 2

    return path


def verify_merkle_path(
    *,
    leaf_hex: str,
    leaf_index: int,
    path: List[str],
    root_hex: str,
) -> bool:
    """
    Check that a leaf belongs to the Merkle root at the claimed index.
    """
    try:
        current = leaf_hex
        bytes.fromhex(current)
        bytes.fromhex(root_hex)

        index = leaf_index

        for sibling in path:
            bytes.fromhex(sibling)

            if index % 2 == 0:
                current = hash_pair(current, sibling)
            else:
                current = hash_pair(sibling, current)

            index //= 2

        return current == root_hex

    except Exception:
        return False
