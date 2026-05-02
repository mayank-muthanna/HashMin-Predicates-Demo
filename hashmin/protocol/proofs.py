"""
Proof generation and verification.

This is the actual HashMin predicate logic.

Goal:
    prove committed value >= public threshold

Method:
    reveal only the matching prefix and decisive bit.
    hide the lower bits after the decisive bit.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from hashmin.primitives.commitments import commit_bit
from hashmin.primitives.merkle import (
    build_merkle_tree,
    merkle_path,
    verify_merkle_path,
)
from hashmin.protocol.credential import SCHEME
from hashmin.utils import bits_to_string, int_to_bits


def first_differing_bit(
    value_bits: List[int],
    threshold_bits: List[int],
) -> Optional[int]:
    """
    Return first index where value and threshold differ.

    Bits are MSB-first.
    Return None if both bit strings are equal.
    """
    if len(value_bits) != len(threshold_bits):
        raise ValueError("bit arrays must have same length")

    for index, (value_bit, threshold_bit) in enumerate(zip(value_bits, threshold_bits)):
        if value_bit != threshold_bit:
            return index

    return None


def prove_gte(credential: Dict[str, Any], threshold: int) -> Dict[str, Any]:
    """
    Create proof that committed value >= threshold.

    Opened part:
      - prefix bits
      - decisive bit
      - salts for opened bits

    Hidden part:
      - lower commitments
      - no lower salts
      - no lower bit values
    """
    if credential.get("scheme") != SCHEME:
        raise ValueError("unsupported credential scheme")

    if credential.get("type") != "holder_credential":
        raise ValueError("expected holder_credential")

    nbits = int(credential["nbits"])
    value = int(credential["value"])
    attribute_name = str(credential["attribute_name"])
    credential_id = str(credential["credential_id"])

    value_bits = list(credential["bits_msb_first"])
    threshold_bits = int_to_bits(threshold, nbits)

    if value < threshold:
        raise ValueError(f"cannot prove value >= threshold because {value} < {threshold}")

    commitments = list(credential["commitments"])
    salts = list(credential["salts_hex"])

    # Recompute commitments so corrupted credentials fail early.
    recomputed_commitments: List[str] = []

    for index, bit in enumerate(value_bits):
        recomputed_commitments.append(
            commit_bit(
                credential_id=credential_id,
                attribute_name=attribute_name,
                nbits=nbits,
                bit_index=index,
                bit=int(bit),
                salt_hex=str(salts[index]),
            )
        )

    if recomputed_commitments != commitments:
        raise ValueError("credential commitments do not match bits/salts")

    levels = build_merkle_tree(commitments)
    root = levels[-1][0]

    if root != credential["merkle_root"]:
        raise ValueError("credential Merkle root does not match commitments")

    decisive_index = first_differing_bit(value_bits, threshold_bits)

    if decisive_index is None:
        # x == T. Reveal all bits.
        revealed_indices = list(range(nbits))
        hidden_indices: List[int] = []
        equality = True
    else:
        # Since value >= threshold and not equal, the first difference must be:
        # value bit = 1, threshold bit = 0.
        if not (
            value_bits[decisive_index] == 1
            and threshold_bits[decisive_index] == 0
        ):
            raise ValueError("internal comparison error")

        revealed_indices = list(range(decisive_index + 1))
        hidden_indices = list(range(decisive_index + 1, nbits))
        equality = False

    revealed: List[Dict[str, Any]] = []

    for index in revealed_indices:
        revealed.append(
            {
                "index": index,
                "display_position": nbits - 1 - index,
                "bit": int(value_bits[index]),
                "salt_hex": salts[index],
                "commitment": commitments[index],
                "merkle_path": merkle_path(levels, index),
            }
        )

    hidden: List[Dict[str, Any]] = []

    for index in hidden_indices:
        hidden.append(
            {
                "index": index,
                "display_position": nbits - 1 - index,
                "commitment": commitments[index],
                "merkle_path": merkle_path(levels, index),
            }
        )

    return {
        "scheme": SCHEME,
        "type": "gte_proof",
        "credential_id": credential_id,
        "attribute_name": attribute_name,
        "predicate": "gte",
        "threshold": threshold,
        "threshold_bits_msb_first": threshold_bits,
        "nbits": nbits,
        "merkle_root": root,
        "decisive_index": decisive_index,
        "equality": equality,
        "revealed": revealed,
        "hidden": hidden,
        "leakage_note": (
            "This proof reveals the matching prefix and decisive bit. "
            "Lower bits after the decisive bit remain hidden because their salts "
            "and bit values are not revealed."
        ),
    }


def verify_gte(
    proof: Dict[str, Any],
    *,
    expected_threshold: Optional[int] = None,
    trusted_root: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Verify a HashMin >= proof.

    trusted_root is how this primitive demo models issuer trust.
    Later, trusted_root should come from a real issuer signature.
    """
    errors: List[str] = []

    if proof.get("scheme") != SCHEME:
        errors.append("unsupported scheme")

    if proof.get("type") != "gte_proof":
        errors.append("expected proof type gte_proof")

    if proof.get("predicate") != "gte":
        errors.append("expected predicate gte")

    try:
        nbits = int(proof["nbits"])
        threshold = int(proof["threshold"])
        root = str(proof["merkle_root"])
        credential_id = str(proof["credential_id"])
        attribute_name = str(proof["attribute_name"])
        threshold_bits = int_to_bits(threshold, nbits)
    except Exception as error:
        return {"ok": False, "errors": [f"invalid proof metadata: {error}"]}

    if expected_threshold is not None and threshold != expected_threshold:
        errors.append(f"threshold mismatch: proof has {threshold}, expected {expected_threshold}")

    if trusted_root is not None and root != trusted_root:
        errors.append("trusted root mismatch")

    if proof.get("threshold_bits_msb_first") != threshold_bits:
        errors.append("threshold bits do not match threshold")

    revealed = proof.get("revealed", [])
    hidden = proof.get("hidden", [])

    if not isinstance(revealed, list) or not isinstance(hidden, list):
        return {"ok": False, "errors": errors + ["revealed and hidden must be lists"]}

    revealed_by_index: Dict[int, Dict[str, Any]] = {}
    hidden_by_index: Dict[int, Dict[str, Any]] = {}

    # Check every opened bit:
    # 1. bit + salt recreate the commitment
    # 2. commitment is inside the Merkle root
    for item in revealed:
        try:
            index = int(item["index"])
            bit = int(item["bit"])
            salt_hex = str(item["salt_hex"])
            commitment = str(item["commitment"])
            path = list(item["merkle_path"])

            if index in revealed_by_index:
                errors.append(f"duplicate revealed index {index}")

            revealed_by_index[index] = item

            recomputed = commit_bit(
                credential_id=credential_id,
                attribute_name=attribute_name,
                nbits=nbits,
                bit_index=index,
                bit=bit,
                salt_hex=salt_hex,
            )

            if recomputed != commitment:
                errors.append(f"commitment mismatch for revealed index {index}")

            if not verify_merkle_path(
                leaf_hex=commitment,
                leaf_index=index,
                path=path,
                root_hex=root,
            ):
                errors.append(f"bad Merkle path for revealed index {index}")

        except Exception as error:
            errors.append(f"invalid revealed item: {error}")

    # Check every hidden bit:
    # 1. it must not reveal bit or salt
    # 2. commitment is inside the Merkle root
    for item in hidden:
        try:
            index = int(item["index"])
            commitment = str(item["commitment"])
            path = list(item["merkle_path"])

            if "bit" in item:
                errors.append(f"hidden index {index} must not reveal bit")

            if "salt_hex" in item:
                errors.append(f"hidden index {index} must not reveal salt")

            if index in hidden_by_index:
                errors.append(f"duplicate hidden index {index}")

            hidden_by_index[index] = item

            if not verify_merkle_path(
                leaf_hex=commitment,
                leaf_index=index,
                path=path,
                root_hex=root,
            ):
                errors.append(f"bad Merkle path for hidden index {index}")

        except Exception as error:
            errors.append(f"invalid hidden item: {error}")

    all_indices = set(revealed_by_index.keys()) | set(hidden_by_index.keys())

    for index in all_indices:
        if index < 0 or index >= nbits:
            errors.append(f"index out of range: {index}")

    overlap = set(revealed_by_index.keys()) & set(hidden_by_index.keys())

    if overlap:
        errors.append(f"indices cannot be both revealed and hidden: {sorted(overlap)}")

    decisive_index = proof.get("decisive_index")
    equality = bool(proof.get("equality"))

    # Check the actual >= comparison.
    if equality:
        expected_revealed = set(range(nbits))
        expected_hidden: set[int] = set()

        if set(revealed_by_index.keys()) != expected_revealed:
            errors.append("equality proof must reveal all bit positions")

        if set(hidden_by_index.keys()) != expected_hidden:
            errors.append("equality proof must not contain hidden positions")

        for index in range(nbits):
            item = revealed_by_index.get(index)
            if item is not None and int(item["bit"]) != threshold_bits[index]:
                errors.append(f"equality bit mismatch at index {index}")

    else:
        if decisive_index is None:
            errors.append("non-equality proof must include decisive_index")
        else:
            try:
                decisive = int(decisive_index)

                if decisive < 0 or decisive >= nbits:
                    errors.append("decisive_index out of range")
                else:
                    expected_revealed = set(range(decisive + 1))
                    expected_hidden = set(range(decisive + 1, nbits))

                    if set(revealed_by_index.keys()) != expected_revealed:
                        errors.append(
                            f"revealed indices should be {sorted(expected_revealed)}, "
                            f"got {sorted(revealed_by_index.keys())}"
                        )

                    if set(hidden_by_index.keys()) != expected_hidden:
                        errors.append(
                            f"hidden indices should be {sorted(expected_hidden)}, "
                            f"got {sorted(hidden_by_index.keys())}"
                        )

                    # Prefix bits must match the threshold.
                    for index in range(decisive):
                        item = revealed_by_index.get(index)
                        if item is not None and int(item["bit"]) != threshold_bits[index]:
                            errors.append(f"prefix mismatch at index {index}")

                    # Decisive bit must prove value > threshold.
                    decisive_item = revealed_by_index.get(decisive)

                    if decisive_item is not None:
                        if int(decisive_item["bit"]) != 1:
                            errors.append("decisive bit must be 1")

                        if threshold_bits[decisive] != 0:
                            errors.append("threshold decisive bit must be 0")

            except Exception as error:
                errors.append(f"invalid decisive_index: {error}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "verified_predicate": f"{proof.get('attribute_name', 'attribute')} >= {threshold}",
        "trusted_root_checked": trusted_root is not None,
        "root": root,
    }


def explain_proof(proof: Dict[str, Any]) -> str:
    """Create a human-readable explanation of a proof."""
    threshold = int(proof["threshold"])
    threshold_bits = proof["threshold_bits_msb_first"]

    revealed = sorted(proof["revealed"], key=lambda item: item["index"])
    hidden = sorted(proof["hidden"], key=lambda item: item["index"])

    lines: List[str] = []

    lines.append("HashMin >= Proof")
    lines.append("=" * 60)
    lines.append(f"Attribute:      {proof['attribute_name']}")
    lines.append(f"Threshold:      {threshold}")
    lines.append(f"Threshold bits: {bits_to_string(threshold_bits)}")
    lines.append(f"Merkle root:    {proof['merkle_root']}")
    lines.append("")

    lines.append("Revealed bits:")

    if revealed:
        for item in revealed:
            lines.append(
                f"  index {item['index']} "
                f"(position {item['display_position']}): "
                f"bit={item['bit']}, "
                f"salt={item['salt_hex'][:16]}..."
            )
    else:
        lines.append("  none")

    lines.append("")
    lines.append("Hidden lower bits:")

    if hidden:
        for item in hidden:
            lines.append(
                f"  index {item['index']} "
                f"(position {item['display_position']}): "
                f"commitment={item['commitment'][:24]}..., "
                f"salt hidden"
            )
    else:
        lines.append("  none")

    lines.append("")
    lines.append("Leakage:")
    lines.append(f"  {proof['leakage_note']}")

    return "\n".join(lines)
