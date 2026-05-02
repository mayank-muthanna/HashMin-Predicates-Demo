"""
HashMin simple demo.

This file is only the user-facing runner.

The real logic is inside:
- hashmin/primitives/   -> hash, commitments, Merkle tree
- hashmin/protocol/     -> issue, prove, verify
"""

import json

from hashmin.protocol import issue_credential, prove_gte, verify_gte, explain_proof
from hashmin.utils import bits_to_string, int_to_bits, load_json, save_json


# ------------------------------------------------------------
# Default demo values
# ------------------------------------------------------------

DEFAULT_VALUE = 23
DEFAULT_THRESHOLD = 18
DEFAULT_BITS = 8
DEFAULT_ATTRIBUTE = "age"


# ------------------------------------------------------------
# Small input helpers
# ------------------------------------------------------------

def ask_number(label, default_value):
    """
    Ask the user for a number.

    If the user presses Enter, use the default value.
    """
    user_input = input(f"{label} [{default_value}]: ").strip()

    if user_input == "":
        return default_value

    return int(user_input)


def ask_text(label, default_value):
    """
    Ask the user for text.

    If the user presses Enter, use the default value.
    """
    user_input = input(f"{label} [{default_value}]: ").strip()

    if user_input == "":
        return default_value

    return user_input


# ------------------------------------------------------------
# Main demo
# ------------------------------------------------------------

def run_demo():
    """
    Run the full flow:

    1. Create credential
    2. Create proof
    3. Verify proof
    """

    print("\nEnter demo values.")
    print("Press Enter to use the default.\n")

    value = ask_number("Value", DEFAULT_VALUE)
    threshold = ask_number("Threshold", DEFAULT_THRESHOLD)
    bits = ask_number("Number of bits", DEFAULT_BITS)
    attribute = ask_text("Attribute name", DEFAULT_ATTRIBUTE)

    credential = issue_credential(
        value=value,
        nbits=bits,
        attribute_name=attribute,
    )

    proof = prove_gte(
        credential=credential,
        threshold=threshold,
    )

    result = verify_gte(
        proof,
        expected_threshold=threshold,
        trusted_root=credential["merkle_root"],
    )

    print("\nHashMin primitive demo")
    print("=" * 60)

    print(f"Value:          {value}")
    print(f"Value bits:     {bits_to_string(credential['bits_msb_first'])}")
    print(f"Threshold:      {threshold}")
    print(f"Threshold bits: {bits_to_string(int_to_bits(threshold, bits))}")

    print("")
    print(explain_proof(proof))

    print("\nVerification")
    print("=" * 60)

    if result["ok"]:
        print("ACCEPT")
    else:
        print("REJECT")
        print("Errors:")
        for error in result["errors"]:
            print(f"- {error}")


# ------------------------------------------------------------
# JSON file commands
# ------------------------------------------------------------

def create_credential_file():
    """
    Create a credential and save it to credential.json.
    """

    print("\nCreate credential\n")

    value = ask_number("Value", DEFAULT_VALUE)
    bits = ask_number("Number of bits", DEFAULT_BITS)
    attribute = ask_text("Attribute name", DEFAULT_ATTRIBUTE)

    credential = issue_credential(
        value=value,
        nbits=bits,
        attribute_name=attribute,
    )

    save_json("credential.json", credential)

    print("\nSaved credential.json")
    print(f"Merkle root: {credential['merkle_root']}")


def create_proof_file():
    """
    Load credential.json, create a proof, and save proof.json.
    """

    print("\nCreate proof from credential.json\n")

    threshold = ask_number("Threshold", DEFAULT_THRESHOLD)

    credential = load_json("credential.json")

    proof = prove_gte(
        credential=credential,
        threshold=threshold,
    )

    save_json("proof.json", proof)

    print("\nSaved proof.json")
    print("")
    print(explain_proof(proof))


def verify_proof_file():
    """
    Load proof.json and verify it.
    """

    print("\nVerify proof.json\n")

    threshold = ask_number("Expected threshold", DEFAULT_THRESHOLD)

    proof = load_json("proof.json")

    result = verify_gte(
        proof,
        expected_threshold=threshold,
    )

    print("\nVerification result")
    print("=" * 60)
    print(json.dumps(result, indent=2))


# ------------------------------------------------------------
# Simple menu
# ------------------------------------------------------------

def main():
    print("\nHashMin Demo")
    print("=" * 60)
    print("1. Run full demo")
    print("2. Create credential.json")
    print("3. Create proof.json from credential.json")
    print("4. Verify proof.json")
    print("")

    choice = input("Choose an option [1]: ").strip()

    if choice == "":
        choice = "1"

    if choice == "1":
        run_demo()
    elif choice == "2":
        create_credential_file()
    elif choice == "3":
        create_proof_file()
    elif choice == "4":
        verify_proof_file()
    else:
        print("Unknown option.")


main()