# HashMin Predicates Demonstration 

A simple Python demo for **HashMin Predicates**.

HashMin is a minimal-disclosure proof idea for small credential claims like:

```text
age >= 18
score >= 70
membership_level >= 2
````

The holder proves that a committed value is greater than or equal to a threshold without revealing the full value.

This repo is for **Paper: HashMin Predicates: Simple HashBased Minimal Disclosure Proofs
for Small Credential Range Claims**.

It is intentionally simple and beginner-friendly.

---

## What this demo shows

This demo shows how to:

1. Convert a number into binary bits.
2. Commit to each bit using a hash and a random salt.
3. Put all bit commitments into a Merkle tree.
4. Reveal only the bits needed to prove `value >= threshold`.
5. Verify the proof using the Merkle root.

Example:

```text
value     = 23
threshold = 18

23 in binary = 00010111
18 in binary = 00010010
```

The proof reveals only the matching prefix and the decisive bit.

The lower bits stay hidden.

---

## Important privacy rule

Each bit has its own random salt.

For bit `i`:

```text
C_i = H(bit_i || r_i)
```

Where:

```text
C_i   = commitment
bit_i = the bit value, either 0 or 1
r_i   = random salt for that bit
```

Opened bits reveal:

```text
bit_i + r_i
```

Hidden bits reveal only:

```text
C_i
```

The salt for a hidden bit is never revealed.

If the salt is revealed, the verifier can test both `0` and `1` and learn the hidden bit.

---

## Folder structure

```text
@hashmin-predicates-demo/
  hashmin.py
  @hashmin/
    utils.py
    @primitives/
      hashing.py
      commitments.py
      merkle.py
    @protocol/
      credential.py
      proofs.py
```

### `hashmin.py`

The simple runner file.

Run this file to use the demo.

```bash
python hashmin.py
```

### `hashmin/primitives/hashing.py`

Contains basic SHA-256 hash helpers.

### `hashmin/primitives/commitments.py`

Creates salted hash commitments for individual bits.

### `hashmin/primitives/merkle.py`

Builds Merkle trees and verifies Merkle paths.

### `hashmin/protocol/credential.py`

Creates a demo credential.

A credential contains:

```text
bits
salts
commitments
Merkle root
```

### `hashmin/protocol/proofs.py`

Creates and verifies `value >= threshold` proofs.

### `hashmin/utils.py`

Small helper functions for JSON and binary conversion.

---

## Requirements

No external Python packages are required.

This project only uses the Python standard library.

Recommended:

```text
Python 3.10+ (tested)
```

`requirements.txt` can be empty

---

## How to run

Clone the repo:

```bash
git clone https://github.com/mayank-muthanna/HashMin-Predicates-Demo.git
cd HashMin-Predicates-Demo
```

Run the demo:

```bash
python hashmin.py
```

You will see a menu:

```text
HashMin Demo
============================================================
1. Run full demo
2. Create credential.json
3. Create proof.json from credential.json
4. Verify proof.json
```

Choose option `1` for the easiest full demo.

---

## Option 1: Run full demo

This runs the full flow:

```text
issue credential -> create proof -> verify proof
```

Default values:

```text
value = 23
threshold = 18
bits = 8
attribute = age
```

Expected result:

```text
Verification
============================================================
ACCEPT
```

---

## Option 2: Create credential.json

This creates a credential file.

The credential contains the private value, the bits, salts, commitments, and Merkle root.

Run:

```bash
python hashmin.py
```

Choose:

```text
2. Create credential.json
```

This creates:

```text
credential.json
```

Do not treat this file as public in a real system because it contains the original value and all salts.

---

## Option 3: Create proof.json

This loads:

```text
credential.json
```

and creates:

```text
proof.json
```

The proof reveals only the bits and salts needed to prove the threshold claim.

Hidden lower bits do not reveal their salts.

---

## Option 4: Verify proof.json

This loads:

```text
proof.json
```

and verifies the proof.

If the proof is valid, the result is:

```text
"ok": true
```

or:

```text
ACCEPT
```

depending on the command output.

---

## What is revealed?

For a proof of:

```text
value >= threshold
```

the verifier learns:

```text
1. the threshold
2. that the value is at least the threshold
3. the matching prefix bits
4. the decisive bit
5. commitments for hidden lower bits
```

The verifier does not learn:

```text
1. hidden lower bit values
2. salts for hidden lower bits
3. the exact value in many cases
```

---

## Example

Suppose:

```text
value = 13
threshold = 8
```

Binary:

```text
13 = 1101
8  = 1000
```

Compare from left to right:

```text
13: 1 1 0 1
8:  1 0 0 0
```

The first bit is the same:

```text
1 = 1
```

The second bit is decisive:

```text
1 > 0
```

So the proof only needs to reveal:

```text
1 1
```

The lower bits:

```text
0 1
```

can stay hidden.

---

## What this demo does not implement

This is only the primitive demo.

It does not implement:

```text
real issuer digital signatures
replay protection
revocation
expiry
wallets
verifier policy controls
repeated-query protection
full credential protocol
```

Those belong to later papers / repos.

For this demo, the verifier assumes the Merkle root is trusted.

In a real credential system, the issuer would digitally sign the Merkle root.

---

## Research positioning

HashMin is not a full zero-knowledge proof system.

It intentionally leaks a small amount of comparison information.

It is better described as:

```text
minimal disclosure
controlled leakage
hash based
audit friendly
```

The goal is not to beat advanced cryptographic systems.

The goal is to make a small credential predicate proof easy to understand, implement, and audit.

---

## License

MIT License.

---

## Warning

This is a research and educational demo.

Do not use it in production without professional cryptographic review.

