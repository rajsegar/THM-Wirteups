#!/usr/bin/env python3
"""Reproduce the known-plaintext XOR + Base64 analysis from TryHackMe Devie."""

import base64

known_plaintext = b"AAAAAAAAAAAA"
known_ciphertext_b64 = "MjQxJDMyJCIzJDUq"
gordon_ciphertext_b64 = "NEUEDTIeN1MRDg5K"

known_ciphertext = base64.b64decode(known_ciphertext_b64)
key = bytes(p ^ c for p, c in zip(known_plaintext, known_ciphertext))

gordon_ciphertext = base64.b64decode(gordon_ciphertext_b64)
password = bytes(c ^ k for c, k in zip(gordon_ciphertext, key))

print("Recovered XOR key:", key.decode())
print("Recovered Gordon password:", password.decode())
