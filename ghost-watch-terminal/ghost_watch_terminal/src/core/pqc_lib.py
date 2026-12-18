"""
Ghost-Watch Terminal — PQC Library
====================================
Simulated PQC interface — ML-KEM-768/ML-DSA-65 are placeholders, signing
is pyspx SPHINCS+-SHAKE-128f or HMAC-SHA3-256, AES-256-GCM is real and
fails closed. See PQCLayer in engine.py; status() reports simulated flags.
"""
from __future__ import annotations
import hashlib, hmac, os
from .engine import PQCLayer

# Re-export for convenience
__all__ = ["PQCLayer", "pqc_sign", "pqc_encrypt"]

_default_layer = None

def get_default() -> PQCLayer:
    global _default_layer
    if _default_layer is None:
        _default_layer = PQCLayer()
    return _default_layer

def pqc_sign(message: bytes) -> str:
    return get_default().sign(message)

def pqc_encrypt(plaintext: bytes) -> bytes:
    return get_default().encrypt(plaintext)