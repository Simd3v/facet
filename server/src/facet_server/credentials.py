# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Encrypt the saved database login at rest.

The key comes from the environment (`FACET_CREDENTIAL_KEY`, or `FACET_SECRET`).
Callers do not choose a product-specific store.
"""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_PREFIX = "enc:v1:"
_AAD = b"facet-business-dsn"
_WEAK = {"facet-dev-secret", "change-me", "local-dev-only-replace-me"}


def _raw_key() -> str:
    return (os.environ.get("FACET_CREDENTIAL_KEY") or os.environ.get("FACET_SECRET") or "").strip()


def key_strength() -> str:
    """strong, weak, or missing. A weak key still encrypts, and is refused for a remote database."""
    raw = _raw_key()
    if not raw:
        return "missing"
    if len(raw) < 16 or raw in _WEAK:
        return "weak"
    return "strong"


def _aes_key() -> bytes | None:
    raw = _raw_key()
    if not raw:
        return None
    return hashlib.sha256(raw.encode()).digest()


def encrypt_secret(plain: str) -> str:
    key = _aes_key()
    if key is None:
        return plain
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, plain.encode(), _AAD)
    return _PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt_secret(stored: str) -> str:
    if not stored.startswith(_PREFIX):
        return stored
    key = _aes_key()
    if key is None:
        raise ValueError("The saved database login is encrypted, and no FACET_SECRET is set.")
    blob = base64.urlsafe_b64decode(stored[len(_PREFIX) :])
    nonce, sealed = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, sealed, _AAD).decode()


def storage_label(stored: str | None) -> str:
    if not stored:
        return "missing"
    if stored.startswith(_PREFIX):
        return "encrypted"
    return "plaintext"
