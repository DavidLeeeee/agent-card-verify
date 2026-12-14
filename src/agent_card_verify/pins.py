"""Fingerprints: the SHA-256 of a certificate's public key (SPKI), and of an Agent Card's canonical JSON."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

TLS_PIN = re.compile(r"sha256//[A-Za-z0-9+/]{43}=")
CARD_HASH = re.compile(r"sha256:[0-9a-f]{64}")


class IdentityError(Exception):
    """A certificate or Agent Card cannot be read, fetched or pinned."""


def _tlv(der: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, start of value, end of value) of the DER element at ``pos``."""
    if pos + 2 > len(der):
        raise IdentityError("certificate is truncated")
    tag, length = der[pos], der[pos + 1]
    pos += 2
    if length & 0x80:
        size = length & 0x7F
        if size == 0 or size > 4 or pos + size > len(der):
            raise IdentityError("certificate has a bad length")
        length = int.from_bytes(der[pos : pos + size], "big")
        pos += size
    end = pos + length
    if end > len(der):
        raise IdentityError("certificate is truncated")
    return tag, pos, end


def subject_public_key_info(der: bytes) -> bytes:
    """The DER ``SubjectPublicKeyInfo`` of an X.509 certificate (the public key and its algorithm)."""
    tag, cert_start, _ = _tlv(der, 0)
    if tag != 0x30:
        raise IdentityError("not a DER certificate")
    tag, pos, _ = _tlv(der, cert_start)
    if tag != 0x30:
        raise IdentityError("not a DER certificate")
    tag, _, end = _tlv(der, pos)
    if tag == 0xA0:  # explicit [0] version (v2/v3 certificates)
        pos = end
    for _ in range(5):  # serialNumber, signature, issuer, validity, subject
        _, _, pos = _tlv(der, pos)
    tag, _, end = _tlv(der, pos)
    if tag != 0x30:
        raise IdentityError("certificate has no public key")
    return der[pos:end]


def tls_pin(der: bytes) -> str:
    """``sha256//<base64>`` of the public key: the format of ``curl --pinnedpubkey``.

    It stays the same when a certificate is renewed with the same key.
    """
    digest = hashlib.sha256(subject_public_key_info(der)).digest()
    return "sha256//" + base64.b64encode(digest).decode("ascii")


def card_hash(card: Mapping[str, Any]) -> str:
    """``sha256:<hex>`` of the Agent Card as canonical JSON (sorted keys, no spaces)."""
    text = json.dumps(card, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()
