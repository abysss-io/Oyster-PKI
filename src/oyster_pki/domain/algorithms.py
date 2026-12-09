from __future__ import annotations

from dataclasses import dataclass

from oyster_pki.domain.constants import HashAlgo, KeyAlgo, P12Mode

RATING_MAX = 5
_FULL = "●"
_EMPTY = "○"


@dataclass(frozen=True)
class Rating:
    """Relative 1-5 scores for choosing an option; higher is always better for the user."""

    strength: int
    speed: int
    size: int
    compatibility: int
    security: str
    quantum_safe: bool
    best_for: str


RATING_AXES = (
    ("strength", "Strength", "Resistance to attack today (classical computers)"),
    ("speed", "Speed", "Key generation, signing and handshake cost (higher = cheaper)"),
    ("size", "Size", "Key/signature/certificate size on the wire (higher = smaller)"),
    ("compatibility", "Compat", "Support across browsers, OSes, devices and TLS libraries"),
)

KEY_RATINGS: dict[KeyAlgo, Rating] = {
    KeyAlgo.RSA_2048: Rating(2, 3, 2, 5, "112-bit", False, "Legacy devices that support only RSA"),
    KeyAlgo.RSA_3072: Rating(3, 2, 2, 5, "128-bit", False, "RSA-only environments, long-lived"),
    KeyAlgo.RSA_4096: Rating(4, 1, 1, 5, "~140-bit", False, "Roots where RSA is mandated"),
    KeyAlgo.EC_P256: Rating(3, 5, 5, 5, "128-bit", False, "Default for servers and clients"),
    KeyAlgo.EC_P384: Rating(4, 4, 4, 4, "192-bit", False, "Default for CAs; CNSA-style policies"),
    KeyAlgo.EC_P521: Rating(5, 3, 4, 2, "256-bit", False, "Niche; Chrome rejects it in TLS"),
    KeyAlgo.ED25519: Rating(3, 5, 5, 2, "128-bit", False, "SSH-style/internal TLS, no browsers"),
    KeyAlgo.ED448: Rating(5, 4, 5, 1, "224-bit", False, "Internal systems on OpenSSL only"),
    KeyAlgo.ML_DSA_44: Rating(3, 4, 1, 1, "NIST cat. 2", True, "PQ leaves where size matters"),
    KeyAlgo.ML_DSA_65: Rating(4, 4, 1, 1, "NIST cat. 3", True, "PQ servers and clients (default)"),
    KeyAlgo.ML_DSA_87: Rating(5, 3, 1, 1, "NIST cat. 5", True, "PQ roots and intermediates"),
}

HASH_RATINGS: dict[HashAlgo, Rating] = {
    HashAlgo.SHA256: Rating(3, 5, 5, 5, "128-bit", False, "Default; pairs with P-256 / RSA"),
    HashAlgo.SHA384: Rating(4, 4, 4, 5, "192-bit", False, "Pairs with P-384 and CA keys"),
    HashAlgo.SHA512: Rating(5, 4, 4, 4, "256-bit", False, "Pairs with P-521 / RSA-4096"),
}

P12_RATINGS: dict[P12Mode, Rating] = {
    P12Mode.MODERN: Rating(5, 3, 5, 4, "AES-256", False, "Current OSes, browsers, Android 10+"),
    P12Mode.LEGACY: Rating(1, 5, 5, 5, "3DES/SHA-1", False, "Old Android, Windows < 10, Java 8"),
}


def pearls(score: int) -> str:
    score = max(0, min(RATING_MAX, score))
    return _FULL * score + _EMPTY * (RATING_MAX - score)


def compact(rating: Rating) -> str:
    parts = [f"{label} {pearls(getattr(rating, attr))}" for attr, label, _ in RATING_AXES]
    if rating.quantum_safe:
        parts.append("Quantum-safe")
    return "  ".join(parts)
