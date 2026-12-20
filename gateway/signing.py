"""Persistent Ed25519 receipt signing & verification for DropRadar v2.0.0."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

KEY_PATH = Path(os.environ.get("DR_SIGNING_KEY_PATH", "/home/hermes/.config/open-agents/dr-signing-ed25519.pem"))
ISSUER_URL = "https://consensus-protocol-v4.org"
RULESET_VERSION = "2.0.0"

_PRIVATE_KEY: Ed25519PrivateKey | None = None
_KEY_ID: str | None = None


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _load_or_create_key() -> tuple[Ed25519PrivateKey, str]:
    global _PRIVATE_KEY, _KEY_ID
    if _PRIVATE_KEY is not None and _KEY_ID is not None:
        return _PRIVATE_KEY, _KEY_ID
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if KEY_PATH.exists():
        priv = serialization.load_pem_private_key(KEY_PATH.read_bytes(), password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise RuntimeError("DropRadar signing key must be Ed25519")
    else:
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(KEY_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        os.chmod(KEY_PATH, 0o600)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = "dr-ed25519-" + hashlib.sha256(pub_raw).hexdigest()[:12]
    _PRIVATE_KEY = priv
    _KEY_ID = kid
    return priv, kid


def public_key_document() -> dict[str, Any]:
    priv, kid = _load_or_create_key()
    pub = priv.public_key()
    pub_raw = pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return {
        "issuer": ISSUER_URL,
        "ruleset_version": RULESET_VERSION,
        "kid": kid,
        "algorithm": "Ed25519",
        "public_key_b64": base64.b64encode(pub_raw).decode("ascii"),
        "public_key_pem": pub_pem,
        "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": _b64u(pub_raw),
        },
    }


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_sniper_receipt(dossier: dict[str, Any], mode: str = "trial") -> dict[str, Any]:
    priv, kid = _load_or_create_key()
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    payload = {
        "receipt_id": "drrcpt_" + secrets.token_hex(12),
        "issuer": ISSUER_URL,
        "ruleset_version": RULESET_VERSION,
        "issued_at_utc": now_iso,
        "mode": mode,
        "domain": dossier.get("domain"),
        "tld": dossier.get("tld"),
        "clean_authority_score": dossier.get("clean_authority_score"),
        "grade": dossier.get("grade"),
        "verdict": dossier.get("verdict"),
        "liquidity_tier": dossier.get("liquidity_tier"),
        "availability_status": (dossier.get("availability") or {}).get("status"),
        "tranco_rank": (dossier.get("authority") or {}).get("tranco_rank"),
        "wikipedia_citations": (dossier.get("authority") or {}).get("wikipedia_citation_count"),
        "wayback_spam_flags": (dossier.get("wayback_url_slug_screen") or {}).get("spam_flags", []),
        "evidence_gaps": dossier.get("evidence_gaps", []),
    }
    raw = _canonical_bytes(payload)
    sig = priv.sign(raw)
    return {
        "algorithm": "Ed25519",
        "kid": kid,
        "payload": payload,
        "payload_sha256": hashlib.sha256(raw).hexdigest(),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "verify_url": f"{ISSUER_URL}/.well-known/dropradar-signing-key.json",
    }


def _parse_public_key(key_input: str | None) -> tuple[Ed25519PublicKey, bool]:
    priv, _ = _load_or_create_key()
    pinned_pub = priv.public_key()
    pinned_raw = pinned_pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    if not key_input or not str(key_input).strip():
        return pinned_pub, True
    text = str(key_input).strip()
    if "BEGIN PUBLIC KEY" in text:
        loaded = serialization.load_pem_public_key(text.encode("utf-8"))
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("Supplied PEM key is not Ed25519")
        raw = loaded.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        return loaded, (raw == pinned_raw)
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raw = _b64u_decode(text)
    if len(raw) != 32:
        raise ValueError("Ed25519 raw public key must be 32 bytes")
    loaded = Ed25519PublicKey.from_public_bytes(raw)
    return loaded, (raw == pinned_raw)


def verify_sniper_receipt(receipt: dict[str, Any], public_key_pem: str | None = None) -> dict[str, Any]:
    if not isinstance(receipt, dict):
        return {"valid": False, "reason": "receipt_must_be_object", "issuer_key_pinned": False}
    payload = receipt.get("payload")
    sig_b64 = receipt.get("signature_b64")
    if not isinstance(payload, dict) or not isinstance(sig_b64, str) or not sig_b64:
        return {"valid": False, "reason": "missing_payload_or_signature", "issuer_key_pinned": False}
    try:
        pub, issuer_key_pinned = _parse_public_key(public_key_pem)
    except Exception as exc:
        return {"valid": False, "reason": f"invalid_public_key: {exc}", "issuer_key_pinned": False}
    _, our_kid = _load_or_create_key()
    if issuer_key_pinned and receipt.get("kid") and receipt.get("kid") != our_kid:
        return {
            "valid": False,
            "reason": "kid_mismatch",
            "expected_kid": our_kid,
            "received_kid": receipt.get("kid"),
            "issuer_key_pinned": True,
        }
    raw = _canonical_bytes(payload)
    digest = hashlib.sha256(raw).hexdigest()
    if receipt.get("payload_sha256") and receipt.get("payload_sha256") != digest:
        return {
            "valid": False,
            "reason": "payload_sha256_mismatch",
            "computed_sha256": digest,
            "issuer_key_pinned": issuer_key_pinned,
        }
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        pub.verify(sig, raw)
    except (InvalidSignature, Exception):
        return {
            "valid": False,
            "reason": "signature_mismatch",
            "computed_sha256": digest,
            "issuer_key_pinned": issuer_key_pinned,
        }
    return {
        "valid": True,
        "reason": "ok",
        "algorithm": "Ed25519",
        "kid": receipt.get("kid") or our_kid,
        "issuer_key_pinned": issuer_key_pinned,
        "computed_sha256": digest,
        "domain": payload.get("domain"),
        "grade": payload.get("grade"),
        "verdict": payload.get("verdict"),
        "issued_at_utc": payload.get("issued_at_utc"),
    }
