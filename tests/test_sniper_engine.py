import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
sys.path.insert(0, "/home/hermes/apps/_shared")

import sniper_engine
import signing
import paid_catalog


class SniperEngineTests(unittest.TestCase):
    def test_domain_validation_blocks_ssrf_and_reserved(self):
        for bad in (
            "127.0.0.1",
            "169.254.169.254",
            "localhost",
            "http://example.com",
            "internal.local",
            "evil<script>.com",
            "test.example",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                sniper_engine.validate_domain(bad)
        self.assertEqual(sniper_engine.validate_domain("  WWW.Stripe.com. "), "stripe.com")

    def test_ed25519_receipt_pinning_and_tamper_detection(self):
        demo = sniper_engine.synthetic_spam_demo()
        rcpt = demo["signed_receipt"]
        ok = signing.verify_sniper_receipt(rcpt)
        self.assertTrue(ok["valid"])
        self.assertTrue(ok["issuer_key_pinned"])

        # Tamper grade -> must fail
        tampered = json_clone(rcpt)
        tampered["payload"]["grade"] = "A"
        bad = signing.verify_sniper_receipt(tampered)
        self.assertFalse(bad["valid"])
        self.assertTrue(bad["issuer_key_pinned"])

        # Foreign random Ed25519 key -> issuer_key_pinned must be False
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        foreign_pem = Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        fk = signing.verify_sniper_receipt(rcpt, public_key_pem=foreign_pem)
        self.assertFalse(fk["valid"])
        self.assertFalse(fk["issuer_key_pinned"])

    def test_spam_slug_rejection_and_honest_rdap_404_label(self):
        async def run():
            with (
                patch.object(sniper_engine, "lookup_tranco_rank", return_value=None),
                patch.object(
                    sniper_engine, "_check_wikipedia",
                    new=AsyncMock(return_value=({"status": "ok", "count": 0, "articles": [], "link_rel": "nofollow_editorial_signal"}, None)),
                ),
                patch.object(
                    sniper_engine, "_check_wayback_url_slugs",
                    new=AsyncMock(return_value=({
                        "method": "url_slug_anti_spam_screen", "status": "ok", "sampled_snapshots": 20,
                        "first_seen_year": 2019, "last_seen_year": 2025, "redirect_ratio": 0.1,
                        "spam_flags": ["casino_gambling"], "flagged_url_samples": ["/online-casino"],
                    }, None)),
                ),
                patch.object(
                    sniper_engine, "_check_rdap_and_dns",
                    new=AsyncMock(return_value=({
                        "status": "AVAILABLE_UNVERIFIED_CHECK_REGISTRAR", "rdap_http_status": 404,
                        "dns_resolves": False, "global_ips": [], "epp_statuses": [], "expiration_utc": None,
                    }, None)),
                ),
            ):
                return await sniper_engine.evaluate_domain("alpha-drop-check.org")

        res = asyncio.run(run())
        self.assertEqual(res["verdict"], "REJECT_SPAM")
        self.assertEqual(res["availability"]["status"], "AVAILABLE_UNVERIFIED_CHECK_REGISTRAR")
        self.assertTrue(signing.verify_sniper_receipt(res["signed_receipt"])["valid"])

    def test_trademark_collision_prescreen(self):
        b = sniper_engine.score_brandability("stripe-billing.org")
        self.assertEqual(b["trademark_prescreen"]["collision_risk"], "HIGH")
        self.assertIn("stripe", b["trademark_prescreen"]["matched_seed_terms"])
        self.assertIn("not USPTO/EUIPO", b["trademark_prescreen"]["legal_notice"])

    def test_live_clean_shortlist_returns_real_candidates(self):
        out = sniper_engine.build_clean_shortlist(max_length=8, min_score=30, limit=10)
        self.assertGreater(out["returned"], 0)
        self.assertTrue(out["tranco_index"]["ready"])
        self.assertGreaterEqual(out["tranco_index"]["rows"], 900_000)


def json_clone(obj):
    import json
    return json.loads(json.dumps(obj))


if __name__ == "__main__":
    unittest.main()
