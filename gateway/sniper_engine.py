"""DropRadar v2.0.0 Clean-Authority Global Drop Sniper Engine.

Combines:
- Local SQLite Tranco Top-1M authority index (<1ms lookup)
- Live Wikipedia exturlusage editorial citation lookup (1.5s timeout, nofollow note)
- Live Wayback CDX url_slug_anti_spam_screen (1.8s timeout, 12h SQLite cache)
- Live RDAP + DNS lifecycle & availability check (AVAILABLE_UNVERIFIED_CHECK_REGISTRAR on 404)
- Real multi-registry shortlist over Afnic .fr, NIC Chile .cl, .ee, and ICANN CZDS gTLD diffs
- Persistent Ed25519 signed valuation receipts (signing.py)
"""
from __future__ import annotations

import asyncio
import glob
import ipaddress
import json
import os
import re
import socket
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from czds_sync import CZDS_DB_PATH, czds_status
from signing import sign_sniper_receipt
from tranco_index import TRANCO_DB_PATH, lookup_tranco_bulk, lookup_tranco_rank, tranco_status

DATA_DIR = Path(os.environ.get("DR_DATA_DIR", "/home/hermes/apps/dropradar/data"))
CACHE_DB_PATH = DATA_DIR / "sniper_cache.sqlite3"
USER_AGENT = "DropRadar/2.0 (https://consensus-protocol-v4.org; clean-authority-domain-research)"
DISCLAIMER = "Informational domain research only; verify registrar availability, pricing, and USPTO/EUIPO trademarks before purchasing."

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_BLOCKED_TLDS = frozenset({"local", "localhost", "internal", "lan", "home", "corp", "arpa", "invalid", "test", "example"})

_SPAM_SLUG_PATTERNS = (
    ("casino_gambling", re.compile(r"(?:^|[/_.-])(casino|slot|slots|poker|roulette|blackjack|betting|sportsbook|jackpot|baccarat|gambling|togel|sbobet|judi|pachinko)(?:$|[/_.-])", re.I)),
    ("pharma_rx", re.compile(r"(?:^|[/_.-])(viagra|cialis|levitra|kamagra|pharmacy|buy-pills|tramadol|xanax|modafinil|steroids)(?:$|[/_.-])", re.I)),
    ("adult_explicit", re.compile(r"(?:^|[/_.-])(porn|xxx|escort|camgirl|hentai|adult-video|sex-chat)(?:$|[/_.-])", re.I)),
    ("payday_loan_spam", re.compile(r"(?:^|[/_.-])(payday-loan|fast-cash-loan|essay-writing|buy-followers|cheap-backlinks)(?:$|[/_.-])", re.I)),
)

_HIGH_RISK_BRANDS = frozenset({
    "google", "apple", "microsoft", "amazon", "meta", "facebook", "instagram", "whatsapp",
    "stripe", "paypal", "openai", "anthropic", "nvidia", "netflix", "spotify", "uber",
    "airbnb", "shopify", "cloudflare", "coinbase", "binance", "visa", "mastercard", "chase",
    "wellsfargo", "citibank", "bankofamerica", "dhl", "fedex", "ups", "disney", "adobe",
})

_PREMIUM_TLDS = frozenset({"com", "org", "net", "io", "ai", "dev", "app", "co", "de", "fr", "uk", "eu"})
_VOWELS = set("aeiouy")


def validate_domain(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("domain must be a string")
    s = raw.strip().lower()
    if not s or len(s) > 253:
        raise ValueError("domain is empty or exceeds 253 characters")
    if "://" in s or "/" in s or " " in s or "<" in s or ">" in s or "@" in s:
        raise ValueError("pass a bare domain name without scheme, path, or special characters")
    s = s.rstrip(".")
    if s.startswith("www."):
        s = s[4:]
    try:
        ipaddress.ip_address(s)
        raise ValueError("IP addresses are not valid domains")
    except ValueError as exc:
        if "not valid domains" in str(exc):
            raise
    if not _DOMAIN_RE.fullmatch(s):
        raise ValueError("invalid domain syntax")
    tld = s.rsplit(".", 1)[-1]
    if tld in _BLOCKED_TLDS:
        raise ValueError(f"reserved or local TLD .{tld} is not permitted")
    return s


def is_global_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_global and not (
            addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_multicast or addr.is_reserved or addr.is_unspecified
        )
    except ValueError:
        return False


def _cache_conn() -> sqlite3.Connection:
    CACHE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(CACHE_DB_PATH), timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE IF NOT EXISTS kv_cache (k TEXT PRIMARY KEY, v TEXT NOT NULL, expires_at REAL NOT NULL)")
    return conn


def _cache_get(key: str) -> Any | None:
    now = time.time()
    try:
        conn = _cache_conn()
        try:
            row = conn.execute("SELECT v, expires_at FROM kv_cache WHERE k = ?", (key,)).fetchone()
            if row and float(row[1]) > now:
                return json.loads(row[0])
        finally:
            conn.close()
    except Exception:
        return None
    return None


def _cache_set(key: str, val: Any, ttl_seconds: int = 43200) -> None:
    try:
        conn = _cache_conn()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO kv_cache(k, v, expires_at) VALUES (?, ?, ?)",
                (key, json.dumps(val), time.time() + ttl_seconds),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def score_brandability(domain: str) -> dict[str, Any]:
    parts = domain.split(".")
    sld = parts[0]
    tld = parts[-1]
    length = len(sld)
    has_hyphen = "-" in sld
    has_digit = any(ch.isdigit() for ch in sld)
    vowel_count = sum(1 for ch in sld if ch in _VOWELS)
    vowel_ratio = round(vowel_count / max(1, length), 2)
    has_triple_cons = bool(re.search(r"[bcdfghjklmnpqrstvwxz]{3,}", sld))
    has_early_vowel = any(ch in _VOWELS for ch in sld[:3])
    pronounceable = (not has_hyphen) and (not has_digit) and (not has_triple_cons) and has_early_vowel and (0.28 <= vowel_ratio <= 0.67) and (4 <= length <= 12)

    pts = 0
    if not has_hyphen and not has_digit:
        if length <= 4:
            pts += 34
        elif length <= 6:
            pts += 28
        elif length <= 9:
            pts += 22
        elif length <= 12:
            pts += 15
        else:
            pts += 8
    else:
        pts += max(2, 12 - (4 if has_hyphen else 0) - (4 if has_digit else 0))

    if tld in _PREMIUM_TLDS:
        pts += 12 if tld in ("com", "org", "ai", "io", "dev", "app") else 8
    else:
        pts += 4
    if pronounceable:
        pts += 6

    # Heuristic trademark collision pre-screen (explicitly NOT legal clearance)
    tm_hits = [b for b in _HIGH_RISK_BRANDS if b in sld]
    tm_flag = len(tm_hits) > 0
    if tm_flag:
        pts = max(0, pts - 25)

    return {
        "sld": sld,
        "tld": tld,
        "length": length,
        "has_hyphen": has_hyphen,
        "has_digit": has_digit,
        "pronounceable": pronounceable,
        "brand_points": min(45, pts),
        "trademark_prescreen": {
            "collision_risk": "HIGH" if tm_flag else "NONE_DETECTED_IN_SEED_LIST",
            "matched_seed_terms": tm_hits,
            "legal_notice": "Heuristic collision pre-screen only, not USPTO/EUIPO legal clearance.",
        },
    }


async def _check_wikipedia(domain: str, client: httpx.AsyncClient) -> tuple[dict[str, Any], str | None]:
    ck = f"wiki:{domain}"
    cached = _cache_get(ck)
    if cached is not None:
        return cached, None
    try:
        r = await client.get(
            "https://en.wikipedia.org/w/api.php",
            params={
                "action": "query",
                "list": "exturlusage",
                "euquery": domain,
                "eulimit": "10",
                "format": "json",
            },
            timeout=1.5,
        )
        if r.status_code != 200:
            return {"status": "unavailable", "count": 0, "articles": [], "link_rel": "nofollow_editorial_signal"}, "wikipedia_unavailable"
        data = r.json()
        rows = (data.get("query") or {}).get("exturlusage") or []
        articles = [{"title": item.get("title"), "url": item.get("url")} for item in rows[:5] if item.get("title")]
        has_more = bool(data.get("continue"))
        res = {
            "status": "ok",
            "count": len(rows),
            "at_least": has_more,
            "articles": articles,
            "link_rel": "nofollow_editorial_signal",
            "note": "Wikipedia external links are rel=nofollow; useful as an editorial/brand trust signal, not dofollow PageRank.",
        }
        _cache_set(ck, res, ttl_seconds=43200)
        return res, None
    except Exception:
        return {"status": "unavailable", "count": 0, "articles": [], "link_rel": "nofollow_editorial_signal"}, "wikipedia_unavailable"


async def _check_wayback_url_slugs(domain: str, client: httpx.AsyncClient) -> tuple[dict[str, Any], str | None]:
    ck = f"wb:{domain}"
    cached = _cache_get(ck)
    if cached is not None:
        return cached, None
    try:
        r = await client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{domain}/*",
                "output": "json",
                "limit": "50",
                "fl": "timestamp,original,statuscode,mimetype",
                "collapse": "urlkey",
            },
            timeout=1.8,
        )
        if r.status_code != 200:
            return {
                "method": "url_slug_anti_spam_screen",
                "status": "unavailable",
                "sampled_snapshots": 0,
                "spam_flags": [],
                "redirect_ratio": 0.0,
                "first_seen_year": None,
                "last_seen_year": None,
                "limitation": "CDX inspects archived URL paths/status codes only, not HTML page body or title text.",
            }, "wayback_unavailable"
        rows = r.json()
        if not isinstance(rows, list) or len(rows) <= 1:
            res = {
                "method": "url_slug_anti_spam_screen",
                "status": "no_snapshots",
                "sampled_snapshots": 0,
                "spam_flags": [],
                "redirect_ratio": 0.0,
                "first_seen_year": None,
                "last_seen_year": None,
                "limitation": "CDX inspects archived URL paths/status codes only, not HTML page body or title text.",
            }
            _cache_set(ck, res, ttl_seconds=43200)
            return res, None
        entries = rows[1:]
        years = sorted({int(e[0][:4]) for e in entries if len(e) >= 1 and len(str(e[0])) >= 4 and str(e[0][:4]).isdigit()})
        redirects = sum(1 for e in entries if len(e) >= 3 and str(e[2]).startswith("3"))
        spam_flags: set[str] = set()
        flagged_samples: list[str] = []
        for e in entries:
            orig = str(e[1]) if len(e) >= 2 else ""
            path = urlparse(orig).path or orig
            for label, pat in _SPAM_SLUG_PATTERNS:
                if pat.search(path):
                    spam_flags.add(label)
                    if len(flagged_samples) < 3:
                        flagged_samples.append(path[:90])
        redir_ratio = round(redirects / max(1, len(entries)), 2)
        if redir_ratio >= 0.7 and len(entries) >= 8:
            spam_flags.add("heavy_redirect_chain")
        res = {
            "method": "url_slug_anti_spam_screen",
            "status": "ok",
            "sampled_snapshots": len(entries),
            "first_seen_year": years[0] if years else None,
            "last_seen_year": years[-1] if years else None,
            "redirect_ratio": redir_ratio,
            "spam_flags": sorted(spam_flags),
            "flagged_url_samples": flagged_samples,
            "limitation": "CDX inspects archived URL paths/status codes only, not HTML page body or title text.",
        }
        _cache_set(ck, res, ttl_seconds=43200)
        return res, None
    except Exception:
        return {
            "method": "url_slug_anti_spam_screen",
            "status": "unavailable",
            "sampled_snapshots": 0,
            "spam_flags": [],
            "redirect_ratio": 0.0,
            "first_seen_year": None,
            "last_seen_year": None,
            "limitation": "CDX inspects archived URL paths/status codes only, not HTML page body or title text.",
        }, "wayback_unavailable"


async def _check_rdap_and_dns(domain: str, client: httpx.AsyncClient) -> tuple[dict[str, Any], str | None]:
    ck = f"rdap:{domain}"
    cached = _cache_get(ck)
    if cached is not None:
        return cached, None

    dns_resolves = False
    resolved_ips: list[str] = []
    try:
        infos = await asyncio.wait_for(asyncio.to_thread(socket.getaddrinfo, domain, None), timeout=1.2)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        resolved_ips = [ip for ip in ips if is_global_ip(ip)][:4]
        dns_resolves = len(ips) > 0
    except Exception:
        dns_resolves = False

    try:
        r = await client.get(f"https://rdap.org/domain/{domain}", follow_redirects=True, timeout=2.5)
        if r.status_code == 404:
            res = {
                "status": "AVAILABLE_UNVERIFIED_CHECK_REGISTRAR" if not dns_resolves else "RDAP_404_BUT_DNS_RESOLVES",
                "rdap_http_status": 404,
                "dns_resolves": dns_resolves,
                "global_ips": resolved_ips,
                "epp_statuses": [],
                "expiration_utc": None,
                "note": "RDAP 404 does not guarantee standard-price availability; reserved, premium, or registry-hold names must be confirmed at a registrar.",
            }
            _cache_set(ck, res, ttl_seconds=3600)
            return res, None
        if r.status_code == 200:
            data = r.json()
            statuses = [str(x) for x in (data.get("status") or [])]
            low = {s.lower().replace(" ", "") for s in statuses}
            exp_utc = None
            reg_utc = None
            for ev in data.get("events") or []:
                act = str(ev.get("eventAction") or "").lower()
                if act == "expiration":
                    exp_utc = ev.get("eventDate")
                elif act == "registration":
                    reg_utc = ev.get("eventDate")
            if any("pendingdelete" in x for x in low):
                st = "PENDING_DELETE"
            elif any("redemptionperiod" in x for x in low):
                st = "REDEMPTION_PERIOD"
            else:
                st = "REGISTERED_ACTIVE"
            res = {
                "status": st,
                "rdap_http_status": 200,
                "dns_resolves": dns_resolves,
                "global_ips": resolved_ips,
                "epp_statuses": statuses[:8],
                "registration_utc": reg_utc,
                "expiration_utc": exp_utc,
                "note": "Observed from authoritative RDAP response.",
            }
            _cache_set(ck, res, ttl_seconds=3600)
            return res, None
        return {
            "status": "RDAP_UNAVAILABLE",
            "rdap_http_status": r.status_code,
            "dns_resolves": dns_resolves,
            "global_ips": resolved_ips,
            "epp_statuses": [],
            "expiration_utc": None,
            "note": f"Upstream RDAP returned HTTP {r.status_code}; check registrar directly.",
        }, "rdap_unavailable"
    except Exception:
        return {
            "status": "RDAP_UNAVAILABLE",
            "rdap_http_status": None,
            "dns_resolves": dns_resolves,
            "global_ips": resolved_ips,
            "epp_statuses": [],
            "expiration_utc": None,
            "note": "Upstream RDAP timed out or was unreachable; check registrar directly.",
        }, "rdap_unavailable"


async def evaluate_domain(domain_raw: str, mode: str = "trial") -> dict[str, Any]:
    domain = validate_domain(domain_raw)
    tld = domain.rsplit(".", 1)[-1]
    tranco_rank = lookup_tranco_rank(domain)
    brand = score_brandability(domain)

    async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}) as client:
        (wiki, wiki_gap), (wayback, wb_gap), (avail, rdap_gap) = await asyncio.gather(
            _check_wikipedia(domain, client),
            _check_wayback_url_slugs(domain, client),
            _check_rdap_and_dns(domain, client),
        )

    evidence_gaps = [g for g in (wiki_gap, wb_gap, rdap_gap) if g]
    spam_flags = wayback.get("spam_flags") or []
    tm_high = brand["trademark_prescreen"]["collision_risk"] == "HIGH"

    # Deterministic 0-100 Clean Authority Score
    score = brand["brand_points"]
    if tranco_rank is not None:
        if tranco_rank <= 50_000:
            score += 45
        elif tranco_rank <= 250_000:
            score += 36
        elif tranco_rank <= 600_000:
            score += 28
        else:
            score += 20
    wiki_cnt = int(wiki.get("count") or 0)
    if wiki_cnt >= 5:
        score += 22
    elif wiki_cnt >= 1:
        score += 14
    snaps = int(wayback.get("sampled_snapshots") or 0)
    first_yr = wayback.get("first_seen_year")
    if snaps >= 10 and not spam_flags:
        score += 12
    elif snaps >= 3 and not spam_flags:
        score += 6
    if first_yr and first_yr <= 2018 and not spam_flags:
        score += 8

    # Heavy penalties for spam slugs or high-risk brand collision
    if spam_flags:
        score -= 45
    if tm_high:
        score -= 25
    score = max(0, min(100, int(score)))

    is_official_top_apex_pre = (tranco_rank is not None and tranco_rank <= 10_000 and avail["status"] == "REGISTERED_ACTIVE" and brand["sld"] in _HIGH_RISK_BRANDS)
    if is_official_top_apex_pre:
        score = min(100, score + 25)
    if score >= 80:
        grade = "A"
    elif score >= 65:
        grade = "B"
    elif score >= 48:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"

    is_official_top_apex = (tranco_rank is not None and tranco_rank <= 10_000 and avail["status"] == "REGISTERED_ACTIVE" and brand["sld"] in _HIGH_RISK_BRANDS)
    if is_official_top_apex:
        tm_high = False
        brand["trademark_prescreen"]["collision_risk"] = "OFFICIAL_APEX_DOMAIN"
        pass
    if spam_flags:
        verdict = "REJECT_SPAM"
    elif tm_high:
        verdict = "REJECT_BRAND_COLLISION"
    elif avail["status"] in ("AVAILABLE_UNVERIFIED_CHECK_REGISTRAR", "PENDING_DELETE", "REDEMPTION_PERIOD"):
        verdict = "STRONG_CANDIDATE" if score >= 55 else "WATCH_BACKORDER"
    elif avail["status"] == "REGISTERED_ACTIVE":
        verdict = "REGISTERED_ACTIVE"
    else:
        verdict = "WATCH_BACKORDER" if score >= 50 else "LOW_SIGNAL"

    if (tranco_rank is not None or wiki_cnt >= 2) and not spam_flags:
        liquidity_tier = "Tier A: Tranco / Wikipedia Editorial Authority"
    elif snaps >= 5 and not spam_flags and score >= 55:
        liquidity_tier = "Tier B: Clean Aged Archive Profile"
    elif brand["pronounceable"] and brand["length"] <= 8 and not spam_flags:
        liquidity_tier = "Tier C: Short Brandable Candidate"
    else:
        liquidity_tier = "Tier D: Speculative / Flagged"

    reasons: list[str] = []
    if tranco_rank is not None:
        reasons.append(f"Ranked #{tranco_rank:,} in local Tranco Top-1M index.")
    if wiki_cnt > 0:
        suffix = "+" if wiki.get("at_least") else ""
        reasons.append(f"{wiki_cnt}{suffix} English Wikipedia external link reference(s) observed (rel=nofollow editorial signal).")
    if spam_flags:
        reasons.append(f"Wayback URL slug screen flagged spam pattern(s): {', '.join(spam_flags)}.")
    elif snaps > 0:
        reasons.append(f"Wayback URL slug screen checked {snaps} sampled URLs (first seen {first_yr or 'unknown'}) with 0 spam patterns.")
    if tm_high:
        reasons.append(f"Heuristic brand collision pre-screen matched protected seed term(s): {', '.join(brand['trademark_prescreen']['matched_seed_terms'])}.")
    if avail["status"] == "AVAILABLE_UNVERIFIED_CHECK_REGISTRAR":
        reasons.append("RDAP returned 404 and DNS did not resolve; confirm standard-price availability at a registrar.")
    elif avail["status"] in ("PENDING_DELETE", "REDEMPTION_PERIOD"):
        reasons.append(f"RDAP EPP lifecycle reports {avail['status']} (expiration: {avail.get('expiration_utc') or 'unspecified'}).")
    elif avail["status"] == "REGISTERED_ACTIVE":
        reasons.append(f"Currently registered (RDAP expiration: {avail.get('expiration_utc') or 'unspecified'}).")

    dossier: dict[str, Any] = {
        "domain": domain,
        "tld": tld,
        "clean_authority_score": score,
        "grade": grade,
        "verdict": verdict,
        "liquidity_tier": liquidity_tier,
        "reasons": reasons,
        "authority": {
            "tranco_rank": tranco_rank,
            "wikipedia_citation_count": wiki_cnt,
            "wikipedia": wiki,
        },
        "wayback_url_slug_screen": wayback,
        "availability": avail,
        "brandability": brand,
        "evidence_gaps": evidence_gaps,
        "disclaimer": DISCLAIMER,
        "evaluated_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    dossier["signed_receipt"] = sign_sniper_receipt(dossier, mode=mode)
    return dossier


def synthetic_spam_demo() -> dict[str, Any]:
    """Clearly labeled synthetic demo illustrating toxic Wayback spam-hijack rejection."""
    dossier: dict[str, Any] = {
        "synthetic_demo": True,
        "domain": "legacy-fintech-demo.example",
        "tld": "example",
        "clean_authority_score": 12,
        "grade": "F",
        "verdict": "REJECT_SPAM",
        "liquidity_tier": "Tier D: Speculative / Flagged",
        "reasons": [
            "[SYNTHETIC DEMO] Wayback URL slug screen flagged spam pattern(s): casino_gambling, pharma_rx, heavy_redirect_chain.",
            "[SYNTHETIC DEMO] Domain showed clean SaaS URLs in 2016-2021 before a 2024 spam hijack and 301 redirect churn.",
            "[SYNTHETIC DEMO] Skipping this drop avoids paying auction/backorder fees for a penalized domain.",
        ],
        "authority": {
            "tranco_rank": None,
            "wikipedia_citation_count": 1,
            "wikipedia": {
                "status": "synthetic_demo",
                "count": 1,
                "at_least": False,
                "articles": [{"title": "Synthetic Demo Article (2018 archive ref)", "url": "https://legacy-fintech-demo.example/docs"}],
                "link_rel": "nofollow_editorial_signal",
            },
        },
        "wayback_url_slug_screen": {
            "method": "url_slug_anti_spam_screen",
            "status": "synthetic_demo",
            "sampled_snapshots": 42,
            "first_seen_year": 2016,
            "last_seen_year": 2026,
            "redirect_ratio": 0.79,
            "spam_flags": ["casino_gambling", "heavy_redirect_chain", "pharma_rx"],
            "flagged_url_samples": ["/best-online-casino-slots-bonus", "/buy-viagra-cheap-pharmacy", "/jp-pachinko-jackpot"],
            "limitation": "Synthetic demonstration payload illustrating spam-hijack detection.",
        },
        "availability": {
            "status": "PENDING_DELETE",
            "rdap_http_status": 200,
            "dns_resolves": False,
            "global_ips": [],
            "epp_statuses": ["pendingDelete"],
            "expiration_utc": "2026-12-23T19:00:00Z",
            "note": "Synthetic demonstration payload.",
        },
        "brandability": {
            "sld": "legacy-fintech-demo",
            "tld": "example",
            "length": 19,
            "has_hyphen": True,
            "has_digit": False,
            "pronounceable": False,
            "brand_points": 8,
            "trademark_prescreen": {
                "collision_risk": "NONE_DETECTED_IN_SEED_LIST",
                "matched_seed_terms": [],
                "legal_notice": "Heuristic collision pre-screen only, not USPTO/EUIPO legal clearance.",
            },
        },
        "evidence_gaps": ["synthetic_demo_not_live_lookup"],
        "disclaimer": DISCLAIMER,
        "evaluated_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    dossier["signed_receipt"] = sign_sniper_receipt(dossier, mode="synthetic_demo")
    return dossier


def build_clean_shortlist(
    tld: str | None = None,
    max_length: int = 10,
    min_score: int = 35,
    limit: int = 20,
) -> dict[str, Any]:
    """Build a deterministic, 100% real Clean-Authority Shortlist from live registry feeds."""
    limit = max(1, min(100, int(limit)))
    max_length = max(3, min(30, int(max_length)))
    min_score = max(0, min(100, int(min_score)))
    tld_filter = tld.strip().lower().lstrip(".") if tld else None

    candidates: list[dict[str, Any]] = []
    pool_counts = {"fr": 0, "cl": 0, "ee": 0, "czds": 0}
    tranco_matches_in_pool = 0

    # 1. CZDS gTLD removals (if active)
    if CZDS_DB_PATH.exists():
        try:
            conn = sqlite3.connect(f"file:{CZDS_DB_PATH}?mode=ro", uri=True, timeout=5)
            try:
                rows = conn.execute(
                    "SELECT domain, tld, removed_day, tranco_rank, brand_score FROM czds_removals ORDER BY (tranco_rank IS NULL), tranco_rank ASC, brand_score DESC LIMIT 500"
                ).fetchall()
                pool_counts["czds"] = len(rows)
                for dom, t, day, tr, bs in rows:
                    if tr is not None:
                        tranco_matches_in_pool += 1
                    if tld_filter and t != tld_filter:
                        continue
                    sld = dom.split(".", 1)[0]
                    if len(sld) > max_length:
                        continue
                    candidates.append({
                        "domain": dom, "tld": t, "source": f"icann_czds_{t}",
                        "observed_day": day, "tranco_rank": tr,
                    })
            finally:
                conn.close()
        except Exception:
            pass

    # 2. Afnic .fr official monthly deletion archive (latest SQLite)
    fr_dbs = sorted(glob.glob(str(DATA_DIR / "fr-deletions-*.sqlite3")))
    if fr_dbs and (not tld_filter or tld_filter == "fr"):
        try:
            conn = sqlite3.connect(f"file:{fr_dbs[-1]}?mode=ro", uri=True, timeout=5)
            try:
                pool_counts["fr"] = int(conn.execute("SELECT COUNT(*) FROM deletions").fetchone()[0])
                rows = conn.execute(
                    """SELECT domain, deleted_on FROM deletions
                       WHERE length(domain) <= ? AND domain NOT GLOB '*[0-9-]*'
                       ORDER BY deleted_on DESC, length(domain) ASC LIMIT 400""",
                    (max_length + 3,),
                ).fetchall()
                for dom, day in rows:
                    dom_l = str(dom).lower()
                    candidates.append({"domain": dom_l, "tld": "fr", "source": "afnic_fr_open_data", "observed_day": str(day)})
            finally:
                conn.close()
        except Exception:
            pass

    # 3. NIC Chile .cl daily deletion JSONs (latest 5 days)
    cl_files = sorted(glob.glob(str(DATA_DIR / "cl-deletions-*.json")))[-5:]
    if cl_files and (not tld_filter or tld_filter == "cl"):
        seen_cl: set[str] = set()
        for fp in reversed(cl_files):
            try:
                with open(fp, encoding="utf-8") as fh:
                    d = json.load(fh)
                day = Path(fp).stem.replace("cl-deletions-", "")
                for item in d.get("names") or []:
                    dom = (item.get("domain") if isinstance(item, dict) else str(item)).strip().lower()
                    if not dom or dom in seen_cl:
                        continue
                    seen_cl.add(dom)
                    pool_counts["cl"] += 1
                    sld = dom.split(".", 1)[0]
                    if len(sld) <= max_length and "-" not in sld and not any(ch.isdigit() for ch in sld):
                        candidates.append({"domain": dom, "tld": "cl", "source": "nic_cl_daily", "observed_day": day})
            except Exception:
                continue

    # 4. .ee DNS delegation removals
    dr_db = DATA_DIR / "dropradar.db"
    if dr_db.exists() and (not tld_filter or tld_filter == "ee"):
        try:
            conn = sqlite3.connect(f"file:{dr_db}?mode=ro", uri=True, timeout=5)
            try:
                rows = conn.execute("SELECT DISTINCT domain FROM drop_zone_rows LIMIT 400").fetchall()
                pool_counts["ee"] = len(rows)
                for (dom,) in rows:
                    dom_l = str(dom).lower()
                    sld = dom_l.split(".", 1)[0]
                    if len(sld) <= max_length and "-" not in sld and not any(ch.isdigit() for ch in sld):
                        candidates.append({"domain": dom_l, "tld": "ee", "source": "ee_zone_removal", "observed_day": "latest"})
            finally:
                conn.close()
        except Exception:
            pass

    # Cross-check candidates against local Tranco Top-1M in <5ms
    tranco_map = lookup_tranco_bulk([c["domain"] for c in candidates])
    scored: list[dict[str, Any]] = []
    seen_doms: set[str] = set()
    for c in candidates:
        dom = c["domain"]
        if dom in seen_doms:
            continue
        seen_doms.add(dom)
        b = score_brandability(dom)
        if b["trademark_prescreen"]["collision_risk"] == "HIGH":
            continue
        tr = c.get("tranco_rank") or tranco_map.get(dom)
        if tr is not None:
            tranco_matches_in_pool += 1
        base = b["brand_points"]
        if tr is not None:
            base += 45 if tr <= 100_000 else (35 if tr <= 500_000 else 25)
        # Boost clean short pronounceable 4-7 char alpha domains for crisp shortlist ranking
        if b["pronounceable"] and b["length"] <= 7:
            base += 18
        elif b["pronounceable"] and b["length"] <= 9:
            base += 10
        score = min(100, base)
        if score < min_score:
            continue
        tier = "Tier A: Tranco Authority" if tr is not None else ("Tier C: Short Brandable" if b["length"] <= 7 else "Tier C: Clean Brandable")
        scored.append({
            "domain": dom,
            "tld": c["tld"],
            "length": b["length"],
            "pronounceable": b["pronounceable"],
            "tranco_rank": tr,
            "shortlist_score": score,
            "liquidity_tier": tier,
            "source": c["source"],
            "observed_day": c["observed_day"],
        })

    scored.sort(key=lambda x: (x["tranco_rank"] is None, x["tranco_rank"] or 9999999, -x["shortlist_score"], x["length"], x["domain"]))
    return {
        "shortlist": scored[:limit],
        "returned": min(limit, len(scored)),
        "total_matching_filter": len(scored),
        "tranco_matches_in_pool": tranco_matches_in_pool,
        "pool_counts": pool_counts,
        "filters": {"tld": tld_filter or "all", "max_length": max_length, "min_score": min_score},
        "tranco_index": tranco_status(),
        "czds": czds_status(),
        "disclaimer": DISCLAIMER,
    }


def feed_status_summary() -> dict[str, Any]:
    fr_dbs = sorted(glob.glob(str(DATA_DIR / "fr-deletions-*.sqlite3")))
    cl_files = sorted(glob.glob(str(DATA_DIR / "cl-deletions-*.json")))
    fr_rows = 0
    if fr_dbs:
        try:
            c = sqlite3.connect(f"file:{fr_dbs[-1]}?mode=ro", uri=True, timeout=5)
            fr_rows = int(c.execute("SELECT COUNT(*) FROM deletions").fetchone()[0])
            c.close()
        except Exception:
            pass
    return {
        "service": "DropRadar v2.0.0",
        "tranco_top1m": tranco_status(),
        "afnic_fr": {"latest_archive": Path(fr_dbs[-1]).name if fr_dbs else None, "rows_latest_month": fr_rows, "archives_retained": len(fr_dbs)},
        "nic_cl": {"latest_snapshot": Path(cl_files[-1]).name if cl_files else None, "daily_snapshots_retained": len(cl_files)},
        "czds_gtlds": czds_status(),
        "live_evaluators": ["tranco_top1m_local_sqlite", "wikipedia_exturlusage_live", "wayback_cdx_url_slug_screen", "rdap_and_dns_live"],
        "disclaimer": DISCLAIMER,
    }
