"""ICANN CZDS Compliant Daily gTLD Zone-Removal Diff Engine for DropRadar v2.0.0.

Strictly complies with ICANN CZDS Terms & Conditions:
- Computes day-over-day zone removals only (domains present yesterday, absent today).
- Zero bulk port-43 WHOIS hammering, zero registrant outreach or solicitation.
- Reads credentials strictly from 0600 /home/hermes/.config/open-agents/czds.env.
- Never logs JWT tokens or passwords; never commits zone files to git.
"""
from __future__ import annotations

import gzip
import os
import re
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

CZDS_ENV_PATH = Path(os.environ.get("DR_CZDS_ENV_PATH", "/home/hermes/.config/open-agents/czds.env"))
CZDS_DATA_DIR = Path(os.environ.get("DR_CZDS_DATA_DIR", "/home/hermes/apps/dropradar/data/czds"))
CZDS_DB_PATH = Path(os.environ.get("DR_CZDS_DB_PATH", "/home/hermes/apps/dropradar/data/czds_drops.sqlite3"))
AUTH_URL = "https://account-api.icann.org/api/authenticate"
LINKS_URL = "https://czds-api.icann.org/czds/downloads/links"
USER_AGENT = "DropRadar/2.0 (https://consensus-protocol-v4.org; icann-czds-zone-diff)"
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _load_env() -> tuple[str, str] | None:
    if not CZDS_ENV_PATH.exists():
        return None
    mode = CZDS_ENV_PATH.stat().st_mode & 0o777
    if mode & 0o077:
        os.chmod(CZDS_ENV_PATH, 0o600)
    vals: dict[str, str] = {}
    for line in CZDS_ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    u, p = vals.get("CZDS_USERNAME", ""), vals.get("CZDS_PASSWORD", "")
    return (u, p) if (u and p) else None


def _init_db(db_path: Path = CZDS_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS czds_removals (
            domain TEXT NOT NULL,
            tld TEXT NOT NULL,
            removed_day TEXT NOT NULL,
            tranco_rank INTEGER,
            brand_score INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (domain, removed_day)
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_czds_day_score ON czds_removals(removed_day, brand_score DESC)")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS czds_sync_runs (
            tld TEXT PRIMARY KEY,
            last_sync_utc TEXT NOT NULL,
            total_domains INTEGER NOT NULL,
            removed_count INTEGER NOT NULL,
            status TEXT NOT NULL
        )"""
    )
    conn.commit()
    return conn


def czds_status(db_path: Path = CZDS_DB_PATH) -> dict[str, Any]:
    creds_present = _load_env() is not None
    if not db_path.exists():
        return {
            "status": "active_no_runs_yet" if creds_present else "awaiting_credentials_file",
            "credentials_configured": creds_present,
            "approved_tlds_synced": [],
            "total_removals_indexed": 0,
            "note": "DropRadar CZDS diff worker is installed; store CZDS_USERNAME and CZDS_PASSWORD in 0600 ~/.config/open-agents/czds.env to activate daily gTLD zone diffs.",
        }
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        rows = conn.execute("SELECT tld, last_sync_utc, total_domains, removed_count, status FROM czds_sync_runs ORDER BY tld").fetchall()
        total_rem = conn.execute("SELECT COUNT(*) FROM czds_removals").fetchone()[0]
        return {
            "status": "active" if (creds_present and rows) else ("active_no_runs_yet" if creds_present else "awaiting_credentials_file"),
            "credentials_configured": creds_present,
            "approved_tlds_synced": [
                {"tld": r[0], "last_sync_utc": r[1], "total_domains": r[2], "removed_count": r[3], "status": r[4]}
                for r in rows
            ],
            "total_removals_indexed": int(total_rem),
        }
    finally:
        conn.close()


def _extract_apex_domains(gz_path: Path, tld: str) -> set[str]:
    suffix = "." + tld.lower() + "."
    domains: set[str] = set()
    with gzip.open(gz_path, "rt", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not line or line[0] in (";", "$", " ", "\t"):
                continue
            tok = line.split(None, 1)[0].lower()
            if not tok.endswith(suffix):
                continue
            label = tok[:-len(suffix)]
            if "." in label or not _LABEL_RE.match(label):
                continue
            domains.add(f"{label}.{tld.lower()}")
    return domains


def run_czds_sync() -> dict[str, Any]:
    creds = _load_env()
    if not creds:
        return {"status": "awaiting_credentials_file", "synced": 0}
    username, password = creds
    CZDS_DATA_DIR.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    from tranco_index import lookup_tranco_bulk

    with httpx.Client(timeout=120.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        auth_resp = client.post(AUTH_URL, json={"username": username, "password": password})
        auth_resp.raise_for_status()
        token = auth_resp.json().get("accessToken")
        if not token:
            raise RuntimeError("ICANN CZDS authentication returned no accessToken")
        headers = {"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT}
        links_resp = client.get(LINKS_URL, headers=headers)
        links_resp.raise_for_status()
        links = links_resp.json() or []

        conn = _init_db()
        synced: list[dict[str, Any]] = []
        try:
            for link in links:
                tld = link.rstrip("/").split("/")[-1].replace(".zone", "").lower()
                if not re.fullmatch(r"[a-z0-9-]{2,24}", tld):
                    continue
                cur_gz = CZDS_DATA_DIR / f"{tld}.current.zone.gz"
                prev_gz = CZDS_DATA_DIR / f"{tld}.prev.zone.gz"
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{tld}_", suffix=".gz", dir=str(CZDS_DATA_DIR))
                os.close(tmp_fd)
                tmp_gz = Path(tmp_name)
                try:
                    with client.stream("GET", link, headers=headers) as r:
                        r.raise_for_status()
                        with open(tmp_gz, "wb") as out_f:
                            for chunk in r.iter_bytes(chunk_size=1024 * 1024):
                                out_f.write(chunk)
                    if cur_gz.exists():
                        os.replace(str(cur_gz), str(prev_gz))
                    os.replace(str(tmp_gz), str(cur_gz))
                    os.chmod(cur_gz, 0o600)
                finally:
                    if tmp_gz.exists():
                        tmp_gz.unlink(missing_ok=True)

                cur_domains = _extract_apex_domains(cur_gz, tld)
                removed_count = 0
                if prev_gz.exists():
                    prev_domains = _extract_apex_domains(prev_gz, tld)
                    removed = sorted(prev_domains - cur_domains)
                    removed_count = len(removed)
                    if removed:
                        tranco_map = lookup_tranco_bulk(removed)
                        rows = []
                        for dom in removed:
                            sld = dom.split(".", 1)[0]
                            tr = tranco_map.get(dom)
                            bscore = 0
                            if tr:
                                bscore += 65 if tr <= 100_000 else (50 if tr <= 500_000 else 38)
                            if len(sld) <= 6 and sld.isalpha():
                                bscore += 30
                            elif len(sld) <= 10 and sld.isalpha():
                                bscore += 18
                            elif "-" not in sld and not any(ch.isdigit() for ch in sld) and len(sld) <= 14:
                                bscore += 10
                            if bscore >= 18 or tr is not None:
                                rows.append((dom, tld, today, tr, min(100, bscore)))
                        if rows:
                            conn.executemany(
                                "INSERT OR REPLACE INTO czds_removals(domain, tld, removed_day, tranco_rank, brand_score) VALUES (?, ?, ?, ?, ?)",
                                rows,
                            )
                conn.execute(
                    "INSERT OR REPLACE INTO czds_sync_runs(tld, last_sync_utc, total_domains, removed_count, status) VALUES (?, ?, ?, ?, ?)",
                    (tld, now_iso, len(cur_domains), removed_count, "ok"),
                )
                conn.commit()
                synced.append({"tld": tld, "total_domains": len(cur_domains), "removed": removed_count})
        finally:
            conn.close()
    return {"status": "ok", "synced": len(synced), "tlds": synced}


if __name__ == "__main__":
    print(run_czds_sync())
