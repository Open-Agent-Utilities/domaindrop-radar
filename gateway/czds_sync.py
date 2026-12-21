"""ICANN CZDS Compliant Daily gTLD Zone-Removal Diff Engine for DropRadar v2.0.0.

Strictly complies with ICANN CZDS Terms & Conditions:
- Computes day-over-day zone removals only (domains present yesterday, absent today).
- Zero bulk port-43 WHOIS hammering, zero registrant outreach or solicitation.
- Streams raw gzip directly to disk and uses LC_ALL=C sort -u + comm -23 so even
  160M-domain .com zones diff cleanly in <300MB RAM.
- Reads credentials strictly from 0600 /home/hermes/.config/open-agents/czds.env.
- Never logs JWT tokens or passwords; never commits zone files to git.
"""
from __future__ import annotations

import gzip
import os
import re
import sqlite3
import subprocess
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


def _extract_sorted_domains(zone_path: Path, tld: str, out_domains_path: Path) -> int:
    """Stream zone file (gzip or plain) -> unique sorted apex domains using low-RAM sort -u."""
    with open(zone_path, "rb") as f:
        magic = f.read(2)
    is_gz = (magic == b"\x1f\x8b")
    suffix = "." + tld.lower() + "."
    suf_len = len(suffix)
    tld_l = tld.lower()

    tmp_fd, tmp_out = tempfile.mkstemp(prefix=f".{tld_l}_doms_", suffix=".txt", dir=str(out_domains_path.parent))
    os.close(tmp_fd)
    tmp_path = Path(tmp_out)

    env = dict(os.environ, LC_ALL="C")
    proc = subprocess.Popen(
        ["sort", "-u", "-S", "192M", "-T", str(out_domains_path.parent), "-o", str(tmp_path)],
        stdin=subprocess.PIPE,
        env=env,
        text=True,
        bufsize=1024 * 1024,
    )
    assert proc.stdin is not None
    last_written = ""
    opener = (lambda p: gzip.open(p, "rt", encoding="utf-8", errors="ignore")) if is_gz else (lambda p: open(p, "r", encoding="utf-8", errors="ignore"))
    try:
        with opener(zone_path) as zf:
            for line in zf:
                if not line or line[0] in (";", "$", " ", "\t"):
                    continue
                tab = line.find("\t")
                sp = line.find(" ")
                cut = tab if (tab != -1 and (sp == -1 or tab < sp)) else sp
                tok = (line[:cut] if cut != -1 else line).strip().lower()
                if not tok.endswith(suffix):
                    continue
                label = tok[:-suf_len]
                if "." in label or not _LABEL_RE.match(label):
                    continue
                dom = f"{label}.{tld_l}"
                if dom != last_written:
                    proc.stdin.write(dom + "\n")
                    last_written = dom
        proc.stdin.close()
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(f"sort failed with exit code {rc} for .{tld_l}")
        # Count lines cleanly
        cnt = 0
        with open(tmp_path, "rb") as cf:
            for chunk in iter(lambda: cf.read(1024 * 1024), b""):
                cnt += chunk.count(b"\n")
        os.chmod(tmp_path, 0o600)
        os.replace(str(tmp_path), str(out_domains_path))
        return cnt
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        tmp_path.unlink(missing_ok=True)
        raise


def _diff_removed_domains(prev_domains_path: Path, cur_domains_path: Path) -> list[str]:
    env = dict(os.environ, LC_ALL="C")
    out = subprocess.check_output(
        ["comm", "-23", str(prev_domains_path), str(cur_domains_path)],
        env=env,
        text=True,
    )
    return [line for line in out.splitlines() if line]


def run_czds_sync() -> dict[str, Any]:
    creds = _load_env()
    if not creds:
        return {"status": "awaiting_credentials_file", "synced": 0}
    username, password = creds
    CZDS_DATA_DIR.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    from tranco_index import lookup_tranco_bulk

    with httpx.Client(timeout=httpx.Timeout(30.0, read=300.0), follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        auth_resp = client.post(AUTH_URL, json={"username": username, "password": password})
        auth_resp.raise_for_status()
        token = auth_resp.json().get("accessToken")
        if not token:
            raise RuntimeError("ICANN CZDS authentication returned no accessToken")
        headers = {"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
        links_resp = client.get(LINKS_URL, headers=headers)
        links_resp.raise_for_status()
        links = sorted(links_resp.json() or [])

        conn = _init_db()
        synced: list[dict[str, Any]] = []
        try:
            for link in links:
                tld = link.rstrip("/").split("/")[-1].replace(".zone", "").lower()
                if not re.fullmatch(r"[a-z0-9-]{2,24}", tld):
                    continue
                # Skip TLD if already successfully synced today (UTC)
                prev_run = conn.execute("SELECT last_sync_utc, status FROM czds_sync_runs WHERE tld=?", (tld,)).fetchone()
                if prev_run and prev_run[1] == "ok" and str(prev_run[0]).startswith(today):
                    continue
                cur_doms = CZDS_DATA_DIR / f"{tld}.current.domains"
                prev_doms = CZDS_DATA_DIR / f"{tld}.prev.domains"
                total_domains = None
                last_err = None
                for attempt in range(1, 4):
                    tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{tld}_raw_", suffix=".zone.gz", dir=str(CZDS_DATA_DIR))
                    os.close(tmp_fd)
                    tmp_raw = Path(tmp_name)
                    try:
                        with client.stream("GET", link, headers=headers) as r:
                            r.raise_for_status()
                            with open(tmp_raw, "wb") as out_f:
                                for chunk in r.iter_raw(chunk_size=1024 * 1024):
                                    out_f.write(chunk)
                        if cur_doms.exists():
                            os.replace(str(cur_doms), str(prev_doms))
                        total_domains = _extract_sorted_domains(tmp_raw, tld, cur_doms)
                        last_err = None
                        break
                    except Exception as exc:
                        last_err = exc
                        print(f"[czds] .{tld} attempt {attempt}/3 failed: {type(exc).__name__}: {exc}", flush=True)
                    finally:
                        tmp_raw.unlink(missing_ok=True)
                if last_err is not None or total_domains is None:
                    print(f"[czds] .{tld} skipped after 3 attempts", flush=True)
                    continue

                removed_count = 0
                if prev_doms.exists():
                    removed = _diff_removed_domains(prev_doms, cur_doms)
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
                    (tld, now_iso, total_domains, removed_count, "ok"),
                )
                conn.commit()
                print(f"[czds] .{tld}: {total_domains:,} apex domains | removed={removed_count}", flush=True)
                synced.append({"tld": tld, "total_domains": total_domains, "removed": removed_count})
        finally:
            conn.close()
    return {"status": "ok", "synced": len(synced), "tlds": synced}


if __name__ == "__main__":
    print(run_czds_sync(), flush=True)
