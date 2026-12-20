"""Local SQLite Tranco Top-1M Authority Index for DropRadar v2.0.0.

Downloads https://tranco-list.eu/top-1m.csv.zip safely (zip-bomb guards:
entry count == 1, uncompressed <= 80MB), builds a temp SQLite DB, and
atomically swaps via os.replace() so live reads are never interrupted.
"""
from __future__ import annotations

import csv
import io
import os
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_DB_PATH = Path(os.environ.get("DR_TRANCO_DB_PATH", "/home/hermes/apps/dropradar/data/tranco_top1m.sqlite3"))
MAX_UNCOMPRESSED_BYTES = 80 * 1024 * 1024  # 80 MB zip-bomb cap
MAX_ZIP_BYTES = 35 * 1024 * 1024
USER_AGENT = "DropRadar/2.0 (https://consensus-protocol-v4.org; clean-authority-index)"


def refresh_tranco_index(db_path: Path = TRANCO_DB_PATH, url: str = TRANCO_URL) -> dict[str, Any]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with httpx.Client(follow_redirects=True, timeout=45.0, headers={"User-Agent": USER_AGENT}) as client:
        resp = client.get(url)
        resp.raise_for_status()
        if len(resp.content) > MAX_ZIP_BYTES:
            raise ValueError(f"Tranco zip too large: {len(resp.content)} bytes")
        zf = zipfile.ZipFile(io.BytesIO(resp.content))
        infos = zf.infolist()
        if len(infos) != 1:
            raise ValueError(f"Expected exactly 1 file in Tranco zip, got {len(infos)}")
        info = infos[0]
        if info.file_size > MAX_UNCOMPRESSED_BYTES:
            raise ValueError(f"Tranco CSV exceeds {MAX_UNCOMPRESSED_BYTES} bytes: {info.file_size}")
        raw_bytes = bytearray()
        with zf.open(info, "r") as member:
            while True:
                chunk = member.read(1024 * 1024)
                if not chunk:
                    break
                raw_bytes.extend(chunk)
                if len(raw_bytes) > MAX_UNCOMPRESSED_BYTES:
                    raise ValueError("Tranco uncompressed stream exceeded 80MB safety cap")

    text = raw_bytes.decode("utf-8", errors="ignore")
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".tranco_tmp_", suffix=".sqlite3", dir=str(db_path.parent))
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    row_count = 0
    try:
        conn = sqlite3.connect(str(tmp_path))
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("CREATE TABLE ranks (domain TEXT PRIMARY KEY, rank INTEGER NOT NULL)")
        conn.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        batch: list[tuple[str, int]] = []
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            if len(row) < 2:
                continue
            try:
                rank = int(row[0].strip())
            except ValueError:
                continue
            dom = row[1].strip().lower().rstrip(".")
            if not dom or "." not in dom:
                continue
            batch.append((dom, rank))
            if len(batch) >= 25_000:
                conn.executemany("INSERT OR IGNORE INTO ranks(domain, rank) VALUES (?, ?)", batch)
                row_count += len(batch)
                batch.clear()
        if batch:
            conn.executemany("INSERT OR IGNORE INTO ranks(domain, rank) VALUES (?, ?)", batch)
            row_count += len(batch)
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('updated_utc', ?)", (now_iso,))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('source_url', ?)", (url,))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('row_count', ?)", (str(row_count),))
        conn.commit()
        conn.close()
        os.chmod(tmp_path, 0o644)
        os.replace(str(tmp_path), str(db_path))
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return {"status": "ok", "rows": row_count, "updated_utc": now_iso, "db_path": str(db_path)}


def lookup_tranco_rank(domain: str, db_path: Path = TRANCO_DB_PATH) -> int | None:
    if not db_path.exists():
        return None
    dom = domain.strip().lower().rstrip(".")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        row = conn.execute("SELECT rank FROM ranks WHERE domain = ?", (dom,)).fetchone()
        return int(row[0]) if row else None
    finally:
        conn.close()


def lookup_tranco_bulk(domains: list[str], db_path: Path = TRANCO_DB_PATH) -> dict[str, int]:
    if not domains or not db_path.exists():
        return {}
    out: dict[str, int] = {}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        clean = [d.strip().lower().rstrip(".") for d in domains if d]
        for i in range(0, len(clean), 500):
            chunk = clean[i:i + 500]
            q = ",".join("?" for _ in chunk)
            for dom, rank in conn.execute(f"SELECT domain, rank FROM ranks WHERE domain IN ({q})", chunk):
                out[dom] = int(rank)
        return out
    finally:
        conn.close()


def tranco_status(db_path: Path = TRANCO_DB_PATH) -> dict[str, Any]:
    if not db_path.exists():
        return {"ready": False, "rows": 0, "updated_utc": None}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        meta = dict(conn.execute("SELECT k, v FROM meta").fetchall())
        return {
            "ready": True,
            "rows": int(meta.get("row_count", "0")),
            "updated_utc": meta.get("updated_utc"),
            "source_url": meta.get("source_url", TRANCO_URL),
        }
    finally:
        conn.close()


if __name__ == "__main__":
    print(refresh_tranco_index())
