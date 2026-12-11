"""Private publisher for immutable Afnic monthly indexes."""

import argparse
from contextlib import closing
from datetime import datetime
import fcntl
import hashlib
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
from tempfile import TemporaryDirectory
from urllib.parse import urljoin
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from zipfile import ZipFile
from zoneinfo import ZoneInfo

from . import fr_deletion_history as history
from .upstream_sources import fsync_directory, track_refresh


INDEX_URL = "https://www.afnic.fr/en/products-and-services/fr-and-associated-services/shared-data-reuse-fr-data/"
INDEX_LIMIT = 2_000_000
ARCHIVE_LIMIT = 256_000_000
FILE_A_LIMIT = 1_200_000_000
MIN_ROWS = history.EXPECTED[0] * 9 // 10
MIN_WITHDRAWALS = history.EXPECTED[1] // 10
MEMBER = re.compile(re.escape(history.AFNIC_ARCHIVES) +
                    r"(20[0-9]{2})(0[1-9]|1[0-2])_OPENDATA_(A-NomsDeDomaineEnPointFr|ArchivesDonneesPubliques)\.zip")
WORK_PREFIX = ".afnic-import-"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _PublicationLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.months = {}

    def handle_starttag(self, tag, attrs):
        href = dict(attrs).get("href") if tag == "a" else None
        if not href:
            return
        match = MEMBER.fullmatch(urljoin(INDEX_URL, href))
        if match:
            month = f"{match[1]}-{match[2]}"
            bundled = match[3] == "ArchivesDonneesPubliques"
            self.months[month] = self.months.get(month, True) and bundled


def discovered(html):
    index = _PublicationLinks()
    index.feed(html)
    index.close()
    if not index.months:
        raise ValueError("Afnic index contains no recognized monthly archives.")
    return index.months


def _read(url):
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    return opener.open(Request(url, headers={"User-Agent": "DropRadar Archive Refresh/1.0"}), timeout=20)


def _index():
    with _read(INDEX_URL) as response:
        data = response.read(INDEX_LIMIT + 1)
    if len(data) > INDEX_LIMIT:
        raise ValueError("Afnic publication index exceeds its byte limit.")
    return data.decode("utf-8-sig")


def _download(url, path):
    with _read(url) as response, path.open("xb") as output:
        length = response.headers.get("Content-Length")
        expected = int(length) if length is not None else None
        if expected is not None and not 0 < expected <= ARCHIVE_LIMIT:
            raise ValueError("Afnic archive exceeds its byte limit.")
        received = 0
        while chunk := response.read(1024 * 1024):
            received += len(chunk)
            if received > ARCHIVE_LIMIT:
                raise ValueError("Afnic archive exceeds its byte limit.")
            output.write(chunk)
        if not received or (expected is not None and received != expected):
            raise ValueError("Afnic archive download was incomplete.")


def build(archive, target, month, bundled, *, minimum_rows=MIN_ROWS, minimum_withdrawals=MIN_WITHDRAWALS):
    if target.exists() or not re.fullmatch(history.MONTH_PATTERN, month) or month == history.MONTH:
        raise ValueError("Use a new archive index and preserve the original October snapshot.")
    with archive.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    try:
        with closing(sqlite3.connect(target)) as db, db, ZipFile(archive) as source:
            filename = history.archive_name(month) + ".csv"
            entries = source.namelist()
            if entries.count(filename) != 1 or len(entries) > (16 if bundled else 1):
                raise ValueError("Unexpected Afnic archive layout.")
            entry = source.getinfo(filename)
            if not 0 < entry.file_size <= FILE_A_LIMIT:
                raise ValueError("Afnic File A exceeds its uncompressed byte limit.")
            db.execute("CREATE TABLE deletions(domain TEXT PRIMARY KEY, source_name TEXT NOT NULL, deleted_on TEXT NOT NULL) WITHOUT ROWID")
            db.execute("""CREATE TABLE source(archive_month TEXT PRIMARY KEY, bundled INTEGER NOT NULL,
                archive_sha256 TEXT NOT NULL, rows_scanned INTEGER NOT NULL, rows_published INTEGER NOT NULL)""")
            with source.open(entry) as csv_bytes, io.TextIOWrapper(csv_bytes, encoding="utf-8-sig", newline="") as stream:
                scanned, skipped = history._load_rows(db, stream, month)
            records = db.execute("SELECT count(*) FROM deletions").fetchone()[0]
            if scanned < minimum_rows or records < minimum_withdrawals or skipped:
                raise ValueError(f"Afnic completeness check failed: {scanned} scanned, {records} withdrawals, {skipped} unsupported names.")
            db.execute("INSERT INTO source VALUES(?,?,?,?,?)", (month, bundled, digest, scanned, records))
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("Afnic history index verification failed.")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return {"month": month, "rows_scanned": scanned, "rows_published": records, "archive_sha256": digest}


def _clean_interrupted(directory):
    for path in directory.glob(WORK_PREFIX + "*"):
        if not path.is_symlink() and path.is_dir() and all(
                f.name in {"source.zip", "snapshot.sqlite3", "snapshot.sqlite3-journal"}
                and f.is_file() and not f.is_symlink() for f in path.iterdir()):
            shutil.rmtree(path)


def refresh(directory, requested=None, *, get_index=_index, download=_download, make_index=build, now=None):
    def clock():
        return now or datetime.now(ZoneInfo("Europe/Paris"))

    current_month = clock().strftime("%Y-%m")
    with (directory / ".afnic-refresh.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "busy"}
        _clean_interrupted(directory)
        installed = history.snapshot_months(directory)
        if requested is not None and (not re.fullmatch(history.MONTH_PATTERN, requested) or requested >= current_month):
            raise ValueError("Use a completed Afnic archive month.")
        if requested in installed:
            return {"status": "already_present", "month": requested}
        with track_refresh(directory, "afnic_fr", clock=clock):
            available = discovered(get_index())
            if requested is not None:
                if requested not in available or requested == history.MONTH:
                    raise ValueError("Requested archive month is unavailable for import.")
                month = requested
            else:
                pending = sorted((month for month in available if history.MONTH < month < current_month
                                  and month not in installed), reverse=True)
                if not pending:
                    return {"status": "unchanged", "latest_installed": installed[0] if installed else None,
                            "latest_advertised": max(available)}
                month = pending[0]
            output = directory / f"fr-deletions-{month}.sqlite3"
            bundled = available[month]
            with TemporaryDirectory(prefix=WORK_PREFIX, dir=directory) as work:
                archive, snapshot = Path(work) / "source.zip", Path(work) / "snapshot.sqlite3"
                download(history.archive_url(month, bundled), archive)
                result = make_index(archive, snapshot, month, bundled)
                snapshot.chmod(0o600)
                os.link(snapshot, output)
                fsync_directory(directory)
            return {"status": "installed", **result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--month")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = refresh(args.directory, args.month)
    except Exception:
        print(json.dumps({"status": "source_unavailable"}))
        raise SystemExit(1) from None
    print(json.dumps(result))
