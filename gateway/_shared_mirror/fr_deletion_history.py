"""Afnic .fr File A withdrawal history, separate from fresh discovery feeds."""

import csv
from contextlib import closing
from datetime import datetime
import hashlib
import io
import re
import sqlite3
import sys
from pathlib import Path
from zipfile import ZipFile

import idna
from pydantic import BaseModel, ConfigDict, Field, StrictBool


MONTH = "2026-10"
ARCHIVE = "202610_OPENDATA_A-NomsDeDomaineEnPointFr"
ARCHIVE_SHA256 = "8d541b1cb11120d82991c6757f1b64f39c7d21c3442131666d4eeb3ebd6246a3"
EXPECTED = (10_360_977, 48_063, 0)
DB_FILENAME = f"fr-deletions-{MONTH}.sqlite3"
DESCRIPTION = "Read attributed .fr registry deletion history by month or look up one exact domain across all retained months."
MONTH_PATTERN = r"20[0-9]{2}-(?:0[1-9]|1[0-2])"
AFNIC_ARCHIVES = "https://www.afnic.fr/wp-media/ftp/documentsOpenData/"
SNAPSHOT = re.compile(r"fr-deletions-(" + MONTH_PATTERN + r")\.sqlite3")
RECENT_ARCHIVE_LIMIT = 6
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
NAMING_ZONES = {"asso", "com", "gouv", "nom", "prd", "presse", "tm"}
WITHDRAWAL_DATE = re.compile(r"(?:0[1-9]|[12][0-9]|3[01])-(?:0[1-9]|1[0-2])-[0-9]{4}")
MAX_CSV_LINE = 1_048_576


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str | None = Field(default=None, max_length=254, description="Exact .fr name. Also check current registration.")
    after: str | None = Field(default=None, max_length=254, description="Continue with the returned next_cursor.")
    archive_month: str | None = Field(default=None, pattern=r"^" + MONTH_PATTERN + r"$", description="Replay a retained month in YYYY-MM format. Defaults to latest.")
    all_months: StrictBool = Field(default=False, description="Search all retained months for one exact domain.")
    limit: int = Field(default=10, ge=1, le=50, strict=True, description="Page size for a monthly list.")


SCHEMA = Request.model_json_schema(mode="validation")
SCHEMA.pop("title")


class UnknownArchive(ValueError):
    pass


def archive_name(month, bundled=False):
    suffix = "ArchivesDonneesPubliques" if bundled else "A-NomsDeDomaineEnPointFr"
    return f"{month.replace('-', '')}_OPENDATA_{suffix}"


def archive_url(month, bundled=False):
    return AFNIC_ARCHIVES + archive_name(month, bundled) + ".zip"


def snapshot_months(directory):
    months = []
    for path in directory.glob("fr-deletions-*.sqlite3"):
        match = SNAPSHOT.fullmatch(path.name)
        if match and not path.is_symlink() and path.is_file():
            months.append(match[1])
    return sorted(months, reverse=True)


def domain_name(value):
    try:
        name = idna.encode(value.strip(), uts46=True, transitional=False,
                           std3_rules=True).decode("ascii").removesuffix(".")
    except idna.IDNAError:
        raise ValueError("Use one exact .fr domain name.") from None
    parts = name.split(".")
    if parts[-1] != "fr" or not (len(parts) == 2 or (len(parts) == 3 and parts[1] in NAMING_ZONES)):
        raise ValueError("Use one exact .fr domain name.")
    if not LABEL.fullmatch(parts[0]):
        raise ValueError("Use one exact .fr domain name.")
    return name


def _bounded_lines(stream):
    while line := stream.readline(MAX_CSV_LINE + 1):
        if len(line) > MAX_CSV_LINE:
            raise ValueError("An Afnic CSV line exceeds its byte limit.")
        yield line


def _load_rows(db, stream, month=MONTH):
    reader = csv.reader(_bounded_lines(stream), delimiter=";", strict=True)
    header = next(reader)
    if header.count("Nom de domaine") != 1 or header.count("Date de retrait du WHOIS") != 1:
        raise ValueError("Afnic File A headers are missing or ambiguous.")
    name_at = header.index("Nom de domaine")
    withdrawn_at = header.index("Date de retrait du WHOIS")
    year, number = month.split("-")
    date_suffix = f"-{number}-{year}"
    row_count = 0
    skipped_names = 0
    for row in reader:
        row_count += 1
        if len(row) != len(header):
            raise ValueError(f"Unexpected Afnic column count at row {row_count}")
        withdrawal = row[withdrawn_at]
        if not withdrawal:
            continue
        if not WITHDRAWAL_DATE.fullmatch(withdrawal):
            raise ValueError(f"Invalid Afnic withdrawal date at row {row_count}.")
        if not withdrawal.endswith(date_suffix):
            continue
        day = datetime.strptime(withdrawal, "%d-%m-%Y").date().isoformat()
        try:
            wire = domain_name(row[name_at])
        except ValueError:
            skipped_names += 1
            continue
        db.execute("INSERT INTO deletions VALUES(?,?,?)", (wire, row[name_at], day))
    return row_count, skipped_names


def build(archive, target):
    if target.exists():
        raise ValueError("Build the index at a new staging path.")
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise ValueError("Afnic archive fingerprint differs from the reviewed snapshot.")
    try:
        with closing(sqlite3.connect(target)) as db, db, ZipFile(archive) as source:
            entry = source.getinfo(ARCHIVE + ".csv")
            if entry.file_size > 800_000_000 or source.namelist() != [entry.filename]:
                raise ValueError("Unexpected Afnic archive layout.")
            db.execute("CREATE TABLE deletions(domain TEXT PRIMARY KEY, source_name TEXT NOT NULL, deleted_on TEXT NOT NULL) WITHOUT ROWID")
            db.execute("CREATE TABLE source(archive_sha256 TEXT PRIMARY KEY, rows_scanned INTEGER, skipped_names INTEGER)")
            with source.open(entry) as csv_bytes, io.TextIOWrapper(csv_bytes, encoding="utf-8-sig", newline="") as stream:
                scanned, skipped = _load_rows(db, stream)
            db.execute("INSERT INTO source VALUES(?,?,?)", (ARCHIVE_SHA256, scanned, skipped))
            records = db.execute("SELECT count(*) FROM deletions").fetchone()[0]
            if (scanned, records, skipped) != EXPECTED or db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("Afnic history index verification failed.")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return {"rows_scanned": scanned, "rows_published": records, "unsupported_names": skipped}


def _read_month(directory, month, exact_names, after, limit):
    path = directory / f"fr-deletions-{month}.sqlite3"
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            bundled = False
            if month == MONTH:
                meta = db.execute("SELECT rows_scanned,skipped_names FROM source WHERE archive_sha256=?", (ARCHIVE_SHA256,)).fetchone()
                if meta != (EXPECTED[0], EXPECTED[2]):
                    return None
            else:
                meta = db.execute("SELECT bundled FROM source WHERE archive_month=?", (month,)).fetchone()
                if not meta or meta[0] not in (0, 1):
                    return None
                bundled = bool(meta[0])
            if exact_names:
                slots = ",".join("?" for _ in exact_names)
                rows = db.execute(f"SELECT domain, deleted_on FROM deletions WHERE domain IN ({slots})",
                                  exact_names).fetchall()
            else:
                rows = db.execute("SELECT domain, deleted_on FROM deletions WHERE domain>? ORDER BY domain LIMIT ?",
                                  (after, limit + 1)).fetchall()
    except sqlite3.Error:
        return None
    items = [{"domain": domain, "deleted_on": deleted_on} for domain, deleted_on in rows[:limit]]
    source = {"publisher": "Afnic", "archive_month": month, "archive_url": archive_url(month, bundled),
              "evidence_type": "registry_deletion", "date_precision": "day",
              "coverage": "Withdrawals retained in the monthly .fr archive. Re-registered names may be absent."}
    return {"source": source, "items": items,
            "next_cursor": f"{month}:{items[-1]['domain']}" if len(rows) > limit else None}


def _read_all(directory, months, exact):
    checked, unavailable, items = [], [], []
    for month in months:
        page = _read_month(directory, month, (exact,), "", 1)
        if page is None:
            unavailable.append(month)
            continue
        checked.append(month)
        items.extend({**item, "archive_month": month, "archive_url": page["source"]["archive_url"]}
                     for item in page["items"])
    if not checked:
        return None
    return {"domain": exact,
            "source": {"publisher": "Afnic", "evidence_type": "registry_deletion", "date_precision": "day",
                       "coverage": "Withdrawals retained in the monthly .fr archives. Re-registered names may be absent."},
            "available_archive_months": months, "checked_archive_months": checked,
            "unavailable_archive_months": unavailable, "coverage": "partial" if unavailable else "complete",
            "items": items, "next_cursor": None}


def shortlist_evidence(directory, names):
    """Project the latest confirmed deletion per .fr name from retained snapshots."""
    candidates = {}
    supported = []
    for name in names:
        if not name.endswith(".fr"):
            continue
        try:
            supported.append(domain_name(name))
        except ValueError:
            candidates[name] = {"status": "unsupported", "latest_observed": None}
    if not supported:
        return None, candidates

    checked, unavailable, latest = [], [], {}
    for month in snapshot_months(directory):
        snapshot = _read_month(directory, month, supported, "", len(supported))
        if snapshot is None:
            unavailable.append(month)
            continue
        checked.append(month)
        for item in snapshot["items"]:
            latest.setdefault(item["domain"], {
                "publisher": "Afnic",
                "deleted_on": item["deleted_on"],
                "date_precision": "day",
                "archive_month": month,
                "archive_url": snapshot["source"]["archive_url"],
            })

    coverage = "unavailable" if not checked else "partial" if unavailable else "complete"
    miss = "not_observed" if coverage == "complete" else "unknown"
    for name in supported:
        observation = latest.get(name)
        candidates[name] = {"status": "observed" if observation else miss, "latest_observed": observation}
    return {
        "status": coverage,
        "checked_archive_months": checked,
        "unavailable_archive_months": unavailable,
    }, candidates


def page(directory, body, limit):
    if body.domain is not None and body.after is not None:
        raise ValueError("Use either an exact domain or a continuation cursor.")
    exact = domain_name(body.domain) if body.domain is not None else None
    month = body.archive_month
    after = ""
    if body.all_months and (exact is None or month is not None or body.after is not None):
        raise ValueError("Use all_months with one exact domain and omit archive_month and after.")
    if body.after is not None:
        prefix, separator, label = body.after.partition(":")
        if separator:
            if not re.fullmatch(MONTH_PATTERN, prefix) or (month and month != prefix):
                raise ValueError("Continue with a cursor from the requested archive month.")
            month, after = prefix, domain_name(label)
        else:
            # A pre-refresh cursor was issued against the original October archive.
            if month is not None and month != MONTH:
                raise ValueError("This legacy cursor belongs to the October 2026 archive.")
            month, after = MONTH, domain_name(prefix)
    months = snapshot_months(directory)
    if body.all_months:
        return _read_all(directory, months, exact), exact
    if month is not None and month not in months:
        raise UnknownArchive("This archive month is unavailable.")
    if not months:
        return None, exact
    unavailable = []
    result = None
    for candidate in [month] if month else months[:RECENT_ARCHIVE_LIMIT]:
        result = _read_month(directory, candidate, (exact,) if exact else (), after, limit)
        if result is not None:
            break
        unavailable.append(candidate)
    if result is not None:
        result["available_archive_months"] = months
        if unavailable:
            result["unavailable_archive_months"] = unavailable
    return result, exact


if __name__ == "__main__":
    import json

    print(json.dumps(build(*(Path(name) for name in sys.argv[1:]))))
