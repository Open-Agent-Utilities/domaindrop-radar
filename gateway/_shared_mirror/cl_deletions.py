"""Daily NIC Chile deletion-list snapshots and exact registration readback."""

import argparse
from bisect import bisect_right
from datetime import date, datetime, timedelta, timezone
import fcntl
from hashlib import sha256
from html.parser import HTMLParser
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request as HTTPRequest, build_opener

import idna
from pydantic import BaseModel, ConfigDict, Field


FEED_URL = "https://nic.cl/registry/Eliminados.do?f=txt&t=1d"
WHOIS_URL = "https://nic.cl/registry/Whois.do"
DESCRIPTION = "Read or replay a daily .cl registry-deletion snapshot. Look up one exact name for separately dated registration evidence."
DAY = r"20[0-9]{2}-[0-9]{2}-[0-9]{2}"
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cl")
HEADER = re.compile(r"Fecha Consulta: (20[0-9]{2}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})")
RAW_LIMIT = 256_000
SNAPSHOT_LIMIT = 400_000
FRESH_FOR = timedelta(hours=30)
RECENT_SNAPSHOT_LIMIT = 8
PAGE_SIZE = 100
PAGE_DESCRIPTION = "Maximum names per page, including for free keys."


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    snapshot_day: str | None = Field(default=None, pattern=r"^" + DAY + r"$", description="UTC retrieval day to replay. Defaults to latest.")
    after: str | None = Field(default=None, max_length=80, description="Continuation name. Supply its snapshot_day as well.")
    domain: str | None = Field(default=None, max_length=80, description="One exact .cl domain and a current registration check.")
    limit: int = Field(default=PAGE_SIZE, strict=True, ge=1, le=PAGE_SIZE, description=PAGE_DESCRIPTION)


SCHEMA = Request.model_json_schema(mode="validation")
SCHEMA.pop("title")


class SnapshotNotFound(ValueError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = build_opener(ProxyHandler({}), _NoRedirect())


def _read(url, media, timeout):
    request = HTTPRequest(url, headers={"User-Agent": "DropRadar Registry Evidence/1.0", "Cache-Control": "no-cache"})
    with HTTP.open(request, timeout=timeout) as response:
        if response.status != 200 or response.headers.get_content_type() != media:
            raise ValueError("Unexpected registry response.")
        length = response.headers.get("Content-Length")
        raw = response.read(RAW_LIMIT + 1)
    if not raw or len(raw) > RAW_LIMIT or (length is not None and int(length) != len(raw)):
        raise ValueError("Registry response exceeds its limit or is incomplete.")
    return raw


def domain_name(value):
    try:
        name = idna.encode(value.strip(), uts46=True, transitional=False,
                           std3_rules=True).decode("ascii").removesuffix(".")
    except idna.IDNAError:
        raise ValueError("Use one exact .cl domain name.") from None
    if not NAME.fullmatch(name):
        raise ValueError("Use one exact .cl domain name.")
    return name


def parse_feed(raw):
    if not 0 < len(raw) <= RAW_LIMIT:
        raise ValueError("Drop list exceeds its byte limit or is incomplete.")
    lines = raw.decode("utf-8-sig").splitlines()
    header = HEADER.fullmatch(lines[0].strip()) if lines else None
    if header is None:
        raise ValueError("Missing NIC Chile query timestamp.")
    datetime.strptime(header[1], "%Y-%m-%d %H:%M:%S")
    rows = [domain_name(line) for line in lines[1:] if line.strip()]
    names = sorted(set(rows))
    return header[1], names, len(rows) - len(names)


def _path(directory, day):
    return directory / f"cl-deletions-{day}.json"


def _snapshot_days(directory):
    prefix = "cl-deletions-"
    days = [file.stem.removeprefix(prefix) for file in directory.glob(prefix + "*.json")
            if not file.is_symlink() and file.is_file() and re.fullmatch(DAY, file.stem.removeprefix(prefix))]
    return sorted(days, reverse=True)


def _load(path):
    if path.is_symlink():
        raise ValueError("Invalid snapshot path.")
    with path.open("rb") as handle:
        raw = handle.read(SNAPSHOT_LIMIT + 1)
    if len(raw) > SNAPSHOT_LIMIT:
        raise ValueError("Snapshot exceeds its byte limit.")
    try:
        data = json.loads(raw)
    except RecursionError:
        raise ValueError("Invalid snapshot nesting.") from None
    names = data.get("names") if isinstance(data, dict) else None
    if (not isinstance(names, list) or not all(isinstance(name, str) and NAME.fullmatch(name) for name in names)
            or names != sorted(set(names)) or type(data.get("duplicate_rows")) is not int
            or data["duplicate_rows"] < 0 or not HEADER.fullmatch("Fecha Consulta: " + data["source_query_time"])):
        raise ValueError("Invalid snapshot.")
    stamp = datetime.fromisoformat(data["retrieved_utc"])
    if stamp.utcoffset() != timedelta(0) or path != _path(path.parent, stamp.date().isoformat()):
        raise ValueError("Invalid snapshot retrieval time.")
    return data, stamp


def _latest_readable(directory, days=None):
    days = _snapshot_days(directory) if days is None else days
    for day in days[:RECENT_SNAPSHOT_LIMIT]:
        try:
            data, retrieved = _load(_path(directory, day))
        except (OSError, ValueError, KeyError, TypeError):
            continue
        return days[0], day, data, retrieved
    return days[0] if days else None, None, None, None


def refresh(directory, *, now=None, fetch=None):
    from .upstream_sources import fsync_directory, track_refresh

    def clock():
        return now or datetime.now(timezone.utc)

    began = clock()
    with (directory / ".cl-deletions.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "busy"}
        newest, latest, prior, _ = _latest_readable(directory)
        if latest and latest >= began.date().isoformat():
            return {"status": "already_present", "snapshot_day": latest}
        with track_refresh(directory, "nic_cl", clock=clock):
            if newest and newest >= began.date().isoformat():
                raise ValueError("An unreadable dated snapshot cannot be replaced in place.")
            raw = _read(FEED_URL, "text/plain", 12) if fetch is None else fetch()
            query_time, names, duplicates = parse_feed(raw)
            retrieved = clock()
            # The source supplies no offset. Allow all contemporary time zones,
            # while refusing a publication whose query clock is days out of date.
            query_clock = datetime.strptime(query_time, "%Y-%m-%d %H:%M:%S")
            if abs(retrieved.replace(tzinfo=None) - query_clock) > timedelta(hours=18):
                raise ValueError("NIC Chile query clock is outside the retrieval window.")
            day = retrieved.date().isoformat()
            target = _path(directory, day)
            if target.exists() or target.is_symlink():
                raise ValueError("Snapshot target already exists.")
            if prior and query_time <= prior["source_query_time"]:
                raise ValueError("NIC Chile did not advance its query timestamp.")
            data = {"retrieved_utc": retrieved.isoformat(timespec="seconds"), "source_query_time": query_time,
                    "sha256": sha256(raw).hexdigest(), "duplicate_rows": duplicates, "names": names}
            content = json.dumps(data, separators=(",", ":")).encode()
            if len(content) > SNAPSHOT_LIMIT:
                raise ValueError("Snapshot exceeds its byte limit.")
            handle = NamedTemporaryFile(dir=directory, prefix=".cl-deletions-", delete=False)
            staged = Path(handle.name)
            try:
                with handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.link(staged, target)
                fsync_directory(directory)
            finally:
                staged.unlink(missing_ok=True)
            return {"status": "published", "snapshot_day": day, "rows": len(names), "duplicate_rows": duplicates,
                    "sha256": data["sha256"]}


def page(directory, body, limit, *, now=None):
    now = now or datetime.now(timezone.utc)
    exact = domain_name(body.domain) if body.domain is not None else None
    after = domain_name(body.after) if body.after is not None else None
    if after and (exact or not body.snapshot_day):
        raise ValueError("Supply the continuation and its snapshot day for a list request.")
    if body.snapshot_day is not None:
        date.fromisoformat(body.snapshot_day)
    empty = {"status": "unavailable", "source": None, "items": [], "next_cursor": None}
    day = body.snapshot_day
    newest = day
    try:
        if day is None:
            newest, day, data, retrieved = _latest_readable(directory)
            if day is None:
                return empty, exact
        else:
            data, retrieved = _load(_path(directory, day))
        names = data["names"]
        fresh = timedelta(0) <= now - retrieved <= FRESH_FOR
        source = {"publisher": "NIC Chile", "url": FEED_URL, "snapshot_day": day,
                  "retrieved_utc": data["retrieved_utc"], "source_query_time": data["source_query_time"],
                  "source_query_timezone": None, "date_precision": "source_window", "source_window": "last_day",
                  "evidence_type": "registry_deletion", "rows": len(names), "duplicate_rows": data["duplicate_rows"],
                  "freshness": "fresh" if fresh else "stale",
                  "coverage": "Completed deletions still available when NIC Chile generated its last-day list."}
        if newest != day:
            source["unreadable_snapshot_day"] = newest
    except FileNotFoundError as error:
        if body.snapshot_day:
            raise SnapshotNotFound from error
        return empty, exact
    except (OSError, ValueError, KeyError, TypeError):
        return empty, exact
    position = bisect_right(names, after) if after else 0
    if after and (position == 0 or names[position - 1] != after):
        raise ValueError("Continuation name is outside this snapshot.")
    batch = ([exact] if exact in names else []) if exact else names[position:position + limit]
    cursor = batch[-1] if not exact and position + len(batch) < len(names) else None
    status = "replayed" if body.snapshot_day else "stale" if not fresh else "observed" if batch else "sampled_empty"
    return {"status": status, "source": source, "items": [{"domain": name} for name in batch],
            "next_cursor": cursor}, exact


class _WhoisResult(HTMLParser):
    def __init__(self, domain):
        super().__init__(convert_charrefs=True)
        self.domain = domain
        self.queries = []
        self.result_depth = 0
        self.table_depth = 0
        self.tables = []
        self.rows = None
        self.row = None
        self.cell = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "div" and (self.result_depth or values.get("id") == "box-tablaresultados"):
            self.result_depth += 1
        if not self.result_depth:
            return
        if tag == "input" and values.get("name") == "patron":
            self.queries.append(values.get("value"))
        if tag == "table" and (self.table_depth or "tablabusqueda" in (values.get("class") or "").split()):
            if not self.table_depth:
                self.rows = []
            self.table_depth += 1
        if tag == "tr" and self.table_depth == 1:
            self.row = []
        if tag == "td" and self.table_depth == 1 and self.row is not None:
            self.cell = []

    def handle_data(self, text):
        if self.cell is not None and self.table_depth == 1:
            self.cell.append(text)

    def handle_endtag(self, tag):
        if tag == "td" and self.table_depth == 1 and self.cell is not None:
            value = " ".join("".join(self.cell).split())
            if value == self.domain:
                marker = "domain"
            elif value == "Nombre de dominio no existe.":
                marker = "miss"
            elif value.startswith("Fecha de creación:"):
                marker = "created"
            else:
                marker = None
            self.row.append(marker)
            self.cell = None
        if tag == "tr" and self.table_depth == 1 and self.row is not None:
            self.rows.append(self.row)
            self.row = None
        if tag == "table" and self.table_depth:
            self.table_depth -= 1
            if not self.table_depth:
                self.tables.append(self.rows)
                self.rows = self.row = self.cell = None
        if tag == "div" and self.result_depth:
            self.result_depth -= 1

    def registration_status(self):
        if self.queries != [self.domain] or len(self.tables) != 1 or not self.tables[0]:
            return None
        rows = self.tables[0]
        markers = [cell for row in rows for cell in row]
        if rows[0] == ["miss"] and markers.count("miss") == 1 and "created" not in markers:
            return "not_found"
        if rows[0] == ["domain"] and markers.count("created") == 1 and "miss" not in markers:
            return "registered"
        return None


def registration_url(domain):
    return WHOIS_URL + "?" + urlencode({"d": domain})


def registration(domain, *, fetch=None):
    url = registration_url(domain)
    decision, reason = "unknown", "registry_response_unconfirmed"
    try:
        raw = _read(url, "text/html", 4) if fetch is None else fetch(url)
        result = _WhoisResult(domain)
        result.feed(raw.decode("utf-8"))
        result.close()
        if status := result.registration_status():
            decision, reason = status, None
    except (OSError, HTTPException, ValueError):
        reason = "registry_lookup_unavailable"
    return {"status": decision, "reason": reason, "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": "NIC Chile WHOIS", "source_url": url, "purchase_availability": "unverified"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = refresh(args.directory)
    except Exception:
        print(json.dumps({"status": "source_unavailable"}))
        raise SystemExit(1) from None
    print(json.dumps(result))
