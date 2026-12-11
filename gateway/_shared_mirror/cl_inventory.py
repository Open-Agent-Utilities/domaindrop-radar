"""Caller-bound replay across completed NIC Chile list snapshots."""

from bisect import bisect_right
from datetime import date, datetime, timedelta, timezone
import hmac
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool

from . import cl_deletions as cl


DESCRIPTION = "Resume daily .cl registry-deletion candidates across snapshots with one caller-owned cursor."
CURSOR = r"v1:(" + cl.DAY + r"):(-|" + cl.DAY + r"):(end|" + cl.NAME.pattern + r"):([0-9a-f]{32})"


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cursor: str | None = Field(default=None, max_length=128, pattern="^" + CURSOR + "$",
                               description="The next_cursor returned to this key by an earlier call.")
    start_at_tail: StrictBool = Field(default=False, description="On a first call, skip the latest snapshot and wait for the next one.")
    tld: Literal["cl"] = "cl"
    limit: int = Field(default=cl.PAGE_SIZE, ge=1, le=cl.PAGE_SIZE, strict=True, description=cl.PAGE_DESCRIPTION)


SCHEMA = Request.model_json_schema(mode="validation")
SCHEMA.pop("title")


def _token(day, previous, position, owner, secret):
    content = f"v1:{day}:{previous or '-'}:{position}"
    tag = hmac.digest(secret, f"dropradar:inventory:cl:{owner}:{content}".encode(), "sha256")[:16].hex()
    return f"{content}:{tag}"


def _checkpoint(cursor, owner, secret):
    match = re.fullmatch(CURSOR, cursor)
    if not match or not hmac.compare_digest(cursor, _token(match[1], match[2], match[3], owner, secret)):
        raise ValueError("Cursor does not match this caller or source.")
    return date.fromisoformat(match[1]), date.fromisoformat(match[2]) if match[2] != "-" else None, match[3]


def _days(directory):
    days = []
    for path in directory.glob("cl-deletions-*.json"):
        day = path.stem.removeprefix("cl-deletions-")
        if path.is_file() and not path.is_symlink() and re.fullmatch(cl.DAY, day):
            try:
                days.append(date.fromisoformat(day))
            except ValueError:
                continue
    return sorted(days)


def _read(directory, day):
    return cl._load(cl._path(directory, day.isoformat()))


def page(directory, body, owner, secret, cap, *, now=None):
    now = now or datetime.now(timezone.utc)
    if body.cursor and body.start_at_tail:
        raise ValueError("Use start_at_tail only on a first call.")
    days = _days(directory)
    result = {"status": "unavailable", "tld": "cl", "items": [], "next_cursor": body.cursor,
              "has_more": None, "snapshot_day": None, "latest_snapshot_day": days[-1].isoformat() if days else None,
              "freshness": "unknown", "continuity": "unknown", "overlap_suppressed": None, "skipped_days": None,
              "coverage": "partial", "source": None}
    if len(secret) < 16:
        return result
    checkpoint = _checkpoint(body.cursor, owner, secret) if body.cursor else None
    skipped_unreadable = False
    if checkpoint:
        day, previous, position = checkpoint
        if day not in days:
            return {**result, "status": "cursor_snapshot_unavailable"}
        index = days.index(day)
        try:
            data, retrieved = _read(directory, days[index])
            if position == "end" and index + 1 < len(days):
                previous = days[index]
                index, position = index + 1, None
                data, retrieved = _read(directory, days[index])
        except (OSError, ValueError, KeyError, TypeError):
            return {**result, "status": "cursor_snapshot_unavailable"}
    elif days:
        newest, readable, data, retrieved = cl._latest_readable(directory, [day.isoformat() for day in reversed(days)])
        if readable is None:
            return result
        skipped_unreadable = newest != readable
        index, previous, position = days.index(date.fromisoformat(readable)), None, "end" if body.start_at_tail else None
    else:
        return result

    current = days[index]
    day = current.isoformat()
    names = data["names"]
    skipped = (current - previous).days - 1 if previous else None
    continuity = "baseline" if previous is None else "gap"
    if skipped == 0:
        try:
            prior = set(_read(directory, previous)[0]["names"])
        except (OSError, ValueError, KeyError, TypeError):
            return {**result, "status": "cursor_snapshot_unavailable"}
        continuity = "consecutive"
        names = [name for name in names if name not in prior]

    # Page by position in the immutable source names and pinned overlap set.
    if position == "end":
        start = len(names)
    elif position:
        start = bisect_right(names, position)
    else:
        start = 0
    end = start + min(body.limit, cap)
    batch = names[start:end]
    has_more_here = end < len(names)
    after = batch[-1] if has_more_here else "end"
    source = {"publisher": "NIC Chile", "url": cl.FEED_URL, "retrieved_utc": data["retrieved_utc"],
              "source_query_time": data["source_query_time"], "source_query_timezone": None,
              "date_precision": "source_window", "source_window": "last_day", "evidence_type": "registry_deletion",
              "rows": len(data["names"])}
    if skipped_unreadable:
        source["unreadable_snapshot_day"] = days[-1].isoformat()
    return {**result, "status": "available" if batch else "empty", "snapshot_day": day,
            "items": [{"domain": name, "ingestion_id": f"{day}:{name}", "purchase_availability": "unverified"}
                      for name in batch],
            "next_cursor": _token(day, previous, after, owner, secret),
            "has_more": has_more_here or (not skipped_unreadable and index + 1 < len(days)),
            "freshness": "fresh" if timedelta(0) <= now - retrieved <= cl.FRESH_FOR else "stale",
            "continuity": continuity, "skipped_days": skipped, "overlap_suppressed": len(data["names"]) - len(names),
            "source": source}
