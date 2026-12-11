"""Read availability and provenance from DropRadar's existing durable source stores."""

from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile
from typing import Callable, Literal

from . import cl_deletions, fr_deletion_history, zone_feed


SourceStatus = Literal["fresh", "sampled_empty", "retained", "stale", "refreshing", "unavailable", "disabled"]


@dataclass(frozen=True)
class SourceState:
    name: str
    status: SourceStatus
    last_success: datetime | None = None
    reason: str | None = None
    archive_month: str | None = None
    last_attempt: datetime | None = None
    last_attempt_status: str | None = None
    last_refresh_success: datetime | None = None
    age_basis: str | None = None


@dataclass(frozen=True)
class RefreshAttempt:
    status: Literal["succeeded", "failed", "unreadable"]
    finished: datetime | None = None
    last_success: datetime | None = None


def _utc(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def _attempt_path(directory: Path, source: str) -> Path:
    return directory / f".upstream-{source}.json"


def _read_attempt(directory: Path, source: str) -> RefreshAttempt | None:
    path = _attempt_path(directory, source)
    try:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            return RefreshAttempt("unreadable")
        with path.open("rb") as handle:
            raw = handle.read(1025)
        if len(raw) > 1024:
            return RefreshAttempt("unreadable")
        saved = json.loads(raw)
        status = saved["status"]
        finished = datetime.fromisoformat(saved["finished_at"])
        last_success = datetime.fromisoformat(saved["last_success_at"]) if saved["last_success_at"] else None
        if (status not in {"succeeded", "failed"} or finished.utcoffset() != timedelta(0)
                or (last_success is not None and (last_success.utcoffset() != timedelta(0) or last_success > finished))
                or (status == "succeeded" and last_success != finished)):
            return RefreshAttempt("unreadable")
        return RefreshAttempt(status, finished, last_success)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return RefreshAttempt("unreadable")


def _write_attempt(directory: Path, source: str, finished: datetime, *, succeeded: bool):
    previous = _read_attempt(directory, source) if not succeeded else None
    last_success = finished if succeeded else previous.last_success if previous else None
    handle = NamedTemporaryFile(dir=directory, prefix=f".upstream-{source}-", delete=False)
    staged = Path(handle.name)
    try:
        with handle:
            handle.write(json.dumps({
                "status": "succeeded" if succeeded else "failed",
                "finished_at": finished.isoformat(),
                "last_success_at": last_success.isoformat() if last_success else None,
            }).encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, _attempt_path(directory, source))
        fsync_directory(directory)
    finally:
        staged.unlink(missing_ok=True)


def fsync_directory(directory: Path):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def track_refresh(directory: Path, source: str, *, clock: Callable[[], datetime]):
    """Record an attempted source refresh while its existing publisher lock is held."""
    try:
        yield
    except Exception:
        _write_attempt(directory, source, clock().astimezone(timezone.utc), succeeded=False)
        raise
    else:
        _write_attempt(directory, source, clock().astimezone(timezone.utc), succeeded=True)


def _with_attempt(state: SourceState, directory: Path) -> SourceState:
    attempt = _read_attempt(directory, state.name)
    if attempt is None:
        return state
    failure = {"failed": "source_unavailable", "unreadable": "refresh_status_unavailable"}.get(attempt.status)
    return replace(state, last_attempt=attempt.finished, last_attempt_status=attempt.status,
                   last_refresh_success=attempt.last_success, reason=state.reason or failure)


def receipt(*states: SourceState, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    sources = {}
    degraded = []
    for state in states:
        stamp = state.last_success
        sources[state.name] = {
            "status": state.status,
            "last_success_at": stamp.isoformat(timespec="seconds") if stamp else None,
            "last_success_age_seconds": max(0, int((now - stamp).total_seconds())) if stamp else None,
            "reason": state.reason,
        }
        if state.archive_month:
            sources[state.name]["archive_month"] = state.archive_month
        if state.age_basis:
            sources[state.name]["age_basis"] = state.age_basis
        if state.last_attempt_status:
            sources[state.name]["last_attempt_status"] = state.last_attempt_status
            sources[state.name]["last_attempt_at"] = state.last_attempt.isoformat(timespec="seconds") if state.last_attempt else None
            refresh = state.last_refresh_success
            sources[state.name]["last_refresh_success_at"] = refresh.isoformat(timespec="seconds") if refresh else None
        if state.reason and state.status != "disabled":
            degraded.append(state.name)
    return {"sources": sources, "sources_degraded": degraded}


def ee_state(source: dict | None, refresh_status: str | None, *, retained: bool = False) -> SourceState:
    name = zone_feed.ATTRIBUTION["source"]
    if source:
        stamp = _utc(source["received_at"])
        if retained:
            return SourceState(name, "retained", stamp)
        if source["freshness"] == "fresh":
            reason = refresh_status if refresh_status in {"source_unavailable", "source_unconfigured"} else None
            return SourceState(name, "sampled_empty" if source["source_count"] == 0 else "fresh", stamp, reason)
        reason = refresh_status if refresh_status in {"source_unavailable", "source_unconfigured", "in_progress"} else "snapshot_stale"
        return SourceState(name, "stale", stamp, reason)
    if refresh_status == "source_unconfigured":
        return SourceState(name, "unavailable", reason="source_unconfigured")
    status = "refreshing" if refresh_status == "in_progress" else "unavailable"
    return SourceState(name, status, reason=refresh_status or "no_snapshot")


def cl_state(directory: Path, source: dict | None, *, retained: bool = False, now: datetime | None = None) -> SourceState:
    if not source:
        state = SourceState("nic_cl", "unavailable", reason="no_readable_snapshot")
        return state if retained else _with_attempt(state, directory)
    stamp = _utc(source["retrieved_utc"])
    if retained:
        return SourceState("nic_cl", "retained", stamp)
    reason = "latest_snapshot_unreadable" if source.get("unreadable_snapshot_day") else None
    if not timedelta(0) <= (now or datetime.now(timezone.utc)) - stamp <= cl_deletions.FRESH_FOR:
        state = SourceState("nic_cl", "stale", stamp, reason or "snapshot_stale")
    else:
        state = SourceState("nic_cl", "sampled_empty" if source.get("rows") == 0 else "fresh", stamp, reason)
    return _with_attempt(state, directory)


def fr_state(directory: Path, history: dict | None, *, retained: bool = False) -> SourceState:
    data = history or {}
    month = data.get("source", {}).get("archive_month")
    if not month:
        month = next(iter(data.get("checked_archive_months", ())), None)
    state = SourceState("afnic_fr", "unavailable", reason="no_readable_archive")
    if month:
        path = directory / f"fr-deletions-{month}.sqlite3"
        try:
            stamp = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        except OSError:
            state = replace(state, reason="archive_metadata_unavailable")
        else:
            reason = "archive_unreadable" if data.get("unavailable_archive_months") else None
            state = SourceState("afnic_fr", "retained", stamp, reason, month, age_basis="local_archive_installation")
    return state if retained else _with_attempt(state, directory)


def health(connect: Callable[[], sqlite3.Connection], directory: Path, ee_enabled: bool) -> dict:
    now = datetime.now(timezone.utc)
    try:
        with closing(connect()) as db:
            row = zone_feed.snapshot(db)
            refresh = db.execute("SELECT status FROM drop_zone_refresh WHERE slot=1").fetchone()
        refreshed = refresh["status"] if refresh else None
        ee = ee_state(zone_feed.describe(row) if row else None, refreshed if ee_enabled else "source_unconfigured")
    except sqlite3.Error:
        ee = SourceState(zone_feed.ATTRIBUTION["source"], "unavailable", reason="snapshot_store_unavailable")
    cl, _ = cl_deletions.page(directory, cl_deletions.Request(), 1, now=now)
    fr, _ = fr_deletion_history.page(directory, fr_deletion_history.Request(), 1)
    return receipt(ee, cl_state(directory, cl["source"], now=now), fr_state(directory, fr),
                   SourceState("expireddomains", "disabled", reason="source_unapproved"), now=now)
