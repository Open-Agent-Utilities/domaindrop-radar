"""Prioritize caller-supplied domain evidence without performing a lookup."""
import re
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

DESCRIPTION = "Prioritize supplied domain candidates by recent RDAP evidence and optional DropRadar archive grade."
FRESHNESS = timedelta(minutes=15)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
GRADES = ("RICH", "OK", "THIN", "EMPTY", "UNKNOWN", None)
DECISIONS = ("registrar_check", "recheck_rdap", "already_registered")


class Archive(BaseModel):
    grade: Literal["RICH", "OK", "THIN", "EMPTY", "UNKNOWN"]


class GradeReceipt(BaseModel):
    domain: str = Field(max_length=254)
    cdx: Archive


class Registration(BaseModel):
    domain: str = Field(max_length=254)
    observed_at: str | None = Field(default=None, max_length=40)
    source: str = Field(max_length=24)
    registration_status: Literal["registered", "not_found", "unknown"]
    status: str | None = Field(default=None, max_length=40)  # Renewal queue status when supplied.


class Candidate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(max_length=254)
    grade: GradeReceipt | None = None
    registration: Registration | None = None


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    candidates: list[Candidate] = Field(min_length=1, max_length=10)


SCHEMA = Request.model_json_schema(mode="validation")


def _domain(value):
    try:
        name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Invalid candidate domain.") from None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels) or labels[-1].isdigit():
        raise ValueError("Use an exact domain name.")
    return name


def _matches(value, candidate):
    try:
        return _domain(value) == candidate
    except ValueError:
        return False


def _time(value):
    if not value:
        return None
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return date.astimezone(timezone.utc) if date.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _registration(domain, evidence, now):
    if evidence is None:
        return "recheck_rdap", "registration_evidence_missing", None
    if not _matches(evidence.domain, domain):
        return "recheck_rdap", "registration_domain_mismatch", None
    if evidence.source != "RDAP":
        return "recheck_rdap", "rdap_source_required", None
    observed = _time(evidence.observed_at)
    if observed is None or observed > now:
        return "recheck_rdap", "rdap_observation_time_unknown", None
    if now - observed > FRESHNESS or evidence.status == "stale_evidence":
        return "recheck_rdap", "rdap_observation_stale", observed
    if evidence.registration_status == "not_found":
        return "registrar_check", "rdap_not_found", observed
    if evidence.registration_status == "registered":
        return "already_registered", "rdap_registered", observed
    return "recheck_rdap", "rdap_registration_unknown", observed


def review(body, *, now=None):
    now = now or datetime.now(timezone.utc)
    names = [_domain(candidate.domain) for candidate in body.candidates]
    if len(set(names)) != len(names):
        raise ValueError("Use distinct canonical candidate domains.")
    rows = []
    for domain, candidate in zip(names, body.candidates):
        decision, reason, observed = _registration(domain, candidate.registration, now)
        grade = None
        if candidate.grade is None:
            grade_status = "missing"
        elif not _matches(candidate.grade.domain, domain):
            grade_status = "domain_mismatch"
        else:
            grade_status, grade = "supplied", candidate.grade.cdx.grade
        rows.append({"domain": domain, "decision": decision, "reason": reason, "archive_grade": grade,
                     "archive_grade_status": grade_status, "availability": "unverified",
                     "rdap_observed_at": observed.isoformat() if observed else None})
    rows.sort(key=lambda row: (DECISIONS.index(row["decision"]), GRADES.index(row["archive_grade"]), row["domain"]))
    return {"receipt_version": 1, "reviewed_utc": now.isoformat(timespec="seconds"),
            "provenance": "caller_supplied_receipts", "rank_by": ["decision", "archive_grade", "domain"],
            "rdap_freshness_seconds": int(FRESHNESS.total_seconds()), "rows": rows}
