"""Rank candidate domains using first-party registry observations."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from . import registration_evidence

DESCRIPTION = "Review up to ten domains using dated registry evidence and optional supplied archive grades. A registry miss requires a registrar check."
FRESHNESS = timedelta(minutes=15)
GRADES = ("RICH", "OK", "THIN", "EMPTY", "UNKNOWN", None)
DECISION_ORDER = {"registrar_check": 0, "recheck_rdap": 1, "recheck_whois": 1,
                  "check_registry_or_registrar": 1, "already_registered": 2}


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


def _matches(value, candidate):
    try:
        return registration_evidence.domain_name(value) == candidate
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


def candidate_domains(body):
    names = [registration_evidence.domain_name(candidate.domain) for candidate in body.candidates]
    if len(set(names)) != len(names):
        raise ValueError("Use distinct canonical candidate domains.")
    return names


def review(body, evidence, *, names=None, now=None):
    now = now or datetime.now(timezone.utc)
    names = candidate_domains(body) if names is None else names
    rows = []
    uses_whois = False
    for domain, candidate in zip(names, body.candidates):
        authoritative = evidence[domain]
        observation = authoritative["registration_evidence"]
        uses_whois |= observation["source"] == "NIC Chile WHOIS"
        _, supplied_reason, supplied_at = _registration(domain, candidate.registration, now)
        grade = None
        if candidate.grade is None:
            grade_status = "missing"
        elif not _matches(candidate.grade.domain, domain):
            grade_status = "domain_mismatch"
        else:
            grade_status, grade = "supplied", candidate.grade.cdx.grade
        rows.append({"domain": domain, "decision": authoritative["next_action"],
                     "reason": observation["reason"],
                     "archive_grade": grade, "archive_grade_status": grade_status,
                     "availability": "unverified", "registration_status": authoritative["registration_status"],
                     "purchase_availability": authoritative["purchase_availability"],
                     "registration_evidence": observation,
                     "rdap_observed_at": observation["observed_at"] if observation["source"] == "RDAP" else None,
                     "caller_supplied_registration": {
                         "reason": supplied_reason,
                         "observed_at": supplied_at.isoformat() if supplied_at else None,
                     } if candidate.registration is not None else None})
    rows.sort(key=lambda row: (DECISION_ORDER[row["decision"]], GRADES.index(row["archive_grade"]), row["domain"]))
    return {"receipt_version": 2, "reviewed_utc": now.isoformat(timespec="seconds"),
            "provenance": ("registry_rdap_or_nic_chile_whois_and_optional_caller_context"
                           if uses_whois else "registry_rdap_and_optional_caller_context"), "rank_by": ["decision", "archive_grade", "domain"],
            "rdap_freshness_seconds": registration_evidence.FRESHNESS_SECONDS, "rows": rows}
