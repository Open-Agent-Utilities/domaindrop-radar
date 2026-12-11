"""Exact-name registry observations for DropRadar. Purchase checks are separate."""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPException
import json
import re
from threading import Lock
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import idna

from . import cl_deletions


# HTTPS endpoints published in the IANA DNS RDAP bootstrap for DropRadar's supported feeds.
REGISTRIES = {
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    "info": "https://rdap.identitydigital.services/rdap/",
    "nl": "https://rdap.sidn.nl/",
    "fr": "https://rdap.nic.fr/",
}
FRESHNESS_SECONDS = 900
RETRY_SECONDS = 60
MAX_WORKERS = 4
MAX_REPLY_BYTES = 262_144
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
MANUAL_SOURCES = ("manual-seed", "gha:manual-seed")
PUBLIC_SOURCE = "source IS NOT 'report' AND lower(replace(trim(coalesce(source,'')),'_','-')) NOT IN ('manual-seed','gha:manual-seed')"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, message, headers, new_url):
        return None


_HTTP = build_opener(ProxyHandler({}), _NoRedirect())


def domain_name(value):
    if not isinstance(value, str) or len(value) > 254:
        raise ValueError("Use an exact domain name.")
    try:
        name = idna.encode(value.strip(), uts46=True, transitional=False,
                           std3_rules=True).decode("ascii").removesuffix(".")
    except idna.IDNAError:
        raise ValueError("Use an exact domain name.") from None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels) or not any(
            letter.isalpha() for letter in labels[-1]):
        raise ValueError("Use an exact domain name.")
    return name


def manual_source(source):
    return source.strip().lower().replace("_", "-") in MANUAL_SOURCES


def registry_url(domain, *, include_cl=False):
    if include_cl and cl_deletions.NAME.fullmatch(domain):
        return cl_deletions.registration_url(domain)
    base = REGISTRIES.get(domain.rsplit(".", 1)[-1]) if domain.count(".") == 1 else None
    return f"{base}domain/{domain}" if base else None


def cl_cache_key(domain):
    # Older releases only ask for bare domain names, so they cannot mistake WHOIS for RDAP.
    return "whois-cl:" + domain if cl_deletions.NAME.fullmatch(domain) else domain


def unsupported_reason(domain, *, include_cl=False):
    tld = domain.rsplit(".", 1)[-1]
    return "registry_name_scope_unsupported" if tld in REGISTRIES or (include_cl and tld == "cl") else "registry_unsupported"


def read_registration(domain, *, opener=_HTTP):
    domain = domain_name(domain)
    if cl_deletions.NAME.fullmatch(domain):
        receipt = cl_deletions.registration(domain)
        status = receipt["status"]
        return status, receipt["reason"] or f"whois_{status}", receipt["source_url"]
    url = registry_url(domain)
    if not url:
        return "unknown", unsupported_reason(domain), None
    request = Request(url, headers={
        "Accept": "application/rdap+json",
        "User-Agent": "DropRadar RDAP/1.0 (+https://consensus-protocol-v4.org)",
    })
    try:
        try:
            response = opener.open(request, timeout=2.5)
        except HTTPError as error:
            response = error
        with response:
            status = response.code
            if status not in (200, 404):
                return "unknown", "registry_rate_limited" if status == 429 else "registry_unavailable", url
            media = response.headers.get_content_type()
            if response.geturl() != url or media not in ("application/rdap+json", "application/json"):
                return "unknown", "registry_invalid_response", url
            raw = response.read(MAX_REPLY_BYTES + 1)
        if len(raw) > MAX_REPLY_BYTES:
            return "unknown", "registry_invalid_response", url
        if status == 404 and not raw and media == "application/rdap+json" and url.startswith("https://rdap.verisign.com/"):
            # Verisign uses an empty RDAP-media response for an exact-name miss.
            return "not_found", "rdap_not_found", url
        data = json.loads(raw)
        if isinstance(data, dict):
            if status == 404 and data.get("errorCode") == 404 and "objectClassName" not in data:
                return "not_found", "rdap_not_found", url
            if status == 200 and data.get("objectClassName") == "domain":
                try:
                    matches = domain_name(data.get("ldhName")) == domain
                except ValueError:
                    matches = False
                return ("registered", "rdap_registered", url) if matches else ("unknown", "registry_domain_mismatch", url)
        return "unknown", "registry_invalid_response", url
    except (ValueError, RecursionError):
        return "unknown", "registry_invalid_response", url
    except (OSError, HTTPException):
        return "unknown", "registry_unavailable", url


def migrate(db):
    db.execute("""CREATE TABLE IF NOT EXISTS drop_registration_evidence (
        domain TEXT PRIMARY KEY, registration_status TEXT NOT NULL, reason TEXT NOT NULL,
        source_url TEXT, observed_epoch INTEGER NOT NULL
    )""")
    # Retire earlier DNS- and seed-derived labels. Evidence timestamps have their own table.
    db.execute("UPDATE drops SET available='unknown' WHERE available IS NULL OR available!='unknown'")


def public_fields(domain, row=None, *, now=None, pending_reason="registration_not_checked", include_cl=False):
    now = int(time.time()) if now is None else now
    status, reason, freshness, observed = "unknown", pending_reason, "unknown", None
    source_url = registry_url(domain, include_cl=include_cl)
    supported = source_url is not None
    cl_whois = include_cl and cl_deletions.NAME.fullmatch(domain)
    if row:
        saved_status, saved_reason, source_url, epoch = row
        if 0 <= epoch <= now:
            observed = datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")
            if now - epoch < (FRESHNESS_SECONDS if saved_status != "unknown" else RETRY_SECONDS):
                status, reason, freshness = saved_status, saved_reason, "fresh"
            else:
                reason, freshness = "stale_registration_evidence", "stale"
    elif source_url is None:
        reason = unsupported_reason(domain, include_cl=include_cl)
    guidance = None
    unknown_action = "recheck_whois" if cl_whois else "recheck_rdap"
    if not supported:
        unknown_action = "check_registry_or_registrar"
        guidance = ("Use the Estonian Internet Foundation WHOIS or a .ee registrar."
                    if domain.endswith(".ee") and domain.count(".") == 1
                    else "Check this exact name with the registry or a registrar for its zone.")
    return {
        "available": "taken" if status == "registered" else "unknown",
        "registration_status": status,
        "purchase_availability": "unverified" if cl_whois else ("unavailable" if status == "registered" else "unknown"),
        "registration_evidence": {
            "source": "NIC Chile WHOIS" if cl_whois else ("RDAP" if source_url else None),
            "source_url": source_url,
            "observed_at": observed,
            "freshness": freshness,
            "reason": reason,
            "guidance": guidance,
        },
        "next_action": {"registered": "already_registered", "not_found": "registrar_check",
                        "unknown": unknown_action}[status],
    }


class RegistrationEvidence:
    def __init__(self, connect, *, read=read_registration, clock=time.time, live_checks=True):
        self.connect, self.read, self.clock = connect, read, clock
        self.live_checks = live_checks
        self.pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="drop-rdap")
        self.lock = Lock()
        self.pending = {}

    def _stored(self, names, *, include_cl=False):
        requested = {cl_cache_key(name) if include_cl else name: name for name in names}
        with closing(self.connect()) as db:
            marks = ",".join("?" * len(names))
            rows = db.execute(f"""SELECT domain,registration_status,reason,source_url,observed_epoch
                FROM drop_registration_evidence WHERE domain IN ({marks})""", tuple(requested))
            return {requested[row[0]]: tuple(row)[1:] for row in rows}

    def _observe(self, name):
        status, reason, url = self.read(name)
        observed = int(self.clock())
        with closing(self.connect()) as db, db:
            db.execute("""INSERT INTO drop_registration_evidence VALUES (?,?,?,?,?)
                ON CONFLICT(domain) DO UPDATE SET registration_status=excluded.registration_status,
                    reason=excluded.reason,source_url=excluded.source_url,observed_epoch=excluded.observed_epoch
                WHERE excluded.observed_epoch>=drop_registration_evidence.observed_epoch""",
                       (cl_cache_key(name), status, reason, url, observed))

    def _finished(self, name, future):
        with self.lock:
            if self.pending.get(name) is future:
                self.pending.pop(name)

    def _submit(self, name):
        with self.lock:
            if name in self.pending:
                return self.pending[name]
            if len(self.pending) >= MAX_WORKERS:
                return None
            future = self.pool.submit(self._observe, name)
            self.pending[name] = future
        future.add_done_callback(lambda completed: self._finished(name, completed))
        return future

    def collect(self, domains, *, lookup_limit=4, include_cl=False):
        names = tuple(dict.fromkeys(domains))
        if not names:
            return {}
        stored = self._stored(names, include_cl=include_cl)
        now = int(self.clock())
        required = [name for name in names if registry_url(name, include_cl=include_cl) and
                    public_fields(name, stored.get(name), now=now, include_cl=include_cl)
                    ["registration_evidence"]["freshness"] != "fresh"]
        for_lookup = required[:lookup_limit] if self.live_checks else []
        futures = []
        for name in for_lookup:
            future = self._submit(name)
            if future is not None:
                futures.append(future)
        if futures:
            # WHOIS uses a four-second socket timeout. Let that result reach the receipt.
            wait(futures, timeout=5.0 if any(cl_deletions.NAME.fullmatch(name) for name in for_lookup) else 3.0)
            stored = self._stored(names, include_cl=include_cl)
        now = int(self.clock())
        pending_reason = "registration_lookup_deferred" if self.live_checks else "registration_lookups_paused"
        return {name: public_fields(name, stored.get(name), now=now, pending_reason=pending_reason, include_cl=include_cl)
                for name in names}
