"""DropRadar — Expired-domain intelligence API. Canon v2 (2026-11-30)."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, closing, suppress
import hashlib
from http import client as http_client
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from math import ceil

import sys as _oa_sys
if "/home/hermes/apps/_shared" not in _oa_sys.path:
    _oa_sys.path.insert(0, "/home/hermes/apps/_shared")
import rapidapi_auth, openapi_polish
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.openapi.docs import get_redoc_html
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import FileResponse, Response, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("DR_DB_PATH", str(BASE_DIR / "data" / "dropradar.db"))
ADMIN_USER = os.environ.get("DR_ADMIN_USER", "dradmin")
ADMIN_PASS = os.environ.get("DR_ADMIN_PASS", "")
HDRS = {"User-Agent": "Mozilla/5.0 (compatible; DropRadarBot/1.0; +https://consensus-protocol-v4.org)"}

# ingest token — stable across restarts
INGEST_TOKEN_FILE = BASE_DIR / "data" / "ingest_token.txt"
INGEST_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
if not INGEST_TOKEN_FILE.exists():
    INGEST_TOKEN_FILE.write_text("dr-" + secrets.token_urlsafe(16))
_INGEST_TOKEN = INGEST_TOKEN_FILE.read_text().strip()

TIERS = {"free": {"monthly_quota": 20}, "radar": {"monthly_quota": 1000}, "desk": {"monthly_quota": 5000}}
_LEGACY_PRICES_EUR = {"radar": 29, "desk": 99}

JUNK_RE = re.compile(r"gacor|toto|casino|kasino|slot\b|porn|escort|forex|mirror|зеркал|stream", re.I)
GOOD_TLDS = (".com", ".net", ".org", ".de", ".es", ".eu", ".mx", ".lt", ".nl", ".info", ".me", ".io")
NOT_ALLOWED = {"market-insight-global.com", "py-lib-repository.dev", "consensus-protocol-v4.org",
               "jackpotcity-bonus.net", "colonoscopyrisks.net", "express-coffee.com",
               "rusatom-energy.com", "air-sleep.com"}
RESERVED_DOMAINS = {"example.com", "example.org", "example.net", "test.com", "localhost"}
NICHE_TAGS = {
    "health": ["health", "clinic", "care", "med"],
    "coffee": ["coffee", "espresso", "cafe", "roast"],
    "water": ["filter", "water", "aqua"],
    "sleep": ["sleep", "snore", "dream"],
    "nursing": ["nurse", "nursing"],
    "dna": ["dna", "gene", "genome"],
    "driving": ["driving", "license", "road"],
    "pension": ["pension", "fund", "retire"],
    "energy": ["energy", "power", "fuel", "grid"],
    "crypto": ["coin", "token", "block", "crypto"],
}

def tag_domain(d: str):
    lab = d.lower().split(".")[0].replace("-", "")
    return [n for n, kws in NICHE_TAGS.items() if any(k in lab for k in kws)]

async def poll_zone():
    # Use the same interprocess lock, lease and cooldown as on-demand refreshes.
    while True:
        try:
            await request_empty_refresh()
        except Exception as error:
            print(f"[zone poll] {type(error).__name__}", flush=True)
        await asyncio.sleep(zone_feed.COOLDOWN)


@asynccontextmanager
async def lifespan(app):
    if not _ZONE_FEED_ENABLED:
        yield
        return
    worker = asyncio.create_task(poll_zone())
    try:
        yield
    finally:
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker


app = FastAPI(lifespan=lifespan, title="DropRadar Clean-Authority Drop Sniper API", version="2.0.0", docs_url=None, redoc_url=None)


async def redoc_html(request: Request) -> HTMLResponse:
    root_path = request.scope.get("root_path", "").rstrip("/")
    page = get_redoc_html(openapi_url=f"{root_path}{app.openapi_url}", title=f"{app.title} - ReDoc")
    beacon = b'''<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "c953ea4a57cd4903836560399436d1d9"}'></script>'''
    return HTMLResponse(page.body.replace(b"</head>", beacon + b"\n</head>", 1))


app.add_route("/redoc", redoc_html, include_in_schema=False)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_RUNTIME = Path(__file__).resolve().parents[2] / "_shared"
if not _RUNTIME.is_dir():
    _RUNTIME = Path(__file__).resolve().parent / "_runtime"
_sb.path.insert(0, str(_RUNTIME))
from branding import mount_brand_routes
import checkout_action, quota_admission, stripe_checkout, stripe_paid_period
import paid_catalog

TIERS.update({tier: {"monthly_quota": quota}
              for tier, quota in paid_catalog.quotas("dropradar").items()})
from gateway_guard import require_admin
from portfolio_stats import PortfolioStats
mount_brand_routes(app, 'dropradar')
paid_catalog.mount_llms(app, "dropradar", "DropRadar")

# --------------------------- metering ------------------------------------



def _conn():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); return c

_LOCK = threading.Lock()

conn = _conn  # alias kept for backward compat


conn = _conn  # compat alias (self-serve IP guard)

from _shared_mirror import cl_deletions, cl_inventory, fr_deletion_history, registration_evidence, shortlist, upstream_sources, zone_feed


def migrate():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS api_keys(key_hash TEXT PRIMARY KEY, prefix TEXT, tier TEXT,
            created_utc TEXT, active INT DEFAULT 1, label TEXT DEFAULT '', email TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS usage_month(month TEXT, key_hash TEXT, calls INT DEFAULT 0,
            PRIMARY KEY(month, key_hash));
        CREATE TABLE IF NOT EXISTS drops(domain TEXT PRIMARY KEY, source TEXT, first_seen TEXT,
            bl INT DEFAULT 0, rd INT DEFAULT 0, spam INT DEFAULT -1, dr_rank INT DEFAULT -1,
            cdx_grade TEXT DEFAULT '', years_span TEXT DEFAULT '', niche_tags TEXT DEFAULT '',
            available TEXT DEFAULT 'unknown', last_checked TEXT);
        CREATE TABLE IF NOT EXISTS drop_archive_evidence(domain TEXT PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            criteria_json TEXT, created_utc TEXT, active INT DEFAULT 1);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        """)
        zone_feed.migrate(c)
        shortlist.migrate(c)
        registration_evidence.migrate(c)
        quota_admission.initialize(c)
        stripe_checkout.initialize(c)
migrate()
_registration = registration_evidence.RegistrationEvidence(
    conn, live_checks=os.environ.get("DR_REGISTRATION_OFFLINE") != "1",
)

from verified_free_keys import VerifiedFreeKeys
_verified_keys = VerifiedFreeKeys(DB_PATH, "dr_", legacy_adoption_enabled=True)
_verified_keys.initialize()

def _h(x): return hashlib.sha256(x.encode()).hexdigest()
def _month():
    n = datetime.now(timezone.utc); return f"{n.year:04d}-{n.month:02d}"

def issue_key(tier, label="", email=""):
    raw = "dr_" + secrets.token_urlsafe(24)
    with _LOCK, conn() as c:
        c.execute("INSERT OR REPLACE INTO api_keys VALUES(?,?,?,?,1,?,?)",
                  (_h(raw), raw[:6], tier, datetime.now(timezone.utc).isoformat(timespec="seconds"), label, email))
    return raw

def lookup_key(raw):
    return _verified_keys.lookup(raw)


def usage(kh):
    r = conn().execute("SELECT calls FROM usage_month WHERE month=? AND key_hash=?", (_month(), kh)).fetchone()
    return r["calls"] if r else 0

def incr(kh, n=1):
    with _LOCK, conn() as c:
        c.execute("INSERT INTO usage_month VALUES(?,?,?) ON CONFLICT(month,key_hash) DO UPDATE SET calls=calls+?",
                  (_month(), kh, n, n))

def remaining(tier, kh):
    return max(0, TIERS[tier]["monthly_quota"] - usage(kh))

def record_inv(source, ext, tier, email, payload={}):
    with conn() as c:
        c.execute("INSERT INTO invoices(created_utc,source,external_id,tier,email,payload_json) VALUES(?,?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(timespec="seconds"), source, ext, tier, email, json.dumps(payload)))

def invoice_seen(ext):
    return conn().execute("SELECT 1 FROM invoices WHERE external_id=?", (ext,)).fetchone() is not None

# --------------------------- auth ----------------------------------------
def require_plan(row, minimum):
    tier = row["tier"]
    if tier in ("pro", "radar", "desk") or (minimum == "Starter" and tier in ("starter", "builder")):
        return
    raise HTTPException(403, detail={
        "error": "plan_required", "required_plan": minimum,
        "message": f"This feature requires {minimum}.",
        "upgrade": "https://consensus-protocol-v4.org/#pricing",
    })


async def check_cl_replay(row, day):
    if row["tier"] == "free" and day:
        latest, _ = await asyncio.to_thread(cl_deletions.page, BASE_DIR / "data", cl_deletions.Request(), 1)
        if day != (latest["source"] or {}).get("snapshot_day"):
            require_plan(row, "Starter")


async def auth_dep(request: Request, authorization: str | None = Header(default=None)):
    rapid = rapidapi_auth.authenticate_rapidapi(request, "dropradar", valid_tiers=("starter", "builder", "pro"))
    if rapid is not None:
        return rapid, 100_000
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key", **_KEY_SIGNUP_HELP})
    row = lookup_key(authorization.partition(" ")[2].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    row = await _paid_access.authorize(conn, row)
    hold = quota_admission.admit(conn, row["key_hash"], TIERS[row["tier"]]["monthly_quota"])
    if hold is None:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://consensus-protocol-v4.org/#pricing",
            "upgrade_options": paid_catalog.upgrade_options(
                "dropradar", TIERS[row["tier"]]["monthly_quota"], _CHECKOUT_ORIGIN,
            )})
    request.state.quota_hold = hold
    return row, hold.prior_remaining

@app.middleware("http")
async def meter_mw(request, call_next):
    return await quota_admission.metered(request, call_next, conn, "dr_key", tier_header="X-DR-Tier")

def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}

def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP using loopback-safe CF-Connecting-IP."""
    ip = _client_ip_loopback_safe(request)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    conn_.execute("""CREATE TABLE IF NOT EXISTS key_ips(day TEXT, ip TEXT, n INT DEFAULT 0,
                     PRIMARY KEY(day, ip))""")
    row = conn_.execute("SELECT n FROM key_ips WHERE day=? AND ip=?", (day, ip)).fetchone()
    if row and row["n"] >= 5:
        raise HTTPException(429, detail={"error": "too_many_free_keys_from_ip",
            "retry": "tomorrow", "note": "paid tiers unaffected"})
    conn_.execute("""INSERT INTO key_ips(day,ip,n) VALUES(?,?,1)
                     ON CONFLICT(day,ip) DO UPDATE SET n=n+1""", (day, ip))
    conn_.commit()

def dns_dead(d):
    try: socket.getaddrinfo(d, 80); return False
    except Exception: return True

GRADE_ORDER = ("RICH", "OK", "THIN", "EMPTY")
ARCHIVE_FRESH_SECONDS = 7 * 86400


def cdx_summary(domain):
    url = ("https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode({
        "url": domain, "matchType": "domain", "output": "json", "fl": "timestamp,statuscode",
        "collapse": "timestamp:6", "limit": 100}))
    timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    result = {"observed_at": timestamp, "source_url": url, "coverage": "up_to_100_month_collapsed_rows"}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=HDRS), timeout=5) as response:
            payload = response.read(65_537)
        if len(payload) > 65_536:
            raise ValueError("Archive reply exceeded the limit")
        rows = json.loads(payload)
        if not isinstance(rows, list) or (rows and rows[0] != ["timestamp", "statuscode"]) or len(rows) > 101:
            raise ValueError("Invalid archive reply")
        years = set()
        successful = 0
        for row in rows[1:]:
            if (not isinstance(row, list) or len(row) != 2 or not all(isinstance(value, str) for value in row)
                    or not re.fullmatch(r"[0-9]{14}", row[0]) or not re.fullmatch(r"[0-9]{3}|-", row[1])):
                raise ValueError("Invalid archive observation")
            date = datetime.strptime(row[0], "%Y%m%d%H%M%S")
            years.add(date.year)
            successful += row[1]=="200"
        if len(years) >= 4 and successful >= 8:
            grade = "RICH"
        elif successful >= 3:
            grade = "OK"
        elif successful:
            grade = "THIN"
        else:
            grade = "EMPTY"
        count = max(0,len(rows)-1)
        return {**result, "grade": grade, "years_span": f"{min(years)}-{max(years)}" if years else "",
                "ok200": successful, "capture_rows": count, "evidence_status": "observed" if count else "confirmed_empty",
                "capped": count==100}
    except (OSError, ValueError, TypeError, RecursionError, http_client.HTTPException):
        return {**result, "grade": "UNKNOWN", "years_span": "", "ok200": None, "capture_rows": None,
                "evidence_status": "unavailable", "capped": None}


def archive_status(payload, *, now=None):
    if not payload:
        return {"grade": "UNKNOWN", "years_span": "", "capture_rows": None, "ok200": None,
                "observed_at": None, "evidence_status": "not_sampled", "freshness": "unknown"}
    report=json.loads(payload) if isinstance(payload,str) else payload
    observed=datetime.fromisoformat(report["observed_at"])
    now=now or datetime.now(timezone.utc)
    age=(now-observed).total_seconds()
    return {**report, "freshness":"fresh" if 0<=age<=ARCHIVE_FRESH_SECONDS else "stale"}


def store_archive(domain):
    report=cdx_summary(domain)
    with closing(conn()) as db, db:
        db.execute("""INSERT INTO drop_archive_evidence VALUES(?,?)
                      ON CONFLICT(domain) DO UPDATE SET payload=excluded.payload
                      WHERE json_extract(excluded.payload,'$.observed_at')>json_extract(payload,'$.observed_at')""",
                   (domain,json.dumps(report)))
        saved=db.execute("SELECT payload FROM drop_archive_evidence WHERE domain=?",(domain,)).fetchone()[0]
    return archive_status(saved)


def enrich(domain: str, deep: bool = False):
    out = {"domain": domain, "dns_dead": dns_dead(domain), "tags": tag_domain(domain)}
    out.update(_registration.collect((domain,), lookup_limit=1, include_cl=True)[domain])
    out["cdx"] = store_archive(domain)
    if deep:
        try:
            env = dict(l.split("=", 1) for l in (Path.home()/".hermes/credentials/dataforseo.env").read_text().splitlines() if "=" in l and not l.startswith("#"))
            H = {"Authorization": "Basic " + __import__("base64").b64encode(
                f"{env['DATAFORSEO_LOGIN']}:{env['DATAFORSEO_PASSWORD']}".encode()).decode(),
                 "Content-Type": "application/json"}
            for ep, key in [("bulk_referring_domains", "backlinks"), ("bulk_spam_score", "spam")]:
                req = urllib.request.Request(f"https://api.dataforseo.com/v3/backlinks/{ep}/live",
                    data=json.dumps({"targets": [domain]}).encode(), headers=H, method="POST")
                it = json.loads(urllib.request.urlopen(req, timeout=60).read())["tasks"][0]["result"][0]["items"][0]
                if ep == "bulk_referring_domains":
                    out["backlinks"] = {"rd": it.get("referring_domains"), "main_rd": it.get("referring_main_domains"),
                                         "nofollow": it.get("referring_domains_nofollow")}
                else:
                    out.setdefault("backlinks", {})["spam_score"] = it.get("spam_score")
        except Exception as e:
            out["backlinks"] = {"error": str(e)[:120]}
    return out

# --------------------------- endpoints -----------------------------------

@app.post("/admin/grade_backfill", include_in_schema=False)
async def admin_grade_backfill(request: Request, batch: int = 12):
    body = await request.json() if request.headers.get("content-type","").startswith("application/json") else {}
    token = (body or {}).get("token") or request.query_params.get("token","")
    if not _INGEST_TOKEN or token != _INGEST_TOKEN:
        raise HTTPException(403, detail={"error":"bad_token"})
    with closing(conn()) as db:
        rows=db.execute("""SELECT z.domain FROM drop_zone_rows z
            WHERE z.source_epoch=(SELECT MAX(source_epoch) FROM drop_zone_snapshots)
            AND NOT EXISTS (SELECT 1 FROM drop_archive_evidence a WHERE a.domain=z.domain
              AND strftime('%s',json_extract(a.payload,'$.observed_at')) >= strftime('%s','now',
                CASE json_extract(a.payload,'$.evidence_status') WHEN 'unavailable' THEN '-15 minutes' ELSE '-7 days' END))
            ORDER BY z.domain LIMIT ?""",(max(0,min(batch,12)),)).fetchall()
    for row in rows:
        await asyncio.to_thread(store_archive,row["domain"])
    return ok({"graded_now":len(rows)})


@app.get("/health")
def health(): return {"ok": True, "data": {"status": "up", "service": "DropRadar", "version": "2.0.0"}}

_feed_budget = zone_feed.ReadBudget()
_ZONE_FEED_ENABLED = os.getenv("DR_EE_ZONE_FEED") == "1"


@app.get("/health/upstream")
def upstream_health():
    data = upstream_sources.health(conn, BASE_DIR / "data", _ZONE_FEED_ENABLED)
    return JSONResponse(ok(data), headers={"Cache-Control": "no-store"})


def feed_ok(data, state):
    return ok({**data, **upstream_sources.receipt(state)})


def refresh_done(future):
    if not future.cancelled():
        error=future.exception()
        if error is not None:
            print(f"[zone refresh] {type(error).__name__}",flush=True)


def claim_zone_refresh():
    import fcntl

    if not _ZONE_FEED_ENABLED:
        return "source_unconfigured",None,None,None
    lock=open(DB_PATH+".zone-feed.lock","a")
    try:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "in_progress",zone_feed.MAX_WORK,None,None
        status,wait,lease=zone_feed.reserve(conn,True)
        if lease is not None:
            owned_lock,lock=lock,None
            return status,wait,lease,owned_lock
        return status,wait,None,None
    finally:
        if lock is not None:
            lock.close()


def refresh_zone(lease, lock):
    with lock:
        names=zone_feed.refresh(conn,lease,tag_domain)
    for name in sorted(names or (),key=lambda value:(not bool(tag_domain(value)),value))[:5]:
        store_archive(name)
        time.sleep(2)


async def request_empty_refresh():
    status,wait,lease,lock=await asyncio.to_thread(claim_zone_refresh)
    if lease is not None:
        worker=asyncio.get_running_loop().run_in_executor(None,refresh_zone,lease,lock)
        worker.add_done_callback(refresh_done)
    return status,wait


def inventory_page(snapshot_id, niche="", min_grade="ANY", limit=20, after=""):
    with closing(conn()) as db, db:
        db.execute("BEGIN")
        source=zone_feed.snapshot(db,snapshot_id)
        if source is None:
            return None,[],None
        rows=db.execute("""SELECT z.domain,z.niche_tags,a.payload FROM drop_zone_rows z
           LEFT JOIN drop_archive_evidence a ON a.domain=z.domain WHERE z.source_epoch=? AND z.domain>?
           AND (?='' OR instr(',' || z.niche_tags || ',', ',' || ? || ',')>0)
           ORDER BY z.domain""",(source["source_epoch"],after,niche,niche)).fetchall()
    selected=[]
    for row in rows:
        if row["domain"] in RESERVED_DOMAINS or row["domain"] in NOT_ALLOWED:
            continue
        cdx=archive_status(row["payload"])
        if min_grade != "ANY" and (cdx["grade"] not in GRADE_ORDER or cdx["freshness"]!="fresh"
                or GRADE_ORDER.index(cdx["grade"])>GRADE_ORDER.index(min_grade)):
            continue
        selected.append({"domain":row["domain"],"niche_tags":row["niche_tags"],"cdx_grade":cdx["grade"],
                         "years_span":cdx["years_span"],"cdx":cdx,
                         "bl":None,"rd":None,"spam":None,"dr_rank":None,"last_checked":cdx["observed_at"],
                         "source":zone_feed.ATTRIBUTION["source"],"first_seen":zone_feed.stamp(source["source_epoch"]),
                         "source_observed_at":zone_feed.stamp(source["source_epoch"])})
        if len(selected)>limit:
            break
    cursor=selected[limit-1]["domain"] if len(selected)>limit else None
    selected=selected[:limit]
    evidence=_registration.collect([item["domain"] for item in selected])
    return zone_feed.describe(source),[{**item,**evidence[item["domain"]]} for item in selected],cursor


def limit_error(maximum):
    return {"error": "limit_out_of_range", "minimum": 1, "maximum": maximum}


@app.exception_handler(RequestValidationError)
async def drops_validation_error(request, error):
    path = request.url.path
    maxima = {
        "/v1/drops/cl-deletions": ("body", cl_deletions.PAGE_SIZE), "/v1/drops/replay": ("body", cl_deletions.PAGE_SIZE),
        "/v1/drops/fr-deletion-history": ("body", 50), "/v1/drops/today": ("query", 100), "/v1/drops/search": ("query", 100),
    }
    if path in maxima:
        location, maximum = maxima[path]
        if any(item["loc"] == (location, "limit") for item in error.errors()):
            return JSONResponse({"detail": limit_error(maximum)}, status_code=422)
    return await request_validation_exception_handler(request, error)


def empty_feed_status(source, refresh_status):
    if source and source["freshness"] == "stale":
        return "stale"
    return "refresh_pending" if refresh_status == "in_progress" else "unavailable"


def source_page_after(snapshot_id, after):
    if snapshot_id is not None and not 1 <= snapshot_id <= 9_999_999_999:
        raise HTTPException(400, detail="Use a positive source snapshot ID.")
    if after:
        try:
            after = registration_evidence.domain_name(after)
            if snapshot_id is None or after.count(".") != 1 or not after.endswith(".ee"):
                raise ValueError
        except ValueError:
            raise HTTPException(400, detail="Use a snapshot ID and its continuation name.") from None
    return after



def fresh_inventory_snapshot():
    with closing(conn()) as db:
        row = zone_feed.snapshot(db)
    if row is not None:
        source = zone_feed.describe(row)
        if source["freshness"] == "fresh":
            return source["snapshot_id"]
    return None


@app.get("/v1/drops/today")
async def drops_today(request: Request, limit: int = 20, snapshot_id: int | None = None,
                      after: str = "", authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    if not _feed_budget.spend(row["key_hash"]):
        raise HTTPException(429, detail="Too many feed reads. Retry in a minute.", headers={"Retry-After":"60"})
    if not 1 <= limit <= 100:
        raise HTTPException(422, detail=limit_error(100))
    limit=min(limit,10 if row["tier"]=="free" else 100)
    after = source_page_after(snapshot_id, after)
    source,items,cursor=await asyncio.to_thread(inventory_page,snapshot_id,"","ANY",limit,after)
    if snapshot_id is not None:
        if source is None:
            raise HTTPException(404,detail="Source snapshot not found.")
        if items:
            request.state.dr_key=row
        return feed_ok({"drops":items,"returned":len(items),"requested":limit,"source":source,
                        "next_cursor":cursor,"status":"replayed"}, upstream_sources.ee_state(source, None, retained=True))
    refresh_status = retry_after = None
    if not source or source["freshness"] != "fresh":
        refresh_status, retry_after = await request_empty_refresh()
        if refresh_status == "in_progress" and not items:
            # Wait briefly for the shared worker's snapshot commit, independently of archive enrichment.
            deadline = asyncio.get_running_loop().time() + 3
            while asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.25)
                fresh_id = await asyncio.to_thread(fresh_inventory_snapshot)
                if fresh_id is not None:
                    source, items, cursor = await asyncio.to_thread(inventory_page, fresh_id, "", "ANY", limit, after)
                    break
    if source and source["freshness"] == "fresh":
        if items:
            request.state.dr_key = row
        feed_status = "observed" if items else "sampled_empty" if source["source_count"] == 0 else "no_matches"
        return feed_ok({"drops": items, "returned": len(items), "requested": limit, "source": source,
                        "next_cursor": cursor, "status": feed_status}, upstream_sources.ee_state(source, None))
    return feed_ok({"drops": items, "returned": len(items), "source": source, "next_cursor": cursor,
                    "status": empty_feed_status(source, refresh_status), "refresh_status": refresh_status,
                    "retry_after_seconds": retry_after}, upstream_sources.ee_state(source, refresh_status))


async def deletion_access(authpair: tuple = Depends(auth_dep)):
    # Reserve before archive I/O. Only the resolved page tells us whether a
    # continuation is still current, so return its slot on a plan denial.
    owner = authpair[0]["key_hash"]
    stamp = _feed_budget.reserve(owner)
    if stamp is None:
        raise HTTPException(429, detail="Too many feed reads. Retry in a minute.", headers={"Retry-After": "60"})
    try:
        yield authpair
    except HTTPException as error:
        if error.status_code == 403 and isinstance(error.detail, dict) and error.detail.get("error") == "plan_required":
            _feed_budget.release(owner, stamp)
        raise


@app.post("/v1/drops/replay", description=cl_inventory.DESCRIPTION)
async def cl_inventory_page(request: Request, body: cl_inventory.Request, authpair: tuple = Depends(deletion_access)):
    row, _ = authpair
    try:
        result = await asyncio.to_thread(cl_inventory.page, BASE_DIR / "data", body, row["key_hash"],
                                         _INGEST_TOKEN.encode(), cl_deletions.PAGE_SIZE)
    except ValueError as error:
        raise HTTPException(400, detail={"error": "invalid_inventory_cursor", "message": str(error)}) from None
    if body.cursor:
        await check_cl_replay(row, result["snapshot_day"])
    if result["items"]:
        request.state.dr_key = row
    return feed_ok(result, upstream_sources.cl_state(BASE_DIR / "data", result["source"], retained=body.cursor is not None))


@app.post("/v1/drops/cl-deletions", description=cl_deletions.DESCRIPTION)
async def cl_deletion_page(request: Request, body: cl_deletions.Request, authpair: tuple = Depends(deletion_access)):
    row, _ = authpair
    try:
        result, exact = await asyncio.to_thread(cl_deletions.page, BASE_DIR / "data", body, body.limit)
    except cl_deletions.SnapshotNotFound as error:
        raise HTTPException(404, detail={"error": "snapshot_not_found"}) from error
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    if not exact:
        await check_cl_replay(row, body.snapshot_day)
    registration = None
    if exact:
        evidence = (await asyncio.to_thread(_registration.collect, [exact], include_cl=True))[exact]
        observation = evidence["registration_evidence"]
        registration = {"status": evidence["registration_status"], "reason": observation["reason"],
                        "checked_at": observation["observed_at"], "source": observation["source"],
                        "source_url": observation["source_url"], "freshness": observation["freshness"],
                        "purchase_availability": evidence["purchase_availability"]}
        result["current_registration"] = registration
    if (result["items"] and result["status"] != "stale") or (registration and registration["status"] != "unknown"):
        request.state.dr_key = row
    return feed_ok(result, upstream_sources.cl_state(BASE_DIR / "data", result["source"], retained=body.snapshot_day is not None))


@app.post("/v1/drops/fr-deletion-history", description=fr_deletion_history.DESCRIPTION)
async def fr_deletions(request: Request, body: fr_deletion_history.Request, authpair: tuple = Depends(deletion_access)):
    row, _ = authpair
    limit = min(body.limit, 10 if row["tier"] == "free" else 50)
    try:
        history, exact = await asyncio.to_thread(fr_deletion_history.page, BASE_DIR / "data", body, limit)
    except fr_deletion_history.UnknownArchive as error:
        raise HTTPException(404, detail={"error": "archive_month_unavailable"}) from error
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    # Both current and legacy cursors can select an archive without archive_month.
    if row["tier"] == "free" and history and not exact and (body.archive_month or body.after):
        latest, _ = await asyncio.to_thread(fr_deletion_history.page, BASE_DIR / "data",
                                            fr_deletion_history.Request(), 1)
        if not latest or history["source"]["archive_month"] != latest["source"]["archive_month"]:
            require_plan(row, "Starter")
    state = upstream_sources.fr_state(BASE_DIR / "data", history, retained=bool(body.archive_month or body.after))
    if history is None:
        if body.archive_month or body.after or body.all_months:
            raise HTTPException(503, detail={"error": "history_unavailable", **upstream_sources.receipt(state)})
        return feed_ok({"status": "unavailable", "items": [], "source": None, "next_cursor": None}, state)
    if exact:
        evidence = (await asyncio.to_thread(_registration.collect, [exact]))[exact]
        history["current_registration"] = {
            "status": evidence["registration_status"],
            "checked_at": evidence["registration_evidence"]["observed_at"],
            "reason": evidence["registration_evidence"]["reason"],
            "freshness": evidence["registration_evidence"]["freshness"],
            "purchase_availability": evidence["purchase_availability"],
        }
    if exact or history["items"]:
        request.state.dr_key = row
    return feed_ok(history, state)


@app.get("/v1/drops/search")
async def drops_search(request: Request, niche: str = "", min_grade: str = "OK", limit: int = 30,
                       snapshot_id: int | None = None, after: str = "",
                       authpair: tuple = Depends(auth_dep)):
    row,_=authpair
    if niche.strip():
        require_plan(row, "Pro")
    if not _feed_budget.spend(row["key_hash"]):
        raise HTTPException(429, detail="Too many feed reads. Retry in a minute.", headers={"Retry-After":"60"})
    niche,min_grade=niche.strip().lower(),min_grade.upper()
    if len(niche)>30 or min_grade not in (*GRADE_ORDER,"ANY"):
        raise HTTPException(400,detail="Use a niche up to 30 characters and a supported grade.")
    if not 1 <= limit <= 100:
        raise HTTPException(422, detail=limit_error(100))
    after = source_page_after(snapshot_id, after)
    limit=min(limit,10 if row["tier"]=="free" else 100)
    source, items, cursor = await asyncio.to_thread(inventory_page, snapshot_id, niche, min_grade, limit, after)
    if snapshot_id is not None and source is None:
        raise HTTPException(404, detail="Source snapshot not found.")
    if snapshot_id is None and (source is None or source["freshness"] != "fresh"):
        status,wait=await request_empty_refresh()
        return feed_ok({"matches":items,"count":len(items),"source":source,"status":empty_feed_status(source,status),
                        "next_cursor":cursor,"has_more":cursor is not None,"grade_order":GRADE_ORDER,
                        "refresh_status":status,"retry_after_seconds":wait}, upstream_sources.ee_state(source, status))
    if items:
        request.state.dr_key=row
    status = ("replayed" if snapshot_id is not None else "observed" if items
              else "sampled_empty" if source["source_count"] == 0 else "no_matches")
    return feed_ok({"matches": items, "count": len(items), "source": source, "grade_order": GRADE_ORDER,
                    "next_cursor": cursor, "has_more": cursor is not None, "status": status},
                   upstream_sources.ee_state(source, None, retained=snapshot_id is not None))


@app.get("/v1/domain/{domain}/report")
async def domain_report(request: Request, domain: str, deep: int = 0, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair
    try:
        domain = registration_evidence.domain_name(domain)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    if deep:
        require_plan(row, "Pro")
    request.state.dr_key = row
    deep = bool(deep)
    data = await asyncio.get_running_loop().run_in_executor(None, enrich, domain, deep)
    return ok(data)

@app.post("/v1/watches")
async def add_watch(request: Request, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.dr_key = row
    body = await request.json()
    email = (body.get("email") or "").strip().lower()
    if "@" not in email: raise HTTPException(400, detail={"error": "invalid_email"})
    with conn() as c:
        c.execute("INSERT INTO watches(email,criteria_json,created_utc) VALUES(?,?,?)",
                  (email, json.dumps(body.get("criteria", {})), datetime.now(timezone.utc).isoformat(timespec="seconds")))
    return ok({"watch_added": True, "email": email})

from verified_signup_routes import signup_router
app.include_router(signup_router(_verified_keys, "dropradar"))

_CHECKOUT_ORIGIN = "https://consensus-protocol-v4.org"


@app.post("/checkout/{tier}")
async def checkout(tier: str, request: Request):
    checkout_action.require_origin(request, _CHECKOUT_ORIGIN)
    return await _create_checkout(tier, request)


async def _create_checkout(tier, request, idempotency_key=None):
    return await stripe_checkout.create_plan_checkout(
        "dropradar", tier, _CHECKOUT_ORIGIN, request, idempotency_key,
    )


@app.get("/pay/{tier}", include_in_schema=False)
async def pay_confirmation(tier: str):
    amount = paid_catalog.price_euros("dropradar", tier)
    if amount is None:
        raise HTTPException(404, detail={"error": "unknown_tier"})
    return checkout_action.confirmation(
        os.environ.get("STRIPE_SECRET_KEY", ""), "dropradar", tier,
        f"DropRadar {tier.title()}", f"€{amount} per month", "/#pricing",
        terms=paid_catalog.checkout_terms(tier, product="dropradar"),
    )


@app.post("/pay/{tier}", include_in_schema=False)
async def pay_submit(tier: str, request: Request):
    ref, _, _ = await checkout_action.form_intent(
        request, _CHECKOUT_ORIGIN, os.environ.get("STRIPE_SECRET_KEY", ""), "dropradar", tier,
        terms=paid_catalog.checkout_terms(tier, product="dropradar"),
    )
    result = await _create_checkout(tier, request, ref)
    return checkout_action.checkout_redirect(result["data"]["checkout_url"])

_CHECKOUT_AMOUNTS = {tier: euros * 100 for tier, euros in _LEGACY_PRICES_EUR.items()}
_paid_access = stripe_paid_period.PaidAccess(
    os.environ.get("STRIPE_SECRET_KEY", ""), "dropradar", _CHECKOUT_AMOUNTS,
)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(session_id: str = ""):
    return await stripe_checkout.thank_you(conn, "dropradar", _CHECKOUT_AMOUNTS, "dr_",
        "email", session_id, os.environ.get("STRIPE_SECRET_KEY", ""),
        '<p>If you already saved your key, keep using it. Contact support@market-insight-global.com for order assistance.</p>', allow_inline=True)

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    event = await stripe_checkout.read_event(request, os.environ.get("DR_STRIPE_WEBHOOK_SECRET", ""))
    return await stripe_checkout.plan_webhook_reply(
        event, conn, "dropradar", _CHECKOUT_AMOUNTS, os.environ.get("STRIPE_SECRET_KEY", ""),
    )

@app.get("/admin/operational-stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    require_admin(creds, ADMIN_USER, ADMIN_PASS)
    with conn() as c:
        return ok({"drops_indexed": c.execute("SELECT COUNT(*) c FROM drops").fetchone()["c"],
                   "rich_graded": c.execute("SELECT COUNT(*) c FROM drops WHERE cdx_grade='RICH'").fetchone()["c"],
                   "available_now": None, "purchase_availability": "unverified",
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})

@app.post("/admin/ingest", include_in_schema=False)
async def admin_ingest(request: Request, keywords: str = "health,coffee,water,sleep,nursing,dna,driving,pension,energy,coin",
                       creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    require_admin(creds, ADMIN_USER, ADMIN_PASS)
    status,wait=await request_empty_refresh()
    return ok({"refresh_status":status,"retry_after_seconds":wait})

@app.post("/admin/ingest_push", include_in_schema=False)
async def ingest_push(request: Request):
    if not _INGEST_TOKEN or request.headers.get("X-Ingest-Token", "") != _INGEST_TOKEN:
        raise HTTPException(401, detail={"error": "bad_ingest_token"})
    raise HTTPException(410, detail="This endpoint accepts no public source. Use the attributed zone snapshots.")



@app.api_route("/og.png", methods=["GET", "HEAD"], include_in_schema=False)
def og_image():
    return FileResponse(STATIC / "og.png", media_type="image/png")


_POLICY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self' https://static.cloudflareinsights.com; "
        "style-src 'self'; connect-src 'self' https://cloudflareinsights.com; "
        "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Content-Type-Options": "nosniff",
}


@app.api_route("/privacy", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def service_privacy():
    return FileResponse(STATIC / "privacy.html", media_type="text/html", headers=_POLICY_HEADERS)


@app.api_route("/terms", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def service_terms():
    return FileResponse(STATIC / "terms.html", media_type="text/html", headers=_POLICY_HEADERS)


@app.api_route("/bundle", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return HTMLResponse((STATIC / "bundle.html").read_text(), headers={"X-Robots-Tag": "noindex"})


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    raise HTTPException(410, detail={"error": "checkout_unavailable"})

# --------------------------- landing -------------------------------------
STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home(): return (STATIC / "dropradar_home.html").read_text()

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "dropradar_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, str(_RUNTIME))
from mcp_transport import ToolProxyError, email_signup_help, format_tool_path
from portfolio_mcp_transport import _proxy, build_mcp_router
from _shared_mirror import monthly_quota


# ---- DropRadar v2.0.0 Clean-Authority Global Drop Sniper & Ed25519 Signing ----
import signing as _dr_signing
import sniper_engine as _sniper_engine
from _shared_mirror import candidate_intake

_PUB_EVAL_RATE: dict[str, list[float]] = {}


def _client_ip_loopback_safe(request: Request) -> str:
    peer = (request.client.host if request.client else "") or ""
    if peer in ("127.0.0.1", "::1"):
        cf = (request.headers.get("cf-connecting-ip") or "").strip()
        if cf:
            return cf
    return peer or "unknown"


def _check_pub_rate(request: Request, limit_per_min: int = 12) -> None:
    ip = _client_ip_loopback_safe(request)
    now = time.time()
    hist = [t for t in _PUB_EVAL_RATE.get(ip, []) if now - t < 60.0]
    if len(hist) >= limit_per_min:
        raise HTTPException(429, detail={"error": "rate_limited", "message": "Public preview limit reached (12/min per IP). Connect keyless MCP or get a free key."})
    hist.append(now)
    _PUB_EVAL_RATE[ip] = hist


class SniperEvaluateReq(BaseModel):
    domain: str = ""
    demo: bool = False


class ReceiptVerifyReq(BaseModel):
    signed_receipt: dict | None = None
    receipt: dict | None = None
    public_key_pem: str | None = None


@app.get("/.well-known/dropradar-signing-key.json", include_in_schema=False)
def _dr_signing_key():
    return JSONResponse(_dr_signing.public_key_document(), headers={"Cache-Control": "public, max-age=3600"})


@app.get("/assets/sniper-home.js", include_in_schema=False)
def _sniper_home_js():
    return FileResponse(STATIC / "sniper_home.js", media_type="application/javascript; charset=utf-8", headers={"Cache-Control": "public, max-age=300"})


@app.post("/v1/receipts/verify")
def ep_verify_receipt(body: ReceiptVerifyReq):
    rcpt = body.signed_receipt if body.signed_receipt is not None else body.receipt
    if not isinstance(rcpt, dict):
        raise HTTPException(400, detail={"error": "missing_receipt", "message": "Provide signed_receipt or receipt object."})
    return ok(_dr_signing.verify_sniper_receipt(rcpt, body.public_key_pem))


@app.get("/v1/sniper/feed-status")
def ep_feed_status():
    return ok(_sniper_engine.feed_status_summary())


@app.get("/api/public/sniper-shortlist", include_in_schema=False)
def ep_public_sniper_shortlist(request: Request, tld: str | None = None, max_length: int = 10, min_score: int = 35, limit: int = 12):
    _check_pub_rate(request, limit_per_min=20)
    return ok(_sniper_engine.build_clean_shortlist(tld=tld, max_length=max_length, min_score=min_score, limit=min(20, limit)))


@app.get("/v1/sniper/shortlist")
def ep_sniper_shortlist(
    request: Request,
    tld: str | None = None,
    max_length: int = 10,
    min_score: int = 35,
    limit: int = 20,
    authpair: tuple = Depends(auth_dep),
):
    row, _ = authpair
    request.state.dr_key = row
    return ok(_sniper_engine.build_clean_shortlist(tld=tld, max_length=max_length, min_score=min_score, limit=limit))


@app.post("/api/public/sniper-evaluate", include_in_schema=False)
async def ep_public_sniper_evaluate(request: Request, body: SniperEvaluateReq):
    _check_pub_rate(request, limit_per_min=12)
    if body.demo:
        return ok(_sniper_engine.synthetic_spam_demo())
    try:
        res = await _sniper_engine.evaluate_domain(body.domain, mode="public_preview")
    except ValueError as exc:
        raise HTTPException(400, detail={"error": "invalid_domain", "message": str(exc)}) from None
    return ok(res)


@app.post("/v1/sniper/evaluate")
async def ep_sniper_evaluate(request: Request, body: SniperEvaluateReq, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    request.state.dr_key = row
    if body.demo:
        return ok(_sniper_engine.synthetic_spam_demo())
    tier_label = _paid_access.quota_tier(conn, row)
    mode = "production" if tier_label != "free" else "trial"
    try:
        res = await _sniper_engine.evaluate_domain(body.domain, mode=mode)
    except ValueError as exc:
        raise HTTPException(400, detail={"error": "invalid_domain", "message": str(exc)}) from None
    return ok(res)


# ---- MCP v2.0.0 (Streamable HTTP, 8 Focused Tools, 6 Keyless) ----
_MCP_PORT = 8802
_MCP_NAME = "drop-radar"
_MCP_VER = "2.0.0"
_MCP_DESC = (
    "DropRadar v2.0.0 Clean-Authority Global Drop Sniper. Six read-only tools work keyless "
    "(15 calls/IP/UTC day): drop_clean_shortlist, drop_evaluate_domain, drop_verify_receipt, "
    "drop_feed_status, drop_cl_deletions, and drop_fr_deletion_history."
)
_MCP_TOOL_TABLE = [
    {
        "name": "drop_clean_shortlist",
        "description": "Live Clean-Authority Drop Shortlist across real Afnic .fr, NIC Chile .cl, .ee, and ICANN CZDS gTLD zone removals ranked by local Tranco Top-1M authority and pronounceable brandability.",
        "method": "GET",
        "path": "/v1/sniper/shortlist?tld={tld}&max_length={max_length}&min_score={min_score}&limit={limit}",
        "schema": {
            "type": "object",
            "properties": {
                "tld": {"type": "string", "default": "", "description": "Optional TLD filter (e.g. fr, cl, ee, org, dev). Empty for all."},
                "max_length": {"type": "integer", "minimum": 3, "maximum": 30, "default": 10},
                "min_score": {"type": "integer", "minimum": 0, "maximum": 100, "default": 35},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
            },
        },
        "body": None,
    },
    {
        "name": "drop_evaluate_domain",
        "description": "Evaluate any domain for clean authority & spam risk: local Tranco Top-1M rank, live Wikipedia external citations (nofollow editorial signal), Wayback CDX URL-slug anti-spam screen, live RDAP/DNS availability & EPP lifecycle, heuristic trademark pre-screen, and Ed25519 signed receipt.",
        "method": "POST",
        "path": "/v1/sniper/evaluate",
        "schema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Bare domain name (e.g. stripe.com, candidate.org)."},
                "demo": {"type": "boolean", "default": False, "description": "Set true to return the synthetic Wayback spam-hijack demo."},
            },
        },
        "body": True,
    },
    {
        "name": "drop_verify_receipt",
        "description": "Verify a DropRadar Ed25519 signed_receipt against the published issuer key (returns explicit issuer_key_pinned).",
        "method": "POST",
        "path": "/v1/receipts/verify",
        "schema": {
            "type": "object",
            "properties": {
                "signed_receipt": {"type": "object", "description": "The signed_receipt object returned by drop_evaluate_domain (alias: receipt)."},
                "receipt": {"type": "object", "description": "Alias for signed_receipt for cross-portfolio SDK compatibility."},
                "public_key_pem": {"type": "string", "description": "Optional Ed25519 PEM/base64 public key to verify against."},
            },
        },
        "body": True,
    },
    {
        "name": "drop_feed_status",
        "description": "Check freshness and row counts across Tranco Top-1M, Afnic .fr archives, NIC Chile .cl snapshots, and ICANN CZDS gTLD zone diffs.",
        "method": "GET",
        "path": "/v1/sniper/feed-status",
        "schema": {"type": "object", "properties": {}},
        "body": None,
    },
    {
        "name": "drop_cl_deletions",
        "description": cl_deletions.DESCRIPTION + " Older snapshots require Starter+.",
        "method": "POST",
        "path": "/v1/drops/cl-deletions",
        "schema": cl_deletions.SCHEMA,
        "body": True,
    },
    {
        "name": "drop_fr_deletion_history",
        "description": fr_deletion_history.DESCRIPTION + " Older months require Starter+.",
        "method": "POST",
        "path": "/v1/drops/fr-deletion-history",
        "schema": fr_deletion_history.SCHEMA,
        "body": True,
    },
    {
        "name": "drop_shortlist",
        "description": "Save, resume, or delete an owned domain watchlist/shortlist (saving requires Starter+; resume/delete on all tiers).",
        "method": "POST",
        "path": "/v1/drops/shortlist",
        "schema": shortlist.SCHEMA,
        "body": True,
    },
]

def _mcp_handler(tool, args, caller_key):
    props = (tool.get("schema") or {}).get("properties", {})
    filled = {k: v for k, v in args.items()}
    for k, spec_ in props.items():
        if k not in filled and isinstance(spec_, dict) and "default" in spec_:
            filled[k] = spec_["default"]
    limit = props.get("limit")
    if limit is not None and "limit" in filled:
        value = filled["limit"]
        if type(value) is not int or not limit["minimum"] <= value <= limit["maximum"]:
            raise ToolProxyError("limit_out_of_range", limit_error(limit["maximum"]))
    template = tool["path"]
    path = format_tool_path(template, filled)
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key,
                 payload=filled if tool["body"] else None)
    return out.get("data", out) if isinstance(out, dict) else out

_build_tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["schema"],
                 "caller_bound": True, "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key))} for t in _MCP_TOOL_TABLE]
_build_tools.append({
    "name": "drop_account_status", "description": monthly_quota.DESCRIPTION, "inputSchema": monthly_quota.SCHEMA,
    "caller_bound": True,
    "handler": lambda arguments, caller_key: monthly_quota.receipt(
        arguments, caller_key, _verified_keys, TIERS,
        effective_tier=lambda key: _paid_access.quota_tier(conn, key),
    ),
})
_MCP_MANIFEST = json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text())
_KEY_SIGNUP_HELP = email_signup_help(_MCP_MANIFEST["server"]["auth"]["free_key_signup"])
_PORTFOLIO_STATS = PortfolioStats(DB_PATH, "dropradar", lookup_key)
app.include_router(_PORTFOLIO_STATS.router())
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=_MCP_MANIFEST, signup_help=_KEY_SIGNUP_HELP,
    lookup_key=lookup_key, portfolio_stats=_PORTFOLIO_STATS,
))


# ---- ownership proof files (Grok/Glama, static per Atlas) ----
_GLAMA_JSON = '{"$schema":"https://glama.ai/mcp/schemas/connector.json","claim":"glama_claim_Q6AAcY25nPulVnvCOiu3KagUTXl2RU4E"}'
_REGISTRY_AUTH = 'v=MCPv1; k=ed25519; p=llOqSVCpOZRbVLRZowCMX+cfC1HN919M6gZeLGiZpl4='

@app.get("/.well-known/glama.json", include_in_schema=False)
def _glama_json():
    return Response(content=_GLAMA_JSON, media_type="application/json")

@app.get("/.well-known/mcp-registry-auth", include_in_schema=False)
def _registry_auth():
    return Response(content=_REGISTRY_AUTH + "\n", media_type="text/plain")
# ---- SEO: sitemap.xml + robots.txt (shared module) ----
import sys as _sse
_sse.path.insert(0, str(_RUNTIME))
from seo import mount_seo_routes as _msr, audit_pages as _audp
import seo as _oa_seo
from content_routes import ContentPaths, content_router
from fastapi.responses import FileResponse as _ContentFile
_oa_seo._PAGES['dropradar'] = ContentPaths(STATIC, _oa_seo._PAGES['dropradar'])
_SEO_INFO = _msr(app, 'dropradar')
app.include_router(content_router(STATIC))


@app.api_route('/static/content.css', methods=['GET', 'HEAD'], include_in_schema=False)
def _content_css():
    return _ContentFile(STATIC / 'content.css', media_type='text/css')


@app.post("/v1/drops/candidate-review", description=candidate_intake.DESCRIPTION)
def drops_candidate_review(request: Request, body: candidate_intake.Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        names = candidate_intake.candidate_domains(body)
        result = candidate_intake.review(body, _registration.collect(names, include_cl=True), names=names)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.dr_key = row
    return ok(result)


@app.post("/v1/drops/shortlist")
def drops_shortlist(request: Request, body: shortlist.Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    if body.action == "save":
        require_plan(row, "Starter")
    try:
        result = shortlist.operation(conn,row["key_hash"],body)
    except ValueError as error:
        raise HTTPException(400,detail=str(error)) from None
    if result is None:
        raise HTTPException(404,detail="Shortlist not found.")
    if body.action=="resume":
        names=result["domains"]
        with closing(conn()) as db:
            slots=",".join("?" for _ in names)
            records={record["domain"]:archive_status(record["payload"]) for record in
                     db.execute(f"SELECT domain,payload FROM drop_archive_evidence WHERE domain IN ({slots})",names)}
        candidates=[{"domain":name, "grade":{"domain":name,"cdx":records[name]}}
                    if name in records and records[name]["freshness"]=="fresh" else {"domain":name} for name in names]
        review=candidate_intake.Request(candidates=candidates)
        details = candidate_intake.review(review, _registration.collect(names, include_cl=True), names=names)
        coverage, deletions = fr_deletion_history.shortlist_evidence(BASE_DIR / "data", names)
        if coverage is not None:
            details["registry_deletion_coverage"] = coverage
            result.update(upstream_sources.receipt(upstream_sources.fr_state(BASE_DIR / "data", coverage)))
        for candidate in details["rows"]:
            if candidate["domain"] in deletions:
                candidate["registry_deletion"] = deletions[candidate["domain"]]
        result["review"] = details
    if result["status"]!="shortlist_limit_reached" and body.action!="delete":
        request.state.dr_key=row
    return ok(result)


openapi_polish.polish_openapi(app, server_url="https://consensus-protocol-v4.org", title="DropRadar Clean-Authority Drop Sniper API", version="2.0.0", public_v1_paths=("/v1/receipts/verify", "/v1/sniper/feed-status"))
