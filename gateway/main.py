"""DropRadar — Expired-domain intelligence API. Canon v2 (2026-11-30)."""
from __future__ import annotations

import asyncio
import hashlib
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

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("DR_DB_PATH", str(BASE_DIR / "data" / "dropradar.db"))
ADMIN_USER = os.environ.get("DR_ADMIN_USER", "dradmin")
ADMIN_PASS = os.environ.get("DR_ADMIN_PASS", "Dropradar-adm1n-2026")
HDRS = {"User-Agent": "Mozilla/5.0 (compatible; DropRadarBot/1.0; +https://consensus-protocol-v4.org)"}
EDNET_COOKIE_FILE = BASE_DIR / "data" / "ednet_cookie.txt"

# ingest token — stable across restarts
INGEST_TOKEN_FILE = BASE_DIR / "data" / "ingest_token.txt"
INGEST_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
if not INGEST_TOKEN_FILE.exists():
    INGEST_TOKEN_FILE.write_text("dr-" + secrets.token_urlsafe(16))
_INGEST_TOKEN = INGEST_TOKEN_FILE.read_text().strip()

TIERS = {"free": {"monthly_quota": 20}, "radar": {"monthly_quota": 1000}, "desk": {"monthly_quota": 5000}}
TIER_PRICES_EUR = {"radar": 29, "desk": 99}

JUNK_RE = re.compile(r"gacor|toto|casino|kasino|slot\b|porn|escort|forex|mirror|зеркал|stream", re.I)
GOOD_TLDS = (".com", ".net", ".org", ".de", ".es", ".eu", ".mx", ".lt", ".nl", ".info", ".me", ".io")
NOT_ALLOWED = {"market-insight-global.com", "py-lib-repository.dev", "consensus-protocol-v4.org",
               "jackpotcity-bonus.net", "colonoscopyrisks.net", "express-coffee.com",
               "rusatom-energy.com", "air-sleep.com"}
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

app = FastAPI(title="DropRadar API", version="1.0.0", docs_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_sb.path.insert(0, "/home/hermes/apps/_shared")
from branding import mount_brand_routes
mount_brand_routes(app, 'dropradar')

# --------------------------- metering ------------------------------------



def _conn():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); return c

_LOCK = threading.Lock()

conn = _conn  # alias kept for backward compat


conn = _conn  # compat alias (self-serve IP guard)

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
        CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            criteria_json TEXT, created_utc TEXT, active INT DEFAULT 1);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        """)
migrate()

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
    return conn().execute("SELECT key_hash,tier,active FROM api_keys WHERE key_hash=?", (_h(raw),)).fetchone()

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
async def auth_dep(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key",
            "free_key": "POST /keys/self-serve with {email}"})
    row = lookup_key(authorization.split(None, 1)[1].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    rem = remaining(row["tier"], row["key_hash"])
    if rem <= 0:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://consensus-protocol-v4.org/#pricing"})
    return row, rem

@app.middleware("http")
async def meter_mw(request, call_next):
    resp = await call_next(request)
    kr = getattr(request.state, "dr_key", None)
    if kr is not None:
        incr(kr["key_hash"])
        resp.headers["X-QuotaRemaining"] = str(max(0, remaining(kr["tier"], kr["key_hash"])))
        resp.headers["X-DR-Tier"] = kr["tier"]
    return resp

def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}

def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP.Best-effort; IP from CF/XFF headers."""
    ip = (request.headers.get("x-forwarded-for", request.headers.get("cf-connecting-ip", ""))
          .split(",")[0].strip() or (request.client.host if request.client else "unknown"))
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

# --------------------------- ED.net (cookie-file based) -------------------
def ed_cookie():
    if EDNET_COOKIE_FILE.exists():
        ck = EDNET_COOKIE_FILE.read_text().strip()
        if ck and "ExpiredDomainssessid" in ck: return ck
    return ""

def ed_pull(keyword: str, fbl: int = 20, limit: int = 60):
    ck = ed_cookie()
    if not ck: return []
    H = {"User-Agent": HDRS["User-Agent"], "Cookie": ck,
         "Content-Type": "application/x-www-form-urlencoded",
         "Referer": "https://member.expireddomains.net/domains/combinedexpired/"}
    body = urllib.parse.urlencode({"fdomainand": keyword, "flimit": limit, "fbl": fbl, "o": 2}).encode()
    try:
        h = urllib.request.urlopen(urllib.request.Request(
            "https://member.expireddomains.net/domains/combinedexpired/", data=body, headers=H), timeout=90).read().decode()
        return re.findall(r'<td class="field_domain"><a href="/goto/[^"]+"[^>]*title="([^"]+)"', h)
    except Exception as e:
        print("[ednet] pull err:", repr(e)[:90], flush=True); return []

def dns_dead(d):
    try: socket.getaddrinfo(d, 80); return False
    except Exception: return True

def cdx_summary(domain):
    url = (f"https://web.archive.org/cdx/search/cdx?url={domain}&matchType=domain&output=json"
           "&fl=timestamp,statuscode&collapse=timestamp:6&limit=100")
    for _ in range(2):
        try:
            j = json.loads(urllib.request.urlopen(urllib.request.Request(url, headers=HDRS), timeout=45).read())
            yrs = sorted({r[0][:4] for r in j[1:]}) if len(j) > 1 else []
            ok200 = sum(1 for r in j[1:] if r[1] == "200")
            if len(yrs) >= 4 and ok200 >= 8: grade = "RICH"
            elif ok200 >= 3 and yrs: grade = "OK"
            elif ok200 >= 1: grade = "THIN"
            else: grade = "EMPTY"
            return {"grade": grade, "years_span": (f"{yrs[0]}-{yrs[-1]}" if yrs else ""), "ok200": ok200}
        except Exception:
            time.sleep(3)
    return {"grade": "UNKNOWN", "years_span": "", "ok200": 0}

RESERVED_DOMAINS = {"example.com", "example.org", "example.net", "test.com", "localhost"}


def store_ingested_drop(connection, domain, source, seen_at, tags):
    cursor = connection.execute("""INSERT INTO drops(domain,source,first_seen,bl,rd,spam,dr_rank,
        cdx_grade,years_span,niche_tags,available,last_checked)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(domain) DO UPDATE SET
            source=excluded.source,first_seen=excluded.first_seen,bl=excluded.bl,rd=excluded.rd,
            spam=excluded.spam,dr_rank=excluded.dr_rank,cdx_grade=excluded.cdx_grade,
            years_span=excluded.years_span,niche_tags=excluded.niche_tags,
            available=excluded.available,last_checked=excluded.last_checked
        WHERE drops.source='report'""",
        (domain, source, seen_at, 0, 0, -1, -1, "", "", tags, "available-free", seen_at))
    if cursor.rowcount == 0:
        cursor = connection.execute("UPDATE drops SET last_checked=? WHERE domain=?", (seen_at, domain))
    return cursor.rowcount > 0


def ingest_cycle(keywords):
    added = 0
    for kw in keywords:
        for d in ed_pull(kw):
            lab = d.lower().split(".")[0]
            if JUNK_RE.search(d) or len(lab) > 22 or not d.lower().endswith(GOOD_TLDS): continue
            if d in NOT_ALLOWED: continue
            if dns_dead(d):
                now = datetime.now(timezone.utc).isoformat(timespec="seconds")
                with _LOCK, conn() as c:
                    if store_ingested_drop(c, d, f"ed:{kw}", now, "[]"):
                        added += 1
        time.sleep(2)
    return {"added": added, "keywords_scanned": len(keywords)}

def enrich(domain: str, deep: bool = False):
    out = {"domain": domain, "dns_dead": dns_dead(domain), "tags": tag_domain(domain)}
    out["cdx"] = cdx_summary(domain)
    out["available"] = "taken" if not out["dns_dead"] else "available-free"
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

_BACKFILL_STATE = {"running": False}

def backfill_grades(batch: int = 12) -> int:
    """Fill cdx_grade/years_span for ingested drops that were stored bare. Rate-polite (CDX sleep)."""
    if _BACKFILL_STATE["running"]:
        return -1
    _BACKFILL_STATE["running"] = True
    try:
        rows = conn().execute(
            "SELECT domain FROM drops WHERE source IS NOT 'report' AND (cdx_grade IS NULL OR cdx_grade='') ORDER BY first_seen LIMIT ?",
            (batch,)).fetchall()
        done = 0
        for r in rows:
            dom = r["domain"]
            cs = cdx_summary(dom)
            dd = dns_dead(dom)
            avail = "taken" if not dd else "available-free"
            with _LOCK, conn() as c:
                c.execute("UPDATE drops SET cdx_grade=?, years_span=?, available=?, last_checked=datetime('now') WHERE domain=?",
                          (cs["grade"], cs["years_span"], avail, dom))
            done += 1
            time.sleep(2)  # web.archive.org politeness
        return done
    finally:
        _BACKFILL_STATE["running"] = False

def _backfill_daemon():
    def loop():
        while True:
            try:
                backfill_grades(batch=12)
            except Exception as exc:
                print(f"[backfill] err {exc}", flush=True)
            time.sleep(300)
    import threading as _th
    t = _th.Thread(target=loop, daemon=True)
    t.start()

_backfill_daemon()


@app.post("/admin/grade_backfill", include_in_schema=False)
async def admin_grade_backfill(request: Request, batch: int = 25):
    # token-guard via ingest token
    body = await request.json() if request.headers.get("content-type","").startswith("application/json") else {}
    tok = (body or {}).get("token") or request.query_params.get("token","")
    if tok != _INGEST_TOKEN:
        raise HTTPException(403, detail={"error": "bad_token"})
    done = await asyncio.get_event_loop().run_in_executor(None, backfill_grades, min(int(batch), 50))
    pending = conn().execute("SELECT COUNT(*) c FROM drops WHERE cdx_grade IS NULL OR cdx_grade=''").fetchone()["c"]
    return ok({"graded_now": done, "pending": pending})


@app.get("/health")
def health(): return {"ok": True, "data": {"status": "up", "service": "DropRadar", "version": "1.0.0"}}

_EMPTY_REFRESH_INTERVAL = 180
_empty_refresh = None
_next_empty_refresh = 0.0


def finish_empty_refresh(future):
    global _empty_refresh, _next_empty_refresh
    _next_empty_refresh = time.monotonic() + _EMPTY_REFRESH_INTERVAL
    _empty_refresh = None
    if not future.cancelled():
        try:
            future.result()
        except Exception as error:
            print(f"[empty refresh] {type(error).__name__}", flush=True)


def request_empty_refresh():
    global _empty_refresh
    if _empty_refresh is not None:
        return "in_progress", _EMPTY_REFRESH_INTERVAL
    wait = _next_empty_refresh - time.monotonic()
    if wait > 0:
        return "cooldown", ceil(wait)
    keywords = ["health", "coffee", "water", "sleep", "nursing", "dna", "driving", "pension", "energy", "coin"]
    _empty_refresh = asyncio.get_running_loop().run_in_executor(None, ingest_cycle, keywords)
    _empty_refresh.add_done_callback(finish_empty_refresh)
    return "in_progress", _EMPTY_REFRESH_INTERVAL


@app.get("/v1/drops/today")
async def drops_today(request: Request, limit: int = 20, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.dr_key = row
    limit = max(1, min(int(limit), 100))
    cap = min(limit, 10) if row["tier"] == "free" else limit
    with conn() as c:
        sql = ("SELECT DISTINCT domain,source,first_seen,bl,rd,spam,cdx_grade,years_span,niche_tags,available "
               "FROM drops WHERE strftime('%s', first_seen) >= strftime('%s','now','-1 day') "
               "AND source IS NOT 'report' "
               "AND lower(domain) NOT IN (" + ",".join("?"*len(RESERVED_DOMAINS)) + ") "
               "AND (available IS NULL OR available='' OR available LIKE 'available%') "
               "ORDER BY first_seen DESC LIMIT ?")
        rows = c.execute(sql, (*RESERVED_DOMAINS, cap)).fetchall()
    if not rows:
        status, wait = request_empty_refresh()
        return ok({"drops": [], "note": "No ingested drops available in the last day",
                   "refresh_status": status, "retry_after_seconds": wait})
    ds = [dict(r) for r in rows]
    return ok({"drops": ds, "returned": len(ds), "requested": limit,
               "filtered": "reserved + taken excluded"})

@app.get("/v1/drops/search")
async def drops_search(request: Request, niche: str = "", min_grade: str = "OK", limit: int = 30,
                       authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.dr_key = row
    with conn() as c:
        rows = c.execute("SELECT * FROM drops WHERE source IS NOT 'report' AND cdx_grade>=? ORDER BY first_seen DESC LIMIT ?",
                         (min_grade, min(limit, 100))).fetchall()
    out = []
    for r in rows:
        tags = (r["niche_tags"] or "").split(",")
        if niche and niche.lower() not in tags: continue
        out.append(dict(r))
    return ok({"matches": out, "count": len(out)})

@app.get("/v1/domain/{domain}/report")
async def domain_report(request: Request, domain: str, deep: int = 0, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.dr_key = row
    deep = bool(deep) and row["tier"] != "free"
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

@app.post("/keys/self-serve")
async def self_serve(request: Request):
    _selfserve_ip_guard(request, conn() if callable(conn) else conn)
    try: body = await request.json()
    except Exception: body = {}
    email = (body.get("email") or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(400, detail={"error": "invalid_email"})
    key = issue_key(tier="free", label=f"self-serve:{email}", email=email)
    record_inv(source="comp", ext=f"free:{email}", tier="free", email=email, payload={})
    return {"ok": True, "data": {"api_key": key, "tier": "free",
        "quota": TIERS["free"]["monthly_quota"], "docs": "https://consensus-protocol-v4.org/docs"}}

@app.post("/checkout/{tier}")
async def checkout(tier: str):
    import httpx as _hx
    amt = TIER_PRICES_EUR.get(tier)
    if not amt: raise HTTPException(404, detail={"error": "unknown_tier", "valid": list(TIER_PRICES_EUR)})
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    names = {"radar": "DropRadar Radar", "desk": "DropRadar Desk"}
    desc = {"radar": "Full daily feed, watchlists, email digests",
            "desk": "DFS backlink metrics, niche filters, webhook alerts"}
    form = {"mode": "subscription",
        "success_url": "https://consensus-protocol-v4.org/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://consensus-protocol-v4.org/#pricing",
        "client_reference_id": tier,
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(amt*100),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": names[tier],
        "line_items[0][price_data][product_data][description]": desc[tier]}
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400: raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"], "tier": tier, "price_eur": amt}}

@app.get("/pay/{tier}", include_in_schema=False)
async def pay_redirect(tier: str):
    j = await checkout(tier)
    return RedirectResponse(j["data"]["checkout_url"], status_code=303)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(request: Request, session_id: str = ""):
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    if session_id and sk:
        import httpx as _hx
        async with _hx.AsyncClient(timeout=30) as cli:
            r = await cli.get(f"https://api.stripe.com/v1/checkout/sessions/{session_id}",
                              headers={"Authorization": f"Bearer {sk}"})
        if r.status_code == 200:
            sess = r.json()
            if sess.get("payment_status") == "paid":
                email = (sess.get("customer_details") or {}).get("email", "")
                tier = sess.get("client_reference_id", "radar")
                key = issue_key(tier=tier, label=f"stripe:{sess['id']}", email=email)
                record_inv(source="stripe", ext=sess["id"], tier=tier, email=email, payload={**sess, "_issued_key": key})
                import html as _h
                return (f"<h2>You're in! 🎉</h2><p>Tier: <b>{_h.escape(tier)}</b></p>"
                        f"<p>Your API key:</p><pre style='font-size:18px'>{_h.escape(key)}</pre>"
                        f"<p>Docs: <a href='/docs'>consensus-protocol-v4.org/docs</a></p>")
    return "<h2>Thanks!</h2><p>Key delivery in progress. Email support@consensus-protocol-v4.org if nothing in 10 min.</p>"

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    import hashlib, hmac as _hm
    payload = await request.body()
    sig = request.headers.get("Stripe-Signature", "")
    secret = os.environ.get("DR_STRIPE_WEBHOOK_SECRET", "")
    if secret and sig:
        parts = dict(p.split("=", 1) for p in sig.split(",") if "=" in p)
        calc = _hm.new(secret.encode(), f"{parts.get('t','')}.".encode() + payload, hashlib.sha256).hexdigest()
        if not _hm.compare_digest(calc, parts.get("v1", "")):
            return JSONResponse(status_code=400, content={"ok": False, "error": "bad_signature"})
    try: ev = json.loads(payload)
    except Exception: return JSONResponse(status_code=400, content={"ok": False, "error": "bad_json"})
    et = ev.get("type", ""); ob = (ev.get("data") or {}).get("object") or {}
    if et == "checkout.session.completed" and ob.get("payment_status") == "paid":
        ext = ob.get("id", "")
        if invoice_seen(ext): return {"ok": True, "data": {"duplicate": True}}
        email = (ob.get("customer_details") or {}).get("email", "")
        tier = ob.get("client_reference_id", "radar")
        key = issue_key(tier=tier, label=f"stripe:{ext}", email=email)
        record_inv(source="stripe", ext=ext, tier=tier, email=email, payload={**ob, "_issued_key": key})
        print(f"[billing] DropRadar PAID {tier} by {email}", flush=True)
    return {"ok": True, "data": {"ignored": et}}

@app.get("/admin/stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    if creds is None or not (creds.username == ADMIN_USER and creds.password == ADMIN_PASS):
        raise HTTPException(401, detail={"error": "admin_auth_required"}, headers={"WWW-Authenticate": "Basic realm=dr-admin"})
    with conn() as c:
        return ok({"drops_indexed": c.execute("SELECT COUNT(*) c FROM drops").fetchone()["c"],
                   "rich_graded": c.execute("SELECT COUNT(*) c FROM drops WHERE cdx_grade='RICH'").fetchone()["c"],
                   "available_now": c.execute("SELECT COUNT(*) c FROM drops WHERE available='available-free'").fetchone()["c"],
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})

@app.post("/admin/ingest", include_in_schema=False)
async def admin_ingest(request: Request, keywords: str = "health,coffee,water,sleep,nursing,dna,driving,pension,energy,coin",
                       creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    if creds is None or not (creds.username == ADMIN_USER and creds.password == ADMIN_PASS):
        raise HTTPException(401, detail={"error": "admin_auth_required"}, headers={"WWW-Authenticate": "Basic realm=dr-admin"})
    kws = [k.strip() for k in keywords.split(",") if k.strip()]
    asyncio.get_event_loop().run_in_executor(None, ingest_cycle, kws)
    return ok({"ingest_started": True, "keywords": kws})

@app.post("/admin/ingest_push", include_in_schema=False)
async def ingest_push(request: Request):
    if request.headers.get("X-Ingest-Token", "") != _INGEST_TOKEN:
        raise HTTPException(401, detail={"error": "bad_ingest_token"})
    try: body = await request.json()
    except Exception: raise HTTPException(400, detail={"error": "bad_json"})
    added = 0
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _LOCK, conn() as c:
        for item in body.get("drops", []):
            d = (item.get("domain") or "").lower()
            if not d: continue
            tags = ",".join(tag_domain(d))
            if store_ingested_drop(c, d, f"gha:{item.get('source_tag','')}", now, tags):
                added += 1
    print(f"[ingest-push] +{added} new drops", flush=True)
    return ok({"added": added})



@app.get("/bundle", response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return (STATIC / "bundle.html").read_text()


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    """Bundle = all four products at discounted rate. Stripe one-session sub with line items per product."""
    import httpx as _hx
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    line_items = [
        ("MIG Professional", "500k financial data calls/mo", 7900),
        ("DropRadar Desk", "5k domain intel calls/mo", 9900),
        ("BreachWatch Shield", "2.5k exposure audit calls/mo", 7900),
        ("EdgeScope SOC", "250 domains CT radar", 9900),
    ]
    subtotal = sum(p[2] for p in line_items)  # 35600 = 356 eur
    bundle_price = 13500  # €135
    # We charge bundle_price as single line item; product_data describes bundle.
    form = {
        "mode": "subscription",
        "success_url": "https://market-insight-global.com/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://market-insight-global.com/bundle",
        "client_reference_id": "infrastructure_bundle",
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(bundle_price),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": "Open Agents Infrastructure Bundle",
        "line_items[0][price_data][product_data][description]": "MIG Pro + DropRadar Desk + BreachWatch Shield + EdgeScope SOC — all four APIs",
    }
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400:
        raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"],
                                  "bundle_price_eur": bundle_price/100,
                                  "individual_total_eur": subtotal/100,
                                  "savings_eur": (subtotal-bundle_price)/100}}

# --------------------------- landing -------------------------------------
STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home(): return (STATIC / "dropradar_home.html").read_text()

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "dropradar_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, "/home/hermes/apps/_shared")
from mcp_transport import build_mcp_router, _proxy, format_tool_path


_MCP_PORT = 8802
_MCP_NAME, _MCP_VER, _MCP_DESC = ('drop-radar', '1.3.0', 'Expired-domain intelligence: graded fresh drops with archive history. Review a supplied domain shortlist.')

from _shared_mirror import candidate_intake

_MCP_TOOL_TABLE = [
    {"name": "drop_candidate_review", "description": candidate_intake.DESCRIPTION, "method": "POST",
     "path": "/v1/drops/candidate-review", "schema": candidate_intake.SCHEMA, "body": True},
    {"name": 'drop_recent', "description": 'Recently dropped expired domains', "method": 'GET', "path": '/v1/drops/today?limit={limit}',
     "schema": {'type': 'object', 'properties': {'limit': {'type': 'integer', 'default': 20}}}, "body": None},
    {"name": 'drop_grade', "description": 'Grade an expired domain', "method": 'GET', "path": '/v1/domain/{domain}/report',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
]

def _mcp_handler(tool, args, caller_key):
    props = (tool.get("schema") or {}).get("properties", {})
    filled = {k: v for k, v in args.items()}
    for k, spec_ in props.items():
        if k not in filled and isinstance(spec_, dict) and "default" in spec_:
            filled[k] = spec_["default"]
    path = format_tool_path(tool["path"], filled)
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key,
                 payload=filled if tool["body"] else None)
    return out.get("data", out) if isinstance(out, dict) else out

_build_tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["schema"],
                 "caller_bound": True, "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key))} for t in _MCP_TOOL_TABLE]
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text()),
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
_sse.path.insert(0, "/home/hermes/apps/_shared")
from seo import mount_seo_routes as _msr, audit_pages as _audp
_SEO_INFO = _msr(app, 'dropradar')


@app.post("/v1/drops/candidate-review", description=candidate_intake.DESCRIPTION)
def drops_candidate_review(request: Request, body: candidate_intake.Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        result = candidate_intake.review(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.dr_key = row
    return ok(result)
