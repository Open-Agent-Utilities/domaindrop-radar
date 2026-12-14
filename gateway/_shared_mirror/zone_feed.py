"""Bounded snapshots of attributed .ee DNS delegation removals."""
from contextlib import closing
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.client import HTTPException
import json
from secrets import token_hex
import time
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .registration_evidence import domain_name

ORIGIN = "https://ee-domains.sqroot.eu"
UPDATE = ORIGIN + "/lists/last-update.json"
RECORDS = ORIGIN + "/lists/deleted.json"
MAX_ROWS = 256
MAX_BYTES = 64 * 1024
FRESH = 86_400
RETENTION = 7 * FRESH
COOLDOWN = 15 * 60
MAX_WORK = 45
ATTRIBUTION = {
    "source": "ee_zone_removals",
    "evidence_type": "dns_delegation_removed",
    "provider": "Ando Roots, ee-domains",
    "registry_data": "Estonian Internet Foundation .ee zone file",
    "source_url": RECORDS, "timestamp_url": UPDATE,
    "registry_url": "https://www.internet.ee/domains/ee-zone-file",
    "license": "https://creativecommons.org/licenses/by/4.0/",
    "transformation": "Validated, deduplicated and capped exact .ee names. Zone removal does not establish registration status.",
}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = build_opener(ProxyHandler({}), _NoRedirect())


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS drop_zone_snapshots(
            source_epoch INTEGER PRIMARY KEY, source_count INTEGER NOT NULL, received_at INTEGER NOT NULL, raw_count INTEGER NOT NULL, duplicates INTEGER NOT NULL, out_of_scope INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS drop_zone_rows(
            source_epoch INTEGER NOT NULL, domain TEXT NOT NULL, niche_tags TEXT NOT NULL,
            PRIMARY KEY(source_epoch,domain));
        CREATE TABLE IF NOT EXISTS drop_zone_normalization(source_epoch INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS drop_zone_refresh(
            slot INTEGER PRIMARY KEY CHECK(slot=1), lease TEXT, lease_until INTEGER NOT NULL DEFAULT 0,
            retry_at INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL);
    """)


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _get(url):
    request = Request(url, headers={"User-Agent": "DropRadar (support@consensus-protocol-v4.org)",
                                   "Accept": "application/json"})
    with _opener.open(request, timeout=5) as response:
        payload = response.read(MAX_BYTES+1)
    if len(payload) > MAX_BYTES:
        raise ValueError("Source response exceeded limit.")
    return json.loads(payload)


def _epoch(data):
    if not isinstance(data,list) or len(data)!=1 or not isinstance(data[0],str) or not data[0].isdigit() or len(data[0])>10:
        raise ValueError("Invalid source timestamp.")
    return int(data[0])


def fetch(now, *, read=_get):
    epoch = _epoch(read(UPDATE))
    raw = read(RECORDS)
    if epoch != _epoch(read(UPDATE)) or not isinstance(raw,list) or not now-FRESH <= epoch <= now+300:
        raise ValueError("Source update changed or is outside its freshness window.")
    names = set()
    duplicates=out_of_scope=0
    for item in raw:
        name = domain_name(item)
        if not name.endswith(".ee"):
            raise ValueError("Unexpected name outside the .ee feed.")
        if name.count(".")!=1:
            out_of_scope+=1
        elif name in names:
            duplicates+=1
        else:
            names.add(name)
    return epoch, sorted(names)[:MAX_ROWS], len(names), len(raw), duplicates, out_of_scope


def reserve(connect, enabled, *, now=None):
    if not enabled:
        return "source_unconfigured", None, None
    now = int(time.time()) if now is None else now
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM drop_zone_refresh WHERE slot=1").fetchone()
        if row and row["lease_until"] > now:
            return "in_progress", row["lease_until"]-now, None
        if row and row["retry_at"] > now:
            return row["status"], row["retry_at"]-now, None
        lease = token_hex(16)
        db.execute("""INSERT INTO drop_zone_refresh VALUES(1,?,?,0,'in_progress')
                      ON CONFLICT(slot) DO UPDATE SET lease=excluded.lease,lease_until=excluded.lease_until,
                      status='in_progress'""", (lease,now+MAX_WORK))
    return "in_progress", MAX_WORK, lease


def refresh(connect, lease, tag, *, read=fetch, clock=time.time):
    data = None
    try:
        data = read(int(clock()))
    except (OSError,ValueError,TypeError,RecursionError,HTTPException):
        pass
    now = int(clock())
    status = "source_unavailable"
    warmed = []
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT lease FROM drop_zone_refresh WHERE slot=1").fetchone()
        if row is None or row["lease"] != lease:
            return
        if data is not None:
            epoch,names,count,raw_count,duplicates,out_of_scope=data
            stored=db.execute("INSERT OR IGNORE INTO drop_zone_snapshots VALUES(?,?,?,?,?,?)",(epoch,count,now,raw_count,duplicates,out_of_scope))
            if stored.rowcount:
                db.execute("INSERT INTO drop_zone_normalization VALUES(?)",(epoch,))
                warmed = names
                db.executemany("INSERT INTO drop_zone_rows VALUES(?,?,?)",
                               ((epoch,name,",".join(tag(name))) for name in names))
            db.execute("DELETE FROM drop_zone_rows WHERE source_epoch<?",(now-RETENTION,))
            db.execute("DELETE FROM drop_zone_snapshots WHERE source_epoch<?",(now-RETENTION,))
            db.execute("DELETE FROM drop_zone_normalization WHERE source_epoch<?",(now-RETENTION,))
            status="sampled_empty" if count == 0 else "sampled"
        db.execute("UPDATE drop_zone_refresh SET lease=NULL,lease_until=0,retry_at=?,status=? WHERE slot=1",
                   (now+COOLDOWN,status))
    return warmed


def snapshot(db, epoch=None):
    select = """SELECT s.*, n.source_epoch IS NOT NULL AS exact_names FROM drop_zone_snapshots AS s
                LEFT JOIN drop_zone_normalization AS n ON n.source_epoch=s.source_epoch"""
    if epoch is None:
        return db.execute(select + " ORDER BY s.source_epoch DESC LIMIT 1").fetchone()
    if epoch<int(time.time())-RETENTION:
        return None
    return db.execute(select + " WHERE s.source_epoch=?", (epoch,)).fetchone()


def describe(row, *, now=None):
    now = int(time.time()) if now is None else now
    epoch = row["source_epoch"]
    source = dict(ATTRIBUTION)
    if not row["exact_names"]:
        source["transformation"] = "Legacy normalization was used. Exact internationalized identity is unverified."
    return {**source, "snapshot_id": epoch, "observed_at": stamp(epoch),
            "received_at": stamp(row["received_at"]), "source_count": row["source_count"],
            "raw_count":row["raw_count"], "duplicate_count":row["duplicates"], "out_of_scope_count":row["out_of_scope"],
            "coverage": "capped" if row["source_count"]>MAX_ROWS else "direct_second_level_ee",
            "domain_normalization": "nontransitional_idna" if row["exact_names"] else "legacy_identity_unverified",
            "freshness": "fresh" if now-FRESH <= epoch <= now+300 else "stale"}

class ReadBudget:
    """Bound even unmetered reads within the gateway."""
    def __init__(self):
        self.all = deque()
        self.by_owner = defaultdict(deque)

    def spend(self, owner):
        return self.reserve(owner) is not None

    def reserve(self, owner):
        now=time.monotonic()
        for queue in (self.all,*self.by_owner.values()):
            while queue and now-queue[0]>=60:
                queue.popleft()
        self.by_owner=defaultdict(deque,{key:queue for key,queue in self.by_owner.items() if queue})
        own=self.by_owner[owner]
        if len(own)>=8 or len(self.all)>=60:
            return None
        own.append(now)
        self.all.append(now)
        return now

    def release(self, owner, stamp):
        # The reservation may already have expired during a slow read.
        queue = self.by_owner.get(owner)
        if queue and stamp in queue:
            queue.remove(stamp)
            self.all.remove(stamp)
