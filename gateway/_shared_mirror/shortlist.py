"""Small caller-owned lists of exact candidate names."""
from contextlib import closing
from datetime import datetime, timezone
import json
from secrets import token_hex
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import candidate_intake, cl_deletions


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["save","resume","delete"]
    domains: list[Annotated[str, Field(min_length=1,max_length=254)]] | None = Field(default=None,min_length=1,max_length=10)
    shortlist_id: str | None = Field(default=None,pattern=r"^[a-f0-9]{32}$")


SCHEMA = Request.model_json_schema(mode="validation")


def migrate(db):
    db.execute("""CREATE TABLE IF NOT EXISTS drop_shortlists(
        reference TEXT PRIMARY KEY, owner TEXT NOT NULL, domains TEXT NOT NULL, created TEXT NOT NULL,
        UNIQUE(owner,domains))""")


def operation(connect, owner, body):
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if body.action == "save":
            if body.domains is None or body.shortlist_id is not None:
                raise ValueError("Send one to ten domains to save.")
            domains = candidate_intake.Request(candidates=[{"domain": item} for item in body.domains])
            names = candidate_intake.candidate_domains(domains)
            for original, name in zip(body.domains, names):
                if cl_deletions.NAME.fullmatch(name):
                    cl_deletions.domain_name(original)
            names.sort()
            stored = json.dumps(names)
            row = db.execute("SELECT * FROM drop_shortlists WHERE owner=? AND domains=?", (owner,stored)).fetchone()
            status = "existing"
            if row is None:
                if db.execute("SELECT COUNT(*) FROM drop_shortlists WHERE owner=?", (owner,)).fetchone()[0] >= 5:
                    return {"status": "shortlist_limit_reached"}
                ref, created = token_hex(16), datetime.now(timezone.utc).isoformat(timespec="seconds")
                db.execute("INSERT INTO drop_shortlists VALUES(?,?,?,?)",(ref,owner,stored,created))
                return {"status":"saved","shortlist_id":ref,"domains":names,"created_utc":created}
        else:
            if body.shortlist_id is None or body.domains is not None:
                raise ValueError("Send the shortlist ID to resume or delete.")
            row=db.execute("SELECT * FROM drop_shortlists WHERE owner=? AND reference=?",(owner,body.shortlist_id)).fetchone()
            if row is None:
                return None
            if body.action == "delete":
                db.execute("DELETE FROM drop_shortlists WHERE owner=? AND reference=?",(owner,body.shortlist_id))
                return {"status":"deleted","shortlist_id":body.shortlist_id}
            status="resumed"
        return {"status":status,"shortlist_id":row["reference"],"domains":json.loads(row["domains"]),"created_utc":row["created"]}
