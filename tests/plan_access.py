"""Run with the gateway interpreter: python tests/plan_access.py (isolated SQLite)."""
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import httpx
import uvicorn


def fixtures(directory):
    for day in ("2026-01-01", "2026-01-02"):
        (directory / f"cl-deletions-{day}.json").write_text(json.dumps({
            "names": ["alpha.cl", "beta.cl"], "duplicate_rows": 0,
            "source_query_time": day + " 12:00:00", "retrieved_utc": day + "T12:00:00+00:00",
        }))
    for month in ("2026-01", "2026-02"):
        with sqlite3.connect(directory / f"fr-deletions-{month}.sqlite3") as db:
            db.execute("CREATE TABLE source(archive_month, bundled)")
            db.execute("INSERT INTO source VALUES (?,0)", (month,))
            db.execute("CREATE TABLE deletions(domain, deleted_on)")
            db.executemany("INSERT INTO deletions VALUES (?,?)",
                           [("alpha.fr", month + "-01"), ("beta.fr", month + "-02")])


def exercise(main, client, tier, mcp):
    token = main.issue_key(tier)
    owner = main._h(token)
    main._feed_budget = main.zone_feed.ReadBudget()
    client.headers["Authorization"] = "Bearer " + token
    starter = "Starter" if tier == "free" else None
    pro = "Pro" if tier in ("free", "starter", "builder") else None

    def call(tool, path, denied=None, **args):
        before = main.usage(owner)
        reads = len(main._feed_budget.all)
        if mcp:
            response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                "params": {"name": "drop_" + tool, "arguments": args}})
        elif tool == "grade":
            response = client.get("/v1/domain/" + args.pop("domain") + "/report", params=args)
        elif tool == "search":
            response = client.get("/v1/drops/search", params=args)
        else:
            response = client.post("/v1/drops/" + path, json=args)
        assert response.status_code == (403 if denied else 200), (tier, mcp, tool, response.status_code)
        body = response.json()
        if mcp:
            result = body["result"]
            assert result["isError"] == bool(denied)
            data = json.loads(result["content"][0]["text"])
        else:
            data = body["detail" if denied else "data"]
        if denied:
            assert data["required_plan"] == denied and data["upgrade"] == "https://consensus-protocol-v4.org/#pricing"
            assert main.usage(owner) == before
            assert len(main._feed_budget.all) == reads
            with main.conn() as db:
                assert not db.execute("SELECT 1 FROM oa_quota_hold WHERE owner=?", (owner,)).fetchone()
        return data

    saved = call("shortlist", "shortlist", starter, action="save", domains=["alpha.fr"])
    if starter:
        with main.conn() as db:
            assert not db.execute("SELECT 1 FROM drop_shortlists WHERE owner=?", (owner,)).fetchone()
        saved = main.shortlist.operation(main.conn, owner, main.shortlist.Request(action="save", domains=["alpha.fr"]))
    for action in ("resume", "delete"):
        call("shortlist", "shortlist", action=action, shortlist_id=saved["shortlist_id"])
    call("search", None, pro, niche="coffee")
    call("search", None, niche="")
    assert not call("grade", None, domain="alpha.fr")["deep"]
    deep = call("grade", None, pro, domain="alpha.fr", deep=1)
    if not pro:
        assert deep["deep"]
    cl = ("cl_deletions", "cl-deletions")
    fr = ("fr_deletion_history", "fr-deletion-history")
    call(*cl, starter, snapshot_day="2026-01-01")
    call(*fr, starter, archive_month="2026-01")
    call(*fr, starter, after="2026-01:alpha.fr")
    cursor = main.cl_inventory._token("2026-01-01", None, "alpha.cl", owner, main._INGEST_TOKEN.encode())
    call("inventory_replay", "replay", starter, cursor=cursor)
    if tier == "free":
        for _ in range(7 - len(main._feed_budget.all)):
            assert main._feed_budget.spend(owner)
        call(*cl, starter, snapshot_day="2026-01-01")
        assert call(*cl, limit=1)["items"]
        with patch.object(main.fr_deletion_history, "page") as read:
            args = {"domain": "alpha.fr", "all_months": True}
            if mcp:
                response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                       "params": {"name": "drop_fr_deletion_history", "arguments": args}})
                assert response.json()["result"]["isError"]
            else:
                assert client.post("/v1/drops/fr-deletion-history", json=args).status_code == 429
            read.assert_not_called()
    main._feed_budget = main.zone_feed.ReadBudget()
    for endpoint, field, latest in ((cl, "snapshot_day", "2026-01-02"), (fr, "archive_month", "2026-02")):
        page = call(*endpoint, limit=1)
        assert page["source"][field] == latest
        assert call(*endpoint, after=page["next_cursor"], **{field: latest})["items"][0]["domain"].startswith("beta.")
    assert len(call(*fr, domain="alpha.fr", all_months=True)["items"]) == 2
    assert len(call(*cl, domain="alpha.cl", snapshot_day="2026-01-01")["items"]) == 1
    print(tier, "MCP" if mcp else "REST", "passed")


def run(root):
    repo = Path(__file__).resolve().parents[1]
    gateway = root / "gateway"
    shutil.copytree(repo / "gateway", gateway, ignore=shutil.ignore_patterns("__pycache__", "_runtime"))
    (gateway / "_runtime").symlink_to(repo.parent / "_shared")
    for folder in ("static", "sdks"):
        (root / folder).symlink_to(repo / folder)
    os.environ.update(DR_DB_PATH=str(root / "test.db"), DR_REGISTRATION_OFFLINE="1", DR_EE_ZONE_FEED="0")
    sys.path.insert(0, str(gateway))
    import main

    fixtures(root / "data")
    main.enrich = lambda domain, deep: {"domain": domain, "deep": deep}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        main._MCP_PORT = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(main.app, access_log=False, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            with httpx.Client(base_url=f"http://127.0.0.1:{main._MCP_PORT}", trust_env=False) as client:
                for tier in ("free", "starter", "builder", "pro", "radar", "desk"):
                    for mcp in (False, True):
                        exercise(main, client, tier, mcp)
        finally:
            server.should_exit = True
            thread.join(10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
