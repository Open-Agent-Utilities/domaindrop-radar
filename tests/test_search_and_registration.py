from contextlib import closing
from datetime import datetime, timezone
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

import main as gateway
from _shared_mirror import cl_deletions, fr_deletion_history, registration_evidence


def authorization():
    return {"Authorization": "Bearer " + gateway.issue_key("free")}


def test_search_continues_same_filtered_snapshot_when_new_sample_arrives():
    epoch = int(datetime.now(timezone.utc).timestamp()) - 10
    with closing(gateway.conn()) as db, db:
        db.execute("INSERT INTO drop_zone_snapshots VALUES(?,?,?,?,?,?)", (epoch, 3, epoch, 3, 0, 0))
        db.executemany("INSERT INTO drop_zone_rows VALUES(?,?,?)",
                       ((epoch, "alpha.ee", "finance"), (epoch, "between.ee", "sports"),
                        (epoch, "second.ee", "finance")))
    headers = authorization()
    search = {"niche": "finance", "min_grade": "ANY", "limit": 1}
    with TestClient(gateway.app) as client:
        response = client.get("/v1/drops/search", headers=headers, params=search)
        assert response.status_code == 200
        first = response.json()["data"]
        assert first["source"]["snapshot_id"] == epoch
        assert first["next_cursor"] == "alpha.ee" and first["has_more"]
        row, = first["matches"]
        assert row["next_action"] == "check_registry_or_registrar"
        assert "Estonian Internet Foundation WHOIS" in row["registration_evidence"]["guidance"]

        with closing(gateway.conn()) as db, db:
            db.execute("INSERT INTO drop_zone_snapshots VALUES(?,?,?,?,?,?)", (epoch+1, 1, epoch+1, 1, 0, 0))
            db.execute("INSERT INTO drop_zone_rows VALUES(?,?,?)", (epoch+1, "new.ee", "finance"))
        more = {**search, "snapshot_id": epoch, "after": first["next_cursor"]}
        response = client.get("/v1/drops/search", headers=headers, params=more)
        assert response.status_code == 200
        second = response.json()["data"]
        assert second["status"] == "replayed"
        assert second["source"]["snapshot_id"] == epoch
        assert not second["has_more"] and second["next_cursor"] is None
        assert [row["domain"] for row in second["matches"]] == ["second.ee"]
        assert client.get("/v1/drops/search", headers=headers, params={**search, "after": "alpha.ee"}).status_code == 400


def test_search_tool_contract_and_forwarded_cursor():
    tool = next(row for row in gateway._MCP_TOOL_TABLE if row["name"] == "drop_search")
    manifest = next(row for row in gateway._MCP_MANIFEST["tools"] if row["name"] == "drop_search")
    assert manifest["inputSchema"] == tool["schema"]
    assert manifest["description"] == tool["description"]
    with patch.object(gateway, "_proxy", return_value={"data": {}}) as proxy:
        gateway._mcp_handler(tool, {}, "fixture")
        assert "snapshot_id" not in parse_qs(urlsplit(proxy.call_args.args[1]).query, keep_blank_values=True)
        gateway._mcp_handler(tool, {"snapshot_id": 280, "after": "alpha.ee", "niche": "finance"}, "fixture")
        query = parse_qs(urlsplit(proxy.call_args.args[1]).query)
        assert query["snapshot_id"] == ["280"]
        assert query["after"] == ["alpha.ee"]
        assert query["niche"] == ["finance"]


def test_exact_name_normalization_and_chile_registration_run_through_all_review_routes():
    assert registration_evidence.domain_name("faß.cl") == cl_deletions.domain_name("XN--FA-HIA.CL.") == "xn--fa-hia.cl"
    assert registration_evidence.domain_name("faß.fr") == fr_deletion_history.domain_name("faß.fr") == "xn--fa-hia.fr"
    assert registration_evidence.domain_name("fass.cl") != registration_evidence.domain_name("faß.cl")
    headers = authorization()

    def whois(domain):
        assert domain == "xn--fa-hia.cl"
        return "registered", "name_found", "https://nic.cl/registry/Whois.do"

    with (TestClient(gateway.app) as client, patch.object(gateway._registration, "read", side_effect=whois),
          patch.object(gateway._registration, "live_checks", True), patch.object(gateway, "dns_dead", return_value=False),
          patch.object(gateway, "store_archive", return_value={"grade": "UNKNOWN"})):
        grade = client.get("/v1/domain/faß.cl/report", headers=headers)
        assert grade.status_code == 200
        assert grade.json()["data"]["registration_status"] == "registered"
        exact = client.post("/v1/drops/cl-deletions", headers=headers, json={"domain": "faß.cl"})
        assert exact.status_code == 200
        assert exact.json()["data"]["current_registration"]["source"] == "NIC Chile WHOIS"
        review = client.post("/v1/drops/candidate-review", headers=headers, json={"candidates": [{"domain": "faß.cl"}]})
        assert review.status_code == 200
        row, = review.json()["data"]["rows"]
        assert row["registration_evidence"]["source"] == "NIC Chile WHOIS"
        assert row["decision"] == "already_registered"
