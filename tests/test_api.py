# Unit tests for the Change Auditor API.
# They call the real endpoint functions with an in-memory repository and fake Key Vault keys,
# so they run anywhere (no Azure needed):   python -m pytest -q
import json
import os
import sys
from datetime import timedelta

import azure.functions as func
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import auth  # noqa: E402
import function_app as api  # noqa: E402
from repository import InMemoryRepository, utc_now  # noqa: E402

KEYS = {"analyst": "analyst-test-key", "automation": "automation-test-key", "admin": "admin-test-key"}
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"


class FakeTraceContext:
    trace_parent = f"00-{TRACE_ID}-00f067aa0ba902b7-01"
    trace_state = ""


class FakeContext:
    trace_context = FakeTraceContext()


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch):
    api.repo = InMemoryRepository()
    auth.key_store = auth.KeyStore(loader=lambda: dict(KEYS), ttl_seconds=300)
    monkeypatch.delenv("ALLOW_PURGE", raising=False)
    monkeypatch.setenv("ESCALATION_DAYS", "30")
    yield


def call(fn, method, url, role="analyst", body=None, params=None, route_params=None, key=None):
    headers = {}
    if key is not None:
        headers["X-API-Key"] = key
    elif role:
        headers["X-API-Key"] = KEYS[role]
    req = func.HttpRequest(method=method, url=url, headers=headers, params=params or {},
                           route_params=route_params or {},
                           body=json.dumps(body).encode() if body is not None else b"")
    resp = fn.build().get_user_function()(req, FakeContext())
    return resp.status_code, json.loads(resp.get_body() or b"null")


def ts(days_ago=0, hour=12):
    dt = (utc_now() - timedelta(days=days_ago)).replace(hour=hour, minute=0, second=0)
    return dt.isoformat().replace("+00:00", "Z")


def ticket(ticket_id="CHG-10001", **overrides):
    body = {"ticketId": ticket_id, "system": "Active Directory", "description": "Enforce MFA for finance",
            "approvedBy": "msmith", "developedBy": "tnguyen", "deployedBy": "rpatel",
            "approvedAt": ts(10, 9), "deployedAt": ts(8, 9), "tested": True}
    body.update(overrides)
    return body


def create(body, role="analyst"):
    return call(api.create_change, "POST", "/api/changes", role=role, body=body)


# ---------------- authentication & roles ----------------

def test_missing_key_is_401():
    status, body = call(api.get_changes, "GET", "/api/changes", role=None)
    assert status == 401 and body["error"] == "Missing or invalid API key"
    assert body["operationId"] == TRACE_ID


def test_wrong_key_is_401():
    status, _ = call(api.get_changes, "GET", "/api/changes", key="not-a-real-key")
    assert status == 401


@pytest.mark.parametrize("fn,method,url,role", [
    ("validate_changes", "PATCH", "/api/changes/validate", "analyst"),
    ("purge_changes", "DELETE", "/api/changes", "analyst"),
    ("purge_changes", "DELETE", "/api/changes", "automation"),
    ("create_change", "POST", "/api/changes", "automation"),
])
def test_role_not_allowed_is_403(fn, method, url, role):
    status, body = call(getattr(api, fn), method, url, role=role, body=ticket())
    assert status == 403 and role in body["error"]


def test_delete_requires_admin():
    _, created = create(ticket())
    status, _ = call(api.delete_change, "DELETE", "/x", role="analyst", route_params={"id": created["id"]})
    assert status == 403


def test_key_vault_down_fails_closed_with_503():
    def broken():
        raise RuntimeError("vault unreachable")
    auth.key_store = auth.KeyStore(loader=broken)
    status, body = call(api.get_changes, "GET", "/api/changes")
    assert status == 503


def test_rotated_key_is_picked_up_without_redeploy():
    keys = dict(KEYS)
    clock = {"t": 0.0}
    auth.key_store = auth.KeyStore(loader=lambda: dict(keys), ttl_seconds=300, min_refresh_seconds=30,
                                   clock=lambda: clock["t"])
    assert call(api.get_changes, "GET", "/api/changes", role="automation")[0] == 200
    keys["automation"] = "rotated-automation-key"           # new secret version in Key Vault
    clock["t"] = 31                                          # just past the refresh rate limit
    assert call(api.get_changes, "GET", "/api/changes", key="rotated-automation-key")[0] == 200
    assert call(api.get_changes, "GET", "/api/changes", key=KEYS["automation"])[0] == 401  # old key dead


# ---------------- CRUD + audit rules ----------------

def test_create_compliant_ticket_records_history():
    status, body = create(ticket())
    assert status == 201
    assert body["controlResult"] == "Compliant" and body["riskRating"] == "Low"
    assert body["createdBy"] == "analyst-api-key" and body["rulesVersion"]
    assert body["approvedAt"].endswith("Z")
    _, history = call(api.get_change_history, "GET", "/x", route_params={"id": body["id"]})
    assert [h["action"] for h in history] == ["CREATE"]
    assert history[0]["actorRole"] == "analyst" and history[0]["operationId"] == TRACE_ID


def test_whitespace_and_case_are_normalized_before_comparing():
    status, body = create(ticket(" chg-20001 ", developedBy="  AKumar ", deployedBy="akumar"))
    assert status == 201
    assert body["ticketId"] == "CHG-20001" and body["developedBy"] == "AKumar"
    assert [e["code"] for e in body["exceptions"]] == ["SOD_VIOLATION"]


def test_same_day_deploy_before_approval_is_unauthorized():
    day = (utc_now() - timedelta(days=3)).date().isoformat()
    status, body = create(ticket(approvedAt=f"{day}T15:00:00Z", deployedAt=f"{day}T09:00:00Z"))
    assert status == 201
    assert "UNAUTHORIZED" in [e["code"] for e in body["exceptions"]]


def test_time_zones_are_respected():
    # 10:00 in New York (UTC-5) is 15:00 UTC, so a 14:00 UTC deploy happened BEFORE the approval
    day = (utc_now() - timedelta(days=3)).date().isoformat()
    _, body = create(ticket(approvedAt=f"{day}T10:00:00-05:00", deployedAt=f"{day}T14:00:00Z"))
    assert "UNAUTHORIZED" in [e["code"] for e in body["exceptions"]]


@pytest.mark.parametrize("field,value", [
    ("approvedAt", "2026-10-05"),                 # date only (no time)
    ("deployedAt", "2026-10-07T10:00:00"),        # no time zone
    ("deployedAt", "2999-01-01T00:00:00Z"),       # in the future
    ("ticketId", "INC-1"),                        # wrong format
    ("tested", "yes"),                            # not a boolean
    ("approvedBy", "   "),                        # blank after trimming
])
def test_bad_input_is_400(field, value):
    status, body = create(ticket(**{field: value}))
    assert status == 400 and body["error"] == "Validation failed"


def test_missing_fields_are_400():
    status, body = create({"ticketId": "CHG-10001"})
    assert status == 400 and "system is required" in body["details"]


def test_duplicate_ticket_id_is_409_case_insensitive():
    create(ticket("CHG-10001"))
    status, _ = create(ticket("chg-10001"))
    assert status == 409


def test_client_cannot_set_server_fields():
    status, body = create(ticket(tested=False, controlResult="Compliant", escalated=True))
    assert body["controlResult"] == "Exception" and body["escalated"] is False


def test_get_one_and_unknown_ids():
    _, created = create(ticket())
    assert call(api.get_change, "GET", "/x", route_params={"id": created["id"]})[0] == 200
    assert call(api.get_change, "GET", "/x", route_params={"id": "00000000-0000-0000-0000-000000000000"})[0] == 404
    assert call(api.get_change, "GET", "/x", route_params={"id": "not-a-guid"})[0] == 404


def test_update_reaudits_and_records_before_after():
    _, created = create(ticket(tested=False))
    assert created["controlResult"] == "Exception"
    status, updated = call(api.update_change, "PUT", "/x", body=ticket(tested=True),
                           route_params={"id": created["id"]})
    assert status == 200 and updated["controlResult"] == "Compliant"
    assert updated["createdAt"] == created["createdAt"]
    _, history = call(api.get_change_history, "GET", "/x", route_params={"id": created["id"]})
    assert history[-1]["action"] == "UPDATE"
    assert "tested" in history[-1]["changedFields"] and "controlResult" in history[-1]["changedFields"]


def test_update_unknown_is_404_and_duplicate_is_409():
    _, a = create(ticket("CHG-10001"))
    create(ticket("CHG-10002"))
    assert call(api.update_change, "PUT", "/x", body=ticket(),
                route_params={"id": "00000000-0000-0000-0000-000000000000"})[0] == 404
    assert call(api.update_change, "PUT", "/x", body=ticket("CHG-10002"), route_params={"id": a["id"]})[0] == 409


def test_admin_delete_keeps_history():
    _, created = create(ticket())
    status, _ = call(api.delete_change, "DELETE", "/x", role="admin", route_params={"id": created["id"]})
    assert status == 200
    assert call(api.get_change, "GET", "/x", route_params={"id": created["id"]})[0] == 404
    _, history = call(api.get_change_history, "GET", "/x", route_params={"id": created["id"]})
    assert [h["action"] for h in history] == ["CREATE", "DELETE"]


def test_filters():
    create(ticket("CHG-10001"))
    create(ticket("CHG-10002", tested=False, system="SAP ECC"))
    assert len(call(api.get_changes, "GET", "/x", params={"result": "exception"})[1]) == 1
    assert len(call(api.get_changes, "GET", "/x", params={"system": "SAP ECC"})[1]) == 1
    assert call(api.get_changes, "GET", "/x", params={"result": "maybe"})[0] == 400


# ---------------- batch validation ----------------

def seed_validation_scenario():
    """The professor's testing example, adapted to change tickets."""
    _, aging = create(ticket("CHG-30001", tested=False, approvedAt=ts(46, 9), deployedAt=ts(45, 9)))
    _, recent = create(ticket("CHG-30002", tested=False, approvedAt=ts(6, 9), deployedAt=ts(5, 9)))
    _, old_ok = create(ticket("CHG-30003", approvedAt=ts(61, 9), deployedAt=ts(60, 9)))
    return aging, recent, old_ok


def test_validation_escalates_only_aging_exceptions():
    aging, recent, old_ok = seed_validation_scenario()
    status, body = call(api.validate_changes, "PATCH", "/api/changes/validate", role="automation")
    assert status == 200
    assert body["updatedCount"] == 1 and body["evaluatedCount"] == 3
    assert body["updatedTicketIds"] == ["CHG-30001"]
    assert body["timestamp"].endswith("Z")

    get = lambda t: call(api.get_change, "GET", "/x", route_params={"id": t["id"]})[1]  # noqa: E731
    after_aging, after_recent, after_ok = get(aging), get(recent), get(old_ok)
    assert after_aging["escalated"] is True
    assert after_aging["escalatedOn"] == body["timestamp"] and after_aging["escalationRunId"] == body["runId"]
    assert after_recent == recent        # unchanged: exception, but only 5 days old
    assert after_ok == old_ok            # unchanged: old, but compliant

    _, history = call(api.get_change_history, "GET", "/x", route_params={"id": aging["id"]})
    assert history[-1]["action"] == "ESCALATE" and history[-1]["validationRunId"] == body["runId"]
    assert history[-1]["actorRole"] == "automation"


def test_validation_is_idempotent_and_zero_is_valid():
    seed_validation_scenario()
    call(api.validate_changes, "PATCH", "/x", role="automation")
    status, body = call(api.validate_changes, "PATCH", "/x", role="automation")
    assert status == 200 and body["updatedCount"] == 0


def test_validation_on_empty_store_returns_zero():
    status, body = call(api.validate_changes, "PATCH", "/x", role="admin")
    assert status == 200 and body == {**body, "updatedCount": 0, "evaluatedCount": 0}


def test_remediation_clears_escalation():
    aging, _, _ = seed_validation_scenario()
    call(api.validate_changes, "PATCH", "/x", role="automation")
    fixed = ticket("CHG-30001", tested=True, approvedAt=ts(46, 9), deployedAt=ts(45, 9))
    _, updated = call(api.update_change, "PUT", "/x", body=fixed, route_params={"id": aging["id"]})
    assert updated["controlResult"] == "Compliant" and updated["escalated"] is False


# ---------------- purge & counts ----------------

def test_purge_blocked_unless_enabled(monkeypatch):
    create(ticket())
    assert call(api.purge_changes, "DELETE", "/x", role="admin")[0] == 403
    monkeypatch.setenv("ALLOW_PURGE", "true")
    status, body = call(api.purge_changes, "DELETE", "/x", role="admin")
    assert status == 200 and body["deletedCount"] == 1


def test_counts_include_business_measures():
    seed_validation_scenario()
    call(api.validate_changes, "PATCH", "/x", role="automation")
    status, body = call(api.get_counts, "GET", "/api/counts")
    assert status == 200
    assert body["total"] == 3 and body["exception"] == 2 and body["escalated"] == 1
    assert body["exceptionsBySystem"] == {"Active Directory": 2}
    assert body["openExceptionsByAge"]["31-60 days"] == 1