# function_app.py is the Change Auditor API (Azure Functions, Python v2 programming model).
#
# Midterm  : CRUD on change tickets in memory, one API key, 4 ITGC audit rules.
# Final    : tickets + change history in Azure SQL, three role-based API keys read from Key Vault
#            with managed identity, a batch validation endpoint run by a Logic App, and
#            Application Insights telemetry (custom events, SQL dependencies, correlated logs).
#
# Every endpoint goes through the same pipeline (see `endpoint` below):
#   1. Start a span that continues the Functions host trace  -> one operation_Id per request
#   2. Check the X-API-Key header against Key Vault keys     -> 401 (missing/invalid) or 503 (vault down)
#   3. Check the key's role is allowed to do this             -> 403
#   4. Run the handler: validate input (400), use the repository (404/409), return JSON (200/201)
#   5. Anything unexpected becomes a JSON 500 with the operationId, so it can be found in App Insights

import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

import azure.functions as func

import auth
import escalation
import telemetry
from repository import Actor, DatabaseUnavailable, DuplicateTicket, SqlRepository, utc_now
from rules import RULES, audit_change, normalize_text

telemetry.setup()

# ANONYMOUS turns off Azure's built-in function keys, because we check our own role-based keys.
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

# The repository is swappable so the unit tests can use the in-memory version.
repo = SqlRepository()

TICKET_ID_PATTERN = re.compile(r"^CHG-\d{4,10}$")
TEXT_FIELDS = {"system": 100, "description": 1000, "approvedBy": 100, "developedBy": 100, "deployedBy": 100}
REQUIRED_FIELDS = ["ticketId", "system", "description", "approvedBy", "developedBy", "deployedBy",
                   "approvedAt", "deployedAt", "tested"]
CLOCK_SKEW = timedelta(minutes=5)


# ------------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------------

def iso(dt):
    """2026-11-30T19:05:00Z - always UTC with an explicit zone."""
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") if dt else None


def to_json(value):
    if isinstance(value, datetime):
        return iso(value)
    if isinstance(value, dict):
        return {k: to_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [to_json(v) for v in value]
    return value


def json_response(body, status=200, headers=None):
    return func.HttpResponse(json.dumps(to_json(body), indent=2), status_code=status,
                             mimetype="application/json", headers=headers)


def error(status, message, details=None, operation_id=None, headers=None):
    """One consistent error format: {"error": ..., "details": [...], "operationId": ...}."""
    body = {"error": message}
    if details:
        body["details"] = details
    if operation_id:
        body["operationId"] = operation_id
    return json_response(body, status, headers)


def parse_timestamp(value):
    """Parse an ISO 8601 timestamp that MUST include a time and a time zone."""
    if not isinstance(value, str) or "T" not in value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def is_uuid(value):
    try:
        uuid.UUID(str(value))
        return True
    except ValueError:
        return False


def validate(data):
    """Check and normalize a ticket body. Returns (clean_ticket, problems)."""
    problems = [f"{f} is required" for f in REQUIRED_FIELDS if f not in data]
    if problems:
        return None, problems

    clean = {}
    # Ticket id: trim whitespace, upper-case, then check the CHG-#### format
    ticket_id = normalize_text(data["ticketId"]).upper() if isinstance(data["ticketId"], str) else ""
    if not TICKET_ID_PATTERN.match(ticket_id):
        problems.append("ticketId must look like CHG- followed by 4-10 digits (example: CHG-10001)")
    clean["ticketId"] = ticket_id

    # Text fields: must be non-empty text after trimming, and fit the database column
    for field, max_len in TEXT_FIELDS.items():
        value = data[field]
        if not isinstance(value, str) or not normalize_text(value):
            problems.append(f"{field} must be a non-empty text value")
            continue
        value = normalize_text(value)
        if len(value) > max_len:
            problems.append(f"{field} must be {max_len} characters or fewer")
        clean[field] = value

    # Timestamps: full ISO 8601 with a zone, so same-day approval vs deployment can be compared
    now = utc_now()
    for field in ["approvedAt", "deployedAt"]:
        dt = parse_timestamp(data[field])
        if dt is None:
            problems.append(f"{field} must be an ISO 8601 timestamp with a time zone (example: 2026-10-05T14:30:00Z)")
        elif dt > now + CLOCK_SKEW:
            problems.append(f"{field} cannot be in the future")
        clean[field] = dt

    if not isinstance(data["tested"], bool):
        problems.append("tested must be true or false")
    clean["tested"] = data["tested"]

    return (None, problems) if problems else (clean, [])


def read_ticket(req):
    """Read the JSON body, validate it, and audit it. Returns (ticket, error_response)."""
    try:
        data = req.get_json()
    except ValueError:
        return None, error(400, "Request body must be valid JSON")
    if not isinstance(data, dict):
        return None, error(400, "Request body must be a JSON object")

    ticket, problems = validate(data)
    if problems:
        return None, error(400, "Validation failed", problems)

    # Only the expected client fields are copied, so a client can't send "controlResult": "Compliant"
    # or "escalated": false. Server-owned fields are always computed here.
    ticket["controlResult"], ticket["riskRating"], ticket["exceptions"] = audit_change(ticket)
    return ticket, None


def track_audit(ticket, action):
    telemetry.track_event("ChangeTicketAudited", action=action, ticketId=ticket["ticketId"],
                          system=ticket["system"], controlResult=ticket["controlResult"],
                          riskRating=ticket["riskRating"],
                          exceptionCodes=",".join(e["code"] for e in ticket["exceptions"]))
    for e in ticket["exceptions"]:
        telemetry.track_event("ControlExceptionDetected", ticketId=ticket["ticketId"], system=ticket["system"],
                              code=e["code"], severity=e["severity"])

        # ------------------------------------------------------------------------------------
# The shared endpoint pipeline (auth -> role check -> handler -> error handling)
# ------------------------------------------------------------------------------------

def endpoint(permission, name):
    def decorate(handler):
        # NOTE: no functools.wraps here on purpose. The Functions worker reads this wrapper's
        # signature (req, context) to set up bindings; wraps() would expose the handler's instead.
        def run(req: func.HttpRequest, context: func.Context) -> func.HttpResponse:
            op_id = telemetry.operation_id_from(context)
            with telemetry.invocation_scope(context, name) as span:
                try:
                    principal, reason = auth.authenticate(req)
                    if principal is None:
                        telemetry.track_event("AuthFailed", reason=reason, endpoint=name, method=req.method)
                        return error(401, "Missing or invalid API key", operation_id=op_id)
                    span.set_attribute("app.role", principal.role)
                    if not auth.is_allowed(principal, permission):
                        telemetry.track_event("AuthorizationDenied", role=principal.role, endpoint=name,
                                              permission=permission)
                        return error(403, f"The {principal.role} key is not allowed to {permission}",
                                     operation_id=op_id)
                    actor = Actor(name=principal.name, role=principal.role, operation_id=op_id)
                    return handler(req, actor)
                except auth.AuthUnavailable:
                    telemetry.logger.exception("Key Vault unavailable while checking API key")
                    return error(503, "Authentication service unavailable, try again shortly",
                                 operation_id=op_id, headers={"Retry-After": "30"})
                except DatabaseUnavailable:
                    telemetry.logger.exception("Database unavailable")
                    return error(503, "Database unavailable (it may be resuming), try again shortly",
                                 operation_id=op_id, headers={"Retry-After": "30"})
                except Exception:
                    # logger.exception -> an "exceptions" row in App Insights with the same operation_Id
                    telemetry.logger.exception("Unhandled error in %s", name)
                    return error(500, "Internal server error", operation_id=op_id)
        run.__name__ = handler.__name__   # function name shown in the portal
        return run
    return decorate


# ------------------------------------------------------------------------------------
# CRUD
# ------------------------------------------------------------------------------------

# CREATE: POST /api/changes
@app.route(route="changes", methods=["POST"])
@endpoint("write", "CreateChange")
def create_change(req, actor):
    ticket, problem = read_ticket(req)
    if problem:
        return problem
    try:
        saved = repo.create(ticket, actor)   # UNIQUE constraint makes duplicate detection atomic
    except DuplicateTicket:
        return error(409, f"Ticket {ticket['ticketId']} already exists")
    track_audit(saved, "create")
    telemetry.logger.info("Created %s (%s) as %s", saved["ticketId"], saved["controlResult"], actor.role)
    return json_response(saved, 201)


# READ ALL: GET /api/changes?result=Exception&escalated=true&system=SAP%20ECC
@app.route(route="changes", methods=["GET"])
@endpoint("read", "ListChanges")
def get_changes(req, actor):
    result = req.params.get("result")
    if result and result.capitalize() not in ("Compliant", "Exception"):
        return error(400, "result must be Compliant or Exception")
    escalated = req.params.get("escalated")
    if escalated is not None and escalated.lower() not in ("true", "false"):
        return error(400, "escalated must be true or false")
    tickets = repo.list(result=result.capitalize() if result else None,
                        escalated=None if escalated is None else escalated.lower() == "true",
                        system=normalize_text(req.params["system"]) if req.params.get("system") else None)
    return json_response(tickets)


# READ ONE: GET /api/changes/{id}
@app.route(route="changes/{id}", methods=["GET"])
@endpoint("read", "GetChange")
def get_change(req, actor):
    change_id = req.route_params.get("id", "").lower()
    ticket = repo.get(change_id) if is_uuid(change_id) else None
    if not ticket:
        return error(404, "Change ticket not found")
    return json_response(ticket)


# HISTORY: GET /api/changes/{id}/history  (who changed what, when, under which operation id)
@app.route(route="changes/{id}/history", methods=["GET"])
@endpoint("read", "GetChangeHistory")
def get_change_history(req, actor):
    change_id = req.route_params.get("id", "").lower()
    rows = repo.history(change_id) if is_uuid(change_id) else []
    if not rows:
        return error(404, "No history found for this change ticket")
    return json_response(rows)


# UPDATE: PUT /api/changes/{id}  (replaces client fields, re-runs the audit, keeps id + createdAt)
@app.route(route="changes/{id}", methods=["PUT"])
@endpoint("write", "UpdateChange")
def update_change(req, actor):
    change_id = req.route_params.get("id", "").lower()
    if not is_uuid(change_id):
        return error(404, "Change ticket not found")
    ticket, problem = read_ticket(req)
    if problem:
        return problem
    try:
        saved = repo.update(change_id, ticket, actor)
    except DuplicateTicket:
        return error(409, f"Ticket {ticket['ticketId']} already exists")
    if not saved:
        return error(404, "Change ticket not found")
    track_audit(saved, "update")
    return json_response(saved)


# DELETE: DELETE /api/changes/{id}  (admin only; the history row is kept)
@app.route(route="changes/{id}", methods=["DELETE"])
@endpoint("delete", "DeleteChange")
def delete_change(req, actor):
    change_id = req.route_params.get("id", "").lower()
    ticket = repo.delete(change_id, actor) if is_uuid(change_id) else None
    if not ticket:
        return error(404, "Change ticket not found")
    telemetry.track_event("ChangeTicketDeleted", ticketId=ticket["ticketId"], role=actor.role)
    return json_response({"message": "Change ticket deleted (its history is retained)", "deleted": ticket})

# ------------------------------------------------------------------------------------
# Batch validation (run by the Logic App)
# ------------------------------------------------------------------------------------

# VALIDATE: PATCH /api/changes/validate
@app.route(route="changes/validate", methods=["PATCH"])
@endpoint("validate", "ValidateChanges")
def validate_changes(req, actor):
    days = escalation.threshold_days()
    run_time = utc_now()
    started = time.perf_counter()
    telemetry.track_event("ValidationTriggered", rule=escalation.RULE_NAME, thresholdDays=days, role=actor.role)

    result = repo.run_escalation(run_time, days, actor)

    for t in result["changed"]:
        age_days = (run_time - t["deployedAt"]).days
        telemetry.track_event("TicketEscalated", ticketId=t["ticketId"], system=t["system"],
                              riskRating=t["riskRating"], ageDays=age_days, runId=result["runId"])
    telemetry.track_event("ValidationCompleted", runId=result["runId"], evaluatedCount=result["evaluatedCount"],
                          updatedCount=result["updatedCount"], thresholdDays=days,
                          durationMs=int((time.perf_counter() - started) * 1000))
    telemetry.logger.info("Validation run %s: %d evaluated, %d escalated", result["runId"],
                          result["evaluatedCount"], result["updatedCount"])

    return json_response({
        "updatedCount": result["updatedCount"],             # records this run changed
        "timestamp": iso(run_time),                          # when it ran (UTC, explicit zone)
        "evaluatedCount": result["evaluatedCount"],          # records it looked at
        "runId": result["runId"],                            # stamped on each changed record + history
        "rule": escalation.rule_description(days),
        "updatedTicketIds": [t["ticketId"] for t in result["changed"]],
    })


# ------------------------------------------------------------------------------------
# Extra endpoints
# ------------------------------------------------------------------------------------

# PURGE: DELETE /api/changes  - admin key only AND only when ALLOW_PURGE=true (test environments).
# Every purged ticket still gets a PURGE row in ChangeHistory, and an alert fires on the event.
@app.route(route="changes", methods=["DELETE"])
@endpoint("purge", "PurgeChanges")
def purge_changes(req, actor):
    if os.environ.get("ALLOW_PURGE", "false").lower() != "true":
        telemetry.track_event("AdminPurgeBlocked", role=actor.role)
        return error(403, "Purge is disabled in this environment (ALLOW_PURGE is not true)")
    count = repo.purge(actor)
    telemetry.track_event("AdminPurgeExecuted", deletedCount=count, role=actor.role)
    telemetry.logger.warning("PURGE executed by %s: %d tickets deleted", actor.name, count)
    return json_response({"message": "All change tickets deleted (history retained)", "deletedCount": count})


# COUNTS: GET /api/counts  - business measures for auditors (and the dashboard narrative)
@app.route(route="counts", methods=["GET"])
@endpoint("read", "Counts")
def get_counts(req, actor):
    tickets = repo.list()
    now = utc_now()
    by_exception = {code: 0 for code in RULES}
    by_risk = {"High": 0, "Medium": 0, "Low": 0}
    by_system = {}
    open_by_age = {"0-30 days": 0, "31-60 days": 0, "61+ days": 0}
    for t in tickets:
        by_risk[t["riskRating"]] += 1
        for e in t["exceptions"]:
            by_exception[e["code"]] += 1
        if t["controlResult"] == "Exception":
            by_system[t["system"]] = by_system.get(t["system"], 0) + 1
            age = (now - t["deployedAt"]).days
            bucket = "0-30 days" if age <= 30 else "31-60 days" if age <= 60 else "61+ days"
            open_by_age[bucket] += 1
    return json_response({
        "total": len(tickets),
        "compliant": sum(1 for t in tickets if t["controlResult"] == "Compliant"),
        "exception": sum(1 for t in tickets if t["controlResult"] == "Exception"),
        "escalated": sum(1 for t in tickets if t["escalated"]),
        "byRisk": by_risk,
        "byException": by_exception,
        "exceptionsBySystem": by_system,
        "openExceptionsByAge": open_by_age,
    })