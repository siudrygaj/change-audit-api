# repository.py is the persistence layer: every read and write of change tickets goes through here.
#
# SqlRepository     -> Azure SQL Database (used in Azure and for local runs against Azure)
# InMemoryRepository -> a dictionary, used ONLY by the unit tests (same behaviour, no database)
#
# Final-project design (from midterm feedback: "Persist tickets and their change history in a
# database, with atomic uniqueness enforcement on ticketId and a durable record of who changed what"):
#
#   * Atomic uniqueness: dbo.ChangeTickets has a UNIQUE constraint on TicketId. The database itself
#     rejects a duplicate, even if two requests race each other - no "check then insert" gap.
#   * Durable history: every create / update / delete / escalation writes a row to dbo.ChangeHistory
#     IN THE SAME TRANSACTION as the change, with who (actor + role), when, the App Insights
#     operation id, and before/after snapshots. If either write fails, both roll back.
#   * The history has no foreign key to ChangeTickets, so deleting a ticket keeps its history.
#   * The app's database user can only INSERT/SELECT on ChangeHistory (see sql/02-grant-app-access.sql),
#     so not even the API can edit or erase history.
#   * Passwordless: the connection uses a Microsoft Entra token from DefaultAzureCredential
#     (the Function App's managed identity in Azure). There is no SQL password anywhere.

import json
import os
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

import escalation
from rules import CHECKS_APPLIED, RULES_VERSION
from telemetry import logger, sql_dependency

CLIENT_FIELDS = ["ticketId", "system", "description", "approvedBy", "developedBy", "deployedBy",
                 "approvedAt", "deployedAt", "tested"]


@dataclass(frozen=True)
class Actor:
    """Who is making a change: the role key that was used + the App Insights operation id."""
    name: str
    role: str
    operation_id: str | None = None


class DuplicateTicket(Exception):
    pass


class DatabaseUnavailable(Exception):
    pass


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _to_utc_naive(dt):
    """Store every timestamp in SQL as UTC (DATETIME2). Convert aware -> naive UTC."""
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt else None


def _from_utc_naive(dt):
    return dt.replace(tzinfo=timezone.utc) if dt else None


def snapshot(ticket):
    """A JSON-safe copy of a ticket for history before/after columns."""
    out = {}
    for k, v in ticket.items():
        out[k] = v.isoformat().replace("+00:00", "Z") if isinstance(v, datetime) else v
    return out


def changed_fields(before, after):
    if before is None:
        return sorted(after.keys())
    if after is None:
        return sorted(before.keys())
    keys = set(before) | set(after)
    ignore = {"updatedAt", "updatedBy"}
    return sorted(k for k in keys if k not in ignore and before.get(k) != after.get(k))


# ======================================================================================
# Azure SQL implementation
# ======================================================================================

SQL_COPT_SS_ACCESS_TOKEN = 1256           # ODBC attribute for passing an Entra access token
SQL_SCOPE = "https://database.windows.net/.default"
TRANSIENT_MARKERS = ("40613", "40197", "40501", "49918", "49919", "49920", "4060",
                     "08001", "08S01", "HYT00", "Login timeout")

SELECT_COLUMNS = """Id, TicketId, [System], [Description], ApprovedBy, DevelopedBy, DeployedBy,
    ApprovedAt, DeployedAt, Tested, ControlResult, RiskRating, ExceptionsJson, RulesVersion,
    Escalated, EscalatedOn, EscalationRunId, CreatedAt, CreatedBy, UpdatedAt, UpdatedBy"""


def _row_to_ticket(row):
    return {
        "id": str(row.Id).lower(),
        "ticketId": row.TicketId,
        "system": row.System,
        "description": row.Description,
        "approvedBy": row.ApprovedBy,
        "developedBy": row.DevelopedBy,
        "deployedBy": row.DeployedBy,
        "approvedAt": _from_utc_naive(row.ApprovedAt),
        "deployedAt": _from_utc_naive(row.DeployedAt),
        "tested": bool(row.Tested),
        "controlResult": row.ControlResult,
        "riskRating": row.RiskRating,
        "exceptions": json.loads(row.ExceptionsJson or "[]"),
        "checksApplied": CHECKS_APPLIED,
        "rulesVersion": row.RulesVersion,
        "escalated": bool(row.Escalated),
        "escalatedOn": _from_utc_naive(row.EscalatedOn),
        "escalationRunId": str(row.EscalationRunId).lower() if row.EscalationRunId else None,
        "createdAt": _from_utc_naive(row.CreatedAt),
        "createdBy": row.CreatedBy,
        "updatedAt": _from_utc_naive(row.UpdatedAt),
        "updatedBy": row.UpdatedBy,
    }


def _is_unique_violation(exc):
    text = str(exc)
    return "2627" in text or "2601" in text or "UNIQUE KEY" in text.upper()

class SqlRepository:
    def __init__(self):
        self.server = os.environ.get("SQL_SERVER", "")
        self.database = os.environ.get("SQL_DATABASE", "")
        self._credential = None
        self._lock = threading.Lock()

    # ---------- connection ----------

    def _token_struct(self):
        with self._lock:
            if self._credential is None:
                from azure.identity import DefaultAzureCredential
                self._credential = DefaultAzureCredential()
        token = self._credential.get_token(SQL_SCOPE).token.encode("utf-16-le")
        return struct.pack(f"<I{len(token)}s", len(token), token)

    def _connect(self):
        import pyodbc
        pyodbc.pooling = False  # each connection carries its own (expiring) access token
        conn_str = (
            "Driver={ODBC Driver 18 for SQL Server};"
            f"Server=tcp:{self.server},1433;Database={self.database};"
            "Encrypt=yes;TrustServerCertificate=no;Connection Timeout=30;"
        )
        # The free-tier database auto-pauses. The first connection after a pause fails with 40613
        # while it resumes, so retry a few times before giving up with a 503.
        delays = [0, 2, 4, 8]
        last = None
        for delay in delays:
            if delay:
                time.sleep(delay)
            try:
                with sql_dependency("CONNECT", self.database):
                    conn = pyodbc.connect(conn_str, attrs_before={SQL_COPT_SS_ACCESS_TOKEN: self._token_struct()})
                conn.autocommit = False
                return conn
            except pyodbc.Error as exc:
                last = exc
                if not any(m in str(exc) for m in TRANSIENT_MARKERS):
                    raise
                logger.warning("SQL connection attempt failed (transient), retrying: %s", type(exc).__name__)
        raise DatabaseUnavailable("Database is not available right now (it may be resuming from auto-pause)") from last

    def _history_insert(self, cursor, *, ticket_db_id, ticket_id, action, actor, before, after, run_id=None):
        with sql_dependency("INSERT", "dbo.ChangeHistory"):
            cursor.execute(
                """INSERT INTO dbo.ChangeHistory
                   (TicketDbId, TicketId, Action, Actor, ActorRole, OccurredAt, OperationId,
                    ValidationRunId, ChangedFields, BeforeJson, AfterJson)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ticket_db_id, ticket_id, action, actor.name, actor.role, _to_utc_naive(utc_now()),
                actor.operation_id, run_id, ",".join(changed_fields(before, after))[:400],
                json.dumps(before) if before is not None else None,
                json.dumps(after) if after is not None else None,
            )

    # ---------- reads ----------

    def list(self, result=None, escalated=None, system=None):
        sql = f"SELECT {SELECT_COLUMNS} FROM dbo.ChangeTickets WHERE 1=1"
        params = []
        if result:
            sql += " AND ControlResult = ?"
            params.append(result)
        if escalated is not None:
            sql += " AND Escalated = ?"
            params.append(1 if escalated else 0)
        if system:
            sql += " AND [System] = ?"
            params.append(system)
        sql += " ORDER BY CreatedAt, TicketId"
        conn = self._connect()
        try:
            with sql_dependency("SELECT", "dbo.ChangeTickets"):
                rows = conn.cursor().execute(sql, *params).fetchall()
            return [_row_to_ticket(r) for r in rows]
        finally:
            conn.close()

    def get(self, ticket_db_id):
        conn = self._connect()
        try:
            with sql_dependency("SELECT", "dbo.ChangeTickets"):
                row = conn.cursor().execute(
                    f"SELECT {SELECT_COLUMNS} FROM dbo.ChangeTickets WHERE Id = ?", ticket_db_id).fetchone()
            return _row_to_ticket(row) if row else None
        finally:
            conn.close()

    def history(self, ticket_db_id):
        conn = self._connect()
        try:
            with sql_dependency("SELECT", "dbo.ChangeHistory"):
                rows = conn.cursor().execute(
                    """SELECT HistoryId, TicketId, Action, Actor, ActorRole, OccurredAt, OperationId,
                              ValidationRunId, ChangedFields, BeforeJson, AfterJson
                       FROM dbo.ChangeHistory WHERE TicketDbId = ? ORDER BY HistoryId""",
                    ticket_db_id).fetchall()
            return [{
                "historyId": r.HistoryId,
                "ticketId": r.TicketId,
                "action": r.Action,
                "actor": r.Actor,
                "actorRole": r.ActorRole,
                "occurredAt": _from_utc_naive(r.OccurredAt),
                "operationId": r.OperationId,
                "validationRunId": str(r.ValidationRunId).lower() if r.ValidationRunId else None,
                "changedFields": [f for f in (r.ChangedFields or "").split(",") if f],
                "before": json.loads(r.BeforeJson) if r.BeforeJson else None,
                "after": json.loads(r.AfterJson) if r.AfterJson else None,
            } for r in rows]
        finally:
            conn.close()

                # ---------- writes ----------

    def create(self, ticket, actor):
        import pyodbc
        now = utc_now()
        new = {"id": str(uuid.uuid4()), **ticket, "rulesVersion": RULES_VERSION,
               "escalated": False, "escalatedOn": None, "escalationRunId": None,
               "createdAt": now, "createdBy": actor.name, "updatedAt": now, "updatedBy": actor.name}
        conn = self._connect()
        try:
            cur = conn.cursor()
            with sql_dependency("INSERT", "dbo.ChangeTickets"):
                cur.execute(
                    """INSERT INTO dbo.ChangeTickets
                       (Id, TicketId, [System], [Description], ApprovedBy, DevelopedBy, DeployedBy,
                        ApprovedAt, DeployedAt, Tested, ControlResult, RiskRating, ExceptionsJson,
                        RulesVersion, Escalated, CreatedAt, CreatedBy, UpdatedAt, UpdatedBy)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)""",
                    new["id"], new["ticketId"], new["system"], new["description"], new["approvedBy"],
                    new["developedBy"], new["deployedBy"], _to_utc_naive(new["approvedAt"]),
                    _to_utc_naive(new["deployedAt"]), 1 if new["tested"] else 0, new["controlResult"],
                    new["riskRating"], json.dumps(new["exceptions"]), RULES_VERSION,
                    _to_utc_naive(now), actor.name, _to_utc_naive(now), actor.name,
                )
            self._history_insert(cur, ticket_db_id=new["id"], ticket_id=new["ticketId"], action="CREATE",
                                 actor=actor, before=None, after=snapshot(new))
            conn.commit()
        except pyodbc.IntegrityError as exc:
            conn.rollback()
            if _is_unique_violation(exc):
                raise DuplicateTicket(ticket["ticketId"]) from exc
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        new["checksApplied"] = CHECKS_APPLIED
        return new

    def update(self, ticket_db_id, ticket, actor):
        import pyodbc
        conn = self._connect()
        try:
            cur = conn.cursor()
            # UPDLOCK/HOLDLOCK: lock this row for the rest of the transaction so two updates
            # can't interleave and the "before" snapshot is exactly what we overwrite.
            with sql_dependency("SELECT", "dbo.ChangeTickets"):
                row = cur.execute(f"SELECT {SELECT_COLUMNS} FROM dbo.ChangeTickets WITH (UPDLOCK, HOLDLOCK) "
                                  "WHERE Id = ?", ticket_db_id).fetchone()
            if not row:
                conn.rollback()
                return None
            existing = _row_to_ticket(row)
            now = utc_now()
            remediated = ticket["controlResult"] == "Compliant"
            updated = {**existing, **ticket, "rulesVersion": RULES_VERSION,
                       "updatedAt": now, "updatedBy": actor.name}
            if remediated:  # the finding was fixed -> clear the escalation (history keeps the record)
                updated.update({"escalated": False, "escalatedOn": None, "escalationRunId": None})
            with sql_dependency("UPDATE", "dbo.ChangeTickets"):
                cur.execute(
                    """UPDATE dbo.ChangeTickets SET
                         TicketId = ?, [System] = ?, [Description] = ?, ApprovedBy = ?, DevelopedBy = ?,
                         DeployedBy = ?, ApprovedAt = ?, DeployedAt = ?, Tested = ?, ControlResult = ?,
                         RiskRating = ?, ExceptionsJson = ?, RulesVersion = ?, Escalated = ?,
                         EscalatedOn = ?, EscalationRunId = ?, UpdatedAt = ?, UpdatedBy = ?
                       WHERE Id = ?""",
                    updated["ticketId"], updated["system"], updated["description"], updated["approvedBy"],
                    updated["developedBy"], updated["deployedBy"], _to_utc_naive(updated["approvedAt"]),
                    _to_utc_naive(updated["deployedAt"]), 1 if updated["tested"] else 0,
                    updated["controlResult"], updated["riskRating"], json.dumps(updated["exceptions"]),
                    RULES_VERSION, 1 if updated["escalated"] else 0, _to_utc_naive(updated["escalatedOn"]),
                    updated["escalationRunId"], _to_utc_naive(now), actor.name, ticket_db_id,
                )
            self._history_insert(cur, ticket_db_id=ticket_db_id, ticket_id=updated["ticketId"], action="UPDATE",
                                 actor=actor, before=snapshot(existing), after=snapshot(updated))
            conn.commit()
            return updated
        except pyodbc.IntegrityError as exc:
            conn.rollback()
            if _is_unique_violation(exc):
                raise DuplicateTicket(ticket["ticketId"]) from exc
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def delete(self, ticket_db_id, actor):
        conn = self._connect()
        try:
            cur = conn.cursor()
            with sql_dependency("DELETE", "dbo.ChangeTickets"):
                row = cur.execute(f"DELETE FROM dbo.ChangeTickets OUTPUT {_output_cols('deleted')} "
                                  "WHERE Id = ?", ticket_db_id).fetchone()
            if not row:
                conn.rollback()
                return None
            deleted = _row_to_ticket(row)
            self._history_insert(cur, ticket_db_id=ticket_db_id, ticket_id=deleted["ticketId"], action="DELETE",
                                 actor=actor, before=snapshot(deleted), after=None)
            conn.commit()
            return deleted
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def purge(self, actor):
        conn = self._connect()
        try:
            cur = conn.cursor()
            with sql_dependency("DELETE", "dbo.ChangeTickets"):
                rows = cur.execute(f"DELETE FROM dbo.ChangeTickets OUTPUT {_output_cols('deleted')}").fetchall()
            for row in rows:
                t = _row_to_ticket(row)
                self._history_insert(cur, ticket_db_id=t["id"], ticket_id=t["ticketId"], action="PURGE",
                                     actor=actor, before=snapshot(t), after=None)
            conn.commit()
            return len(rows)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def run_escalation(self, run_time, days, actor):
        """The batch validation rule as ONE transaction: count, flag, write history, log the run."""
        run_id = str(uuid.uuid4())
        cutoff = escalation.cutoff(run_time, days)
        conn = self._connect()
        try:
            cur = conn.cursor()
            with sql_dependency("SELECT", "dbo.ChangeTickets"):
                evaluated = cur.execute("SELECT COUNT(*) FROM dbo.ChangeTickets").fetchone()[0]
            # Set-based UPDATE: only rows that meet the condition are touched. OUTPUT returns
            # exactly the rows that changed, so updatedCount can't drift from what really happened.
            with sql_dependency("UPDATE", "dbo.ChangeTickets"):
                rows = cur.execute(
                    f"""UPDATE dbo.ChangeTickets
                        SET Escalated = 1, EscalatedOn = ?, EscalationRunId = ?, UpdatedAt = ?, UpdatedBy = ?
                        OUTPUT {_output_cols('inserted')}
                        WHERE ControlResult = 'Exception' AND Escalated = 0 AND DeployedAt < ?""",
                    _to_utc_naive(run_time), run_id, _to_utc_naive(run_time), actor.name, _to_utc_naive(cutoff),
                ).fetchall()
            changed = [_row_to_ticket(r) for r in rows]
            for t in changed:
                self._history_insert(
                    cur, ticket_db_id=t["id"], ticket_id=t["ticketId"], action="ESCALATE", actor=actor,
                    before={"escalated": False, "escalatedOn": None, "escalationRunId": None},
                    after={"escalated": True, "escalatedOn": snapshot(t)["escalatedOn"], "escalationRunId": run_id},
                    run_id=run_id)
            with sql_dependency("INSERT", "dbo.ValidationRuns"):
                cur.execute(
                    """INSERT INTO dbo.ValidationRuns
                       (RunId, RunAt, RuleName, ThresholdDays, EvaluatedCount, UpdatedCount, Actor, ActorRole, OperationId)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    run_id, _to_utc_naive(run_time), escalation.RULE_NAME, days, evaluated, len(changed),
                    actor.name, actor.role, actor.operation_id)
            conn.commit()
            return {"runId": run_id, "evaluatedCount": evaluated, "updatedCount": len(changed), "changed": changed}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _output_cols(prefix):
    return ", ".join(f"{prefix}.{c.strip()}" for c in SELECT_COLUMNS.replace("\n", " ").split(","))

# ======================================================================================
# In-memory implementation (unit tests only)
# ======================================================================================

class InMemoryRepository:
    def __init__(self):
        self.tickets = {}
        self.history_rows = []
        self.runs = []

    def _log(self, ticket_db_id, ticket_id, action, actor, before, after, run_id=None):
        self.history_rows.append({
            "historyId": len(self.history_rows) + 1, "ticketDbId": ticket_db_id, "ticketId": ticket_id,
            "action": action, "actor": actor.name, "actorRole": actor.role, "occurredAt": utc_now(),
            "operationId": actor.operation_id, "validationRunId": run_id,
            "changedFields": changed_fields(before, after), "before": before, "after": after})

    def _key_taken(self, ticket_id, except_id=None):
        return any(t["ticketId"].upper() == ticket_id.upper() and t["id"] != except_id
                   for t in self.tickets.values())

    def list(self, result=None, escalated=None, system=None):
        out = list(self.tickets.values())
        if result:
            out = [t for t in out if t["controlResult"].lower() == result.lower()]
        if escalated is not None:
            out = [t for t in out if t["escalated"] == escalated]
        if system:
            out = [t for t in out if t["system"].lower() == system.lower()]
        return [dict(t) for t in out]

    def get(self, ticket_db_id):
        t = self.tickets.get(ticket_db_id)
        return dict(t) if t else None

    def history(self, ticket_db_id):
        return [{k: v for k, v in h.items() if k != "ticketDbId"}
                for h in self.history_rows if h["ticketDbId"] == ticket_db_id]

    def create(self, ticket, actor):
        if self._key_taken(ticket["ticketId"]):
            raise DuplicateTicket(ticket["ticketId"])
        now = utc_now()
        new = {"id": str(uuid.uuid4()), **ticket, "checksApplied": CHECKS_APPLIED, "rulesVersion": RULES_VERSION,
               "escalated": False, "escalatedOn": None, "escalationRunId": None,
               "createdAt": now, "createdBy": actor.name, "updatedAt": now, "updatedBy": actor.name}
        self.tickets[new["id"]] = new
        self._log(new["id"], new["ticketId"], "CREATE", actor, None, snapshot(new))
        return dict(new)

    def update(self, ticket_db_id, ticket, actor):
        existing = self.tickets.get(ticket_db_id)
        if not existing:
            return None
        if self._key_taken(ticket["ticketId"], except_id=ticket_db_id):
            raise DuplicateTicket(ticket["ticketId"])
        updated = {**existing, **ticket, "rulesVersion": RULES_VERSION, "updatedAt": utc_now(),
                   "updatedBy": actor.name}
        if ticket["controlResult"] == "Compliant":
            updated.update({"escalated": False, "escalatedOn": None, "escalationRunId": None})
        self.tickets[ticket_db_id] = updated
        self._log(ticket_db_id, updated["ticketId"], "UPDATE", actor, snapshot(existing), snapshot(updated))
        return dict(updated)

    def delete(self, ticket_db_id, actor):
        t = self.tickets.pop(ticket_db_id, None)
        if t:
            self._log(ticket_db_id, t["ticketId"], "DELETE", actor, snapshot(t), None)
        return t

    def purge(self, actor):
        count = len(self.tickets)
        for t in list(self.tickets.values()):
            self._log(t["id"], t["ticketId"], "PURGE", actor, snapshot(t), None)
        self.tickets.clear()
        return count

    def run_escalation(self, run_time, days, actor):
        run_id = str(uuid.uuid4())
        changed = []
        for t in self.tickets.values():
            if escalation.is_escalation_due(t, run_time, days):
                t.update({"escalated": True, "escalatedOn": run_time, "escalationRunId": run_id,
                          "updatedAt": run_time, "updatedBy": actor.name})
                self._log(t["id"], t["ticketId"], "ESCALATE", actor,
                          {"escalated": False, "escalatedOn": None, "escalationRunId": None},
                          {"escalated": True, "escalatedOn": snapshot(t)["escalatedOn"], "escalationRunId": run_id},
                          run_id)
                changed.append(dict(t))
        self.runs.append({"runId": run_id, "evaluatedCount": len(self.tickets), "updatedCount": len(changed)})
        return {"runId": run_id, "evaluatedCount": len(self.tickets), "updatedCount": len(changed), "changed": changed}