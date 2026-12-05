# Change Auditor API — Final Project

An Azure Functions REST API (Python) that stores IT change tickets in **Azure SQL Database**, audits each one against
ITGC change-management controls, and **escalates aging control exceptions** in a batch run started by an **Azure Logic App**.
API keys live in **Azure Key Vault**, and everything is monitored in **Application Insights** and a custom **Azure Dashboard**.

CS-432 / CY-421 Cloud Computing, Fall 2026, Jakob Siudryga. The repository is **private**; the instructor is a collaborator. It holds no secrets: key values exist only in Key Vault.

| | |
|---|---|
| **Base URL** | `https://rg-change-auditor-gpgng8c8hjhmdsb6.centralus-01.azurewebsites.net/api` |
| **Auth header** | `X-API-Key: <role key>` (every endpoint) |
| **Storage** | Azure SQL Database (`dbo.ChangeTickets`, `dbo.ChangeHistory`, `dbo.ValidationRuns`) |
| **Work items** | [Azure DevOps: change-auditor-api](https://dev.azure.com/siudrygaj/change-auditor-api) |
| **Validation** | `PATCH /api/changes/validate`, run daily (and on demand) by Logic App `la-change-auditor-validate` |
| **Dashboard** | [FinalProject-JakobSiudryga](https://portal.azure.com/#@mail.sacredheart.edu/dashboard/arm/subscriptions/2c2b4ff8-a8be-4bf9-9844-ca95c56eced6/resourcegroups/rg-change-auditor/providers/microsoft.portal/dashboards/c2c617c3-34f6-4f6d-b7db-2ff2c5057b28) (shared, read-only) |

---

## Architecture

```mermaid
flowchart LR
    B[Bruno / analyst] -- "HTTPS + X-API-Key" --> FA[Function App<br/>rg-change-auditor<br/>Python 3.12, Flex Consumption]
    LA[Logic App<br/>la-change-auditor-validate<br/>daily 8:00 AM ET] -- "managed identity: get api-key-automation" --> KV[(Key Vault<br/>kv-change-auditor-jakob)]
    LA -- "PATCH /changes/validate" --> FA
    LA -- "success / failure email" --> MAIL[Outlook]
    FA -- "managed identity: read role keys" --> KV
    FA -- "managed identity (Entra token)" --> SQL[(Azure SQL<br/>sqldb-change-auditor)]
    FA -- "requests, custom events, SQL dependencies" --> AI[Application Insights<br/>rgchangeauditor]
    AI --> D[Azure Dashboard<br/>FinalProject-JakobSiudryga]
```

**No passwords or connection strings anywhere.** The Function App and the Logic App each use a system-assigned
managed identity. The API reads Key Vault and connects to SQL with `DefaultAzureCredential`.

## Project layout

| Path | What it is |
|---|---|
| `function_app.py` | HTTP endpoints and the shared auth → role → handler → error pipeline |
| `rules.py` | The 4 ITGC audit rules (SoD, self-approval, unauthorized, untested) |
| `escalation.py` | The batch validation rule used by `/validate` |
| `repository.py` | Azure SQL persistence: atomic uniqueness, transactions, change history (plus an in-memory version for tests) |
| `auth.py` | Role-based API keys loaded from Key Vault, with caching and rotation support |
| `telemetry.py` | Application Insights: custom events, SQL dependency spans, correlation |
| `sql/01-schema.sql` | Tables, constraints and indexes |
| `sql/02-grant-app-access.sql` | Least-privilege grants for the app identity (history is append-only) |
| `tests/` | 33 unit tests (in-memory repository, no Azure needed) |
| `bruno/` | 32-request API test collection + 2-step persistence test |
| `host.json`, `requirements.txt`, `local.settings.example.json` | Functions host config, dependencies, settings template (placeholders, no secrets) |

## Deployment (how this project was deployed)

Resources were created in the Azure portal in resource group `rg-change-auditor` (Central US), all tagged
`project`, `owner`, `course`, `environment`.

1. **Function App** `rg-change-auditor` (Flex Consumption, Python 3.12): turn on the system-assigned identity.
   Scale: max 10 instances, 0 always-ready.
2. **Azure SQL** server `sql-change-auditor-jakob` (Entra-only auth) and serverless database `sqldb-change-auditor`
   (free offer). In the **Query editor** run `sql/01-schema.sql`, then `sql/02-grant-app-access.sql`.
3. **Key Vault** `kv-change-auditor-jakob` (RBAC). Give yourself *Key Vault Secrets Officer* and the Function App
   identity *Key Vault Secrets User*. Generate the keys straight into the vault, never printing them:
   ```bash
   for role in analyst automation admin; do
     az keyvault secret set --vault-name kv-change-auditor-jakob --name "api-key-$role" \
       --value "$(openssl rand -hex 32)" --query name -o tsv
   done
   ```
4. **App settings** (table below), then deploy the code:
   ```bash
   func azure functionapp publish rg-change-auditor
   ```
5. **Logic App** `la-change-auditor-validate` (Consumption): system-assigned identity with *Key Vault Secrets User*
   on the single secret `api-key-automation`. Workflow: Recurrence → Get secret (managed identity, secure
   inputs/outputs) → HTTP PATCH `/api/changes/validate` (secure inputs) → Parse JSON → success email, plus a
   parallel failure email that runs after HTTP *has failed* or *has timed out*.
6. **Monitoring:** Application Insights `rgchangeauditor`; shared dashboard `FinalProject-JakobSiudryga`.

### Run locally (optional)
```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt pytest
python -m pytest -q                                   # unit tests, no Azure needed
cp local.settings.example.json local.settings.json    # never commit local.settings.json
func start                                            # uses your az login identity for Key Vault + SQL
```

### App settings (no secrets)
| Setting | Value | Purpose |
|---|---|---|
| `KEY_VAULT_URI` | `https://kv-change-auditor-jakob.vault.azure.net/` | Where the role keys live |
| `SQL_SERVER` / `SQL_DATABASE` | `sql-change-auditor-jakob.database.windows.net` / `sqldb-change-auditor` | Database |
| `ESCALATION_DAYS` | `30` | Validation threshold |
| `KEY_CACHE_SECONDS` | `300` | How long keys are cached before re-reading Key Vault |
| `ALLOW_PURGE` | `false` | Purge is disabled unless explicitly turned on for testing |

---

## API reference

### Authentication and roles
Every request needs `X-API-Key`. There are three keys, one per role, stored in Key Vault as
`api-key-analyst`, `api-key-automation` and `api-key-admin`.

| Endpoint | analyst | automation (Logic App) | admin |
|---|:-:|:-:|:-:|
| `GET` endpoints | ✅ | ✅ | ✅ |
| `POST`, `PUT /changes` | ✅ | ❌ | ✅ |
| `DELETE /changes/{id}` | ❌ | ❌ | ✅ |
| `PATCH /changes/validate` | ❌ | ✅ | ✅ |
| `DELETE /changes` (purge) | ❌ | ❌ | ✅ only if `ALLOW_PURGE=true` |

### Status codes
| Code | When |
|---|---|
| 200 / 201 | Success / created |
| 400 | Invalid JSON, missing fields, bad types, bad ticket format, timestamp without a zone or in the future |
| 401 | `X-API-Key` missing or not a valid key |
| 403 | Valid key, but its role may not do this (or purge is disabled) |
| 404 | Unknown ticket id |
| 409 | `ticketId` already exists (enforced by a SQL UNIQUE constraint) |
| 500 | Unexpected error. The response includes `operationId` to find it in App Insights |
| 503 | Key Vault or SQL temporarily unavailable (e.g. the database resuming from auto-pause). Retry |

Errors always look like `{"error": "...", "details": ["..."], "operationId": "..."}`.

### Ticket fields
| Field | Type | Set by | Notes |
|---|---|---|---|
| `id` | GUID | server | Stable id used in URLs |
| `ticketId` | string | client | `CHG-` + 4–10 digits; trimmed and upper-cased; unique |
| `system`, `description` | string | client | Trimmed, whitespace collapsed |
| `approvedBy`, `developedBy`, `deployedBy` | string | client | Compared after normalizing whitespace and case |
| `approvedAt`, `deployedAt` | ISO 8601 timestamp **with zone** | client | e.g. `2026-10-05T14:30:00Z`; not in the future |
| `tested` | boolean | client | |
| `controlResult` | `Compliant` \| `Exception` | server | Result of the checks in `checksApplied` |
| `riskRating` | `Low` \| `Medium` \| `High` | server | Worst severity found |
| `exceptions` | array | server | `{code, severity, reason}` per failed rule |
| `checksApplied`, `rulesVersion` | array, string | server | Which rule set produced the result |
| `escalated`, `escalatedOn`, `escalationRunId` | bool, timestamp, GUID | server | Set by `/validate` |
| `createdAt/By`, `updatedAt/By` | timestamp, string | server | `By` = the role key used |

> **What "Compliant" means:** the ticket passed the four automated checks, which are applied to the fields
> the client submitted. It is not proof the change was controlled. Stronger assurance would need verified
> identities, approval records pulled from the source system, and test evidence (see Limitations).

### Endpoints

| Method | Route | Purpose | Success |
|---|---|---|---|
| POST | `/changes` | Create and audit a ticket | 201 + ticket |
| GET | `/changes` | List tickets. Filters: `?result=Exception`, `?escalated=true`, `?system=SAP ECC` | 200 + array |
| GET | `/changes/{id}` | Get one ticket | 200 + ticket |
| GET | `/changes/{id}/history` | Who changed what and when (survives delete) | 200 + array |
| PUT | `/changes/{id}` | Replace client fields, re-audit; clears escalation if now Compliant | 200 + ticket |
| DELETE | `/changes/{id}` | Delete a ticket (admin); a DELETE history row is kept | 200 |
| PATCH | `/changes/validate` | Batch validation (below) | 200 + summary |
| DELETE | `/changes` | Purge all (admin, only if `ALLOW_PURGE=true`) | 200 |
| GET | `/counts` | Totals, by risk, by exception, exceptions by system, open exceptions by age | 200 |

Example create body:
```json
{
  "ticketId": "CHG-10002",
  "system": "SAP ECC",
  "description": "Update vendor payment approval workflow",
  "approvedBy": "msmith",
  "developedBy": "akumar",
  "deployedBy": "akumar",
  "approvedAt": "2026-10-20T15:00:00Z",
  "deployedAt": "2026-10-20T09:00:00Z",
  "tested": false
}
```

### Batch validation: `PATCH /api/changes/validate`
**Rule: escalate aging control exceptions.**
- **Condition:** `controlResult = "Exception"` **and** `escalated = false` **and** `deployedAt` is more than
  `ESCALATION_DAYS` (30) days before the run.
- **Change:** `escalated → true`, `escalatedOn → run timestamp`, `escalationRunId → run id`. An `ESCALATE` row is
  written to `ChangeHistory`, and the run itself is written to `ValidationRuns`, in the same transaction.
- **Records that don't meet the condition are not touched.** Compliant tickets, exceptions 30 days old or newer, and
  tickets that are already escalated all stay as they are.
- **Why:** an open audit finding a month after go-live is past a typical remediation window and goes to management.
  Fixing the ticket with `PUT` (so it re-audits as Compliant) clears the escalation.

Example response:
```json
{
  "updatedCount": 1,
  "timestamp": "2026-12-02T13:00:00Z",
  "evaluatedCount": 7,
  "runId": "b7e1c7d4-3f0a-4a8e-9d55-0f3e2c9f1a20",
  "rule": "Escalate tickets whose controlResult is Exception, are not already escalated, and were deployed more than 30 days before the validation run.",
  "updatedTicketIds": ["CHG-30001"]
}
```
`updatedCount` is the number of records **this run changed**. It comes from the SQL `UPDATE … OUTPUT` clause,
so it always matches the rows that were really written. A second run right after returns `0`, which is a valid outcome.

---

## Testing
- **Unit tests:** `python -m pytest -q` runs 33 tests covering auth/roles, rules, normalization, timestamps, the
  validation scenario, history, purge and counts.
- **Bruno:** open `bruno/`, pick the `azure` environment, fill the secret variables `analystKey`, `automationKey`
  and `adminKey` (stored only on your machine), then run the collection with a 1000 ms delay.
  `bruno/persistence/` holds the restart test (create → restart the Function App → get the same ticket).

## Governance features
- **API key management:** three role keys in Key Vault, read with managed identity. To rotate, add a new secret
  version; the Logic App reads it on its next run and the API within 5 minutes, with no redeploy or workflow edit.
- **Least privilege:** the Logic App identity can read only `api-key-automation`, and that key can only read and
  validate. The app's SQL user is denied UPDATE and DELETE on the history tables. The instructor has Reader.
- **Audit trail:** `ChangeHistory` records actor, role, time, before/after and the App Insights `operationId`.
- **Diagnostic logging:** custom events for every write, validation and purge attempt; SQL dependency telemetry.
- **Version control:** one commit per feature on branch `final-project`; work items in Azure DevOps.

## Known limitations / future work
- Alert rules (API failures, purge executed) and Azure Policy assignments are planned, not yet configured.
- History identifies **which role key** made a change, not a named person. Per-user identity would need Microsoft
  Entra ID sign-in in front of the API.
- Audit inputs are client-supplied. A production version would pull approvals and test evidence from the source
  ticketing and CI/CD systems.
- The serverless database auto-pauses, so the first call after idle can return 503 for up to a minute.
