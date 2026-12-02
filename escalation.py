# escalation.py is the batch validation rule behind PATCH /api/changes/validate.
#
# THE RULE (Escalate aging control exceptions)
#   Condition : controlResult == "Exception"  AND  escalated == false
#               AND deployedAt is more than ESCALATION_DAYS (default 30) days before the run time.
#   Change    : escalated -> true, escalatedOn -> run timestamp, escalationRunId -> run id.
#   Otherwise : the record is left exactly as it was (no field changes, not counted).
#
# Why it makes sense for change tickets: in an ITGC audit, a control exception is a finding that
# has to be remediated. A finding still open a month after the change hit production is "aging"
# and gets escalated to management. Fixing the ticket through PUT re-runs the audit; if it comes
# back Compliant, the escalation is cleared (the history table keeps the record that it happened).

import os
from datetime import datetime, timedelta

RULE_NAME = "ESCALATE_AGING_EXCEPTIONS"


def threshold_days():
    """Days an exception may stay open after deployment before it is escalated."""
    try:
        return max(0, int(os.environ.get("ESCALATION_DAYS", "30")))
    except ValueError:
        return 30


def rule_description(days):
    return (f"Escalate tickets whose controlResult is Exception, are not already escalated, "
            f"and were deployed more than {days} days before the validation run.")


def cutoff(run_time: datetime, days: int) -> datetime:
    """Tickets deployed strictly before this moment are old enough to escalate."""
    return run_time - timedelta(days=days)


def is_escalation_due(ticket, run_time: datetime, days: int) -> bool:
    """True if this ticket meets the escalation condition at run_time."""
    return (ticket["controlResult"] == "Exception"
            and not ticket.get("escalated", False)
            and ticket["deployedAt"] < cutoff(run_time, days))