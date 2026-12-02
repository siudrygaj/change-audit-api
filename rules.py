# rules.py is the audit part of the project.
# It tests each change ticket against ITGC change-management controls, which are the same checks
# an IT auditor performs by hand. It knows nothing about HTTP or the database, so the rules can
# change without touching an endpoint.
#
# Final-project changes (from midterm feedback):
#   - Names are compared after normalizing whitespace and case, so "  JSmith " == "jsmith".
#   - Approval and deployment are full timestamps, so a same-day deploy that happened
#     BEFORE the approval is still caught as UNAUTHORIZED.
#   - "Compliant" means "passed the checks listed in CHECKS_APPLIED for RULES_VERSION".
#     It is not a guarantee: the rules only see the fields the client submitted.

from datetime import datetime

# Bump this whenever a rule is added or changed. Every stored ticket records the version it was
# audited under, so a reviewer can tie a result back to the exact rule set (and Git commit).
RULES_VERSION = "2026.12-final"

# The lookup table of every rule: code -> (severity, plain-English reason)
RULES = {
    "SOD_VIOLATION": ("High", "The same person developed and deployed the change."),
    "SELF_APPROVAL": ("High", "The developer approved their own change."),
    "UNAUTHORIZED": ("High", "The change was deployed before it was approved."),
    "UNTESTED": ("Medium", "There is no evidence that the change was tested."),
}

CHECKS_APPLIED = list(RULES)


def normalize_text(value):
    """Trim the ends and collapse inner runs of whitespace: '  Jakob   S ' -> 'Jakob S'."""
    return " ".join(str(value).split())


def same_person(a, b):
    """Compare two names after normalizing whitespace and ignoring case."""
    return normalize_text(a).casefold() == normalize_text(b).casefold()


def audit_change(ticket):
    """Run every rule on one ticket. Returns (control_result, risk_rating, exceptions).

    The ticket must already be validated: approvedAt / deployedAt are timezone-aware datetimes.
    """
    found = []  # codes of the rules this ticket fails

    # Rule 1: Segregation of duties - the developer must not deploy their own change
    if same_person(ticket["developedBy"], ticket["deployedBy"]):
        found.append("SOD_VIOLATION")

    # Rule 2: No self-approval - the developer must not approve their own change
    if same_person(ticket["developedBy"], ticket["approvedBy"]):
        found.append("SELF_APPROVAL")

    # Rule 3: Authorization - the change must be approved BEFORE it is deployed.
    # Comparing full timestamps (not dates) catches "deployed at 9:00, approved at 15:00 the same day".
    approved_at: datetime = ticket["approvedAt"]
    deployed_at: datetime = ticket["deployedAt"]
    if deployed_at < approved_at:
        found.append("UNAUTHORIZED")

    # Rule 4: There must be evidence the change was tested before deployment
    if not ticket["tested"]:
        found.append("UNTESTED")

    # Turn each code into a full finding with a severity and a reason
    exceptions = [{"code": code, "severity": RULES[code][0], "reason": RULES[code][1]}
                  for code in found]

    # Overall risk = the worst severity found (no exceptions -> Low)
    severities = {e["severity"] for e in exceptions}
    if "High" in severities:
        risk_rating = "High"
    elif "Medium" in severities:
        risk_rating = "Medium"
    else:
        risk_rating = "Low"

    # Any exception at all means the ticket failed the control test
    control_result = "Exception" if exceptions else "Compliant"
    return control_result, risk_rating, exceptions