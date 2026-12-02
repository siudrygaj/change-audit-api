# telemetry.py wires the API into Application Insights (Azure Monitor OpenTelemetry distro).
#
# What it gives us:
#   - Traces   : normal log lines from the "change_auditor" logger.
#   - Custom events : track_event("ValidationCompleted", ...) -> shows in the customEvents table.
#   - Dependencies  : every SQL call is wrapped in a CLIENT span tagged db.system=mssql, so it shows
#                     as a "SQL" dependency. Key Vault calls are tracked automatically by the Azure SDK.
#   - Correlation   : each function invocation continues the trace that the Functions host started
#                     (its traceparent), so the request, its SQL calls, its logs and its custom events
#                     all share one operation_Id. That same id is written into ChangeHistory.
#
# If APPLICATIONINSIGHTS_CONNECTION_STRING is not set (unit tests, offline dev), everything here
# still works; the telemetry just goes nowhere.

import logging
import os
from contextlib import contextmanager

from opentelemetry import trace
from opentelemetry.propagate import extract
from opentelemetry.trace import SpanKind

LOGGER_NAME = "change_auditor"
logger = logging.getLogger(LOGGER_NAME)
logger.setLevel(logging.INFO)

_configured = False


def setup():
    """Turn on Azure Monitor export once per worker process."""
    global _configured
    if _configured:
        return
    _configured = True
    if not os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
        return
    try:
        from azure.monitor.opentelemetry import configure_azure_monitor
        configure_azure_monitor(
            logger_name=LOGGER_NAME,   # only OUR logger is exported (not the SDKs' noisy logs)
            enable_live_metrics=True,  # Live Metrics stream in the portal
        )
        # Our logs are exported by OpenTelemetry; stop them also flowing to the host logger,
        # which would create duplicate trace rows.
        logger.propagate = False
    except Exception:  # never let monitoring break the API
        logging.getLogger(__name__).exception("Azure Monitor setup failed")


tracer = trace.get_tracer(LOGGER_NAME)


def operation_id_from(context):
    """The W3C trace id from the Functions invocation = App Insights operation_Id."""
    try:
        traceparent = context.trace_context.trace_parent  # "00-<trace-id>-<span-id>-01"
        return traceparent.split("-")[1]
    except Exception:
        return None


@contextmanager
def invocation_scope(context, name):
    """Run an endpoint inside a span that continues the host's trace (keeps one operation_Id)."""
    carrier = {}
    try:
        carrier = {"traceparent": context.trace_context.trace_parent,
                   "tracestate": context.trace_context.trace_state or ""}
    except Exception:
        pass
    with tracer.start_as_current_span(name, context=extract(carrier)) as span:
        yield span


@contextmanager
def sql_dependency(operation, target_table):
    """Wrap a SQL call so App Insights records it as a SQL dependency (type SQL, target server|db)."""
    server = os.environ.get("SQL_SERVER", "")
    database = os.environ.get("SQL_DATABASE", "")
    attributes = {
        "db.system": "mssql",
        "db.name": database,
        "db.operation": operation,
        "db.statement": f"{operation} {target_table}",  # a label, never the values (no PII / keys)
        "server.address": server,
        "server.port": 1433,
    }
    with tracer.start_as_current_span(f"SQL {operation} {target_table}", kind=SpanKind.CLIENT,
                                      attributes=attributes) as span:
        yield span


def track_event(name, **properties):
    """Send an Application Insights custom event. Property values must be simple (str/int/float/bool)."""
    clean = {k: v for k, v in properties.items() if isinstance(v, (str, int, float, bool))}
    logger.info(name, extra={"microsoft.custom_event.name": name, **clean})