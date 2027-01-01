# app/observability/__init__.py

"""
VAJRA Observability package: structured tracing, metrics, logs, and Prometheus export.
"""

from app.observability.telemetry import (
    ObservabilityManager,
    Span,
    get_observability,
    log_event,
    trace_span,
)

__all__ = [
    "ObservabilityManager",
    "Span",
    "get_observability",
    "log_event",
    "trace_span",
]
