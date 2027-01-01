# app/observability/telemetry.py

from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _format_labels(labels: Optional[Dict[str, Any]]) -> Tuple[Tuple[str, str], ...]:
    if not labels:
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in labels.items()))


def _prom_labels(label_tuple: Tuple[Tuple[str, str], ...]) -> str:
    if not label_tuple:
        return ""
    parts = []
    for k, v in label_tuple:
        escaped = v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        parts.append(f'{k}="{escaped}"')
    return "{" + ",".join(parts) + "}"


def _sanitize_prom_name(name: str) -> str:
    sanitized = re.sub(r"[^a-zA-Z0-9_:]", "_", name)
    if not sanitized or not re.match(r"^[a-zA-Z_:]", sanitized):
        sanitized = f"_{sanitized}"
    return sanitized


def _metric_key_str(name: str, label_tuple: Tuple[Tuple[str, str], ...]) -> str:
    if not label_tuple:
        return name
    joined = ",".join(f"{k}={v}" for k, v in label_tuple)
    return f"{name}[{joined}]"


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 3)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 3)


@dataclass
class Span:
    trace_id: str
    span_id: str
    operation: str
    stage: Optional[str] = None
    workspace_id: Optional[str] = None
    parent_span_id: Optional[str] = None
    start_time_utc: str = field(default_factory=_utc_iso)
    end_time_utc: Optional[str] = None
    duration_ms: Optional[float] = None
    status: str = "in_progress"
    error: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "operation": self.operation,
            "stage": self.stage,
            "workspace_id": self.workspace_id,
            "start_time_utc": self.start_time_utc,
            "end_time_utc": self.end_time_utc,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "error": self.error,
            "attributes": dict(self.attributes),
        }


class ObservabilityManager:
    """
    Thread-safe in-process observability registry for VAJRA:
    - Counters, gauges, and bounded latency histograms (p50/p95/p99)
    - Distributed-style trace spans for HTTP requests and pipeline stages
    - Structured JSON event log ring buffer
    - Prometheus text exposition and JSON snapshot endpoints
    """

    def __init__(self, max_traces: int = 500, max_logs: int = 500, max_hist_samples: int = 1000):
        self._lock = threading.RLock()
        self._started_at = time.monotonic()
        self._started_utc = _utc_iso()
        self._max_traces = max_traces
        self._max_logs = max_logs
        self._max_hist_samples = max_hist_samples

        self._counters: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}
        self._gauges: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}
        self._histograms: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], Deque[float]] = {}
        self._hist_totals: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], Tuple[int, float]] = {}

        self._traces: Deque[Span] = deque(maxlen=max_traces)
        self._logs: Deque[Dict[str, Any]] = deque(maxlen=max_logs)
        self._py_logger = logging.getLogger("vajra.observability")

    def reset(self) -> None:
        with self._lock:
            self._started_at = time.monotonic()
            self._started_utc = _utc_iso()
            self._counters.clear()
            self._gauges.clear()
            self._histograms.clear()
            self._hist_totals.clear()
            self._traces.clear()
            self._logs.clear()

    def increment(self, name: str, value: float = 1.0, labels: Optional[Dict[str, Any]] = None) -> None:
        key = (name, _format_labels(labels))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + value

    def set_gauge(self, name: str, value: float, labels: Optional[Dict[str, Any]] = None) -> None:
        key = (name, _format_labels(labels))
        with self._lock:
            self._gauges[key] = float(value)

    def observe(self, name: str, value: float, labels: Optional[Dict[str, Any]] = None) -> None:
        key = (name, _format_labels(labels))
        val = float(value)
        with self._lock:
            buf = self._histograms.get(key)
            if buf is None:
                buf = deque(maxlen=self._max_hist_samples)
                self._histograms[key] = buf
            buf.append(val)
            count, total = self._hist_totals.get(key, (0, 0.0))
            self._hist_totals[key] = (count + 1, total + val)

    def start_span(
        self,
        operation: str,
        stage: Optional[str] = None,
        workspace_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Span, float]:
        span = Span(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            parent_span_id=parent_span_id,
            operation=operation,
            stage=stage,
            workspace_id=workspace_id,
            attributes=dict(attributes or {}),
        )
        return span, time.perf_counter()

    def finish_span(
        self,
        span: Span,
        start_perf: float,
        status: str = "ok",
        error: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> Span:
        duration_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
        span.end_time_utc = _utc_iso()
        span.duration_ms = duration_ms
        span.status = status
        span.error = error
        if attributes:
            span.attributes.update(attributes)

        with self._lock:
            self._traces.append(span)

        labels = {"operation": span.operation}
        if span.stage:
            labels["stage"] = span.stage
        self.observe("vajra_span_duration_ms", duration_ms, labels=labels)
        if status == "error":
            self.increment("vajra_span_errors_total", labels=labels)
        return span

    @contextmanager
    def trace(
        self,
        operation: str,
        stage: Optional[str] = None,
        workspace_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> Iterator[Span]:
        span, start_perf = self.start_span(
            operation=operation,
            stage=stage,
            workspace_id=workspace_id,
            parent_span_id=parent_span_id,
            trace_id=trace_id,
            attributes=attributes,
        )
        try:
            yield span
        except Exception as exc:
            self.finish_span(span, start_perf, status="error", error=f"{type(exc).__name__}: {exc}")
            raise
        else:
            self.finish_span(span, start_perf, status="ok")

    def log_event(
        self,
        level: str,
        message: str,
        logger_name: str = "vajra",
        trace_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        **extra: Any,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "timestamp": _utc_iso(),
            "level": level.upper(),
            "logger": logger_name,
            "message": message,
        }
        if trace_id:
            entry["trace_id"] = trace_id
        if workspace_id:
            entry["workspace_id"] = workspace_id
        if extra:
            entry["extra"] = extra

        with self._lock:
            self._logs.append(entry)

        py_level = getattr(logging, level.upper(), logging.INFO)
        self._py_logger.log(py_level, json.dumps(entry, default=str))
        return entry

    def get_traces(
        self,
        workspace_id: Optional[str] = None,
        stage: Optional[str] = None,
        operation: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._traces)
        if workspace_id is not None:
            items = [s for s in items if s.workspace_id == workspace_id]
        if stage is not None:
            items = [s for s in items if s.stage == stage]
        if operation is not None:
            items = [s for s in items if s.operation == operation]
        if limit > 0:
            items = items[-limit:]
        return [s.to_dict() for s in reversed(items)]

    def get_logs(
        self,
        level: Optional[str] = None,
        workspace_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._logs)
        if level is not None:
            lvl = level.upper()
            items = [e for e in items if e.get("level") == lvl]
        if workspace_id is not None:
            items = [e for e in items if e.get("workspace_id") == workspace_id]
        if limit > 0:
            items = items[-limit:]
        return list(reversed(items))

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            counters = {
                _metric_key_str(name, lbls): val
                for (name, lbls), val in sorted(self._counters.items())
            }
            gauges = {
                _metric_key_str(name, lbls): val
                for (name, lbls), val in sorted(self._gauges.items())
            }
            histograms: Dict[str, Dict[str, Any]] = {}
            for (name, lbls), buf in sorted(self._histograms.items()):
                vals = sorted(buf)
                total_count, total_sum = self._hist_totals.get((name, lbls), (len(vals), sum(vals)))
                histograms[_metric_key_str(name, lbls)] = {
                    "count": total_count,
                    "window_samples": len(vals),
                    "sum": round(total_sum, 3),
                    "min": round(vals[0], 3) if vals else 0.0,
                    "max": round(vals[-1], 3) if vals else 0.0,
                    "avg": round(total_sum / total_count, 3) if total_count else 0.0,
                    "p50": _percentile(vals, 50),
                    "p95": _percentile(vals, 95),
                    "p99": _percentile(vals, 99),
                }
            trace_count = len(self._traces)
            log_count = len(self._logs)

        return {
            "started_at_utc": self._started_utc,
            "uptime_seconds": round(time.monotonic() - self._started_at, 3),
            "counters": counters,
            "gauges": gauges,
            "histograms": histograms,
            "buffered_traces": trace_count,
            "buffered_logs": log_count,
        }

    def export_prometheus(self) -> str:
        lines: List[str] = []
        with self._lock:
            counters_by_name: Dict[str, List[Tuple[Tuple[Tuple[str, str], ...], float]]] = {}
            for (name, lbls), val in sorted(self._counters.items()):
                counters_by_name.setdefault(name, []).append((lbls, val))

            gauges_by_name: Dict[str, List[Tuple[Tuple[Tuple[str, str], ...], float]]] = {}
            for (name, lbls), val in sorted(self._gauges.items()):
                gauges_by_name.setdefault(name, []).append((lbls, val))

            hist_by_name: Dict[str, List[Tuple[Tuple[Tuple[str, str], ...], Deque[float], Tuple[int, float]]]] = {}
            for (name, lbls), buf in sorted(self._histograms.items()):
                totals = self._hist_totals.get((name, lbls), (len(buf), sum(buf)))
                hist_by_name.setdefault(name, []).append((lbls, buf, totals))

        for name, entries in counters_by_name.items():
            prom_name = _sanitize_prom_name(name)
            lines.append(f"# TYPE {prom_name} counter")
            for lbls, val in entries:
                lines.append(f"{prom_name}{_prom_labels(lbls)} {val}")

        for name, entries in gauges_by_name.items():
            prom_name = _sanitize_prom_name(name)
            lines.append(f"# TYPE {prom_name} gauge")
            for lbls, val in entries:
                lines.append(f"{prom_name}{_prom_labels(lbls)} {val}")

        for name, entries in hist_by_name.items():
            prom_name = _sanitize_prom_name(name)
            lines.append(f"# TYPE {prom_name} summary")
            for lbls, buf, (count, total_sum) in entries:
                vals = sorted(buf)
                for q_label, q_val in (("0.5", 50), ("0.95", 95), ("0.99", 99)):
                    q_lbls = tuple(sorted(list(lbls) + [("quantile", q_label)]))
                    lines.append(f"{prom_name}{_prom_labels(q_lbls)} {_percentile(vals, q_val)}")
                lines.append(f"{prom_name}_sum{_prom_labels(lbls)} {round(total_sum, 3)}")
                lines.append(f"{prom_name}_count{_prom_labels(lbls)} {count}")

        return "\n".join(lines) + ("\n" if lines else "")


_observability_singleton: Optional[ObservabilityManager] = None
_singleton_lock = threading.Lock()


def get_observability() -> ObservabilityManager:
    global _observability_singleton
    if _observability_singleton is None:
        with _singleton_lock:
            if _observability_singleton is None:
                _observability_singleton = ObservabilityManager()
    return _observability_singleton


@contextmanager
def trace_span(
    operation: str,
    stage: Optional[str] = None,
    workspace_id: Optional[str] = None,
    parent_span_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    attributes: Optional[Dict[str, Any]] = None,
) -> Iterator[Span]:
    with get_observability().trace(
        operation=operation,
        stage=stage,
        workspace_id=workspace_id,
        parent_span_id=parent_span_id,
        trace_id=trace_id,
        attributes=attributes,
    ) as span:
        yield span


def log_event(
    level: str,
    message: str,
    logger_name: str = "vajra",
    trace_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    **extra: Any,
) -> Dict[str, Any]:
    return get_observability().log_event(
        level=level,
        message=message,
        logger_name=logger_name,
        trace_id=trace_id,
        workspace_id=workspace_id,
        **extra,
    )
