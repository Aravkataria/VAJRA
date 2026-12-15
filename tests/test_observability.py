# tests/test_observability.py

from fastapi.testclient import TestClient

from app.api import app
from app.observability.telemetry import ObservabilityManager, get_observability, trace_span


def test_observability_counters_gauges_histograms():
    mgr = ObservabilityManager()
    mgr.increment("requests", labels={"route": "/health"})
    mgr.increment("requests", value=2, labels={"route": "/health"})
    mgr.set_gauge("active_workers", 3)

    for v in (10.0, 20.0, 30.0, 40.0, 100.0):
        mgr.observe("latency_ms", v, labels={"stage": "scan"})

    snap = mgr.snapshot()
    assert snap["counters"]["requests[route=/health]"] == 3.0
    assert snap["gauges"]["active_workers"] == 3.0

    hist = snap["histograms"]["latency_ms[stage=scan]"]
    assert hist["count"] == 5
    assert hist["min"] == 10.0
    assert hist["max"] == 100.0
    assert hist["avg"] == 40.0
    assert hist["p50"] == 30.0
    assert hist["p95"] > 80.0


def test_observability_spans_and_error_capture():
    mgr = ObservabilityManager()
    with mgr.trace("op.ok", stage="s1", workspace_id="ws-1") as s:
        s.attributes["items"] = 4

    try:
        with mgr.trace("op.fail", stage="s2", workspace_id="ws-1"):
            raise RuntimeError("boom")
    except RuntimeError:
        pass

    traces = mgr.get_traces(workspace_id="ws-1", limit=10)
    assert len(traces) == 2
    assert traces[0]["operation"] == "op.fail"
    assert traces[0]["status"] == "error"
    assert "RuntimeError: boom" in traces[0]["error"]
    assert traces[1]["operation"] == "op.ok"
    assert traces[1]["status"] == "ok"
    assert traces[1]["attributes"]["items"] == 4


def test_observability_prometheus_export():
    mgr = ObservabilityManager()
    mgr.increment("vajra_test_counter", labels={"env": "ci"})
    mgr.increment("vajra.dot-metric")
    mgr.set_gauge("vajra_test_gauge", 7.5)
    mgr.observe("vajra_test_hist", 12.5, labels={"op": "scan"})

    prom = mgr.export_prometheus()
    assert "# TYPE vajra_test_counter counter" in prom
    assert 'vajra_test_counter{env="ci"} 1.0' in prom
    assert "# TYPE vajra_dot_metric counter" in prom
    assert "vajra_dot_metric 1.0" in prom
    assert "# TYPE vajra_test_gauge gauge" in prom
    assert "vajra_test_gauge 7.5" in prom
    assert "# TYPE vajra_test_hist summary" in prom
    assert 'vajra_test_hist_count{op="scan"} 1' in prom


def test_api_observability_endpoints():
    obs = get_observability()
    obs.reset()

    with TestClient(app) as client:
        res = client.get("/health", headers={"X-Trace-Id": "trace-abc-123"})
        assert res.status_code == 200
        assert res.headers.get("X-Trace-Id") == "trace-abc-123"

        with trace_span("test.span", stage="unit", workspace_id="ws-obs"):
            obs.log_event("INFO", "Test observability log", workspace_id="ws-obs")

        metrics_res = client.get("/api/observability/metrics")
        assert metrics_res.status_code == 200
        metrics_data = metrics_res.json()
        assert "counters" in metrics_data
        assert "histograms" in metrics_data

        prom_res = client.get("/api/observability/metrics/prometheus")
        assert prom_res.status_code == 200
        assert "vajra_http_requests_total" in prom_res.text

        traces_res = client.get("/api/observability/traces?workspace_id=ws-obs")
        assert traces_res.status_code == 200
        assert traces_res.json()["count"] >= 1

        logs_res = client.get("/api/observability/logs?workspace_id=ws-obs")
        assert logs_res.status_code == 200
        assert logs_res.json()["count"] >= 1
