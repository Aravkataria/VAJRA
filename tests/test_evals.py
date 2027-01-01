# tests/test_evals.py

from fastapi.testclient import TestClient

from app.api import app
from app.evals.runner import (
    EvalThresholds,
    _matches_expected_vuln,
    compare_eval_reports,
    evaluate_thresholds,
    run_all_evals,
    run_repair_eval,
    run_router_eval,
    save_eval_report,
)


def test_vuln_type_matching():
    assert _matches_expected_vuln("command_injection", ["unsafe-eval"]) is True
    assert _matches_expected_vuln("sql_injection", ["hardcoded-credential"]) is False


def test_repair_eval_suite_metrics_and_false_positives():
    res = run_repair_eval()
    assert res["positive_cases"] == 10
    assert res["negative_cases"] == 4
    assert res["detection_recall"] >= 0.85
    assert res["false_positive_rate"] == 0.0
    assert res["repaired_count"] >= 1
    assert res["verification_pass_rate"] == 1.0


def test_router_eval_suite_accuracy():
    res = run_router_eval()
    assert res["total_cases"] >= 7
    assert res["accuracy"] == 1.0


def test_eval_thresholds_and_comparison(tmp_path):
    report = run_all_evals(suite="all")
    assert report.passed is True
    assert report.gate_failures == []

    out = save_eval_report(report, tmp_path / "eval_report.json")
    assert out.exists()

    strict_failures = evaluate_thresholds(
        repair_results={"detection_recall": 0.5, "false_positive_rate": 0.4, "repair_rate": 0.0, "verification_pass_rate": 0.5},
        router_results={"accuracy": 0.5},
        thresholds=EvalThresholds(),
    )
    assert len(strict_failures) == 5

    cur = report.to_dict()
    worse = {
        "repair_results": {
            "detection_recall": 0.5,
            "repair_rate": 0.0,
            "verification_pass_rate": 0.5,
            "false_positive_rate": 0.3,
        },
        "router_results": {"accuracy": 0.5},
    }
    cmp_res = compare_eval_reports(worse, cur)
    assert cmp_res["has_regressions"] is True
    assert len(cmp_res["regressions"]) == 5


def test_api_evals_endpoints():
    with TestClient(app) as client:
        run_res = client.post("/api/evals/run", json={"suite": "router"})
        assert run_res.status_code == 200
        body = run_res.json()
        assert body["suite"] == "router"
        assert body["passed"] is True
        assert body["summary"]["router"]["accuracy"] == 1.0

        latest_res = client.get("/api/evals/latest")
        assert latest_res.status_code == 200
        latest_body = latest_res.json()
        assert latest_body["count"] >= 1
        assert latest_body["latest"]["eval_id"] == body["eval_id"]
