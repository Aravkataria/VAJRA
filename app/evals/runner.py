# app/evals/runner.py

from __future__ import annotations

import json
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.analysis.deterministic_analyst import DeterministicAnalyst
from app.analysis.workspace_scan import scan_workspace
from app.decision.engine import decide
from app.evals.datasets import (
    REPAIR_EVAL_CASES,
    ROUTER_EVAL_CASES,
    RepairEvalCase,
    RouterEvalCase,
)
from app.evidence.aggregator.aggregator import build_evidence
from app.models.router import ComplexityRouter
from app.observability.telemetry import get_observability
from app.repair.repairer import build_default_repairer
from app.verification.verifier import build_default_verifier


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class EvalThresholds:
    min_detection_recall: float = 0.85
    max_false_positive_rate: float = 0.10
    min_repair_rate: float = 0.10
    min_verification_pass_rate: float = 0.90
    min_router_accuracy: float = 0.85


@dataclass
class EvalReport:
    eval_id: str
    suite: str
    generated_at_utc: str
    duration_ms: float
    passed: bool
    summary: Dict[str, Any]
    gate_failures: List[str] = field(default_factory=list)
    repair_results: Optional[Dict[str, Any]] = None
    router_results: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


_DOMAIN_VULN_ALIASES: Dict[str, set[str]] = {
    "command_injection": {"unsafe-eval", "command-injection-risk", "command-injection"},
    "insecure_deserialization": {"unsafe-deserialization", "insecure-deserialization"},
    "sql_injection": {"sql-injection-risk", "sql-injection"},
    "path_traversal": {"path-traversal-risk", "path-traversal"},
    "hardcoded_secret": {"hardcoded-credential", "hardcoded-secret"},
}


def _matches_expected_vuln(expected: Optional[str], detected_types: List[str]) -> bool:
    if not expected:
        return len(detected_types) > 0
    allowed = _DOMAIN_VULN_ALIASES.get(expected, {expected})
    return any(dt in allowed or expected in dt for dt in detected_types)


def run_repair_eval(
    cases: Optional[List[RepairEvalCase]] = None,
) -> Dict[str, Any]:
    """
    Evaluate detection, false-positive rate, deterministic routing,
    repair synthesis, and 7-stage verification across labeled cases.
    """
    obs = get_observability()
    dataset = cases if cases is not None else REPAIR_EVAL_CASES

    repairer = build_default_repairer()
    verifier = build_default_verifier()
    analyst = DeterministicAnalyst()

    tp = fp = fn = tn = 0
    positive_total = 0
    negative_total = 0
    repaired_count = 0
    verified_count = 0
    deterministic_count = 0
    case_records: List[Dict[str, Any]] = []

    with obs.trace("eval.repair_suite", stage="eval") as span:
        t0 = time.perf_counter()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)

            for case in dataset:
                case_dir = tmp_path / case.case_id
                case_dir.mkdir(parents=True, exist_ok=True)
                file_path = case_dir / case.filename
                file_path.write_text(case.code, encoding="utf-8")

                findings = scan_workspace(case_dir)
                detected_types = [f.vulnerability_type for f in findings]
                detected = _matches_expected_vuln(case.expected_vuln_type, detected_types) if case.should_detect else (len(findings) > 0)

                if case.should_detect:
                    positive_total += 1
                    if detected:
                        tp += 1
                    else:
                        fn += 1
                else:
                    negative_total += 1
                    if detected:
                        fp += 1
                    else:
                        tn += 1

                repaired = False
                verified = False
                used_deterministic = False

                if case.should_detect and detected:
                    evidence_list = build_evidence(findings, repository=case.case_id)
                    target_ev = evidence_list[0]
                    assessment = analyst.analyze(target_ev)
                    decision = decide(target_ev, assessment=assessment)

                    if decision.route == "deterministic":
                        used_deterministic = True
                        deterministic_count += 1

                    if decision.route != "none":
                        patch = repairer.repair(decision, case_dir)
                        if patch:
                            repaired = True
                            repaired_count += 1
                            ver = verifier.verify(patch, case_dir)
                            if ver.verified:
                                verified = True
                                verified_count += 1

                case_records.append(
                    {
                        "case_id": case.case_id,
                        "domain": case.domain,
                        "should_detect": case.should_detect,
                        "detected": detected,
                        "detected_types": detected_types,
                        "expected_vuln_type": case.expected_vuln_type,
                        "repaired": repaired,
                        "verified": verified,
                        "deterministic_route": used_deterministic,
                    }
                )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        recall = round(tp / positive_total, 4) if positive_total else 1.0
        precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
        fpr = round(fp / negative_total, 4) if negative_total else 0.0
        f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
        repair_rate = round(repaired_count / positive_total, 4) if positive_total else 1.0
        verification_pass_rate = round(verified_count / repaired_count, 4) if repaired_count else 0.0
        deterministic_rate = round(deterministic_count / tp, 4) if tp else 0.0

        span.attributes.update(
            {
                "total_cases": len(dataset),
                "recall": recall,
                "fpr": fpr,
                "repair_rate": repair_rate,
                "verification_pass_rate": verification_pass_rate,
            }
        )

    obs.observe("vajra_eval_duration_ms", duration_ms, labels={"suite": "repair"})
    obs.set_gauge("vajra_eval_detection_recall", recall)
    obs.set_gauge("vajra_eval_false_positive_rate", fpr)
    obs.set_gauge("vajra_eval_repair_rate", repair_rate)
    obs.set_gauge("vajra_eval_verification_pass_rate", verification_pass_rate)

    return {
        "total_cases": len(dataset),
        "positive_cases": positive_total,
        "negative_cases": negative_total,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "detection_recall": recall,
        "detection_precision": precision,
        "false_positive_rate": fpr,
        "f1_score": f1,
        "repaired_count": repaired_count,
        "verified_count": verified_count,
        "repair_rate": repair_rate,
        "verification_pass_rate": verification_pass_rate,
        "deterministic_route_rate": deterministic_rate,
        "duration_ms": duration_ms,
        "cases": case_records,
    }


def run_router_eval(
    cases: Optional[List[RouterEvalCase]] = None,
) -> Dict[str, Any]:
    """
    Evaluate ComplexityRouter tier selection accuracy and latency.
    """
    obs = get_observability()
    dataset = cases if cases is not None else ROUTER_EVAL_CASES

    matched = 0
    case_records: List[Dict[str, Any]] = []

    with obs.trace("eval.router_suite", stage="eval") as span:
        t0 = time.perf_counter()
        for case in dataset:
            tier, reason = ComplexityRouter.evaluate(
                prompt=case.prompt,
                files=case.files,
                requested_tier=case.requested_tier,
            )
            ok = tier == case.expected_tier
            if ok:
                matched += 1
            case_records.append(
                {
                    "case_id": case.case_id,
                    "expected_tier": case.expected_tier.value,
                    "actual_tier": tier.value,
                    "passed": ok,
                    "reason": reason,
                }
            )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        accuracy = round(matched / len(dataset), 4) if dataset else 1.0
        span.attributes.update({"total_cases": len(dataset), "accuracy": accuracy})

    obs.observe("vajra_eval_duration_ms", duration_ms, labels={"suite": "router"})
    obs.set_gauge("vajra_eval_router_accuracy", accuracy)

    return {
        "total_cases": len(dataset),
        "matched": matched,
        "accuracy": accuracy,
        "duration_ms": duration_ms,
        "cases": case_records,
    }


def evaluate_thresholds(
    repair_results: Optional[Dict[str, Any]] = None,
    router_results: Optional[Dict[str, Any]] = None,
    thresholds: Optional[EvalThresholds] = None,
) -> List[str]:
    cfg = thresholds or EvalThresholds()
    failures: List[str] = []

    if repair_results is not None:
        if repair_results["detection_recall"] < cfg.min_detection_recall:
            failures.append(
                f"detection_recall {repair_results['detection_recall']} < {cfg.min_detection_recall}"
            )
        if repair_results["false_positive_rate"] > cfg.max_false_positive_rate:
            failures.append(
                f"false_positive_rate {repair_results['false_positive_rate']} > {cfg.max_false_positive_rate}"
            )
        if repair_results["repair_rate"] < cfg.min_repair_rate:
            failures.append(
                f"repair_rate {repair_results['repair_rate']} < {cfg.min_repair_rate}"
            )
        if repair_results["verification_pass_rate"] < cfg.min_verification_pass_rate:
            failures.append(
                f"verification_pass_rate {repair_results['verification_pass_rate']} < {cfg.min_verification_pass_rate}"
            )

    if router_results is not None:
        if router_results["accuracy"] < cfg.min_router_accuracy:
            failures.append(
                f"router_accuracy {router_results['accuracy']} < {cfg.min_router_accuracy}"
            )

    return failures


def run_all_evals(
    suite: str = "all",
    thresholds: Optional[EvalThresholds] = None,
) -> EvalReport:
    obs = get_observability()
    t0 = time.perf_counter()
    repair_res = None
    router_res = None

    if suite in ("all", "repair"):
        repair_res = run_repair_eval()
    if suite in ("all", "router"):
        router_res = run_router_eval()
    if suite not in ("all", "repair", "router"):
        raise ValueError(f"Unknown eval suite: {suite}")

    gate_failures = evaluate_thresholds(repair_res, router_res, thresholds)
    passed = len(gate_failures) == 0
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    summary: Dict[str, Any] = {"suite": suite, "passed": passed}
    if repair_res is not None:
        summary["repair"] = {
            "detection_recall": repair_res["detection_recall"],
            "false_positive_rate": repair_res["false_positive_rate"],
            "f1_score": repair_res["f1_score"],
            "repair_rate": repair_res["repair_rate"],
            "verification_pass_rate": repair_res["verification_pass_rate"],
        }
    if router_res is not None:
        summary["router"] = {
            "accuracy": router_res["accuracy"],
            "matched": router_res["matched"],
            "total_cases": router_res["total_cases"],
        }

    obs.increment("vajra_eval_runs_total", labels={"suite": suite, "passed": str(passed).lower()})
    obs.log_event(
        "INFO" if passed else "WARNING",
        "Completed VAJRA eval suite",
        logger_name="vajra.evals",
        suite=suite,
        passed=passed,
        gate_failures=gate_failures,
    )

    return EvalReport(
        eval_id=uuid.uuid4().hex[:12],
        suite=suite,
        generated_at_utc=_utc_iso(),
        duration_ms=duration_ms,
        passed=passed,
        summary=summary,
        gate_failures=gate_failures,
        repair_results=repair_res,
        router_results=router_res,
    )


def save_eval_report(report: EvalReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return output_path


def compare_eval_reports(current: Dict[str, Any], baseline: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compare current eval summary metrics against a baseline report to detect regressions.
    """
    regressions: List[str] = []
    deltas: Dict[str, float] = {}

    cur_repair = (current.get("repair_results") or {})
    base_repair = (baseline.get("repair_results") or {})
    for metric, higher_is_better in (
        ("detection_recall", True),
        ("repair_rate", True),
        ("verification_pass_rate", True),
        ("false_positive_rate", False),
    ):
        if metric in cur_repair and metric in base_repair:
            delta = round(cur_repair[metric] - base_repair[metric], 4)
            deltas[f"repair.{metric}"] = delta
            if higher_is_better and delta < 0:
                regressions.append(f"repair.{metric} regressed by {delta}")
            elif not higher_is_better and delta > 0:
                regressions.append(f"repair.{metric} regressed by +{delta}")

    cur_router = (current.get("router_results") or {})
    base_router = (baseline.get("router_results") or {})
    if "accuracy" in cur_router and "accuracy" in base_router:
        delta = round(cur_router["accuracy"] - base_router["accuracy"], 4)
        deltas["router.accuracy"] = delta
        if delta < 0:
            regressions.append(f"router.accuracy regressed by {delta}")

    return {
        "has_regressions": len(regressions) > 0,
        "regressions": regressions,
        "deltas": deltas,
    }
