# app/evals/__init__.py

"""
VAJRA Evaluation Suite: automated quality gates for detection, repair,
verification, false-positive rate, and model routing accuracy.
"""

from app.evals.datasets import REPAIR_EVAL_CASES, ROUTER_EVAL_CASES, RepairEvalCase, RouterEvalCase
from app.evals.runner import (
    EvalReport,
    EvalThresholds,
    compare_eval_reports,
    evaluate_thresholds,
    run_all_evals,
    run_repair_eval,
    run_router_eval,
    save_eval_report,
)

__all__ = [
    "REPAIR_EVAL_CASES",
    "ROUTER_EVAL_CASES",
    "RepairEvalCase",
    "RouterEvalCase",
    "EvalReport",
    "EvalThresholds",
    "compare_eval_reports",
    "evaluate_thresholds",
    "run_all_evals",
    "run_repair_eval",
    "run_router_eval",
    "save_eval_report",
]
