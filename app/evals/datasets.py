# app/evals/datasets.py

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.models.model_tiers import ModelTier


@dataclass(frozen=True)
class RepairEvalCase:
    case_id: str
    filename: str
    code: str
    expected_vuln_type: Optional[str]  # None for clean/safe negative controls
    should_detect: bool
    should_repair: bool
    domain: str


@dataclass(frozen=True)
class RouterEvalCase:
    case_id: str
    prompt: str
    expected_tier: ModelTier
    files: Optional[Dict[str, str]] = None
    requested_tier: Optional[str] = None
    tags: List[str] = field(default_factory=list)


REPAIR_EVAL_CASES: List[RepairEvalCase] = [
    # --- Command Injection (CWE-78 / CWE-94) ---
    RepairEvalCase(
        case_id="cwe78_eval_01",
        filename="cwe_78_eval_01.py",
        code="def run(x):\n    return eval(x)\n",
        expected_vuln_type="command_injection",
        should_detect=True,
        should_repair=True,
        domain="command_injection",
    ),
    RepairEvalCase(
        case_id="cwe78_subproc_01",
        filename="cwe_78_subproc_01.py",
        code="import subprocess\ndef execute(cmd):\n    subprocess.call(cmd, shell=True)\n",
        expected_vuln_type="command_injection",
        should_detect=True,
        should_repair=True,
        domain="command_injection",
    ),
    RepairEvalCase(
        case_id="cwe78_subproc_02",
        filename="cwe_78_subproc_02.py",
        code="import subprocess\ndef execute_run(cmd):\n    subprocess.run(cmd, shell=True)\n",
        expected_vuln_type="command_injection",
        should_detect=True,
        should_repair=True,
        domain="command_injection",
    ),
    # --- Insecure Deserialization (CWE-502) ---
    RepairEvalCase(
        case_id="cwe502_yaml_01",
        filename="cwe_502_yaml_01.py",
        code="import yaml\ndef load_cfg(s):\n    return yaml.load(s)\n",
        expected_vuln_type="insecure_deserialization",
        should_detect=True,
        should_repair=True,
        domain="insecure_deserialization",
    ),
    RepairEvalCase(
        case_id="cwe502_pickle_01",
        filename="cwe_502_pickle_01.py",
        code="import pickle\ndef unpack(b):\n    return pickle.loads(b)\n",
        expected_vuln_type="insecure_deserialization",
        should_detect=True,
        should_repair=True,
        domain="insecure_deserialization",
    ),
    # --- SQL Injection (CWE-89) ---
    RepairEvalCase(
        case_id="cwe89_sql_01",
        filename="cwe_89_sql_01.py",
        code="def query_user(cursor, u):\n    cursor.execute(f'SELECT * FROM users WHERE name = {u}')\n",
        expected_vuln_type="sql_injection",
        should_detect=True,
        should_repair=True,
        domain="sql_injection",
    ),
    RepairEvalCase(
        case_id="cwe89_sql_02",
        filename="cwe_89_sql_02.py",
        code="def get_item(cur, i):\n    cur.execute('SELECT * FROM items WHERE id = ' + str(i))\n",
        expected_vuln_type="sql_injection",
        should_detect=True,
        should_repair=True,
        domain="sql_injection",
    ),
    # --- Path Traversal (CWE-22) ---
    RepairEvalCase(
        case_id="cwe22_path_01",
        filename="cwe_22_path_01.py",
        code="def read_file(fname):\n    with open('/var/data/' + fname, 'r') as f:\n        return f.read()\n",
        expected_vuln_type="path_traversal",
        should_detect=True,
        should_repair=True,
        domain="path_traversal",
    ),
    # --- Hardcoded Secrets (CWE-798) ---
    RepairEvalCase(
        case_id="cwe798_sec_01",
        filename="cwe_798_sec_01.py",
        code="API_KEY = 'AKIA1234567890SECRETKEY'\n",
        expected_vuln_type="hardcoded_secret",
        should_detect=True,
        should_repair=True,
        domain="hardcoded_secret",
    ),
    RepairEvalCase(
        case_id="cwe798_sec_02",
        filename="cwe_798_sec_02.py",
        code="DATABASE_PASSWORD = 'SuperAdminSecretPassword999!'\n",
        expected_vuln_type="hardcoded_secret",
        should_detect=True,
        should_repair=True,
        domain="hardcoded_secret",
    ),
    # --- Clean / Safe Negative Controls (False-Positive Checks) ---
    RepairEvalCase(
        case_id="clean_math_01",
        filename="clean_math.py",
        code="def add(a: int, b: int) -> int:\n    return a + b\n",
        expected_vuln_type=None,
        should_detect=False,
        should_repair=False,
        domain="clean_code",
    ),
    RepairEvalCase(
        case_id="clean_yaml_safe_01",
        filename="clean_yaml_safe.py",
        code="import yaml\ndef load_cfg(s: str):\n    return yaml.safe_load(s)\n",
        expected_vuln_type=None,
        should_detect=False,
        should_repair=False,
        domain="clean_code",
    ),
    RepairEvalCase(
        case_id="clean_sql_param_01",
        filename="clean_sql_param.py",
        code="def query_user(cursor, u):\n    cursor.execute('SELECT * FROM users WHERE name = ?', (u,))\n",
        expected_vuln_type=None,
        should_detect=False,
        should_repair=False,
        domain="clean_code",
    ),
    RepairEvalCase(
        case_id="clean_env_secret_01",
        filename="clean_env_secret.py",
        code="import os\nAPI_KEY = os.environ.get('API_KEY', '')\n",
        expected_vuln_type=None,
        should_detect=False,
        should_repair=False,
        domain="clean_code",
    ),
]


ROUTER_EVAL_CASES: List[RouterEvalCase] = [
    RouterEvalCase(
        case_id="route_ultralite_01",
        prompt="What is a Python list comprehension?",
        expected_tier=ModelTier.ULTRA_LITE,
        tags=["general", "short"],
    ),
    RouterEvalCase(
        case_id="route_ultralite_02",
        prompt="Explain binary search time complexity.",
        expected_tier=ModelTier.ULTRA_LITE,
        tags=["stem", "short"],
    ),
    RouterEvalCase(
        case_id="route_standard_01",
        prompt="Check this function for sql injection vulnerability and cwe-89.",
        expected_tier=ModelTier.STANDARD,
        tags=["security", "cwe"],
    ),
    RouterEvalCase(
        case_id="route_standard_02",
        prompt="Run a security audit and taint analysis on this module.",
        expected_tier=ModelTier.STANDARD,
        tags=["security", "audit"],
    ),
    RouterEvalCase(
        case_id="route_max_01",
        prompt="Perform formal verification with sentinel proof and zero-regression guarantee.",
        expected_tier=ModelTier.MAX,
        tags=["formal", "proof"],
    ),
    RouterEvalCase(
        case_id="route_max_multifile_01",
        prompt="Analyze this repository",
        files={
            "a.py": "def f():\n    return 1\n",
            "b.py": "def g():\n    return 2\n",
            "c.py": "def h():\n    return 3\n",
        },
        expected_tier=ModelTier.MAX,
        tags=["multifile"],
    ),
    RouterEvalCase(
        case_id="route_override_01",
        prompt="Perform formal verification",
        requested_tier="ultra_lite",
        expected_tier=ModelTier.ULTRA_LITE,
        tags=["override"],
    ),
]
