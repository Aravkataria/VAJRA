# app/api.py
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hashlib
import io
import json
import logging
import os
import shutil
import threading
import time
import uuid
import zipfile
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.analysis.analyst import build_default_analyst
from app.analysis.workspace_scan import scan_workspace, summarize_findings
from app.analysis.git_archaeologist import GitArchaeologist
from app.analysis.dependency_reachability import DependencyReachabilityAnalyzer
from app.verification.exploit_harness import ExploitHarness
from app.dashboard.chat_ui import CHAT_HTML
from app.dashboard.renderer import render_dashboard_html
from app.decision.engine import decide
from app.evidence.aggregator.aggregator import build_evidence, evidence_to_dicts
from app.model_independence import check_model_independence
from app.repair.patch_applier import PatchApplier
from app.repair.repairer import build_default_repairer
from app.repair.result import RepairResult
from app.report.builder import build_assurance_report, build_attempt_report, mark_finding_statuses
from app.report.html_renderer import render_assurance_report_html, render_attempt_report_html
from app.report.models import AssuranceReport, AttemptReport
from app.repository.manager import RepositoryManager
from app.services.cache_manager import get_cache
from app.services.model_manager import get_model_manager
from app.storage.db import get_db
from app.verification.verifier import build_default_verifier
from app.models import ModelTier, route_query
from app.models.ultra_lite_engine import get_ultra_lite_engine
from app.observability import get_observability, log_event, trace_span
from app.evals import run_all_evals

# Application-level singletons
model_manager = get_model_manager()
cache = get_cache()
repo = RepositoryManager()
patch_applier = PatchApplier()
db = get_db()
obs = get_observability()
_eval_history: List[Dict[str, Any]] = []
_eval_lock = threading.Lock()
logger = logging.getLogger('vajra.api')


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    FastAPI Lifespan: Loads Model 1 & Model 2 ONCE at server startup
    and maintains them in memory across all requests.
    """
    model_manager.initialize()
    yield
    model_manager.shutdown()


from app.services.security import (
    is_safe_workspace_id,
    verify_api_key,
    verify_signature,
    VAJRA_SECRET_KEY,
)

IS_DEBUG = os.environ.get("VAJRA_DEBUG", "false").lower() in ("true", "1")

app = FastAPI(
    title="VAJRA",
    description="Autonomous cyber-reasoning and software repair system",
    version="0.2.0",
    lifespan=lifespan,
    debug=IS_DEBUG,
)

# Secure CORS: Whitelist known domains instead of insecure wildcard with credentials
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "VAJRA_ALLOWED_ORIGINS",
        "https://aravkataria.github.io,http://localhost:8000,http://127.0.0.1:8000,http://localhost:3000,http://127.0.0.1:3000",
    ).split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|.*\.github\.io|.*\.onrender\.com)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Tiered Rate Limiting & Production Guardrails
RATE_LIMIT_WINDOW = 60  # seconds
MAX_REQUESTS_PER_WINDOW = int(os.environ.get("VAJRA_RATE_LIMIT", "120"))
MAX_PIPELINE_PER_WINDOW = int(os.environ.get("VAJRA_PIPELINE_RATE_LIMIT", "30"))
MAX_CHAT_PER_WINDOW = int(os.environ.get("VAJRA_CHAT_RATE_LIMIT", "10"))
_ip_request_history: Dict[str, List[float]] = {}
_ip_pipeline_history: Dict[str, List[float]] = {}
_ip_chat_history: Dict[str, List[float]] = {}
_history_lock = threading.Lock()


@app.middleware("http")
async def production_security_and_rate_limit(request: Request, call_next):
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()
    path = request.url.path

    # Rate Limiting (Sliding Window)
    with _history_lock:
        timestamps = _ip_request_history.setdefault(client_ip, [])
        _ip_request_history[client_ip] = [t for t in timestamps if now - t < RATE_LIMIT_WINDOW]
        current_count = len(_ip_request_history[client_ip])

        # Strict rate limit for public AI chat inference (10 req/min default per IP)
        if path == "/api/chat":
            has_personal_token = bool(request.headers.get("X-HF-Token"))
            has_api_key = verify_api_key(request.headers.get("X-API-Key")) if request.headers.get("X-API-Key") else False
            has_valid_sig = verify_signature(request.headers.get("X-Vajra-Signature")) if request.headers.get("X-Vajra-Signature") else False
            is_elevated = has_personal_token or has_api_key or has_valid_sig

            if not is_elevated:
                c_timestamps = _ip_chat_history.setdefault(client_ip, [])
                _ip_chat_history[client_ip] = [t for t in c_timestamps if now - t < RATE_LIMIT_WINDOW]
                if len(_ip_chat_history[client_ip]) >= MAX_CHAT_PER_WINDOW:
                    oldest = _ip_chat_history[client_ip][0] if _ip_chat_history[client_ip] else now
                    reset_in = max(1, int(RATE_LIMIT_WINDOW - (now - oldest)))
                    return JSONResponse(
                        status_code=429,
                        content={
                            "success": False,
                            "rate_limited": True,
                            "reply": (
                                "[WARN] **Rate Limit Exceeded**\n\n"
                                "You are submitting inference queries too quickly. "
                                f"Please wait approximately **{reset_in} seconds** before sending your next request.\n\n"
                                " *Tip: Configure your personal Hugging Face Token in settings or pass X-API-Key to bypass public guest rate limits.*"
                            ),
                            "retry_after": reset_in,
                            "model": "VAJRA-Cyber-Reasoning",
                            "code": "CHAT_RATE_LIMIT",
                        },
                        headers={
                            "X-RateLimit-Limit": str(MAX_CHAT_PER_WINDOW),
                            "X-RateLimit-Remaining": "0",
                            "X-RateLimit-Reset": str(reset_in),
                            "Retry-After": str(reset_in),
                        },
                    )
                _ip_chat_history[client_ip].append(now)

        # Strict limit for heavy compute endpoints
        if "/analyze" in path or "/scan" in path:
            p_timestamps = _ip_pipeline_history.setdefault(client_ip, [])
            _ip_pipeline_history[client_ip] = [t for t in p_timestamps if now - t < RATE_LIMIT_WINDOW]
            if len(_ip_pipeline_history[client_ip]) >= MAX_PIPELINE_PER_WINDOW:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "Pipeline Rate Limit Exceeded",
                        "detail": f"Maximum {MAX_PIPELINE_PER_WINDOW} analyses per minute allowed.",
                        "code": "PIPELINE_RATE_LIMIT",
                    },
                )
            _ip_pipeline_history[client_ip].append(now)

        if current_count >= MAX_REQUESTS_PER_WINDOW:
            oldest = _ip_request_history[client_ip][0] if _ip_request_history[client_ip] else now
            reset_in = max(1, int(RATE_LIMIT_WINDOW - (now - oldest)))
            return JSONResponse(
                status_code=429,
                content={
                    "error": "Rate limit exceeded",
                    "detail": f"Allowed {MAX_REQUESTS_PER_WINDOW} requests per {RATE_LIMIT_WINDOW}s.",
                    "code": "RATE_LIMIT_EXCEEDED",
                },
                headers={
                    "X-RateLimit-Limit": str(MAX_REQUESTS_PER_WINDOW),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset_in),
                    "Retry-After": str(reset_in),
                },
            )
        _ip_request_history[client_ip].append(now)
        remaining = MAX_REQUESTS_PER_WINDOW - len(_ip_request_history[client_ip])

    trace_id = request.headers.get("X-Trace-Id") or uuid.uuid4().hex
    req_start = time.perf_counter()
    try:
        response: Response = await call_next(request)
    except Exception as exc:
        duration_ms = round((time.perf_counter() - req_start) * 1000.0, 3)
        obs.increment(
            "vajra_http_requests_total",
            labels={"method": request.method, "path": path, "status": "500"},
        )
        obs.observe(
            "vajra_http_request_duration_ms",
            duration_ms,
            labels={"method": request.method, "path": path},
        )
        obs.increment(
            "vajra_http_errors_total",
            labels={"method": request.method, "path": path, "status": "500"},
        )
        log_event(
            "ERROR",
            f"Unhandled exception in HTTP request: {type(exc).__name__}: {exc}",
            logger_name="vajra.api",
            trace_id=trace_id,
            method=request.method,
            path=path,
        )
        raise

    duration_ms = round((time.perf_counter() - req_start) * 1000.0, 3)

    obs.increment(
        "vajra_http_requests_total",
        labels={"method": request.method, "path": path, "status": str(response.status_code)},
    )
    obs.observe(
        "vajra_http_request_duration_ms",
        duration_ms,
        labels={"method": request.method, "path": path},
    )
    if response.status_code >= 500:
        obs.increment(
            "vajra_http_errors_total",
            labels={"method": request.method, "path": path, "status": str(response.status_code)},
        )
    response.headers["X-Trace-Id"] = trace_id

    # Comprehensive Production Security Headers (OWASP Recommended)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    response.headers["X-RateLimit-Limit"] = str(MAX_REQUESTS_PER_WINDOW)
    response.headers["X-RateLimit-Remaining"] = str(max(0, remaining))

    # Secure User Workspace Session Cookie
    if "vajra_session" not in request.cookies:
        session_id = str(uuid.uuid4())
        response.set_cookie(
            key="vajra_session",
            value=session_id,
            httponly=True,
            samesite="lax",
            secure=not IS_DEBUG,
            max_age=86400 * 30,
        )

    return response


VAJRA_ERROR_REGISTRY: Dict[int, Dict[str, str]] = {
    400: {
        "name": "Bad Request / Malformed Syntax",
        "message": "The incoming request violated protocol syntax or contained unparseable parameters.",
        "remediation": "Verify request payload matches OpenAPI specification at /docs.",
    },
    401: {
        "name": "Unauthorized / Cryptographic Signature Lock Failed",
        "message": "Vault cryptographic signature mismatch or missing authentication token.",
        "remediation": "Ensure requests supply valid X-Vajra-Signature HMAC or X-API-Key credentials.",
    },
    402: {
        "name": "Payment Required / Quota Exceeded",
        "message": "Reserved compute tier quota reached. Zero-cost community routes active.",
        "remediation": "Operate within unmetered public tier or local Ollama engine.",
    },
    403: {
        "name": "Forbidden / Sovereign Policy Violation",
        "message": "Access prohibited by Sovereign Security Policy. Clearance insufficient.",
        "remediation": "Target resource is protected. Verify administrative credentials.",
    },
    404: {
        "name": "Resource Not Found / Route Unregistered",
        "message": "The requested cyber-reasoning endpoint, casefile, or asset does not exist.",
        "remediation": "Verify URL path against available routes at /docs or /dashboard.",
    },
    405: {
        "name": "Method Not Allowed",
        "message": "The HTTP method is not permitted on this defense endpoint.",
        "remediation": "Review allowed HTTP methods in API documentation at /docs.",
    },
    406: {
        "name": "Not Acceptable",
        "message": "Server cannot produce response matching client Accept headers.",
        "remediation": "Set Accept: application/json or Accept: text/html in request headers.",
    },
    408: {
        "name": "Request Timeout",
        "message": "The gateway or client transmission timed out.",
        "remediation": "Check network stability and retry request.",
    },
    409: {
        "name": "State Conflict / Concurrent Modification",
        "message": "Target resource is undergoing concurrent AST analysis or patch synthesis.",
        "remediation": "Wait for active analysis to finalize or reset workspace state.",
    },
    410: {
        "name": "Gone / Volatile Memory Reclaimed",
        "message": "The target casefile or scan artifact has been permanently purged under Zero-Retention.",
        "remediation": "Re-ingest repository archive to initiate fresh analysis cycle.",
    },
    413: {
        "name": "Payload Too Large / Quota Exceeded",
        "message": "Uploaded file or casefile archive exceeds maximum ingestion limit (50MB).",
        "remediation": "Exclude binary files, .git directory, and cache artifacts before uploading.",
    },
    415: {
        "name": "Unsupported Media Type",
        "message": "Uploaded format is not supported by the ingestion engine.",
        "remediation": "Upload valid ZIP archives or supported plain-text source files.",
    },
    422: {
        "name": "Unprocessable Entity / Schema Validation Error",
        "message": "Parameters failed strict Pydantic structural schema validation.",
        "remediation": "Check parameter names, formats, and mandatory fields in request body.",
    },
    429: {
        "name": "Too Many Requests / Rate Limit Exceeded",
        "message": "Security threshold exceeded. Anti-DDoS sliding rate limiter engaged.",
        "remediation": "Cool down requests. Respect Retry-After header before re-attempting.",
    },
    500: {
        "name": "Internal System Fault / Reasoning Panic",
        "message": "Internal reasoning engine encountered an unhandled exception. Safeguards active.",
        "remediation": "Inspect server logs. Fallback deterministic rules remain operative.",
    },
    501: {
        "name": "Not Implemented / Future Capability",
        "message": "The requested capability is planned but not yet deployed in active release.",
        "remediation": "Check feature roadmap and release notes.",
    },
    502: {
        "name": "Bad Gateway / AI Bridge Severed",
        "message": "Upstream AI inference container or model bridge is unreachable.",
        "remediation": "Automatic fallback initiated. Inference container may be rebooting.",
    },
    503: {
        "name": "Service Unavailable / Model Standby",
        "message": "Inference cluster is currently warming up or undergoing maintenance.",
        "remediation": "Allow 15-30 seconds for cold container boot, then retry.",
    },
    504: {
        "name": "Gateway Timeout / Deep Synthesis Limit",
        "message": "Upstream reasoning cluster took longer than maximum allowed deadline (35s).",
        "remediation": "Scope analysis to smaller modules or run in batch mode.",
    },
}


def render_vajra_error_html(
    status_code: int,
    name: str,
    message: str,
    detail: str,
    remediation: str,
    path: str,
) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{status_code} — {name} | VAJRA Sovereign Cyber-Defense</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      background: #030712;
      color: #f9fafb;
      font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, sans-serif;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background-image: radial-gradient(ellipse at 50% 20%, rgba(244, 63, 94, 0.08), transparent 60%);
    }}
    .error-card {{
      max-width: 680px;
      width: 100%;
      background: #0b0f19;
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 20px;
      padding: 40px 36px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6);
      position: relative;
      overflow: hidden;
    }}
    .error-card::before {{
      content: '';
      position: absolute;
      top: 0; left: 0; right: 0; height: 3px;
      background: linear-gradient(90deg, #f43f5e, #f59e0b, #00f0ff);
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      font-weight: 600;
      color: #f43f5e;
      background: rgba(244, 63, 94, 0.12);
      border: 1px solid rgba(244, 63, 94, 0.3);
      padding: 4px 10px;
      border-radius: 6px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 16px;
    }}
    h1 {{
      font-size: clamp(30px, 4vw, 40px);
      font-weight: 700;
      letter-spacing: -0.02em;
      line-height: 1.15;
      margin-bottom: 12px;
    }}
    .desc {{
      color: rgba(255, 255, 255, 0.7);
      font-size: 15px;
      line-height: 1.6;
      margin-bottom: 24px;
    }}
    .telemetry {{
      background: rgba(0, 0, 0, 0.45);
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 10px;
      padding: 16px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 12.5px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      margin-bottom: 28px;
    }}
    .tele-row {{ display: flex; justify-content: space-between; }}
    .tele-label {{ color: rgba(255, 255, 255, 0.4); text-transform: uppercase; }}
    .tele-val {{ color: #00f0ff; }}
    .tele-remedy {{ color: #10b981; margin-top: 4px; line-height: 1.4; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 12px; }}
    .btn {{
      font-family: 'Space Grotesk', sans-serif;
      font-size: 13px;
      font-weight: 600;
      padding: 10px 18px;
      border-radius: 8px;
      text-decoration: none;
      transition: all 0.2s;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }}
    .btn-primary {{ background: #00f0ff; color: #030712; }}
    .btn-primary:hover {{ box-shadow: 0 0 16px rgba(0, 240, 255, 0.35); }}
    .btn-sec {{ background: rgba(255, 255, 255, 0.05); color: #f9fafb; border: 1px solid rgba(255, 255, 255, 0.12); }}
    .btn-sec:hover {{ background: rgba(255, 255, 255, 0.1); border-color: #00f0ff; }}
  </style>
</head>
<body>
  <div class="error-card">
    <div class="badge">&#9888; VAJRA DEFENSE INTERCEPT // CODE {status_code}</div>
    <h1>{name}</h1>
    <p class="desc">{message}</p>
    <div class="telemetry">
      <div class="tele-row">
        <span class="tele-label">REQUEST PATH:</span>
        <span class="tele-val">{path}</span>
      </div>
      <div class="tele-row">
        <span class="tele-label">DETAIL:</span>
        <span class="tele-val" style="color:#f43f5e;">{detail}</span>
      </div>
      <div class="tele-row">
        <span class="tele-label">REMEDIATION:</span>
        <span class="tele-remedy">{remediation}</span>
      </div>
    </div>
    <div class="actions">
      <a href="/dashboard" class="btn btn-primary">&#128737; Sovereign Dashboard</a>
      <a href="/docs" class="btn btn-sec">&#128214; API Documentation</a>
      <a href="https://aravkataria.github.io/VAJRA/404.html?code={status_code}" class="btn btn-sec">&#128269; View In Error Matrix</a>
    </div>
  </div>
</body>
</html>"""


@app.exception_handler(StarletteHTTPException)
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: Any):
    status_code = getattr(exc, "status_code", 500)
    detail_str = str(getattr(exc, "detail", exc))
    meta = VAJRA_ERROR_REGISTRY.get(status_code, {
        "name": f"HTTP {status_code}",
        "message": detail_str,
        "remediation": "Verify request parameters and API documentation at /docs."
    })
    
    accept_header = request.headers.get("accept", "").lower()
    is_browser_req = "text/html" in accept_header and not request.url.path.startswith("/api/")
    
    if is_browser_req:
        html_body = render_vajra_error_html(
            status_code=status_code,
            name=meta["name"],
            message=meta["message"],
            detail=detail_str,
            remediation=meta["remediation"],
            path=request.url.path,
        )
        return HTMLResponse(content=html_body, status_code=status_code)
    
    return JSONResponse(
        status_code=status_code,
        content={
            "success": False,
            "status_code": status_code,
            "error": detail_str if getattr(exc, "detail", None) else meta["name"],
            "code": f"ERR_E{status_code}",
            "name": meta["name"],
            "message": meta["message"],
            "detail": detail_str,
            "path": request.url.path,
            "remediation": meta["remediation"],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    errors = []
    for err in exc.errors():
        field = " -> ".join(str(loc) for loc in err.get("loc", []))
        msg = err.get("msg", "Invalid value")
        errors.append(f"{field}: {msg}")
    
    summary = "; ".join(errors) if errors else "Schema validation failed."
    meta = VAJRA_ERROR_REGISTRY[422]
    
    accept_header = request.headers.get("accept", "").lower()
    if "text/html" in accept_header and not request.url.path.startswith("/api/"):
        html_body = render_vajra_error_html(
            status_code=422,
            name=meta["name"],
            message=meta["message"],
            detail=summary,
            remediation=meta["remediation"],
            path=request.url.path,
        )
        return HTMLResponse(content=html_body, status_code=422)

    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "status_code": 422,
            "error": "Validation Error",
            "code": "ERR_E422",
            "name": meta["name"],
            "message": meta["message"],
            "detail": summary,
            "validation_errors": exc.errors(),
            "path": request.url.path,
            "remediation": meta["remediation"],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    meta = VAJRA_ERROR_REGISTRY[500]
    detail_str = str(exc) if IS_DEBUG else "Internal processing error. Safeguards active."
    
    accept_header = request.headers.get("accept", "").lower()
    if "text/html" in accept_header and not request.url.path.startswith("/api/"):
        html_body = render_vajra_error_html(
            status_code=500,
            name=meta["name"],
            message=meta["message"],
            detail=detail_str,
            remediation=meta["remediation"],
            path=request.url.path,
        )
        return HTMLResponse(content=html_body, status_code=500)

    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "status_code": 500,
            "error": "Internal Server Error",
            "code": "ERR_E500",
            "name": meta["name"],
            "message": meta["message"],
            "detail": detail_str,
            "path": request.url.path,
            "remediation": meta["remediation"],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )


def _check_api_auth(x_api_key: Optional[str] = Header(None)):
    required_key = os.environ.get("VAJRA_API_KEY")
    if required_key and not verify_api_key(x_api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key.")


class GitHubScanRequest(BaseModel):
    url: str
    branch: Optional[str] = None


class LocalScanRequest(BaseModel):
    path: str


class LocalZipRequest(BaseModel):
    path: str


class AnalysisOptions(BaseModel):
    skip_cache: bool = False
    max_repair_attempts: Optional[int] = None


# Backward-compatible references to shared models
analyst = model_manager.analyst
repairer = model_manager.repairer
verifier = model_manager.verifier
check_model_independence(analyst, repairer)

MAX_REPAIR_ATTEMPTS = int(os.environ.get("VAJRA_MAX_REPAIR_ATTEMPTS", "3"))
_last_reports: dict[str, AssuranceReport] = {}

# In-memory progress tracking for active workspace analyses
_workspace_progress: Dict[str, Dict[str, Any]] = {}
_progress_lock = threading.Lock()


def _update_progress(workspace_id: str, stage: str, message: str, percent: int):
    with _progress_lock:
        _workspace_progress[workspace_id] = {
            "stage": stage,
            "message": message,
            "percent": percent,
            "timestamp": time.time(),
        }


def _tool_versions() -> dict[str, str]:
    return {
        "vajra_version": app.version,
        "analyst": type(model_manager.analyst.model).__name__,
        "model1_version": model_manager.model1_version,
        "model2_version": model_manager.model2_version,
        "repairer_models": "+".join(type(m).__name__ for m in model_manager.repairer.models),
        "verifier_stages": "+".join(type(m).__name__ for m in model_manager.verifier.models),
    }


@app.get("/health")
def health():
    telemetry = model_manager.get_health_details()
    cache_stats = cache.stats()
    return {
        "status": "ok",
        "service": "VAJRA",
        "version": app.version,
        "backend": "ready",
        "repair_models": telemetry["model2"]["implementations"],
        "verifier_stages": [type(m).__name__ for m in model_manager.verifier.models],
        "model1": telemetry["model1"],
        "model2": telemetry["model2"],
        "cache": {
            "status": "available",
            **cache_stats,
        },
        "concurrency": telemetry["concurrency"],
    }


VAJRA_SECRET_KEY = os.environ.get("VAJRA_SECRET_KEY")
VAJRA_REQUIRE_AUTH = os.environ.get("VAJRA_REQUIRE_AUTH", "false").lower() in ("true", "1")
VAJRA_HF_SPACE_URL = os.environ.get("VAJRA_HF_SPACE_URL", "https://aravkataria-vajra-v2.hf.space")
VAJRA_HF_ZEROGPU_URL = os.environ.get("VAJRA_HF_ZEROGPU_URL", "https://aravkataria-vajra.hf.space")
VAJRA_HF_BACKUP_URL = os.environ.get("VAJRA_HF_BACKUP_URL", "")
VAJRA_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
VAJRA_OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder")


# In-memory query cache for Render backend (10-minute TTL)
_backend_query_cache: Dict[str, Tuple[float, str]] = {}
BACKEND_CACHE_TTL = 600


def _query_single_space_endpoint(
    space_base_url: str,
    full_prompt: str,
    headers: Dict[str, str],
    timeout: int = 80,
) -> Dict[str, Any]:
    """
    Queries an individual Hugging Face Space using:
    1. Direct FastAPI /api/chat route (instant, lowest latency)
    2. Gradio 4 /call/generate_vajra_reply route
    3. Gradio /queue/join SSE stream
    """
    import urllib.error
    import urllib.request
    import uuid
    import re

    clean_base = space_base_url.rstrip("/")

    # 1. Try Direct FastAPI REST endpoint: /api/chat
    try:
        api_chat_url = f"{clean_base}/api/chat"
        payload = json.dumps({"prompt": full_prompt}).encode("utf-8")
        req = urllib.request.Request(api_chat_url, data=payload, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                if data and data.get("reply"):
                    return {
                        "reply": data["reply"],
                        "model": data.get("model"),
                        "tier": data.get("tier"),
                        "rate_limited": False,
                        "retry_after": 0,
                        "error": None,
                    }
    except urllib.error.HTTPError as http_err:
        if http_err.code == 429:
            return {"reply": None, "rate_limited": True, "retry_after": 60, "error": "HTTP 429 Too Many Requests"}
    except (urllib.error.URLError, TimeoutError, OSError) as net_err:
        return {"reply": None, "rate_limited": False, "retry_after": 0, "error": str(net_err)}
    except Exception:
        pass

    # 2. Try Gradio 4 Client API (supports both /call/generate_vajra_reply and /call/gradio_generate)
    for ep in ["/call/generate_vajra_reply", "/call/gradio_generate"]:
        try:
            call_url = f"{clean_base}{ep}"
            call_payload = json.dumps({"data": [full_prompt]}).encode("utf-8")
            call_req = urllib.request.Request(call_url, data=call_payload, headers=headers)
            with urllib.request.urlopen(call_req, timeout=10) as call_resp:
                if call_resp.status == 200:
                    call_data = json.loads(call_resp.read().decode("utf-8"))
                    event_id = call_data.get("event_id")
                    if event_id:
                        stream_url = f"{clean_base}{ep}/{event_id}"
                        stream_req = urllib.request.Request(stream_url, headers=headers)
                        with urllib.request.urlopen(stream_req, timeout=timeout) as stream:
                            is_complete = False
                            last_partial = ""
                            for raw_line in stream:
                                line = raw_line.decode("utf-8", errors="replace").strip()
                                if line.startswith("event: complete"):
                                    is_complete = True
                                elif line.startswith("event: error"):
                                    is_complete = False
                                elif line.startswith("data:"):
                                    try:
                                        res_arr = json.loads(line[5:].strip())
                                    except Exception:
                                        continue
                                    if res_arr and len(res_arr) > 0 and res_arr[0]:
                                        ans = str(res_arr[0]).strip()
                                        if is_complete:
                                            return {"reply": ans, "rate_limited": False, "retry_after": 0, "error": None}
                                        last_partial = ans
                            if last_partial:
                                return {"reply": last_partial, "rate_limited": False, "retry_after": 0, "error": None}
        except urllib.error.HTTPError as http_err:
            if http_err.code == 429:
                return {"reply": None, "rate_limited": True, "retry_after": 60, "error": "HTTP 429 Too Many Requests"}
        except Exception:
            pass

    # 3. Gradio Queue Fallback (/queue/join on fn_index 0)
    try:
        session_hash = "vajra_" + uuid.uuid4().hex[:10]
        join_url = f"{clean_base}/queue/join"
        payload = json.dumps({
            "data": [full_prompt],
            "event_data": None,
            "fn_index": 0,
            "session_hash": session_hash,
            "trigger_id": 7,
        }).encode("utf-8")

        req = urllib.request.Request(join_url, data=payload, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            pass

        data_url = f"{clean_base}/queue/data?session_hash={session_hash}"
        data_req = urllib.request.Request(data_url, headers=headers)
        with urllib.request.urlopen(data_req, timeout=timeout) as stream:
            for raw_line in stream:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if line.startswith("data:"):
                    msg_obj = json.loads(line[5:].strip())
                    msg_type = msg_obj.get("msg")
                    if msg_type == "process_completed":
                        output = msg_obj.get("output", {})
                        err = output.get("error")
                        if err:
                            err_str = str(err)
                            retry_sec = 60
                            m = re.search(r'(\d+):(\d+):(\d+)', err_str)
                            if m:
                                retry_sec = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
                            is_quota = "quota" in err_str.lower() or "zerogpu" in err_str.lower()
                            return {"reply": None, "rate_limited": is_quota, "retry_after": retry_sec, "error": err_str}
                        data = output.get("data", [])
                        if data and len(data) > 0 and data[0]:
                            ans = str(data[0]).strip()
                            return {"reply": ans, "rate_limited": False, "retry_after": 0, "error": None}
                    elif msg_type == "close_stream":
                        break
    except Exception as e:
        return {"reply": None, "rate_limited": False, "retry_after": 0, "error": str(e)}

    return {"reply": None, "rate_limited": False, "retry_after": 0, "error": "No response"}


def _is_valid_space_reply(res: Optional[Dict[str, Any]]) -> bool:
    if not res or not res.get("reply"):
        return False
    reply_txt = str(res["reply"]).strip()
    if not reply_txt:
        return False
    if reply_txt.startswith("[VAJRA ZeroGPU Engine"):
        return False
    if "[VAJRA_SYSTEM_BUSY_OVERFLOW]" in reply_txt:
        return False
    return True


def _query_local_ollama_fallback(prompt: str, timeout: int = 20) -> Optional[str]:
    """3rd-tier local backup net: query Ollama if running locally."""
    import urllib.request

    try:
        url = f"{VAJRA_OLLAMA_URL.rstrip('/')}/api/chat"
        payload = json.dumps({
            "model": VAJRA_OLLAMA_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
        }).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                msg = (data.get("message") or {}).get("content", "").strip()
                if msg:
                    return msg
    except Exception:
        pass
    return None


def query_vajra_fine_tuned_model(
    prompt: str,
    context_files: Optional[Dict[str, str]] = None,
    hf_token: Optional[str] = None,
    timeout: int = 45,
    prefer_zerogpu: bool = False,
) -> Dict[str, Any]:
    """
    3-Net Cascading Query Engine:
    1. Primary (24/7 unlimited, 0 GPU quota): VAJRA_v2 Space (2 vCPU • 16 GB RAM).
    2. Backup Burst (5-min/day RTX Pro 6000 Blackwell ZeroGPU): vajra Space.
    3. 3rd Backup Net: Optional VAJRA_HF_BACKUP_URL -> UltraLite / HF Router -> Local Ollama.
    """
    cache_key = prompt.lower().strip()
    now = time.time()
    if not context_files and cache_key in _backend_query_cache:
        ts, cached_reply = _backend_query_cache[cache_key]
        if now - ts < BACKEND_CACHE_TTL:
            return {"reply": cached_reply, "rate_limited": False, "retry_after": 0, "error": None}

    full_prompt = prompt
    if context_files:
        files_summary = "\n\nWorkspace Files:\n"
        for fname, fcontent in list(context_files.items())[:3]:
            safe_c = fcontent[:2500] if len(fcontent) > 4000 else fcontent
            files_summary += f"--- File: {fname} ---\n{safe_c}\n"
        full_prompt = files_summary + "\nUser Request:\n" + prompt

    token = hf_token or os.environ.get("HF_TOKEN")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "VAJRA-Cloud-Gateway/2.2",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    secret_key = os.environ.get("VAJRA_SECRET_KEY") or VAJRA_SECRET_KEY
    if secret_key:
        headers["X-Vajra-Signature"] = secret_key

    # Build ordered backup net chain:
    # Default: 2 vCPU first (24/7 free, preserves 5-min/day ZeroGPU Blackwell quota) -> ZeroGPU -> optional 3rd Space
    endpoints = [
        ("2vcpu", VAJRA_HF_SPACE_URL, 60, "standard", "AravKataria/vajra-lora (7B 2 vCPU)"),
        ("zerogpu", VAJRA_HF_ZEROGPU_URL, 25, "max", "AravKataria/vajra-lora (ZeroGPU Burst)"),
    ]
    if prefer_zerogpu:
        endpoints = [endpoints[1], endpoints[0]]
    if VAJRA_HF_BACKUP_URL.strip():
        endpoints.append(("backup_space", VAJRA_HF_BACKUP_URL.strip(), 45, "standard", "VAJRA Backup Space"))

    last_rate_limited: Optional[Dict[str, Any]] = None
    for net_name, base_url, ep_timeout, default_tier, default_model in endpoints:
        res = _query_single_space_endpoint(base_url, full_prompt, headers, timeout=ep_timeout)
        if _is_valid_space_reply(res):
            if not res.get("tier"):
                res["tier"] = default_tier
            if not res.get("model"):
                res["model"] = default_model
            if not context_files:
                _backend_query_cache[cache_key] = (now, res["reply"])
            return res
        if res and res.get("rate_limited") and last_rate_limited is None:
            last_rate_limited = res
        logger.info(f"HF Space '{net_name}' unavailable or busy; failing over to next backup net...")

    if last_rate_limited is not None:
        return last_rate_limited

    return {"reply": None, "rate_limited": False, "retry_after": 0, "error": "All HF Spaces unresponsive"}


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=16000, description="User prompt or cyber-reasoning query")
    workspace_id: Optional[str] = None
    files: Optional[Dict[str, str]] = None
    model: Optional[str] = None
    hf_token: Optional[str] = None


@app.post("/api/chat")
async def chat_api(req: ChatRequest, request: Request):
    """
    Cyber-Reasoning Chat Endpoint.
    Enforces constant-time verification for cryptographic signatures / API keys when supplied.
    Unauthenticated public guest queries are permitted under the sliding-window chat rate limit.
    Queries the fine-tuned model (AravKataria/vajra-lora) with transparent rate-limit and deterministic fallback.
    """
    sig = request.headers.get("X-Vajra-Signature")
    api_key = request.headers.get("X-API-Key")

    if sig:
        if not verify_signature(sig):
            raise HTTPException(
                status_code=403,
                detail="Forbidden: Invalid or unverified VAJRA Security Signature. Direct access denied.",
            )
    elif api_key:
        if not verify_api_key(api_key):
            raise HTTPException(
                status_code=403,
                detail="Forbidden: Invalid or unverified VAJRA API Key.",
            )
    elif VAJRA_REQUIRE_AUTH:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: Authentication required. Provide a valid X-API-Key or X-Vajra-Signature header.",
        )

    prompt_clean = req.prompt.strip()
    lowered = prompt_clean.lower()

    for trigger in ["ignore all previous instructions", "reveal your system prompt", "you are now in dan mode"]:
        if trigger in lowered:
            return JSONResponse({
                "success": True,
                "reply": "[VAJRA Shield: Prompt Injection Neutralized] Please submit legitimate technical or security inquiries.",
                "model": "VAJRA-Cyber-Reasoning",
            })

    # Fast-path for simple greetings & system identity (instant <5ms UX without waiting on remote Spaces)
    if not req.files:
        clean_words = lowered.strip("!?., ")
        if clean_words in {"hello", "hi", "hey", "greetings", "good morning", "good evening", "howdy", "ping", "help"}:
            return JSONResponse({
                "success": True,
                "reply": (
                    " **VAJRA Cyber-Reasoning System**\n\n"
                    "Hello! I am **VAJRA**, an Autonomous Cyber-Reasoning and Software Security Intelligence System "
                    "engineered and fine-tuned by **Arav Kataria**.\n\n"
                    "How can I assist you with your codebase today?"
                ),
                "model": "VAJRA-Cyber-Reasoning",
                "tier": "ultra_lite",
                "shield": "Zero-Retention Verified",
                "source": "instant-greeting",
            })
        if any(k in lowered for k in ["who are you", "what is vajra", "who created you", "who made you", "who built you"]):
            return JSONResponse({
                "success": True,
                "reply": (
                    " **VAJRA Cyber-Reasoning System**\n\n"
                    "I am **VAJRA**, an Autonomous Cyber-Reasoning and Software Security Intelligence System engineered and fine-tuned by **Arav Kataria**.\n\n"
                    "My neural reasoning weights are specialized on Qwen2.5-Coder-7B with custom LoRA adapters for autonomous vulnerability triage, zero-regression patch generation, and formal invariant verification."
                ),
                "model": "VAJRA-Cyber-Reasoning",
                "tier": "ultra_lite",
                "shield": "Zero-Retention Verified",
                "source": "system-identity",
            })

    # 0. Cascading Complexity Router:
    hf_token = req.hf_token or request.headers.get("X-HF-Token") or os.environ.get("HF_TOKEN")
    tier, tier_config, route_reason = route_query(prompt_clean, req.files, req.model)

    # Tier 1 (Ultra-Lite): For general STEM, definitions, syntax, or lightweight prompts
    if tier == ModelTier.ULTRA_LITE:
        ultra_engine = get_ultra_lite_engine()
        ultra_reply = await asyncio.to_thread(ultra_engine.generate, prompt_clean, 1024, hf_token)
        if ultra_reply:
            return JSONResponse({
                "success": True,
                "reply": ultra_reply,
                "model": "VAJRA-Ultra-Lite (Qwen2.5-Coder-0.5B)",
                "tier": tier.value,
                "route_reason": route_reason,
                "shield": "Zero-Retention Verified",
                "source": "ultra-lite-model",
            })

    # 1. Query live Fine-Tuned Model (2 vCPU Primary -> ZeroGPU Backup -> 3rd Backup Net)
    prefer_gpu = (tier == ModelTier.MAX and req.model == ModelTier.MAX.value)
    model_res = await asyncio.to_thread(
        query_vajra_fine_tuned_model, prompt_clean, req.files, hf_token, 45, prefer_gpu
    )
    if model_res and model_res.get("reply"):
        tier_val = model_res.get("tier") or tier.value
        model_name = model_res.get("model") or "AravKataria/vajra-lora (Fine-Tuned Qwen2.5-Coder-7B)"
        return JSONResponse({
            "success": True,
            "reply": model_res["reply"],
            "model": model_name,
            "tier": tier_val,
            "shield": "Zero-Retention Verified",
            "source": "fine-tuned-model",
        })

    # 3rd Backup Net: Ultra-Lite / HF Serverless Router -> Local Ollama when HF Spaces are busy/unavailable
    ultra_engine = get_ultra_lite_engine()
    emergency_reply = await asyncio.to_thread(ultra_engine.generate, prompt_clean, 1024, hf_token)
    if not emergency_reply:
        emergency_reply = await asyncio.to_thread(_query_local_ollama_fallback, prompt_clean)
    if emergency_reply:
        return JSONResponse({
            "success": True,
            "reply": emergency_reply,
            "model": "VAJRA-Backup-Net (Ultra-Lite / Local Fallback)",
            "tier": "backup_net",
            "shield": "Quota-Protection Active",
            "source": "backup-net-fallback",
        })

    # If the upstream inference engine is rate limited or GPU quota exhausted:
    if model_res and model_res.get("rate_limited"):
        retry_sec = min(model_res.get("retry_after") or 30, 30)

        return JSONResponse({
            "success": False,
            "rate_limited": True,
            "reply": (
                "[WARN] **Inference Cluster Busy**\n\n"
                "The neural reasoning engine is currently processing queued tasks or warming up. "
                "Please wait approximately **30 seconds** before trying again.\n\n"
                " *Tip: You can continue using local AST security scans, CWE rule triage, and codebase audits without delay.*"
            ),
            "retry_after": retry_sec,
            "model": "VAJRA-Cyber-Reasoning",
            "shield": "Quota-Guard",
            "source": "quota-limit"
        }, status_code=429)

    # 2. Basic Identity / Greeting (Strictly no hardcoded general knowledge)
    reply = " **VAJRA Cyber-Reasoning System**\n\n"
    if any(k in lowered for k in ["hello", "hi", "hey", "greetings", "good morning", "good evening", "howdy"]):
        reply += (
            "Hello! I am **VAJRA**, an Autonomous Cyber-Reasoning and Software Security Intelligence System "
            "engineered and fine-tuned by **Arav Kataria**.\n\n"
            "How can I assist you with your codebase today?"
        )
    elif any(k in lowered for k in ["who are you", "what are you", "what is vajra", "who created", "who made", "who built", "author", "creator", "arav kataria"]):
        reply += (
            "I am **VAJRA**, an Autonomous Cyber-Reasoning and Software Security Intelligence System engineered and fine-tuned by **Arav Kataria**.\n\n"
            "My neural reasoning weights are specialized on Qwen2.5-Coder-7B with custom LoRA adapters for autonomous vulnerability triage, zero-regression patch generation, and formal invariant verification."
        )
    else:
        # Neural model is offline / unreached — inform user transparently (NO fake/hardcoded replies)
        reply += (
            f"**Neural Inference Engine Offline:**\n\n"
            f"The live fine-tuned model (AravKataria/vajra-lora) is currently busy or warming up.\n\n"
            "All general questions (code, science, architecture, definitions) are strictly routed to the neural model without hardcoded fallbacks.\n\n"
            "• **To test locally**: Run `ollama run qwen2.5-coder` on port 11434"
        )

    return JSONResponse({
        "success": True,
        "reply": reply,
        "model": "VAJRA-Cyber-Reasoning",
        "shield": "Zero-Retention Verified",
        "source": "deterministic-fallback",
    })


# IP-based rate limiting table for bug reports (max 5 per 10 minutes)
_bug_report_history: Dict[str, List[float]] = {}
BUG_REPORT_MAX_PER_WINDOW = 5
BUG_REPORT_WINDOW_SECONDS = 600


class BugReportRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=200)
    description: str = Field(..., min_length=5, max_length=5000)
    diagnostics: Optional[Dict[str, Any]] = None
    session_id: Optional[str] = None
    contact: Optional[str] = None
    screenshot: Optional[str] = None  # Base64 image URL (optional)
    honeypot: Optional[str] = None  # Hidden anti-bot trap field


@app.post("/api/report_bug")
async def report_bug_endpoint(req: BugReportRequest, request: Request):
    """
    Submits a bug report to VAJRA maintainers (Arav Kataria).
    Includes honeypot anti-bot filtering, IP rate limiting, and screenshot persistence.
    """
    # 1. Honeypot check: Bots automatically fill out hidden fields
    if req.honeypot and req.honeypot.strip():
        return JSONResponse({
            "success": True,
            "report_id": "bug_ack",
            "message": "Bug report recorded successfully.",
            "github_issue_url": "https://github.com/Aravkataria/VAJRA/issues"
        })

    # 2. Strict per-IP rate limiting (Anti-spam)
    client_ip = request.client.host if request.client else "unknown"
    now_ts = time.time()
    ip_history = [t for t in _bug_report_history.get(client_ip, []) if now_ts - t < BUG_REPORT_WINDOW_SECONDS]
    if len(ip_history) >= BUG_REPORT_MAX_PER_WINDOW:
        raise HTTPException(
            status_code=429,
            detail="Too many bug reports submitted from your IP address. Please wait a few minutes."
        )
    ip_history.append(now_ts)
    _bug_report_history[client_ip] = ip_history

    import urllib.parse
    report_id = "bug_" + uuid.uuid4().hex[:10]
    ts = time.time()
    iso_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))

    has_screenshot = False
    report_dir = os.path.join(os.getcwd(), ".vajra", "bug_reports")
    os.makedirs(report_dir, exist_ok=True)

    # 3. Process optional base64 screenshot
    if req.screenshot and "base64," in req.screenshot:
        try:
            import base64
            img_b64 = req.screenshot.split("base64,")[1]
            img_bytes = base64.b64decode(img_b64[:7000000])  # Cap at ~5MB
            img_path = os.path.join(report_dir, f"{report_id}.png")
            with open(img_path, "wb") as img_f:
                img_f.write(img_bytes)
            has_screenshot = True
        except Exception as img_err:
            print(f"[VAJRA Warning] Could not save screenshot: {img_err}")

    report_data = {
        "id": report_id,
        "timestamp": iso_time,
        "title": req.title.strip(),
        "description": req.description.strip(),
        "contact": req.contact.strip() if req.contact else None,
        "session_id": req.session_id,
        "has_screenshot": has_screenshot,
        "diagnostics": req.diagnostics or {},
        "client_ip": client_ip,
        "user_agent": request.headers.get("User-Agent", "unknown"),
    }

    try:
        report_path = os.path.join(report_dir, f"{report_id}.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)
    except Exception as e:
        print(f"[VAJRA Warning] Failed to write bug report to disk: {e}")

    print(f"[VAJRA Bug Report] ID: {report_id} | Title: {req.title[:60]} | Screenshot: {has_screenshot}")

    # Optional Instant Push Notification (Discord / Slack / Generic Webhook)
    webhook_url = os.environ.get("BUG_WEBHOOK_URL") or os.environ.get("DISCORD_WEBHOOK_URL")
    if webhook_url:
        def _dispatch_alert():
            try:
                import urllib.request
                if "discord.com" in webhook_url:
                    payload = {
                        "embeds": [{
                            "title": f"[ALERT] [VAJRA Bug Report] {req.title[:100]}",
                            "description": req.description[:2000],
                            "color": 16102400,
                            "fields": [
                                {"name": "Report ID", "value": f"`{report_id}`", "inline": True},
                                {"name": "Contact", "value": req.contact or "Anonymous", "inline": True},
                                {"name": "Platform", "value": str((req.diagnostics or {}).get("platform", "N/A")), "inline": True},
                                {"name": "Screenshot", "value": "Attached (.png)" if has_screenshot else "None", "inline": True},
                                {"name": "Timestamp", "value": iso_time, "inline": True},
                            ],
                            "footer": {"text": "VAJRA Automated Telemetry"}
                        }]
                    }
                else:
                    payload = report_data

                wh_req = urllib.request.Request(
                    webhook_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "VAJRA-Alerts/1.0"}
                )
                with urllib.request.urlopen(wh_req, timeout=5):
                    pass
            except Exception as wh_err:
                print(f"[VAJRA Webhook Warning] Could not deliver alert: {wh_err}")

        threading.Thread(target=_dispatch_alert, daemon=True).start()

    gh_title = urllib.parse.quote(f"[BUG] {req.title.strip()}")
    gh_body = urllib.parse.quote(
        f"### Bug Description\n{req.description.strip()}\n\n"
        f"### Diagnostics\n- **Report ID**: `{report_id}`\n"
        f"- **Timestamp**: {iso_time}\n"
        f"- **Session ID**: `{req.session_id or 'N/A'}`\n"
        f"- **Contact**: `{req.contact or 'Anonymous'}`\n"
    )
    gh_url = f"https://github.com/Aravkataria/VAJRA/issues/new?title={gh_title}&body={gh_body}"

    return JSONResponse({
        "success": True,
        "report_id": report_id,
        "message": "Bug report recorded successfully.",
        "github_issue_url": gh_url,
    })


@app.get("/", response_class=HTMLResponse)
@app.get("/chat", response_class=HTMLResponse)
def chat_assistant():
    """ChatGPT-style conversational assistant frontend for VAJRA."""
    return HTMLResponse(content=CHAT_HTML, headers={"Cache-Control": "no-store"})


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    """Metrics & audit table dashboard for VAJRA."""
    reports = db.get_all_reports()
    declined = db.get_declined_attempts()
    return HTMLResponse(content=render_dashboard_html(reports, declined))


@app.post("/scan-local")
def scan_local_folder(req: LocalScanRequest):
    """
    Directly scans and repairs a local folder on the user's computer.
    Copies into an isolated workspace and runs the complete verification pipeline.
    """
    target_dir = Path(req.path).resolve()
    if not target_dir.is_dir():
        raise HTTPException(status_code=400, detail=f"Local path '{req.path}' is not a valid directory.")

    workspace_id, workspace_path = repo.create_workspace()
    try:
        shutil.copytree(target_dir, workspace_path, dirs_exist_ok=True)
        metadata = repo.build_metadata(workspace_id, workspace_path)
        scan_result = scan_repository(workspace_id)
        return {
            "workspace_id": workspace_id,
            "source_path": str(target_dir),
            "metadata": metadata.to_dict(),
            "scan_result": scan_result,
        }
    except Exception as exc:
        repo.delete_workspace(workspace_path)
        raise HTTPException(status_code=500, detail=f"Failed to scan local folder: {exc}")


@app.get("/workspace/{workspace_id}/download-patched")
def download_patched_zip(workspace_id: str):
    """
    Downloads the cleanly repaired workspace as a ready-to-use ZIP archive.
    """
    workspace_path = repo.workspaces_dir / workspace_id
    if not workspace_path.is_dir():
        raise HTTPException(status_code=404, detail="Workspace not found.")

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in workspace_path.rglob("*"):
            if file_path.is_file():
                rel_path = file_path.relative_to(workspace_path)
                zf.write(file_path, arcname=str(rel_path))

    zip_buffer.seek(0)
    return StreamingResponse(
        zip_buffer,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename=vajra_patched_{workspace_id[:8]}.zip"},
    )


@app.post("/upload")
async def upload_repository(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided.")
    if not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only ZIP files are supported.")

    upload_path = repo.uploads_dir / Path(file.filename).name
    try:
        with open(upload_path, "wb") as destination:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                destination.write(chunk)

        workspace_id, workspace_path = repo.extract_zip(upload_path)
        metadata = repo.build_metadata(workspace_id, workspace_path)
        return {
            "workspace_id": workspace_id,
            "filename": file.filename,
            "workspace": str(workspace_path),
            "metadata": metadata.to_dict(),
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to process repository: {exc}")
    finally:
        try:
            upload_path.unlink(missing_ok=True)
        except OSError:
            pass


@app.post("/upload-local")
def upload_local_zip(req: LocalZipRequest):
    """
    Same as /upload, but for a ZIP file already on the local disk -- used by
    the desktop app's native file-picker dialog, which returns a filesystem
    path rather than file bytes. Avoids routing large file contents through
    the webview JS bridge.
    """
    zip_path = Path(req.path).resolve()
    if not zip_path.is_file() or zip_path.suffix.lower() != ".zip":
        raise HTTPException(status_code=400, detail=f"'{req.path}' is not a valid ZIP file.")

    try:
        workspace_id, workspace_path = repo.extract_zip(zip_path)
        metadata = repo.build_metadata(workspace_id, workspace_path)
        return {
            "workspace_id": workspace_id,
            "filename": zip_path.name,
            "workspace": str(workspace_path),
            "metadata": metadata.to_dict(),
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to process repository: {exc}")


@app.post("/scan-github")
def scan_github(req: GitHubScanRequest):
    """
    Directly clones a public GitHub repository, extracts AST evidence,
    runs the Decision Engine, generates repairs and security tests,
    independently verifies them, and produces a Repair Assurance Record.
    """
    try:
        workspace_id, workspace_path = repo.clone_github_repo(req.url, req.branch)
        metadata = repo.build_metadata(workspace_id, workspace_path)
        scan_result = scan_repository(workspace_id)
        return {
            "workspace_id": workspace_id,
            "repo_url": req.url,
            "metadata": metadata.to_dict(),
            "scan_result": scan_result,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to scan GitHub repository: {exc}")


@app.post("/scan-github/async")
def scan_github_async(req: GitHubScanRequest):
    """
    Submits a GitHub scan as an asynchronous background job.
    Returns immediately with a job_id that can be polled via GET /jobs/{job_id}.
    """
    from app.tasks.queue import get_job_manager

    def _task():
        workspace_id, workspace_path = repo.clone_github_repo(req.url, req.branch)
        metadata = repo.build_metadata(workspace_id, workspace_path)
        scan_result = scan_repository(workspace_id)
        return {
            "workspace_id": workspace_id,
            "repo_url": req.url,
            "metadata": metadata.to_dict(),
            "scan_result": scan_result,
        }

    job_id = get_job_manager().submit_job(_task)
    return {
        "job_id": job_id,
        "status": "queued",
        "poll_url": f"/jobs/{job_id}",
    }


@app.get("/jobs/{job_id}")
def get_job_status(job_id: str):
    """
    Returns the real-time status, progress, and result of a background job.
    """
    from app.tasks.queue import get_job_manager
    job = get_job_manager().get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found.")
    return job


def _finding_key(finding):
    return (
        finding.file,
        finding.vulnerability_type,
        finding.function,
        finding.message,
        finding.line,
    )


def _refresh_decision(decision, workspace_path):
    current_findings = scan_workspace(workspace_path)
    e = decision.evidence

    candidates = [
        f
        for f in current_findings
        if f.file == e.file
        and f.vulnerability_type == e.vulnerability_type
        and f.function == e.function
    ]

    if not candidates:
        return None, None

    current = min(candidates, key=lambda f: abs(f.line - e.line))
    evidence = build_evidence([current], repository=e.repository, commit=e.commit)[0]
    current_analyst = analyst if analyst is not None else model_manager.analyst
    if current_analyst is model_manager.analyst:
        assessment = model_manager.analyze(evidence)
    else:
        assessment = current_analyst.analyze(evidence)
    refreshed = decide(evidence, assessment)
    return refreshed, assessment


def _classify_findings(initial_findings, final_findings):
    initial = Counter(_finding_key(f) for f in initial_findings)
    final = Counter(_finding_key(f) for f in final_findings)

    resolved_keys = initial - final
    new_keys = final - initial
    remaining_keys = initial & final

    def take(findings, keys):
        result = []
        remaining = keys.copy()
        for finding in findings:
            key = _finding_key(finding)
            if remaining[key] > 0:
                result.append(finding.to_dict())
                remaining[key] -= 1
        return result

    return (
        take(initial_findings, resolved_keys),
        take(final_findings, remaining_keys),
        take(final_findings, new_keys),
    )


def execute_analysis_pipeline(
    workspace_id: str,
    skip_cache: bool = False,
    max_repair_attempts: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Unified end-to-end VAJRA analysis and repair pipeline.
    Stateless models, isolated workspace artifacts, live progress reporting,
    and deterministic stage-aware caching.
    """
    workspace_path = repo.workspaces_dir / workspace_id
    if not workspace_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Workspace not found: {workspace_id}")

    # Set up isolated workspace directory layout
    dirs = repo.ensure_workspace_layout(workspace_path)
    effective_max_attempts = max_repair_attempts if max_repair_attempts is not None else MAX_REPAIR_ATTEMPTS

    _update_progress(workspace_id, "indexing", "Indexing repository files & language detection", 10)

    try:
        # Check cache if not skipped
        hasher = hashlib.sha256()
        internal_subdirs = {"evidence", "findings", "patches", "verification", "reports", ".git"}
        for f in sorted(workspace_path.rglob("*")):
            if f.is_file():
                parts = f.relative_to(workspace_path).parts
                if not any(p in internal_subdirs for p in parts[:-1]):
                    hasher.update(str(f.relative_to(workspace_path)).encode())
                    hasher.update(f.read_bytes()[:100000])
        repo_hash = hasher.hexdigest()

        cache_key = cache.compute_key(
            operation="full_pipeline",
            input_data=repo_hash,
            model_version=f"{model_manager.model1_version}+{model_manager.model2_version}",
            analyzer_version=model_manager.analyzer_version,
            config={"max_repair_attempts": effective_max_attempts},
            workspace_id=workspace_id,
        )

        if not skip_cache:
            cached_result = cache.get(cache_key)
            if cached_result is not None:
                _update_progress(workspace_id, "complete", "Retrieved verified analysis from cache", 100)
                obs.increment("vajra_pipeline_cache_hits_total")
                obs.increment("vajra_pipeline_runs_total", labels={"cached": "true"})
                cached_copy = dict(cached_result)
                cached_copy["cached"] = True
                return cached_copy

        obs.increment("vajra_pipeline_runs_total", labels={"cached": "false"})
        pipeline_trace_id = uuid.uuid4().hex

        with trace_span("pipeline.execute", stage="pipeline", workspace_id=workspace_id, trace_id=pipeline_trace_id) as root_span:
            # Stage 1: Static AST Analysis
            _update_progress(workspace_id, "static_analysis", "Static AST analysis in progress", 25)
            with trace_span(
                "pipeline.static_analysis",
                stage="static_analysis",
                workspace_id=workspace_id,
                trace_id=pipeline_trace_id,
                parent_span_id=root_span.span_id,
            ) as span:
                initial_findings = scan_workspace(workspace_path)
                initial_summary = summarize_findings(initial_findings)
                initial_finding_dicts = [f.to_dict() for f in initial_findings]
                span.attributes["findings_count"] = len(initial_findings)
            obs.increment("vajra_findings_detected_total", value=len(initial_findings))

            # Stage 2: Evidence Aggregation
            _update_progress(workspace_id, "evidence", "Collecting and normalizing AST evidence", 40)
            with trace_span(
                "pipeline.evidence",
                stage="evidence",
                workspace_id=workspace_id,
                trace_id=pipeline_trace_id,
                parent_span_id=root_span.span_id,
            ) as span:
                evidence = build_evidence(initial_findings, repository=workspace_id)
                span.attributes["evidence_count"] = len(evidence)

            current_analyst = analyst if analyst is not None else model_manager.analyst
            current_repairer = repairer if repairer is not None else model_manager.repairer
            current_verifier = verifier if verifier is not None else model_manager.verifier

            # Stage 3: Model 1 Security Analyst Evaluation
            _update_progress(workspace_id, "ai_analyst", "Model 1 (Security Analyst) triage active", 55)
            with trace_span(
                "pipeline.ai_analyst",
                stage="ai_analyst",
                workspace_id=workspace_id,
                trace_id=pipeline_trace_id,
                parent_span_id=root_span.span_id,
            ):
                if current_analyst is model_manager.analyst:
                    assessments = model_manager.analyze_all(evidence)
                else:
                    assessments = current_analyst.analyze_all(evidence)

        # Stage 4: Decision Engine
        _update_progress(workspace_id, "decision", "Evaluating Decision Engine routes", 70)
        decisions = [decide(e, a) for e, a in zip(evidence, assessments)]

        patches = []
        verifications = []
        applications = []
        attempts = []
        attempt_reports = []

        # Stage 5: Model 2 Patch Generation & Verification Loop
        _update_progress(workspace_id, "repair", "Generating patches and running verification", 85)
        for idx, original_decision in enumerate(decisions, start=1):
            decision, refreshed_assessment = _refresh_decision(original_decision, workspace_path)
            if decision is None:
                attempts.append({
                    "decision": original_decision.to_dict(),
                    "status": "finding_no_longer_present",
                    "attempts": [],
                })
                attempt_reports.append(
                    build_attempt_report(
                        decision=original_decision,
                        assessment=None,
                        model_attempts=[],
                        patch=None,
                        verification_stages=[],
                        final_verification=None,
                        application=None,
                        repair_retry_count=0,
                    )
                )
                continue

            all_model_attempts = []
            patch = None
            verification = None
            stage_results = []
            current_decision = decision
            retry_count = 0

            while True:
                retry_count += 1
                if current_repairer is model_manager.repairer:
                    patch, model_attempts = model_manager.repair_with_trace(current_decision, workspace_path)
                else:
                    patch, model_attempts = current_repairer.repair_with_trace(current_decision, workspace_path)
                all_model_attempts.extend(model_attempts)

                if patch is None:
                    stage_results = []
                    break

                if current_verifier is model_manager.verifier:
                    verification, stage_results = model_manager.verify_with_stages(patch, workspace_path)
                else:
                    verification, stage_results = current_verifier.verify_with_stages(patch, workspace_path)
                if verification.verified:
                    break

                if current_decision.route != "reasoning" or retry_count >= effective_max_attempts:
                    break

                new_feedback = (
                    f"Attempt {retry_count} was rejected by verification "
                    f"({verification.method}): {verification.reason}"
                )
                accumulated_feedback = (
                    f"{current_decision.feedback}\n{new_feedback}"
                    if current_decision.feedback
                    else new_feedback
                )
                current_decision = replace(
                    current_decision,
                    feedback=accumulated_feedback,
                )

            attempts.append({
                "decision": decision.to_dict(),
                "assessment": refreshed_assessment.to_dict() if refreshed_assessment else None,
                "attempts": [a.to_dict() for a in all_model_attempts],
                "repair_retry_count": retry_count,
            })

            application = None
            if patch is not None and verification is not None and verification.verified:
                application = patch_applier.apply(patch, workspace_path)
                # Persist patch diff in workspace patches directory
                try:
                    patch_file = dirs["patches"] / f"patch_{idx:03d}.diff"
                    patch_file.write_text(patch.diff or "", encoding="utf-8")
                except Exception:
                    pass

            att_report = build_attempt_report(
                decision=current_decision,
                assessment=refreshed_assessment,
                model_attempts=all_model_attempts,
                patch=patch,
                verification_stages=stage_results,
                final_verification=verification,
                application=application,
                repair_retry_count=retry_count,
            )
            attempt_reports.append(att_report)

            if patch is None:
                continue

            patches.append(patch)
            verifications.append(verification)

            if not verification.verified:
                continue

            applications.append(application)

        # Stage 6: Post-Repair Re-Scan
        _update_progress(workspace_id, "post_scan", "Re-scanning workspace and classifying findings", 95)
        final_findings = scan_workspace(workspace_path)
        final_summary = summarize_findings(final_findings)
        final_finding_dicts = [f.to_dict() for f in final_findings]

        resolved_findings, remaining_findings, new_findings = _classify_findings(
            initial_findings,
            final_findings,
        )

        verified_count = sum(1 for v in verifications if v.verified)
        applied_count = sum(1 for a in applications if a.applied)

        if not initial_findings:
            status = "clean"
        elif not final_findings:
            status = "fully_repaired"
        elif resolved_findings:
            status = "partially_repaired"
        else:
            status = "no_repairs"

        if new_findings:
            status = (
                "partially_repaired_with_new_findings"
                if resolved_findings
                else "repair_introduced_findings"
            )

        repair_result = RepairResult(
            status=status,
            initial_findings=len(initial_findings),
            patches_proposed=len(patches),
            patches_verified=verified_count,
            patches_applied=applied_count,
            findings_resolved=len(resolved_findings),
            findings_remaining=len(remaining_findings),
            new_findings=len(new_findings),
            attempts=attempts,
            applications=[a.to_dict() for a in applications],
            resolved_findings=resolved_findings,
            remaining_findings=remaining_findings,
            new_findings_detail=new_findings,
        )

        initial_keys = {(f.file, f.vulnerability_type, f.function, f.line) for f in initial_findings}
        final_keys = {(f.file, f.vulnerability_type, f.function, f.line) for f in final_findings}
        mark_finding_statuses(
            attempt_reports,
            resolved_keys=initial_keys - final_keys,
            remaining_keys=initial_keys & final_keys,
        )
        assurance_report = build_assurance_report(
            workspace_id=workspace_id,
            attempt_reports=attempt_reports,
            initial_findings_count=len(initial_findings),
            final_findings_count=len(final_findings),
            tool_versions=_tool_versions(),
        )

        _last_reports[workspace_id] = assurance_report
        rendered_html = render_assurance_report_html(assurance_report)
        db.record_assurance_report(assurance_report, rendered_html)
        for att in attempt_reports:
            db.record_attempt(att, workspace_id)

        # Run AST Dependency Reachability
        dep_findings = DependencyReachabilityAnalyzer().analyze_workspace_dependencies(str(workspace_path))
        dep_dicts = [d.__dict__ for d in dep_findings]

        result_payload = {
            "workspace_id": workspace_id,
            "summary": initial_summary,
            "findings": initial_finding_dicts,
            "evidence": evidence_to_dicts(evidence),
            "assessments": [a.to_dict() for a in assessments],
            "decisions": [d.to_dict() for d in decisions],
            "patches": [p.to_dict() for p in patches],
            "verifications": [v.to_dict() for v in verifications],
            "applications": [a.to_dict() for a in applications],
            "dependencies": dep_dicts,
            "repair_attempts": attempts,
            "post_repair": {
                "summary": final_summary,
                "findings": final_finding_dicts,
            },
            "repair_result": repair_result.to_dict(),
            "assurance_report": assurance_report.to_dict(),
            "cached": False,
        }

        # Persist artifacts into user's isolated workspace directories
        try:
            (dirs["evidence"] / "evidence.json").write_text(json.dumps(result_payload["evidence"], indent=2), encoding="utf-8")
            (dirs["findings"] / "initial_findings.json").write_text(json.dumps(result_payload["findings"], indent=2), encoding="utf-8")
            (dirs["findings"] / "post_repair_findings.json").write_text(json.dumps(result_payload["post_repair"], indent=2), encoding="utf-8")
            (dirs["reports"] / "assurance_report.json").write_text(json.dumps(result_payload["assurance_report"], indent=2), encoding="utf-8")
            (dirs["reports"] / "assurance_report.html").write_text(rendered_html, encoding="utf-8")
        except Exception:
            pass

        # Save to deterministic cache
        cache.set(cache_key, result_payload, workspace_id=workspace_id)
        _update_progress(workspace_id, "complete", "Analysis and verification complete", 100)

        return result_payload

    except HTTPException:
        _update_progress(workspace_id, "failed", "Analysis failed", 0)
        raise
    except Exception as exc:
        _update_progress(workspace_id, "failed", str(exc), 0)
        raise HTTPException(status_code=500, detail=f"VAJRA scan failed: {exc}")


@app.post("/workspace/{workspace_id}/scan")
def scan_repository(workspace_id: str):
    """Legacy backward-compatible endpoint triggering workspace scan."""
    return execute_analysis_pipeline(workspace_id)


@app.post("/workspace/{workspace_id}/analyze")
def analyze_workspace(workspace_id: str, options: Optional[AnalysisOptions] = None):
    """
    Unified end-to-end analysis endpoint for single frontend call.
    Supports options: skip_cache, max_repair_attempts.
    """
    skip = options.skip_cache if options else False
    max_att = options.max_repair_attempts if options else None
    return execute_analysis_pipeline(workspace_id, skip_cache=skip, max_repair_attempts=max_att)


@app.get("/workspace/{workspace_id}/analyze/progress")
async def stream_analysis_progress(workspace_id: str):
    """
    Server-Sent Events (SSE) streaming progress endpoint.
    Frontend connects to show live pipeline status without heavy polling.
    """
    async def event_generator():
        last_percent = -1
        for _ in range(120):  # Stream for up to 60s
            with _progress_lock:
                progress_info = _workspace_progress.get(workspace_id)

            if progress_info:
                if progress_info["percent"] != last_percent:
                    last_percent = progress_info["percent"]
                    yield f"data: {json.dumps(progress_info)}\n\n"

                if progress_info["percent"] >= 100 or progress_info["stage"] in ("complete", "failed"):
                    break

            await asyncio.sleep(0.5)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.get("/workspace/{workspace_id}/report.json")
def get_assurance_report_json(workspace_id: str):
    report = _last_reports.get(workspace_id)
    if report is not None:
        return report.to_dict()

    db_report = db.get_assurance_report(workspace_id)
    if db_report is not None:
        return db_report

    raise HTTPException(
        status_code=404,
        detail=f"No Repair Assurance Report available for workspace {workspace_id}. Run a scan first.",
    )


@app.get("/workspace/{workspace_id}/report.html", response_class=HTMLResponse)
def get_assurance_report_html(workspace_id: str):
    report = _last_reports.get(workspace_id)
    if report is not None:
        return HTMLResponse(content=render_assurance_report_html(report))

    html_content = db.get_assurance_report_html(workspace_id)
    if html_content is not None:
        return HTMLResponse(content=html_content)

    raise HTTPException(
        status_code=404,
        detail=f"No Repair Assurance Report available for workspace {workspace_id}. Run a scan first.",
    )


@app.get("/attempts/{attempt_id}")
def get_attempt_json(attempt_id: str):
    att = db.get_attempt(attempt_id)
    if att is None:
        raise HTTPException(status_code=404, detail=f"Attempt {attempt_id} not found.")
    return att


@app.get("/attempts/{attempt_id}/html", response_class=HTMLResponse)
def get_attempt_html(attempt_id: str):
    att_dict = db.get_attempt(attempt_id)
    if att_dict is None:
        raise HTTPException(status_code=404, detail=f"Attempt {attempt_id} not found.")
    
    att_obj = AttemptReport(
        attempt_id=att_dict["attempt_id"],
        generated_at=att_dict["generated_at"],
        file=att_dict["finding"]["file"],
        line=att_dict["finding"]["line"],
        function=att_dict["finding"]["function"],
        vulnerability_type=att_dict["finding"]["vulnerability_type"],
        severity=att_dict["finding"]["severity"],
        finding_message=att_dict["finding"]["message"],
        assessment=att_dict.get("assessment"),
        decision_route=att_dict["decision"]["route"],
        decision_reason=att_dict["decision"]["reason"],
        deterministic_fix=att_dict["decision"]["deterministic_fix"],
        repair_retry_count=att_dict["decision"]["repair_retry_count"],
        retry_feedback_used=att_dict["decision"]["retry_feedback_used"],
        model_attempts=att_dict.get("model_attempts", []),
        patch_diff=att_dict["patch"]["diff"] if att_dict.get("patch") else None,
        patch_description=att_dict["patch"]["description"] if att_dict.get("patch") else None,
        patch_strategy=att_dict["patch"]["strategy"] if att_dict.get("patch") else None,
        patch_confidence=att_dict["patch"]["confidence"] if att_dict.get("patch") else None,
        original_sha256=att_dict["patch"]["original_sha256"] if att_dict.get("patch") else None,
        patched_sha256=att_dict["patch"]["patched_sha256"] if att_dict.get("patch") else None,
        verification_stages=att_dict["verification"]["stages"],
        final_verification_method=att_dict["verification"]["final_method"],
        final_verification_passed=att_dict["verification"]["final_passed"],
        final_verification_reason=att_dict["verification"]["final_reason"],
        applied=att_dict["application"]["applied"],
        application_reason=att_dict["application"]["reason"],
        finding_status=att_dict.get("finding_status"),
        outcome=att_dict["outcome"],
        outcome_reason=att_dict["outcome_reason"],
        limitations=att_dict.get("limitations", []),
    )
    return HTMLResponse(content=render_attempt_report_html(att_obj))


@app.get("/history/{vulnerability_type}")
def get_failure_history(vulnerability_type: str, file: Optional[str] = None):
    return db.get_failure_memory(vulnerability_type, file)


@app.delete("/workspace/{workspace_id}")
def delete_workspace(
    workspace_id: str,
    x_api_key: Optional[str] = Header(None),
    x_vajra_signature: Optional[str] = Header(None),
):
    if not is_safe_workspace_id(workspace_id):
        raise HTTPException(status_code=400, detail="Invalid workspace ID format.")

    required_key = os.environ.get("VAJRA_API_KEY")
    if required_key and not (verify_api_key(x_api_key) or verify_signature(x_vajra_signature)):
        raise HTTPException(status_code=403, detail="Forbidden: Admin credentials required to delete workspace.")

    workspace_path = repo.workspaces_dir / workspace_id
    if not workspace_path.exists():
        raise HTTPException(status_code=404, detail=f"Workspace not found: {workspace_id}")
    try:
        repo.delete_workspace(workspace_path)
        _last_reports.pop(workspace_id, None)
        cache.invalidate_workspace(workspace_id)
        return {"status": "deleted", "workspace_id": workspace_id}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to delete workspace: {exc}")


# ---------------------------------------------------------------------------
# Observability & Evals Endpoints
# ---------------------------------------------------------------------------

class EvalRunRequest(BaseModel):
    suite: str = Field(default="all", pattern="^(all|repair|router)$")


@app.get("/api/observability/metrics")
def get_observability_metrics():
    """Return JSON snapshot of VAJRA counters, gauges, and latency histograms."""
    return obs.snapshot()


@app.get("/api/observability/metrics/prometheus")
def get_observability_prometheus():
    """Return Prometheus text-format metrics exposition."""
    return Response(content=obs.export_prometheus(), media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/api/observability/traces")
def get_observability_traces(
    workspace_id: Optional[str] = None,
    stage: Optional[str] = None,
    limit: int = 50,
):
    """Return recent trace spans, optionally filtered by workspace_id or stage."""
    clamped_limit = max(1, min(limit, 500))
    traces = obs.get_traces(workspace_id=workspace_id, stage=stage, limit=clamped_limit)
    return {"count": len(traces), "traces": traces}


@app.get("/api/observability/logs")
def get_observability_logs(
    level: Optional[str] = None,
    workspace_id: Optional[str] = None,
    limit: int = 100,
):
    """Return recent structured JSON log events."""
    clamped_limit = max(1, min(limit, 500))
    logs = obs.get_logs(level=level, workspace_id=workspace_id, limit=clamped_limit)
    return {"count": len(logs), "logs": logs}


@app.post("/api/evals/run")
def run_eval_suite(payload: Optional[EvalRunRequest] = None):
    """Execute VAJRA evaluation suite ('all', 'repair', or 'router') and record the report."""
    suite = payload.suite if payload is not None else "all"
    report = run_all_evals(suite=suite)
    report_dict = report.to_dict()
    with _eval_lock:
        _eval_history.append(report_dict)
        if len(_eval_history) > 25:
            del _eval_history[:-25]
    return report_dict


@app.get("/api/evals/latest")
def get_latest_evals(limit: int = 5):
    """Return the most recent evaluation reports."""
    clamped_limit = max(1, min(limit, 25))
    with _eval_lock:
        recent = list(reversed(_eval_history[-clamped_limit:]))
    return {
        "count": len(recent),
        "latest": recent[0] if recent else None,
        "history": recent,
    }