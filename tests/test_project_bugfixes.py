# tests/test_project_bugfixes.py

import io
import zipfile
from pathlib import Path

import pytest

from app.repository.manager import RepositoryManager
from app.services.cache_manager import AnalysisCache
from app.storage.db import get_db


def test_cache_eviction_cleans_workspace_tracking():
    c = AnalysisCache(capacity=2)
    c.set("k1", {"a": 1}, workspace_id="ws1")
    c.set("k2", {"a": 2}, workspace_id="ws2")
    c.set("k3", {"a": 3}, workspace_id="ws3")

    stats = c.stats()
    assert stats["size"] == 2
    assert stats["workspaces_tracked"] == 2
    assert c.get("k1") is None

    with pytest.raises(ValueError):
        AnalysisCache(capacity=0)


def test_extract_zip_rejects_symlinks(tmp_path):
    mgr = RepositoryManager(uploads_dir=tmp_path / "up", workspaces_dir=tmp_path / "ws")
    zip_path = tmp_path / "symlink.zip"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("evil_link")
        info.create_system = 3  # Unix
        info.external_attr = 0o120777 << 16  # S_IFLNK
        zf.writestr(info, "/etc/passwd")
    zip_path.write_bytes(buf.getvalue())

    with pytest.raises(ValueError, match="symlink"):
        mgr.extract_zip(zip_path)


def test_get_db_singleton_thread_safe():
    db1 = get_db()
    db2 = get_db()
    assert db1 is db2


def test_ultra_lite_hf_router_uses_chatml_template(monkeypatch):
    import json
    import urllib.request
    from app.models.ultra_lite_engine import UltraLiteEngine

    captured = {}

    class FakeResp:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self):
            return json.dumps([{"generated_text": "Complete explanation here."}]).encode("utf-8")

    def fake_urlopen(req, timeout=12):
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    engine = UltraLiteEngine()
    reply = engine.generate("Explain SQL injection", max_tokens=512, hf_token="hf_test_token")
    assert reply == "Complete explanation here."
    assert "<|im_start|>user\nExplain SQL injection<|im_end|>" in captured["payload"]["inputs"]
    assert captured["payload"]["inputs"].endswith("<|im_start|>assistant\n")


def test_autorouter_prefers_2vcpu_before_zerogpu_and_uses_3rd_backup(monkeypatch):
    import app.api as api_mod

    api_mod._backend_query_cache.clear()
    called_urls = []

    def fake_query(url, full_prompt, headers, timeout=45):
        called_urls.append(url)
        if url == api_mod.VAJRA_HF_SPACE_URL:
            return {"reply": "[VAJRA_SYSTEM_BUSY_OVERFLOW]", "rate_limited": False, "retry_after": 0, "error": None}
        if url == api_mod.VAJRA_HF_ZEROGPU_URL:
            return {"reply": "[VAJRA ZeroGPU Engine: Quota exhausted]", "rate_limited": True, "retry_after": 60, "error": "quota"}
        if url == "https://backup-net.example.hf.space":
            return {"reply": "Backup net response", "rate_limited": False, "retry_after": 0, "error": None}
        return {"reply": None, "rate_limited": False, "retry_after": 0, "error": "down"}

    monkeypatch.setattr(api_mod, "_query_single_space_endpoint", fake_query)
    monkeypatch.setattr(api_mod, "VAJRA_HF_BACKUP_URL", "https://backup-net.example.hf.space")

    res = api_mod.query_vajra_fine_tuned_model("Explain CWE-89")
    assert res["reply"] == "Backup net response"
    assert called_urls == [
        api_mod.VAJRA_HF_SPACE_URL,
        api_mod.VAJRA_HF_ZEROGPU_URL,
        "https://backup-net.example.hf.space",
    ]


def test_chat_greeting_is_instant():
    import time
    from fastapi.testclient import TestClient
    from app.api import app

    with TestClient(app) as client:
        t0 = time.perf_counter()
        res = client.post("/api/chat", json={"prompt": "hi"})
        elapsed = time.perf_counter() - t0
        assert res.status_code == 200
        assert "VAJRA" in res.json()["reply"]
        assert elapsed < 2.0


def test_autorouter_routes_general_who_is_to_rapid_lite():
    from backend.autorouter import VajraAutoRouter, RouteArchetype, ComputeTier

    decision = VajraAutoRouter.classify_intent("who is Leonhard Euler")
    assert decision.archetype == RouteArchetype.RAPID_LITE
    assert decision.target_tier == ComputeTier.ULTRA_LITE_CPU
