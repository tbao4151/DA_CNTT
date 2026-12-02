"""CI-safe tests for V12 fail-closed Mixed-Traffic AI sessions router."""
from __future__ import annotations

from pathlib import Path
import hashlib
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI
from fastapi.testclient import TestClient
import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from api.mixed_ai_sessions import _load_cap_by_cat, _zeek_line_from_event, create_mixed_ai_router
from red_team_ai.fixture_service import HEADER
from blue_team_ai import v11_inference as v11
from blue_team_ai.behavioral_features import FLOW_BEHAVIORAL_V4_COLUMNS
from blue_team_ai.features import LAB_FEATURE_COLUMNS


def _mock_runtime(model_id: str, dataset_id: str) -> dict:
    arch = "direct" if model_id == "v11_7_direct" else "two_stage"
    feats = list(LAB_FEATURE_COLUMNS) if arch == "direct" else list(FLOW_BEHAVIORAL_V4_COLUMNS)

    class _DirectModel:
        def predict_proba(self, frame):
            out = []
            for _, r in frame.iterrows():
                if int(r["dst_port"]) == 22:
                    out.append([0.999, 0.00025, 0.00025, 0.00025, 0.00025])
                elif int(r["dst_port"]) == 8080:
                    out.append([0.05, 0.25, 0.24, 0.23, 0.23])
                else:
                    out.append([0.001, 0.996, 0.001, 0.001, 0.001])
            return np.array(out, dtype=float)

    class _Stage1:
        def predict_proba(self, frame):
            return np.array([[0.96, 0.04] if int(r["dst_port"]) == 22 else [0.04, 0.96] for _, r in frame.iterrows()])

    class _Stage2:
        def predict_proba(self, frame):
            return np.array([[0.26, 0.25, 0.25, 0.24] if int(r["dst_port"]) == 8080 else [0.90, 0.04, 0.03, 0.03] for _, r in frame.iterrows()])

    models = [_DirectModel()] if arch == "direct" else [_Stage1(), _Stage2()]
    policy = {
        "architecture": arch,
        "features": feats,
        "temperatures": [3.0] if arch == "direct" else [1.5, 3.0],
        "threshold": 0.35 if arch == "direct" else 0.50,
        "reject": 0.35,
    }
    meta = {
        "model_version": "DA005-V11.7",
        "input_manifest_sha256": "0" * 64,
        "selected_threshold": policy["threshold"],
        "feature_schema_version": 1,
        "model_maturity": "experimental_research_only",
        "taxonomy_version": "iot23-behavior-v2-train-min25",
        "selection_sha256": v11.V11_7_LOCK_SHA256,
        "artifact_sha256": ("a" if arch == "direct" else "b") * 64,
        "architecture": arch,
        "feature_count": len(feats),
    }
    scorer = v11.V11Scorer(models, policy, ["Normal", "C&C", "DoS/DDoS", "Other Attack", "Port Scan"], meta)

    normal_ev = {"src_port": 51000, "dst_port": 22, "proto": "tcp", "service": "ssh", "duration_s": 0.25, "orig_bytes": 120, "resp_bytes": 240, "orig_pkts": 3, "resp_pkts": 3}
    cnc_ev = {"src_port": 51001, "dst_port": 4444, "proto": "tcp", "service": None, "duration_s": 0.02, "orig_bytes": 100, "resp_bytes": 0, "orig_pkts": 2, "resp_pkts": 0}
    unk_ev = {"src_port": 51002, "dst_port": 8080, "proto": "tcp", "service": None, "duration_s": 0.02, "orig_bytes": 90, "resp_bytes": 0, "orig_pkts": 2, "resp_pkts": 0}
    return {
        "scorer": scorer,
        "excluded": set(),
        "pools": {
            "background": [(normal_ev, "Normal")],
            "baseline_web": [(normal_ev, "Normal")],
            "dns_variation": [(cnc_ev, "C&C")],
            "connection_shift": [(unk_ev, "Port Scan")],
        },
    }


def _mock_catalog() -> dict:
    return {
        "selection_lock_sha256": v11.V11_7_LOCK_SHA256,
        "corpus_manifest_sha256": "90e931f6cd9936380ce79c4b078ca1dc51c995ff20ded45ca6333f26832bb2ea",
        "models": [{"model_id": "v11_7_direct", "arch": "direct", "label": "Direct", "description": "", "schema": "flow_v1", "feature_count": 9, "selection_locked_winner": True, "artifact_sha256": "a" * 64, "available": True, "status_reason": "ok"}],
        "datasets": [{"dataset_id": "vmware_benign_plus_public_attack_v11_8", "label": "Mixed", "provenance": "OFFLINE", "supports_post_hoc": True, "not_live_attack_evidence": True, "available": True, "status_reason": "ok"}],
        "scenarios": [],
    }


def test_fail_closed_validation_and_missing_artifacts(tmp_path, monkeypatch):
    empty = tmp_path / "empty_artifacts"
    empty.mkdir()
    monkeypatch.setenv("DA005_V11_7_ARTIFACTS_DIR", str(empty))
    monkeypatch.setenv("DA005_PRIVATE_ROOT", str(empty))
    monkeypatch.setenv("DA005_V11_6_CORPUS_DIR", str(empty))
    app = FastAPI()
    app.include_router(create_mixed_ai_router())
    with TestClient(app) as client:
        cat = client.get("/api/v1/mixed-ai-sessions/catalog").json()
        assert all(not m["available"] for m in cat["models"])
        assert all(not d["available"] for d in cat["datasets"])
        assert client.post("/api/v1/mixed-ai-sessions", json={"model_id": "invalid"}).status_code == 422
        assert client.post("/api/v1/mixed-ai-sessions", json={"rounds": 99}).status_code == 422
        refused = client.post("/api/v1/mixed-ai-sessions", json={"model_id": "v11_7_direct"})
        assert refused.status_code == 503
        assert str(empty) not in refused.text


def test_replay_requires_pinned_uid_aligned_labels(tmp_path):
    capture = tmp_path / "capture"
    capture.mkdir()
    event = _mock_runtime("v11_7_direct", "")["pools"]["background"][0][0]
    data = HEADER + _zeek_line_from_event(event, ts=1700600000, uid="C1234")
    (capture / "conn.log").write_bytes(data)
    labels = b"uid,category\nC1234,Normal\n"
    path = capture / "labels.csv"
    path.write_bytes(labels)
    meta = {"clean_log_sha256": hashlib.sha256(data).hexdigest(), "rows_clean": 1,
            "labels_sha256": hashlib.sha256(labels).hexdigest()}
    assert len(_load_cap_by_cat(tmp_path, meta, "capture", {"Normal": 1})["Normal"]) == 1
    changed = labels.replace(b"C1234", b"C4321")
    path.write_bytes(changed)
    with pytest.raises(ValueError, match="SHA-256"):
        _load_cap_by_cat(tmp_path, meta, "capture", {"Normal": 1})
    meta["labels_sha256"] = hashlib.sha256(changed).hexdigest()
    with pytest.raises(ValueError, match="UID"):
        _load_cap_by_cat(tmp_path, meta, "capture", {"Normal": 1})


def test_single_load_and_cooperative_stop_during_journal_write(monkeypatch):
    from api.mixed_ai_sessions import Journal
    loading, release_load = threading.Event(), threading.Event()
    writing, release_write = threading.Event(), threading.Event()
    original = Journal.append

    def provider(*args):
        loading.set()
        assert release_load.wait(5)
        return _mock_runtime(*args)

    def append(journal, before, *args):
        if before is not None:
            writing.set()
            assert release_write.wait(5)
        return original(journal, before, *args)

    monkeypatch.setattr(Journal, "append", append)
    app = FastAPI()
    app.include_router(create_mixed_ai_router(runtime_provider=provider))
    url = "/api/v1/mixed-ai-sessions"
    with TestClient(app) as client, ThreadPoolExecutor() as workers:
        starting = workers.submit(client.post, url, json={})
        assert loading.wait(5)
        assert client.post(url, json={}).status_code == 409
        release_load.set()
        sid = starting.result().json()["session_id"]
        assert writing.wait(5)
        uri = f"{url}/{sid}"
        assert client.get(uri + "/report").json()["post_hoc_evaluation"] is None
        stopping = workers.submit(client.post, uri + "/stop")
        release_write.set()
        stopped = stopping.result().json()
        assert stopped["status"] == "stopped"
        assert len(stopped["records"]) == 3
        assert client.get(uri + "/report").json()["records"] == stopped["records"]


def test_mixed_ai_lifecycle_parity_triage_and_post_hoc():
    app = FastAPI()
    app.include_router(create_mixed_ai_router(runtime_provider=_mock_runtime, catalog_probe=_mock_catalog))
    with TestClient(app) as client:
        started = client.post(
            "/api/v1/mixed-ai-sessions",
            json={
                "model_id": "v11_7_two_stage",
                "dataset_id": "vmware_benign_plus_public_attack_v11_8",
                "strategy": "ucb1",
                "seed": 42,
                "rounds": 4,
            },
        )
        assert started.status_code == 201
        sid = started.json()["session_id"]

        deadline = time.monotonic() + 10
        state = started.json()
        while state["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.1)
            state = client.get(f"/api/v1/mixed-ai-sessions/{sid}").json()
        assert state["status"] == "completed"
        assert state["provenance"]["not_live_attack_evidence"] is True
        assert state["provenance"]["red_team_label_isolated_from_blue"] is True
        assert state["operational_summary"]["total_flows"] == 12
        assert state["operational_summary"]["journal_integrity"] == "PASS"
        assert state["operational_summary"]["max_batch_online_difference"] <= 1e-12
        assert any(r["candidate"] for r in state["records"])
        assert any(r.get("unknown") for r in state["records"])

        cand = next(r for r in state["records"] if r["candidate"])
        reviewed = client.post(f"/api/v1/mixed-ai-sessions/{sid}/records/{cand['id']}/review")
        assert reviewed.status_code == 200
        assert reviewed.json()["operational_summary"]["reviewed_total"] == 1
        assert next(r for r in reviewed.json()["records"] if r["id"] == cand["id"])["verdict"] == "Unclassified"

        stream = client.get(f"/api/v1/mixed-ai-sessions/{sid}/events")
        assert stream.status_code == 200 and "event: complete" in stream.text

        report = client.get(f"/api/v1/mixed-ai-sessions/{sid}/report").json()
        assert report["report_kind"] == "mixed_traffic_ai_offline_replay_v12"
        assert report["post_hoc_evaluation"]["provenance_warning"].startswith("OFFLINE REPLAY ONLY")
