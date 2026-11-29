"""Synthetic regression tests for conditional Zeek scoring, failure preservation, and SOC triage."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from api import vmware_capture, vmware_research, vmware_sessions as vm
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.model_artifact import build_zeek_research_artifact
from evaluate_zeek_lab import load_experiment_manifest
from siem_ai.core import case_evidence, case_history, list_cases
from test_zeek_offline_baseline import _dataset

CIDR = "192.168.77.0/24"


def _zeek_conn_log(rows: list[tuple[str, str, int, str, int, str, str, str, str, str, str, str]]) -> bytes:
    header = (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice"
        "\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring"
        "\tinterval\tcount\tcount\tstring\tcount\tcount\n"
    )
    lines = [header]
    for item in rows:
        lines.append("\t".join(str(x) for x in item) + "\n")
    return "".join(lines).encode("utf-8")


def _synthetic_private_env(tmp_path: Path, monkeypatch, *, threshold: float = 0.000001):
    priv = tmp_path / "private_lab"
    priv.mkdir(parents=True)
    sessions_dir = priv / "sessions"
    sessions_dir.mkdir()
    known = priv / "known_hosts"
    known.write_text("192.168.77.20 ssh-ed25519 AAAA\n", encoding="utf-8")
    key = priv / "id_ed25519_test"
    key.write_text("PRIVATE-TEST-PLACEHOLDER\n", encoding="utf-8")
    stop_file = priv / "DA005_STOP.flag"

    # Build a synthetic host-disjoint manifest strictly within 192.168.77.0/24
    captures_meta = []
    for idx, split in enumerate(("train", "validation", "test")):
        raw = _zeek_conn_log([
            (f"17300000{idx}0.10", f"CpartN{idx}", f"192.168.77.{10 + idx}", 51000 + idx,
             "192.168.77.20", 443, "tcp", "-", "1.25", "100", "200", "SF", "2", "2"),
            (f"17300000{idx}1.20", f"CpartA{idx}", f"192.168.77.{30 + idx}", 52000 + idx,
             "192.168.77.21", 53, "udp", "dns", "0.02", "40", "80", "SF", "1", "1"),
        ])
        log_name, lbl_name = f"part-{idx}.log", f"part-{idx}-labels.json"
        (priv / log_name).write_bytes(raw)
        log_sha = hashlib.sha256(raw).hexdigest()
        lbl_bytes = json.dumps({
            "source_sha256": log_sha,
            "labels_by_uid": {f"CpartN{idx}": 0, f"CpartA{idx}": 1},
        }).encode("utf-8")
        (priv / lbl_name).write_bytes(lbl_bytes)
        captures_meta.append({
            "log_path": log_name, "labels_path": lbl_name,
            "source_sha256": log_sha, "labels_sha256": hashlib.sha256(lbl_bytes).hexdigest(),
            "session_id": f"sess-part-{idx}", "host_group": f"host-{split}",
            "split": split, "label_method": "controlled_scenario_record",
            "label_reference": f"synthetic-ref-{idx}",
        })
    manifest_path = priv / "manifest.json"
    manifest_bytes = json.dumps({"manifest_version": 1, "captures": captures_meta}).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    captures, _ = load_experiment_manifest(
        manifest_path, lab_cidrs=[CIDR], require_label_sha256=True,
        expected_manifest_sha256=manifest_sha,
    )
    dataset = build_labeled_lab_dataset(captures)
    model = build_zeek_research_artifact(_dataset(), input_manifest_sha256=manifest_sha)
    for split in ("train", "validation"):
        model[f"{split}_source_sha256"] = sorted({
            row["source_sha256"] for row in dataset.provenance[split]
        })
    if threshold >= 0.99:
        # Neutralize synthetic weights so probability=0.5 sits cleanly below high threshold
        model["intercept"] = 0.0
        for grp in model["categorical_adjustments"].values():
            for k in grp:
                grp[k] = 0.0
        for params in model["numeric_parameters"].values():
            params["weight"] = 0.0
    model["selected_threshold"] = threshold
    model_path = priv / "zeek-model.json"
    model_bytes = json.dumps(model, allow_nan=False).encode("utf-8")
    model_path.write_bytes(model_bytes)
    model_sha = hashlib.sha256(model_bytes).hexdigest()

    profile = {
        "version": 3, "source_ip": "192.168.77.1", "target_ip": "192.168.77.20",
        "cidr": CIDR, "scenario_id": "connection_shift", "username": "da005",
        "known_hosts": str(known), "output_dir": str(priv), "stop_file": str(stop_file),
        "attempts": 2, "settle_s": 0, "model_path": str(model_path),
        "expected_model_sha256": model_sha, "ssh_identity_file": str(key),
        "remote_zeek_path": "/home/da005/da005-private-logs/zeek_conn_latest.log",
    }

    snapshot_raw = _zeek_conn_log([
        ("1730000100.10", "Cnoise000001", "192.168.77.99", 40001, "192.168.77.20", 80,
         "tcp", "http", "0.20", "120", "400", "SF", "3", "3"),
        ("1730000101.20", "Clink0000001", "192.168.77.1", 54321, "192.168.77.20", 22,
         "tcp", "ssh", "0.15", "64", "128", "SF", "4", "4"),
        ("1730000102.30", "Clink0000002", "192.168.77.1", 54322, "192.168.77.20", 22,
         "tcp", "ssh", "0.18", "80", "140", "SF", "5", "4"),
    ])
    snap_sha = hashlib.sha256(snapshot_raw).hexdigest()

    monkeypatch.setenv("DA005_HOSTONLY_CONFIRMED", "1")
    monkeypatch.setenv("DA005_ZEEK_MANIFEST", str(manifest_path))
    monkeypatch.setenv("DA005_MANIFEST_SHA256", manifest_sha)
    monkeypatch.setenv("DA005_SESSION_DIR", str(sessions_dir))
    monkeypatch.setattr(vmware_capture, "configuration", lambda: dict(profile))
    monkeypatch.setattr(vmware_capture, "network_preflight", lambda _p: "8.0.11")

    def fake_run_sequence(*, output_dir: Path, progress_sink, stop_requested, **_kw):
        assert not stop_requested()
        progress_sink({"stage": "preflight", "status": "completed"})
        progress_sink({"stage": "red", "status": "completed", "counts": {"attempted_probes": 2}})
        log_path = output_dir / "zeek_conn_synthetic.log"
        log_path.write_bytes(snapshot_raw)
        links_path = output_dir / "zeek_conn_synthetic.candidate-links.json"
        links_path.write_text(json.dumps({
            "source_log_sha256": snap_sha,
            "candidates": [{"zeek_uid": "Clink0000001"}, {"zeek_uid": "Clink0000002"}],
        }), encoding="utf-8")
        progress_sink({"stage": "zeek", "status": "completed", "counts": {"snapshot_flow_count": 3}})
        progress_sink({"stage": "audit", "status": "completed", "counts": {"candidate_matches": 2, "unmatched_attempts": 0}})
        return {
            "log_filename": log_path.name,
            "log_sha256": snap_sha,
            "candidate_links_file": links_path.name,
            "captured_log_flow_count": 3,
        }

    monkeypatch.setattr(vmware_capture.stepwise, "run_sequence", fake_run_sequence)
    return {
        "priv": priv, "sessions_dir": sessions_dir, "profile": profile,
        "model_path": model_path, "model": model, "model_sha": model_sha,
        "manifest_path": manifest_path, "manifest_sha": manifest_sha,
        "snapshot_raw": snapshot_raw, "snap_sha": snap_sha,
    }


def _wait_terminal(sessions: vm.Sessions, sid: str) -> dict:
    for _ in range(200):
        s = sessions.read(sid)
        if s["status"] not in vm.ACTIVE:
            return s
        time.sleep(0.02)
    pytest.fail("Session worker did not terminate")


def test_missing_model_preserves_snapshot_and_reports_unvalidated(tmp_path, monkeypatch):
    env = _synthetic_private_env(tmp_path, monkeypatch)
    env["profile"]["model_path"] = None
    env["profile"]["expected_model_sha256"] = None

    sessions = vm.Sessions(env["sessions_dir"])
    sid = sessions.start()["session_id"]
    s = _wait_terminal(sessions, sid)

    assert s["status"] == "completed"
    assert s["model_status"] == "unvalidated"
    assert s["scored"] == 0 and s["research_candidates"] == 0 and s["analyst_confirmed"] == 0
    assert "chưa gắn model" in (s["model_reason"] or "").lower()
    assert s["evidence"]["sha256"] == env["snap_sha"]
    assert s["evidence"]["linked_flows"] == 2
    assert s["evidence"]["research"] is None
    assert not (env["sessions_dir"] / sid / "predictions.json").exists()


@pytest.mark.parametrize("mode,expected_status", [
    ("missing_file", "missing_model"),
    ("missing_manifest_env", "missing_model"),
    ("bad_model_hash", "hash_mismatch"),
    ("bad_manifest_hash", "hash_mismatch"),
    ("bad_json_artifact", "invalid_model"),
    ("schema_mismatch", "schema_mismatch"),
    ("library_import_error", "library_error"),
    ("partition_reuse", "scoring_refused"),
    ("scope_refused_snapshot", "scoring_refused"),
])
def test_model_failures_preserve_snapshot_without_losing_evidence(tmp_path, monkeypatch, mode, expected_status):
    env = _synthetic_private_env(tmp_path, monkeypatch)
    if mode == "missing_file":
        env["model_path"].unlink()
    elif mode == "missing_manifest_env":
        monkeypatch.delenv("DA005_ZEEK_MANIFEST")
    elif mode == "bad_model_hash":
        env["profile"]["expected_model_sha256"] = "0" * 64
    elif mode == "bad_manifest_hash":
        monkeypatch.setenv("DA005_MANIFEST_SHA256", "0" * 64)
    elif mode == "bad_json_artifact":
        bad = b"{invalid-json"
        env["model_path"].write_bytes(bad)
        env["profile"]["expected_model_sha256"] = hashlib.sha256(bad).hexdigest()
    elif mode == "schema_mismatch":
        changed = dict(env["model"])
        changed["feature_columns"] = ["wrong_col"]
        raw = json.dumps(changed).encode("utf-8")
        env["model_path"].write_bytes(raw)
        env["profile"]["expected_model_sha256"] = hashlib.sha256(raw).hexdigest()
    elif mode == "library_import_error":
        monkeypatch.setattr(
            vmware_research, "score_new_zeek_log",
            lambda *_a, **_kw: (_ for _ in ()).throw(ImportError("blocked DLL")),
        )
    elif mode == "partition_reuse":
        reused = (env["priv"] / "part-2.log").read_bytes()
        reused_sha = hashlib.sha256(reused).hexdigest()

        def reuse_seq(*, output_dir: Path, progress_sink, stop_requested, **_kw):
            log_path = output_dir / "reused.log"
            log_path.write_bytes(reused)
            links_path = output_dir / "reused.candidate-links.json"
            links_path.write_text(json.dumps({
                "source_log_sha256": reused_sha,
                "candidates": [{"zeek_uid": "CpartN2"}, {"zeek_uid": "CpartA2"}],
            }), encoding="utf-8")
            progress_sink({"stage": "zeek", "status": "completed", "counts": {"snapshot_flow_count": 2}})
            return {
                "log_filename": log_path.name, "log_sha256": reused_sha,
                "candidate_links_file": links_path.name, "captured_log_flow_count": 2,
            }
        monkeypatch.setattr(vmware_capture.stepwise, "run_sequence", reuse_seq)
    elif mode == "scope_refused_snapshot":
        # Out-of-scope background flow triggers scoring_refused without discarding the valid snapshot
        out_of_scope_raw = _zeek_conn_log([
            ("1730000100.10", "Cext00000001", "10.99.99.5", 40001, "192.168.77.20", 80,
             "tcp", "http", "0.20", "120", "400", "SF", "3", "3"),
            ("1730000101.20", "Clink0000001", "192.168.77.1", 54321, "192.168.77.20", 22,
             "tcp", "ssh", "0.15", "64", "128", "SF", "4", "4"),
            ("1730000102.30", "Clink0000002", "192.168.77.1", 54322, "192.168.77.20", 22,
             "tcp", "ssh", "0.18", "80", "140", "SF", "5", "4"),
        ])
        out_sha = hashlib.sha256(out_of_scope_raw).hexdigest()

        def scope_seq(*, output_dir: Path, progress_sink, stop_requested, **_kw):
            log_path = output_dir / "mixed_scope.log"
            log_path.write_bytes(out_of_scope_raw)
            links_path = output_dir / "mixed_scope.candidate-links.json"
            links_path.write_text(json.dumps({
                "source_log_sha256": out_sha,
                "candidates": [{"zeek_uid": "Clink0000001"}, {"zeek_uid": "Clink0000002"}],
            }), encoding="utf-8")
            progress_sink({"stage": "zeek", "status": "completed", "counts": {"snapshot_flow_count": 3}})
            return {
                "log_filename": log_path.name, "log_sha256": out_sha,
                "candidate_links_file": links_path.name, "captured_log_flow_count": 3,
            }
        monkeypatch.setattr(vmware_capture.stepwise, "run_sequence", scope_seq)

    sessions = vm.Sessions(env["sessions_dir"])
    sid = sessions.start()["session_id"]
    s = _wait_terminal(sessions, sid)

    assert s["status"] == "completed"
    assert s["model_status"] == expected_status
    assert s["model_reason"]
    assert str(env["priv"]) not in s["model_reason"]
    assert s["scored"] == 0 and s["research_candidates"] == 0 and s["analyst_confirmed"] == 0
    assert s["evidence"] is not None
    assert s["evidence"]["research"] is None
    assert (env["sessions_dir"] / sid / s["evidence"]["file"]).is_file()
    research_events = [e for e in s["events"] if e["stage"] == "research"]
    assert research_events and research_events[-1]["details"]["stage_status"] == "skipped"
    # Report endpoint still serves verified telemetry snapshot
    assert sessions.report(sid)["evidence"]["sha256"] == s["evidence"]["sha256"]


def test_stop_during_scoring_cancels_cleanly_without_partial_artifacts(tmp_path, monkeypatch):
    env = _synthetic_private_env(tmp_path, monkeypatch)
    entered, release = threading.Event(), threading.Event()
    orig_score = vmware_research.score

    def gated_score(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return orig_score(*args, **kwargs)

    monkeypatch.setattr(vmware_research, "score", gated_score)
    sessions = vm.Sessions(env["sessions_dir"])
    sid = sessions.start()["session_id"]
    try:
        assert entered.wait(5)
        stopping = sessions.stop(sid)
        assert stopping["status"] == "stopping"
    finally:
        release.set()

    s = _wait_terminal(sessions, sid)
    assert s["status"] == "stopped"
    assert s["model_status"] == "not_run"
    assert s["evidence"] is None
    assert not (env["sessions_dir"] / sid / "predictions.json").exists()
    assert not (env["sessions_dir"] / sid / "research-alerts.json").exists()


def test_valid_scoring_zero_and_positive_candidates_triage_idempotency_and_tamper(tmp_path, monkeypatch):
    # First test zero candidates (threshold=0.999999)
    env_zero = _synthetic_private_env(tmp_path / "zero", monkeypatch, threshold=0.999999)
    sessions_zero = vm.Sessions(env_zero["sessions_dir"])
    sid_zero = sessions_zero.start()["session_id"]
    sz = _wait_terminal(sessions_zero, sid_zero)
    assert sz["status"] == "completed"
    assert sz["model_status"] == "research_only"
    assert sz["scored"] == 2
    assert sz["research_candidates"] == 0
    assert sz["analyst_confirmed"] == 0

    # Positive candidates + full API triage workflow + reload + tamper detection
    env = _synthetic_private_env(tmp_path / "pos", monkeypatch, threshold=0.000001)
    sessions = vm.Sessions(env["sessions_dir"])
    monkeypatch.setattr(vm, "store", lambda: sessions)
    app = FastAPI()
    app.include_router(vm.create_vmware_router())

    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40001)) as client:
        auth = {"X-DA005-Operator": "1"}
        started = client.post("/api/v1/vmware-sessions", headers=auth)
        assert started.status_code == 202
        sid = started.json()["session_id"]
        done = _wait_terminal(sessions, sid)
        assert done["status"] == "completed"
        assert done["model_status"] == "research_only"
        assert done["scored"] == 2
        assert done["research_candidates"] == 2
        assert done["analyst_confirmed"] == 0
        cands = done["evidence"]["research"]["candidates"]
        assert {c["uid"] for c in cands} == {"Clink0000001", "Clink0000002"}
        assert all(c["alert_ref"] for c in cands)
        first = cands[0]

        # Missing consent fails with 422 without creating SQLite
        bad_consent = client.post(
            f"/api/v1/vmware-sessions/{sid}/candidates/{first['index']}/case",
            headers=auth,
            json={"analyst_confirmed": False, "authorized": True, "new_capture": True},
        )
        assert bad_consent.status_code == 422
        assert not (env["sessions_dir"] / "review-cases.sqlite3").exists()

        # Non-candidate row index fails with 409
        non_cand = client.post(
            f"/api/v1/vmware-sessions/{sid}/candidates/0/case",
            headers=auth,
            json={"analyst_confirmed": True, "authorized": True, "new_capture": True},
        )
        assert non_cand.status_code == 409

        # Explicit confirmation opens one Unclassified case
        ok = client.post(
            f"/api/v1/vmware-sessions/{sid}/candidates/{first['index']}/case",
            headers=auth,
            json={"analyst_confirmed": True, "authorized": True, "new_capture": True},
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["analyst_confirmed"] == 1
        triage_events = [e for e in body["events"] if e["stage"] == "triage"]
        assert len(triage_events) == 1
        assert triage_events[0]["details"]["verdict"] == "Unclassified"
        case_id = triage_events[0]["details"]["case_id"]

        db_path = env["sessions_dir"] / "review-cases.sqlite3"
        assert len(list_cases(db_path)) == 1
        assert list_cases(db_path).iloc[0]["verdict"] == "Unclassified"
        assert case_evidence(db_path, case_id)["uid"] == first["uid"]
        assert len(case_history(db_path, case_id)) == 1

        # Idempotent second call for the same candidate reuses case and keeps count=1
        again = client.post(
            f"/api/v1/vmware-sessions/{sid}/candidates/{first['index']}/case",
            headers=auth,
            json={"analyst_confirmed": True, "authorized": True, "new_capture": True},
        )
        assert again.status_code == 200
        assert again.json()["analyst_confirmed"] == 1
        assert len(list_cases(db_path)) == 1
        assert len(case_history(db_path, case_id)) == 1

        # Reload store instance preserves report and analyst_confirmed
        reopened = vm.Sessions(env["sessions_dir"])
        reloaded = reopened.report(sid)
        assert reloaded["analyst_confirmed"] == 1
        assert reloaded["model_status"] == "research_only"

        # Tampering research-alerts.json or predictions.json fails closed (409)
        alerts_file = env["sessions_dir"] / sid / "research-alerts.json"
        alerts_file.write_bytes(alerts_file.read_bytes() + b" ")
        assert client.get(f"/api/v1/vmware-sessions/{sid}/report").status_code == 409
        assert client.post(
            f"/api/v1/vmware-sessions/{sid}/candidates/{cands[1]['index']}/case",
            headers=auth,
            json={"analyst_confirmed": True, "authorized": True, "new_capture": True},
        ).status_code == 409
        assert len(list_cases(db_path)) == 1


def test_public_corpus_manifest_opt_in_scores_hostonly_capture_with_domain_shift_metadata(tmp_path, monkeypatch):
    env = _synthetic_private_env(tmp_path / "pub-optin", monkeypatch, threshold=0.000001)
    priv = env["priv"]
    manifest_path = priv / "manifest.json"
    spec = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in spec["captures"]:
        log_file = priv / entry["log_path"]
        raw = log_file.read_bytes().replace(b"192.168.77.21", b"93.184.216.34")
        log_file.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        entry["source_sha256"] = digest
        lbl_file = priv / entry["labels_path"]
        ann = json.loads(lbl_file.read_text(encoding="utf-8"))
        ann["source_sha256"] = digest
        lbl_bytes = json.dumps(ann).encode("utf-8")
        lbl_file.write_bytes(lbl_bytes)
        entry["labels_sha256"] = hashlib.sha256(lbl_bytes).hexdigest()
    manifest_bytes = json.dumps(spec).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    # Re-pin model to the updated public-endpoint manifest
    captures, _ = load_experiment_manifest(
        manifest_path, lab_cidrs=None, require_label_sha256=True,
        expected_manifest_sha256=manifest_sha,
    )
    dataset = build_labeled_lab_dataset(captures)
    model = dict(env["model"])
    model["input_manifest_sha256"] = manifest_sha
    for split in ("train", "validation"):
        model[f"{split}_source_sha256"] = sorted({
            row["source_sha256"] for row in dataset.provenance[split]
        })
    model_bytes = json.dumps(model, allow_nan=False).encode("utf-8")
    env["model_path"].write_bytes(model_bytes)
    model_sha = hashlib.sha256(model_bytes).hexdigest()
    env["profile"]["expected_model_sha256"] = model_sha
    monkeypatch.setenv("DA005_MANIFEST_SHA256", manifest_sha)
    monkeypatch.setattr(vmware_capture, "configuration", lambda: dict(env["profile"]))

    # Default fail-closed: public-endpoint manifest refused when env opt-in is off
    monkeypatch.setenv("DA005_MANIFEST_PUBLIC_CORPUS", "0")
    refused_dir = priv / "sess-refused"
    refused_dir.mkdir()
    sessions_refused = vm.Sessions(refused_dir)
    refused = _wait_terminal(sessions_refused, sessions_refused.start()["session_id"])
    assert refused["model_status"] == "scoring_refused"
    assert refused["evidence"]["zeek_flush_wait_s"] == 125
    assert refused["evidence"]["session_duration_ms"] >= 0

    # With DA005_MANIFEST_PUBLIC_CORPUS=1, scoring and manual triage succeed on 192.168.77.0/24 capture
    monkeypatch.setenv("DA005_MANIFEST_PUBLIC_CORPUS", "1")
    ok_dir = priv / "sess-ok"
    ok_dir.mkdir()
    sessions_ok = vm.Sessions(ok_dir)
    monkeypatch.setattr(vm, "store", lambda: sessions_ok)
    done = _wait_terminal(sessions_ok, sessions_ok.start()["session_id"])
    assert done["status"] == "completed"
    assert done["model_status"] == "research_only"
    res = done["evidence"]["research"]
    assert res["model_origin"] == "public_corpus_research_domain_shift"
    assert isinstance(res["inference_ms"], float) and res["inference_ms"] >= 0
    assert done["evidence"]["zeek_flush_wait_s"] == 125
    assert done["evidence"]["session_duration_ms"] >= 0

    app = FastAPI()
    app.include_router(vm.create_vmware_router())
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40001)) as client:
        first = res["candidates"][0]
        triaged = client.post(
            f"/api/v1/vmware-sessions/{done['session_id']}/candidates/{first['index']}/case",
            headers={"X-DA005-Operator": "1"},
            json={"analyst_confirmed": True, "authorized": True, "new_capture": True},
        )
        assert triaged.status_code == 200
        assert triaged.json()["analyst_confirmed"] == 1
