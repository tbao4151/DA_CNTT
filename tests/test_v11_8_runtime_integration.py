"""End-to-end FastAPI runtime integration tests for V11-7 opt-in direct and two_stage models."""
from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import sys
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient
import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from api import vmware_capture as capture
from api import vmware_monitor as monitor
from api import vmware_research
from blue_team_ai import v11_inference as v11
from blue_team_ai.behavioral_features import FLOW_BEHAVIORAL_V4_COLUMNS, augment_v1_feature_row
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import LAB_FEATURE_COLUMNS, ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_feature_rows
from blue_team_ai.zeek import parse_zeek_conn_log
from guest.read_current_conn import Reader
from test_vmware_scoring_and_triage import _synthetic_private_env, _zeek_conn_log


def _public_manifest_fixture(tmp_path: Path) -> tuple[Path, str]:
    corp = tmp_path / "public_corpus"
    cap = corp / "fixture-cap"
    cap.mkdir(parents=True)
    raw_log = _zeek_conn_log([
        ("1700000001.000", "CPartInit00001", "10.0.0.10", 51111, "10.0.0.20", 80, "tcp", "http", "0.05", "120", "300", "SF", "2", "2"),
    ])
    log_path = cap / "conn.log"
    log_path.write_bytes(raw_log)
    clean_sha = hashlib.sha256(raw_log).hexdigest()
    manifest = {
        "rows_clean": 1,
        "shared_originator_addresses": {"train_test": False},
        "captures": {
            "fixture-cap": {
                "clean_log_sha256": clean_sha,
                "rows_clean": 1,
                "split": "train",
            }
        },
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    manifest_path = corp / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    return manifest_path, hashlib.sha256(manifest_bytes).hexdigest()


class _FakeDirectRuntimeModel:
    classes_ = [0, 1, 2, 3, 4]
    feature_names_in_ = list(LAB_FEATURE_COLUMNS)

    def predict_proba(self, frame):
        out = []
        for _, row in frame.iterrows():
            if int(row["dst_port"]) == 22:
                # Normal even after T=3.0 temperature softening: P(Attack) < 0.35
                out.append([0.999, 0.00025, 0.00025, 0.00025, 0.00025])
            elif int(row["dst_port"]) == 8080:
                # Suspicious but ambiguous -> triggers Unknown/Unclassified under reject=0.35
                out.append([0.05, 0.25, 0.24, 0.23, 0.23])
            else:
                # Clear C&C candidate
                out.append([0.001, 0.996, 0.001, 0.001, 0.001])
        return np.array(out, dtype=float)


class _FakeBinaryStage1Model:
    classes_ = [0, 1]
    feature_names_in_ = list(FLOW_BEHAVIORAL_V4_COLUMNS)

    def predict_proba(self, frame):
        assert list(frame.columns) == list(FLOW_BEHAVIORAL_V4_COLUMNS)
        out = []
        for _, row in frame.iterrows():
            if int(row["dst_port"]) == 22:
                out.append([0.96, 0.04])
            else:
                out.append([0.05, 0.95])
        return np.array(out, dtype=float)


class _FakeStage2RuntimeModel:
    classes_ = [0, 1, 2, 3]
    feature_names_in_ = list(FLOW_BEHAVIORAL_V4_COLUMNS)

    def predict_proba(self, frame):
        out = []
        for _, row in frame.iterrows():
            if int(row["dst_port"]) == 8080:
                # Ambiguous across 4 attack categories -> Unknown/Unclassified under reject=0.35
                out.append([0.26, 0.25, 0.25, 0.24])
            else:
                # Strong C&C (index 0 in stage2 => class 1 "C&C")
                out.append([0.88, 0.04, 0.04, 0.04])
        return np.array(out, dtype=float)


@pytest.mark.parametrize("arch", ["direct", "two_stage"])
def test_v11_7_runtime_lifecycle_parity_unknown_correlation_and_triage(tmp_path, monkeypatch, arch):
    env = _synthetic_private_env(tmp_path, monkeypatch)
    manifest_path, manifest_sha = _public_manifest_fixture(tmp_path)
    lock = json.loads(v11.checked(v11.V11_7_LOCK, v11.V11_7_LOCK_SHA256))
    policy = lock["representatives"][arch]
    skops_path = tmp_path / "private_lab" / f"{arch}.skops"
    skops_path.write_bytes(b"v11-7-runtime-test-fixture")

    profile = dict(env["profile"])
    profile["model_path"] = str(skops_path)
    profile["expected_model_sha256"] = policy["artifact_sha256"]

    monkeypatch.setenv("DA005_ALLOW_EXPERIMENTAL_V11_MODEL", "1")
    monkeypatch.setenv("DA005_MANIFEST_PUBLIC_CORPUS", "1")
    monkeypatch.setenv("DA005_ZEEK_MANIFEST", str(manifest_path))
    monkeypatch.setenv("DA005_MANIFEST_SHA256", manifest_sha)
    monkeypatch.setenv("DA005_V11_LOCK_SHA256", v11.V11_7_LOCK_SHA256)
    monkeypatch.setenv("DA005_V11_ARCH", arch)
    monkeypatch.delenv("DA005_ALLOW_EXPERIMENTAL_V2_MODEL", raising=False)
    monkeypatch.delenv("DA005_REQUIRE_ORIGINATOR_DISJOINT", raising=False)

    monkeypatch.setattr(capture, "configuration", lambda: profile)
    monkeypatch.setattr(capture, "network_preflight", lambda *_a, **_kw: "8.0.11")
    monkeypatch.setattr(
        capture,
        "inspect_guest_sensor_health",
        lambda _p: {
            "zeek_running": True,
            "zeek_version": "8.0.11",
            "reader_authorized": True,
            "clock_skew_s": 0.1,
            "ignore_checksums_enabled": True,
            "tx_checksumming_on": True,
        },
    )
    monkeypatch.setattr(v11.sklearn, "__version__", lock["sklearn"])
    monkeypatch.setattr(
        v11,
        "load_representative",
        lambda *_a: ([_FakeDirectRuntimeModel()] if arch == "direct" else [_FakeBinaryStage1Model(), _FakeStage2RuntimeModel()]),
    )
    monkeypatch.setattr(v11, "partition_keys", lambda *_a: set())

    live_log = tmp_path / "live_conn.log"
    empty_header = _zeek_conn_log([])
    live_log.write_bytes(empty_header)

    @asynccontextmanager
    async def source(_profile):
        reader = Reader(live_log)
        try:
            yield lambda cursor: _async_poll(reader, cursor)
        finally:
            reader.close()

    async def _async_poll(reader, cursor):
        return reader.poll(cursor)

    monkeypatch.setattr(monitor, "guest_source", source)

    app = FastAPI()
    app.include_router(monitor.create_monitor_router())
    prefix = "/api/v1/vmware-monitor"
    operator = {"X-DA005-Operator": "1"}

    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
        assert client.get(f"{prefix}/sensor-health").status_code == 200
        started = client.post(prefix, headers=operator)
        assert started.status_code == 202
        sid = started.json()["session_id"]

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            rep = client.get(f"{prefix}/{sid}/report").json()
            if rep["session"]["events"] and rep["session"]["events"][-1]["stage"] == "monitoring":
                break
            time.sleep(0.05)
        assert rep["session"]["events"][-1]["stage"] == "monitoring"

        # Write 3 live Zeek flows: Normal (ssh/22), Clear C&C (4444), Ambiguous Unknown (8080)
        flow_rows = [
            ("1700200001.000", "CRunNorm000001", "192.168.77.10", 51001, "192.168.77.20", 22, "tcp", "ssh", "0.250", "140", "280", "SF", "3", "3"),
            ("1700200002.000", "CRunCnC0000002", "192.168.77.10", 51002, "192.168.77.20", 4444, "tcp", "-", "0.020", "120", "0", "S0", "2", "0"),
            ("1700200003.000", "CRunUnk0000003", "192.168.77.10", 51003, "192.168.77.20", 8080, "tcp", "-", "0.030", "90", "0", "S0", "2", "0"),
        ]
        with live_log.open("ab") as fh:
            for item in flow_rows:
                fh.write(("\t".join(str(x) for x in item) + "\n").encode("utf-8"))

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            rep = client.get(f"{prefix}/{sid}/report").json()
            if rep.get("scored") == 3:
                break
            time.sleep(0.05)

        assert rep["scored"] == 3
        assert rep["candidates"] == 2
        assert rep["duplicates"] == 0
        assert rep["model"]["model_version"] == lock["version"]
        assert rep["model"]["architecture"] == arch
        assert rep["model"]["feature_count"] == (9 if arch == "direct" else 15)
        assert rep["model"]["selection_sha256"] == v11.V11_7_LOCK_SHA256
        assert rep["model"]["model_sha256"] == policy["artifact_sha256"]

        # Verify manual triage persists through SQLite reload & paginated export
        cand_id = next(r["id"] for r in rep["records"] if r["uid"] == "CRunCnC0000002")
        triaged = client.post(f"{prefix}/{sid}/candidates/{cand_id}/review", headers=operator)
        assert triaged.status_code == 200
        assert triaged.json() == {"verdict": "Unclassified"}

        assert client.post(f"{prefix}/{sid}/stop", headers=operator).status_code == 200
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            stopped = client.get(f"{prefix}/{sid}/report").json()
            if stopped["session"]["status"] == "stopped":
                break
            time.sleep(0.05)
        assert stopped["session"]["status"] == "stopped"

        # Paginated export check (mimics frontend export)
        exported = client.get(f"{prefix}/{sid}/report?after_id=0").json()
        assert len(exported["records"]) == 3
        assert exported["reviewed_total"] == 1
        by_uid = {r["uid"]: r for r in exported["records"]}

        assert by_uid["CRunNorm000001"]["candidate"] is False
        assert by_uid["CRunNorm000001"]["predicted_binary_class"] == "Normal"
        assert by_uid["CRunNorm000001"]["predicted_category"] == "Normal"
        assert by_uid["CRunNorm000001"]["conditional_category_score"] is None
        assert by_uid["CRunNorm000001"]["unknown"] is False

        assert by_uid["CRunCnC0000002"]["candidate"] is True
        assert by_uid["CRunCnC0000002"]["predicted_binary_class"] == "Suspicious"
        assert by_uid["CRunCnC0000002"]["predicted_category"] == "C&C"
        assert by_uid["CRunCnC0000002"]["conditional_category_score"] > policy["reject"]
        assert by_uid["CRunCnC0000002"]["verdict"] == "Unclassified"
        assert len(by_uid["CRunCnC0000002"]["correlation_group"]) == 64

        assert by_uid["CRunUnk0000003"]["candidate"] is True
        assert by_uid["CRunUnk0000003"]["predicted_binary_class"] == "Suspicious"
        assert by_uid["CRunUnk0000003"]["predicted_category"] == "Unknown/Unclassified"
        assert by_uid["CRunUnk0000003"]["unknown"] is True

        # Reload directly from persisted SQLite Journal & compare against offline batch predict
        reloaded = Journal(monitor.monitor_store().root / sid / "records.sqlite3").view()
        assert reloaded["records"] == exported["records"]
        scorer = vmware_research.prepare_monitor(profile)[1]
        flows = parse_zeek_conn_log(live_log.read_bytes())
        frame = pd.DataFrame([augment_v1_feature_row(r) for r in extract_zeek_feature_rows(flows)])
        frame["service"] = frame["service"].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
        attack, _ = v11.predict(scorer.models, frame, scorer.policy)
        online = np.array([by_uid[f["uid"]]["score"] for f in flows])
        assert float(np.max(np.abs(attack - online))) <= 1e-12
