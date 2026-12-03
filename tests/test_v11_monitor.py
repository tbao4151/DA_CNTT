"""Monitor opt-in and classification failure boundaries; no guest or private model needed."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from api import vmware_research
from blue_team_ai import v11_inference as v11
from blue_team_ai.behavioral_features import FLOW_BEHAVIORAL_V4_COLUMNS
from blue_team_ai.features import LAB_FEATURE_COLUMNS


def test_opt_in_requires_public_manifest_and_model(monkeypatch):
    monkeypatch.setenv("DA005_ALLOW_EXPERIMENTAL_V11_MODEL", "1")
    monkeypatch.delenv("DA005_MANIFEST_PUBLIC_CORPUS", raising=False)
    with pytest.raises(vmware_research.ResearchFailure) as exc:
        vmware_research.prepare_monitor({})
    assert exc.value.status == "invalid_model"
    monkeypatch.setenv("DA005_MANIFEST_PUBLIC_CORPUS", "1")
    monkeypatch.delenv("DA005_ZEEK_MANIFEST", raising=False)
    with pytest.raises(vmware_research.ResearchFailure) as exc:
        vmware_research.prepare_monitor({})
    assert exc.value.status == "missing_model"


def test_unknown_v11_lock_pin_fails_closed(monkeypatch, tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(b"{}")
    monkeypatch.setenv("DA005_ALLOW_EXPERIMENTAL_V11_MODEL", "1")
    monkeypatch.setenv("DA005_MANIFEST_PUBLIC_CORPUS", "1")
    monkeypatch.setenv("DA005_ZEEK_MANIFEST", str(manifest))
    monkeypatch.setenv("DA005_MANIFEST_SHA256", "a" * 64)
    monkeypatch.setenv("DA005_V11_LOCK_SHA256", "0" * 64)
    with pytest.raises(vmware_research.ResearchFailure) as exc:
        vmware_research.prepare_monitor(
            {"model_path": str(tmp_path / "direct.skops"), "expected_model_sha256": "b" * 64}
        )
    assert exc.value.status == "hash_mismatch"


def test_registered_pin_checked_and_class_order_enforced(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="Unregistered"):
        v11.registered_scorer(tmp_path / "direct.skops", "0"*64, lock_sha256="1"*64)
    lock = json.loads(v11.checked(v11.RESEARCH_LOCK, v11.LOCK_SHA256))
    pin = lock["representatives"]["direct"]["artifact_sha256"]
    path = tmp_path / "direct.skops"
    with pytest.raises(FileNotFoundError):
        v11.registered_scorer(path, pin)
    path.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="SHA-256"):
        v11.registered_scorer(path, "0"*64)
    monkeypatch.setattr(v11.sklearn, "__version__", lock["sklearn"])
    model = SimpleNamespace(classes_=[0, 1], feature_names_in_=list(LAB_FEATURE_COLUMNS))
    monkeypatch.setattr(v11, "load_representative", lambda *args: [model])
    with pytest.raises(ValueError, match="class order"):
        v11.registered_scorer(path, pin)


def test_missing_feature_and_unknown_decision():
    class Model:
        def predict_proba(self, frame):
            assert list(frame.columns) == list(LAB_FEATURE_COLUMNS)
            assert frame["service"].iloc[0] == v11.ZEEK_MISSING_CATEGORY_TOKEN
            return np.array([[0.1, 0.46, 0.44]])
    policy = {"features": list(LAB_FEATURE_COLUMNS), "architecture": "direct",
              "temperatures": [1], "threshold": 0.4, "reject": 0.8}
    scorer = v11.V11Scorer([Model()], policy, ["Normal", "C&C", "Other Attack"], {})
    with pytest.raises(ValueError, match="columns"):
        scorer.score({"proto": "tcp"})
    row = dict.fromkeys(LAB_FEATURE_COLUMNS)
    row.update(proto="tcp", src_port=12000, dst_port=80)
    result = scorer.score(row)
    assert result["predicted_attack"]
    assert result["classification"]["unknown"]
    assert result["classification"]["predicted_category"] == "Unknown/Unclassified"


def test_v11_7_two_stage_lock_and_behavioral_scoring(tmp_path, monkeypatch):
    lock = json.loads(v11.checked(v11.V11_7_LOCK, v11.V11_7_LOCK_SHA256))
    policy = lock["representatives"]["two_stage"]
    assert policy["features"] == list(FLOW_BEHAVIORAL_V4_COLUMNS)
    path = tmp_path / "two_stage.skops"
    path.write_bytes(b"fixture")

    class BinaryModel:
        classes_ = [0, 1]
        feature_names_in_ = list(FLOW_BEHAVIORAL_V4_COLUMNS)

        def predict_proba(self, frame):
            assert list(frame.columns) == list(FLOW_BEHAVIORAL_V4_COLUMNS)
            assert frame["service"].iloc[0] == v11.ZEEK_MISSING_CATEGORY_TOKEN
            assert frame["tcp_zero_resp"].iloc[0] == 1.0
            return np.array([[0.10, 0.90]])

    class Stage2Model:
        classes_ = list(range(len(lock["classes"]) - 1))
        feature_names_in_ = list(FLOW_BEHAVIORAL_V4_COLUMNS)

        def predict_proba(self, frame):
            return np.array([[0.85, 0.05, 0.05, 0.05]])

    monkeypatch.setattr(v11.sklearn, "__version__", lock["sklearn"])
    monkeypatch.setattr(v11, "load_representative", lambda *args: [BinaryModel(), Stage2Model()])
    scorer = v11.registered_scorer(
        path,
        policy["artifact_sha256"],
        lock_path=v11.V11_7_LOCK,
        lock_sha256=v11.V11_7_LOCK_SHA256,
        arch="two_stage",
    )
    assert scorer.metadata["model_version"] == lock["version"]
    assert scorer.metadata["architecture"] == "two_stage"
    row = dict.fromkeys(LAB_FEATURE_COLUMNS)
    row.update(proto="tcp", src_port=51234, dst_port=8080, duration_s=0.05, orig_bytes=120, resp_bytes=0, orig_pkts=2, resp_pkts=0)
    result = scorer.score(row)
    assert result["predicted_attack"]
    assert not result["classification"]["unknown"]
    assert result["classification"]["predicted_category"] == lock["classes"][1]
