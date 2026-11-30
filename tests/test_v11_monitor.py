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


def test_registered_pin_checked_and_class_order_enforced(tmp_path, monkeypatch):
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
