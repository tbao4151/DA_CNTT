"""Research metrics, rejection and split-binding checks without private data."""
from pathlib import Path
import sys

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import benchmark_iot23_v11 as bench


def test_rejection_does_not_erase_a_binary_detection():
    p = np.array([[0.1, 0.48, 0.42], [0.95, 0.025, 0.025], [0.05, 0.025, 0.925]])
    attack, conditional = bench.decompose("direct", [p], [1.0])
    policy = {"threshold": 0.5, "reject": 0.7}
    result = bench.evaluate(np.array([1, 0, 2]), attack, conditional, policy, ["Normal", "C&C", "Other Attack"])
    assert result["unknown"] == 1
    assert result["confusion_matrix"][1][-1] == 1
    assert result["attack_recall"] == 1.0
    assert result["macro_f1"] == pytest.approx(2/3)
    assert result["coverage"] == pytest.approx(2/3)


def test_fit_taxonomy_from_train_only():
    manifest = {"support": {"train": {"Normal": 1, "C&C": 25, "FileDownload": 3},
                            "test": {"New subtype": 999}}}
    mapping, classes = bench.taxonomy(manifest)
    assert classes == ["Normal", "C&C", "Other Attack"]
    assert mapping["FileDownload"] == "Other Attack"
    assert "New subtype" not in mapping
    assert bench.calibrate(np.array([[0.99, 0.01], [0.01, 0.99]]), [0, 1]) == 0.5


def test_tampered_artifact_rejected_before_parsing(tmp_path):
    path = tmp_path / "digest.json"
    path.write_bytes(b"broken")
    with pytest.raises(ValueError, match="SHA-256"):
        bench.checked(path, "a"*64)


def test_private_export_reopens_evidence_without_ground_truth(tmp_path):
    output = tmp_path / "evidence"
    sources = [{"uid": str(i), "source_sha256": "a"*64, "correlation_group": "group"}
               for i in range(3)]
    summary = bench.export_evidence(output, sources, np.array([0.9, 0.2, 0.8]),
        np.array([[0.8, 0.2], [0.5, 0.5], [0.51, 0.49]]),
        {"threshold": 0.5, "reject": 0.7, "artifact_sha256": "b"*64},
        ["Normal", "Other Attack", "Port Scan"], "c"*64)
    assert (summary["scored"], summary["candidates"], summary["candidate_groups"]) == (3, 2, 1)
    rows = [bench.json.loads(line) for line in (output/"scores.jsonl").read_bytes().splitlines()]
    assert [r["predicted_category"] for r in rows] == ["Other Attack", "Normal", "Unknown/Unclassified"]
    assert all(r["manual_verdict"] is None and "label" not in r for r in rows)
