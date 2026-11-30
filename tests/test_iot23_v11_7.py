"""Unit tests for V11-7 target-domain benign calibration, v4 features & selection guards."""
import json
from pathlib import Path
import sys

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from benchmark_iot23_v11_7 import (
    compute_sample_weights_v7,
    load_target_calibration,
    selection_rank_v7,
)
from blue_team_ai.behavioral_features import (
    FLOW_BEHAVIORAL_V4_COLUMNS,
    extract_flow_behavioral_v4_features,
)


def test_flow_behavioral_v4_preserves_raw_missing_service_and_15_columns():
    flow = {
        "origin": "offline_zeek_log",
        "source_sha256": "0" * 64,
        "event_time_utc": "2026-11-30T00:00:00+00:00",
        "uid": "CUnit0007",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "proto": "tcp",
        "service": None,
        "src_port": 51000,
        "dst_port": 22,
        "duration_s": 0.25,
        "orig_bytes": 100,
        "resp_bytes": 0,
        "orig_pkts": 2,
        "resp_pkts": 0,
    }
    row = extract_flow_behavioral_v4_features(flow)
    assert list(row.keys()) == list(FLOW_BEHAVIORAL_V4_COLUMNS)
    assert len(FLOW_BEHAVIORAL_V4_COLUMNS) == 15
    assert row["service"] is None
    assert row["orig_zero_resp"] == 1.0
    assert row["tcp_zero_resp"] == 1.0


def test_target_calibration_weights_and_selection_guard():
    targets = np.array([0, 0, 0, 0, 1, 1, 0, 0])
    w = compute_sample_weights_v7(targets, "balanced", n_target=2, alpha=0.10)
    # Normal mass in base = 4 * (6 / (2*4)) = 3.0 -> total target mass = 0.3 -> 0.15 each
    assert np.isclose(w[-1], 0.15)
    eligible = selection_rank_v7(
        {"macro_f1": 0.45, "benign_fpr": 0.05, "attack_recall": 0.92},
        coverage=0.90, target_fpr=0.0, binary=False,
    )
    high_target_fpr = selection_rank_v7(
        {"macro_f1": 0.70, "benign_fpr": 0.01, "attack_recall": 0.99},
        coverage=0.95, target_fpr=0.50, binary=False,
    )
    collapsed_recall = selection_rank_v7(
        {"macro_f1": 0.60, "benign_fpr": 0.0, "attack_recall": 0.10},
        coverage=0.95, target_fpr=0.0, binary=False,
    )
    assert eligible > high_target_fpr
    assert eligible > collapsed_recall


def test_target_calibration_rejects_iot23_overlap(tmp_path):
    man = json.loads((ROOT / "reports/v11_6_iot23_manifest.json").read_text(encoding="utf-8"))
    bad_hash = next(iter(man["captures"].values()))["clean_log_sha256"]
    dummy = tmp_path / "conn.log"
    dummy.write_bytes(b"placeholder")
    man_copy = {"captures": {"c1": {"clean_log_sha256": hashlib_sha(dummy.read_bytes()), "source_sha256_downloaded": bad_hash}}}
    with pytest.raises(ValueError, match="overlaps"):
        load_target_calibration([dummy], man_copy)


def hashlib_sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()
