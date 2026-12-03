"""Unit tests for V11-6 corpus preparation, taxonomy v2, and portless behavioral features."""
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from blue_team_ai.behavioral_features import (
    BEHAVIORAL_PORTLESS_COLUMNS,
    extract_behavioral_portless_features,
)
from prepare_iot23_v11_6 import category_v2, scenario_prefix, validate_design_v11_6


def test_v11_6_design_is_host_disjoint_and_keeps_heldout_captures_unseen():
    design = json.loads((ROOT / "reports/v11_6_iot23_design.json").read_text(encoding="utf-8"))
    validate_design_v11_6(design["captures"])
    splits = {c["split"] for c in design["captures"]}
    assert splits == {"train", "validation", "test"}
    prior_seen = {"1-1", "3-1", "17-1", "34-1", "35-1", "36-1", "42-1", "43-1", "48-1", "60-1", "7-1", "8-1", "9-1"}
    test_ids = {c["id"] for c in design["captures"] if c["split"] == "test"}
    assert test_ids.isdisjoint(prior_seen)


def test_v11_6_subject_ip_conflict_rejected():
    bad = [
        {"id": "1-1", "kind": "malware", "split": "train", "subject_address": "10.0.0.1", "prefix_bytes": 1024},
        {"id": "2-1", "kind": "malware", "split": "validation", "subject_address": "10.0.0.1", "prefix_bytes": 1024},
        {"id": "3-1", "kind": "malware", "split": "test", "subject_address": "10.0.0.2", "prefix_bytes": 1024},
    ]
    with pytest.raises(ValueError, match="Invalid V11-6"):
        validate_design_v11_6(bad)


def test_v11_6_taxonomy_and_scenario_urls():
    assert scenario_prefix("honeypot", "5-1") == "CTU-Honeypot-Capture-5-1"
    assert scenario_prefix("malware", "39-1") == "CTU-IoT-Malware-Capture-39-1"
    assert category_v2("Benign", "-") == "Normal"
    assert category_v2("benign", "-") == "Normal"
    assert category_v2("Malicious", "C&C-Torii") == "C&C"
    assert category_v2("Malicious", "C&C-HeartBeat-FileDownload") == "C&C"
    assert category_v2("Malicious", "PartOfAHorizontalPortScan-Attack") == "Port Scan"
    assert category_v2("Malicious", "DDoS") == "DoS/DDoS"
    assert category_v2("Malicious", "Okiru-Attack") == "Other Attack"
    with pytest.raises(ValueError):
        category_v2("Benign", "C&C")


def test_behavioral_portless_features_omit_ports_and_stay_finite():
    flow = {
        "origin": "offline_zeek_log",
        "source_sha256": "0" * 64,
        "event_time_utc": "2026-11-30T00:00:00+00:00",
        "uid": "CUnit000001",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "proto": "tcp",
        "service": None,
        "src_port": 44444,
        "dst_port": 23,
        "duration_s": None,
        "orig_bytes": None,
        "resp_bytes": None,
        "orig_pkts": 3,
        "resp_pkts": 0,
    }
    row = extract_behavioral_portless_features(flow)
    assert list(row.keys()) == list(BEHAVIORAL_PORTLESS_COLUMNS)
    assert "src_port" not in row and "dst_port" not in row
    assert row["orig_zero_resp"] == 1.0
    assert row["tcp_zero_resp"] == 1.0
    assert row["log1p_orig_bytes"] == 0.0
    assert row["pkt_ratio_resp_orig"] == 0.0


def test_v11_6_sqrt_weights_bounded_and_selection_prefers_low_fpr():
    import numpy as np
    from benchmark_iot23_v11_6 import compute_sample_weights, selection_rank

    w = compute_sample_weights(np.array([0, 0, 0, 0, 1]), "sqrt", cap=20.0)
    assert w is not None and w[4] > w[0] and w[4] <= 20.0
    good = selection_rank({"benign_fpr": 0.05, "attack_recall": 0.9, "macro_f1": 0.6}, coverage=0.85, binary=False)
    high_fpr = selection_rank({"benign_fpr": 0.70, "attack_recall": 0.99, "macro_f1": 0.8}, coverage=0.95, binary=False)
    assert good > high_fpr
