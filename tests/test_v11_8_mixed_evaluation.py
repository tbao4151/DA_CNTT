"""Tests for V11-8 four-track mixed-traffic evaluation helpers and parity invariants."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from blue_team_ai import v11_inference as v11
from blue_team_ai.behavioral_features import FLOW_BEHAVIORAL_V4_COLUMNS
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_mixed_traffic_v11_8 import _replay_journal_and_parity, _zeek_lines_from_events, evaluate_multiclass_predictions
from red_team_ai.fixture_service import HEADER


def test_zeek_lines_from_events_and_replay_parity(tmp_path):
    events = [
        {"src_port": 51000, "dst_port": 22, "proto": "tcp", "service": "ssh", "duration_s": 0.25, "orig_bytes": 120, "resp_bytes": 240, "orig_pkts": 3, "resp_pkts": 3},
        {"src_port": 51001, "dst_port": 4444, "proto": "tcp", "service": None, "duration_s": 0.02, "orig_bytes": 100, "resp_bytes": 0, "orig_pkts": 2, "resp_pkts": 0},
    ]
    rows = _zeek_lines_from_events(events, start_ts=1700500000, uid_prefix="CTstMix")
    raw = HEADER + b"".join(line for _, line in rows)
    parsed = parse_zeek_conn_log(raw)
    assert [p["uid"] for p in parsed] == ["CTstMix0000000001", "CTstMix0000000002"]
    assert all(p["src_ip"] == "192.168.77.10" and p["dst_ip"] == "192.168.77.20" for p in parsed)

    class _DummyModel:
        classes_ = [0, 1, 2, 3, 4]
        feature_names_in_ = list(FLOW_BEHAVIORAL_V4_COLUMNS)

        def predict_proba(self, frame):
            out = []
            for _, r in frame.iterrows():
                if int(r["dst_port"]) == 22:
                    out.append([0.999, 0.00025, 0.00025, 0.00025, 0.00025])
                else:
                    out.append([0.001, 0.996, 0.001, 0.001, 0.001])
            return np.array(out, dtype=float)

    scorer = v11.V11Scorer(
        [_DummyModel()],
        {"architecture": "direct", "features": list(FLOW_BEHAVIORAL_V4_COLUMNS), "temperatures": [3.0], "threshold": 0.35, "reject": 0.35},
        ["Normal", "C&C", "DoS/DDoS", "Other Attack", "Port Scan"],
        {"model_version": "DA005-V11.7", "input_manifest_sha256": "0" * 64, "selected_threshold": 0.35, "feature_schema_version": 1, "model_maturity": "experimental_research_only", "taxonomy_version": "iot23-behavior-v2-train-min25", "selection_sha256": "1" * 64, "artifact_sha256": "2" * 64, "architecture": "direct", "feature_count": 15},
    )
    triples = [(rows[0][0], rows[0][1], "Normal"), (rows[1][0], rows[1][1], "C&C")]
    metrics, records, delta = _replay_journal_and_parity(triples, scorer, set(), tmp_path)
    assert metrics["journal_integrity"] == "PASS"
    assert metrics["benign_fp"] == 0
    assert metrics["attack_tp"] == 1
    assert metrics["macro_f1_present_classes"] == 1.0
    assert delta <= 1e-12 and len(records) == 2


def test_evaluate_multiclass_predictions_handles_unknown():
    res = evaluate_multiclass_predictions(
        ["Normal", "C&C", "Port Scan"],
        ["Normal", "Unknown/Unclassified", "Port Scan"],
        ["Normal", "C&C", "DoS/DDoS", "Other Attack", "Port Scan"],
    )
    assert res["benign_fp"] == 0
    assert res["attack_tp"] == 2
    assert res["unknown_count"] == 1
    assert res["coverage"] == 2 / 3
