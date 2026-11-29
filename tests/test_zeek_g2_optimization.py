"""Offline unit tests for G2 causal temporal-window features and optimization script."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.temporal_window import (
    TEMPORAL_WINDOW_FEATURE_COLUMNS,
    extract_causal_window_features,
)
from evaluate_zeek_g2_optimization import run_g2_study
from test_zeek_lab_cli import _lab_files


def _evt(ts_iso: str, src: str, dst: str, dport: int, *, proto: str = "tcp", resp_pkts: int | None = 2, orig_bytes: int | None = 100):
    return {
        "event_time_utc": ts_iso,
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": dport,
        "proto": proto,
        "resp_pkts": resp_pkts,
        "orig_bytes": orig_bytes,
    }


def test_causal_window_features_never_look_ahead_and_expire_old_flows():
    early = _evt("2026-11-29T00:00:10+00:00", "192.168.77.1", "192.168.77.20", 22, resp_pkts=4, orig_bytes=120)
    prefix_only = extract_causal_window_features([early], window_seconds=60.0)

    burst = [
        early,
        _evt("2026-11-29T00:00:15+00:00", "192.168.77.1", "192.168.77.21", 23, resp_pkts=0, orig_bytes=0),
        _evt("2026-11-29T00:00:20+00:00", "192.168.77.1", "192.168.77.22", 80, resp_pkts=0, orig_bytes=0),
        # Outside 60s window relative to early (at 00:01:25 -> cutoff 00:00:25 drops all 3 previous)
        _evt("2026-11-29T00:01:25+00:00", "192.168.77.1", "192.168.77.20", 22, resp_pkts=3, orig_bytes=60),
    ]
    with_future = extract_causal_window_features(burst, window_seconds=60.0)
    assert set(with_future[0]) == set(TEMPORAL_WINDOW_FEATURE_COLUMNS)
    # Row 0 must be identical regardless of future rows (strict causality)
    assert with_future[0] == prefix_only[0]
    assert with_future[2]["win_orig_flow_count_60s"] == 3
    assert with_future[2]["win_orig_unique_dst_ip_60s"] == 3
    assert with_future[2]["win_orig_unique_dst_port_60s"] == 3
    assert with_future[2]["win_orig_tcp_zero_resp_ratio_60s"] == 2 / 3
    # Row 3 (>60s after row 2) resets to count=1
    assert with_future[3]["win_orig_flow_count_60s"] == 1
    assert with_future[3]["win_orig_mean_orig_bytes_60s"] == 60.0


def test_g2_study_runs_cleanly_on_synthetic_corpus_without_leaks(tmp_path: Path):
    manifest = _lab_files(tmp_path / "synthetic-corpus")
    spec = json.loads(manifest.read_text(encoding="utf-8"))
    # _lab_files omits labels_sha256 by default and repeats 5-tuples; repin uniquely for strict check
    import hashlib
    for i, entry in enumerate(spec["captures"]):
        log = manifest.parent / entry["log_path"]
        raw = log.read_bytes().replace(b"\t52344\t", f"\t{52344 + 10 * i}\t".encode()).replace(b"\t52345\t", f"\t{52345 + 10 * i}\t".encode())
        log.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        entry["source_sha256"] = sha
        lbl = manifest.parent / entry["labels_path"]
        ann = json.loads(lbl.read_text(encoding="utf-8"))
        ann["source_sha256"] = sha
        lbl_bytes = json.dumps(ann).encode("utf-8")
        lbl.write_bytes(lbl_bytes)
        entry["labels_sha256"] = hashlib.sha256(lbl_bytes).hexdigest()
    manifest.write_text(json.dumps(spec), encoding="utf-8")

    report = run_g2_study(corpus_dir=manifest.parent)
    assert report["test_used_for_selection"] is False
    assert set(report["models"]) == {
        "rule_tcp_zero_reply",
        "rule_window_tcp_zero_reply_ge3",
        "lr_v1_9feat_balanced",
        "lr_v1_7feat_portless_balanced",
        "lr_causal_window_13feat_tuned",
        "rf_causal_window_13feat_tuned",
    }
    serialized = json.dumps(report)
    assert "192.168." not in serialized
    assert "N0" not in serialized
