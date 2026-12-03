"""Unit tests for V5 Zeek checksum-offload diagnostics and domain-adaptation study."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.telemetry_quality import inspect_zeek_checksum_offload_artifacts
from evaluate_zeek_v5_domain_adaptation import run_v5_study
from test_zeek_lab_cli import _lab_files


def test_checksum_offload_diagnostic_detects_bad_checksum_artifacts():
    raw = (
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\thistory\torig_pkts\tresp_pkts\n"
        b"1700000000.0\tCu1\t10.0.0.1\t50000\t10.0.0.2\t22\ttcp\t-\t0.1\t0\t0\tOTH\tScADcR\t3\t0\n"
        b"1700000001.0\tCu2\t10.0.0.1\t50001\t10.0.0.2\t22\ttcp\tssh\t0.2\t100\t200\tSF\tShADadFf\t4\t4\n"
    )
    diag = inspect_zeek_checksum_offload_artifacts(raw)
    assert diag["total_flows"] == 2
    assert diag["tcp_flows"] == 2
    assert diag["tcp_zero_resp_pkts_flows"] == 1
    assert diag["bad_resp_checksum_flows"] == 1
    assert diag["bad_orig_checksum_flows"] == 0
    assert diag["checksum_offload_suspected"] is True
    assert "zeek_bad_responder_checksum_detected" in diag["warnings"]
    assert "high_tcp_zero_resp_ratio" in diag["warnings"]
    serialized = json.dumps(diag)
    assert "192.168." not in serialized and "Cu1" not in serialized


def test_v5_domain_adaptation_study_runs_cleanly_and_isolates_heldout(tmp_path: Path):
    manifest = _lab_files(tmp_path / "synthetic-corpus")
    spec = json.loads(manifest.read_text(encoding="utf-8"))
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

    benign_dir = tmp_path / "benign"
    benign_dir.mkdir()
    cal_log = benign_dir / "cal.log"
    cal_log.write_bytes(
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\tconn_state\thistory\n"
        b"1700001000.0\tCb1\t10.0.0.1\t41000\t10.0.0.2\t22\ttcp\tssh\t0.5\t300\t500\t5\t6\tSF\tShADadFf\n"
        b"1700001001.0\tCb2\t10.0.0.1\t41001\t10.0.0.2\t53\tudp\tdns\t0.01\t40\t0\t1\t0\tS0\tD\n"
    )
    held_log = benign_dir / "held.log"
    held_log.write_bytes(
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\tconn_state\thistory\n"
        b"1700002000.0\tCh1\t10.0.0.1\t42000\t10.0.0.2\t22\ttcp\tssh\t0.4\t280\t460\t4\t5\tSF\tShADadFf\n"
    )

    report = run_v5_study(
        corpus_dir=manifest.parent,
        vmware_cal_logs=[cal_log],
        vmware_heldout_logs=[held_log],
    )
    assert set(report["models"]) == {
        "rule_tcp_zero_reply",
        "rule_window_tcp_zero_reply_ge3",
        "lr_v1_9feat_baseline",
        "lr_causal_window_13feat",
        "lr_causal_window_13feat_calibrated",
        "lr_causal_window_13feat_domain_adapted",
        "rf_causal_window_13feat",
        "isolation_forest_13feat",
    }
    held = report["models"]["lr_causal_window_13feat_domain_adapted"]["cohorts"]["vmware_post_checksum_fix_heldout"]
    assert held["attack_recall_status"] == "PENDING_STUDENT_EVIDENCE"
    assert held["support"] == 1
    serialized = json.dumps(report)
    assert "10.0.0." not in serialized and "192.168." not in serialized and "Cb1" not in serialized
