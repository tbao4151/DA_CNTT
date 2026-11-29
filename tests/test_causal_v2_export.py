"""Unit tests for domain-adapted Zeek v2 artifact export and validation."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.causal_model_artifact import (
    CAUSAL_13_FEATURE_COLUMNS,
    build_causal_zeek_artifact,
    score_causal_zeek_rows,
    validate_causal_zeek_artifact,
)
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from evaluate_zeek_lab import load_experiment_manifest
from export_zeek_causal_v2_model import main as export_v2_main
from test_zeek_lab_cli import _lab_files


def _prepare_pinned_corpus(tmp_path: Path) -> tuple[Path, str]:
    corpus_dir = tmp_path / "synthetic-corpus"
    manifest_path = _lab_files(corpus_dir)
    spec = json.loads(manifest_path.read_text(encoding="utf-8"))
    for i, entry in enumerate(spec["captures"]):
        log = corpus_dir / entry["log_path"]
        raw = log.read_bytes().replace(b"\t52344\t", f"\t{52344 + 10 * i}\t".encode()).replace(b"\t52345\t", f"\t{52345 + 10 * i}\t".encode())
        log.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        entry["source_sha256"] = sha
        lbl = corpus_dir / entry["labels_path"]
        ann = json.loads(lbl.read_text(encoding="utf-8"))
        ann["source_sha256"] = sha
        lbl_bytes = json.dumps(ann).encode("utf-8")
        lbl.write_bytes(lbl_bytes)
        entry["labels_sha256"] = hashlib.sha256(lbl_bytes).hexdigest()
    manifest_bytes = json.dumps(spec).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    return manifest_path, hashlib.sha256(manifest_bytes).hexdigest()


def test_build_and_export_domain_adapted_causal_v2_artifact(tmp_path: Path, capsys):
    manifest_path, manifest_sha = _prepare_pinned_corpus(tmp_path)
    target_log = tmp_path / "target_benign.log"
    target_raw = (
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
        b"1700001000.0\tTb1\t10.20.0.1\t51000\t10.20.0.2\t22\ttcp\tssh\t0.5\t400\t800\t5\t6\n"
        b"1700001001.0\tTb2\t10.20.0.1\t51001\t10.20.0.2\t53\tudp\tdns\t0.02\t60\t0\t1\t0\n"
    )
    target_log.write_bytes(target_raw)
    target_sha = hashlib.sha256(target_raw).hexdigest()

    out_path = tmp_path / "v2-model.json"
    rc = export_v2_main([
        "--manifest", str(manifest_path),
        "--manifest-sha256", manifest_sha,
        "--allow-public-corpus-manifest",
        "--target-benign-logs", str(target_log),
        "--output", str(out_path),
    ])
    assert rc == 0
    out_meta = json.loads(capsys.readouterr().out)
    assert out_meta["feature_schema_version"] == 2
    assert out_meta["model_maturity"] == "experimental_causal_window_v2"
    assert out_meta["target_calibration_count"] == 1
    assert out_meta["test_scored"] is False

    artifact = json.loads(out_path.read_text(encoding="utf-8"))
    validate_causal_zeek_artifact(artifact)
    assert artifact["target_calibration_source_sha256"] == [target_sha]
    assert artifact["feature_columns"] == list(CAUSAL_13_FEATURE_COLUMNS)

    # Overlapping target calibration hash with train split must fail closed
    captures, _ = load_experiment_manifest(manifest_path, lab_cidrs=None, require_label_sha256=True, expected_manifest_sha256=manifest_sha)
    dataset = build_labeled_lab_dataset(captures)
    with pytest.raises(ValueError, match="overlaps"):
        build_causal_zeek_artifact(
            dataset, captures, input_manifest_sha256=manifest_sha,
            target_benign_logs=[captures[0]["log_bytes"]],
        )

    # Tampered target digest fails closed validation
    tampered = dict(artifact)
    tampered["target_calibration_source_sha256"] = [artifact["train_source_sha256"][0]]
    with pytest.raises(ValueError, match="overlap"):
        validate_causal_zeek_artifact(tampered)

    # Score sample row cleanly
    scored = score_causal_zeek_rows(artifact, [{
        "proto": "tcp", "service": "ssh", "duration_s": 0.5,
        "orig_bytes": 400, "resp_bytes": 800, "orig_pkts": 5, "resp_pkts": 6,
        "win_orig_flow_count_60s": 1, "win_orig_unique_dst_ip_60s": 1,
        "win_orig_unique_dst_port_60s": 1, "win_orig_zero_resp_ratio_60s": 0.0,
        "win_orig_tcp_zero_resp_ratio_60s": 0.0, "win_orig_mean_orig_bytes_60s": 400.0,
    }])
    assert len(scored) == 1 and 0.0 <= scored[0]["attack_probability"] <= 1.0
