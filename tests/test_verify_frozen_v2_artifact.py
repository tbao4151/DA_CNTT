"""Unit tests for V7-2 frozen Zeek v2 artifact verification script."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.causal_model_artifact import build_causal_zeek_artifact
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.model_artifact import build_zeek_research_artifact
from evaluate_zeek_lab import load_experiment_manifest
from test_causal_v2_export import _prepare_pinned_corpus
from verify_frozen_v2_artifact import run_frozen_verification


def test_frozen_v2_verification_confirms_reproducibility_and_cohorts(tmp_path: Path):
    manifest_path, manifest_sha = _prepare_pinned_corpus(tmp_path)
    captures, _ = load_experiment_manifest(
        manifest_path, lab_cidrs=None, require_label_sha256=True, expected_manifest_sha256=manifest_sha,
    )
    dataset = build_labeled_lab_dataset(captures)

    cal_log = tmp_path / "cal.log"
    cal_log.write_bytes(
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
        b"1700001000.0\tCb1\t10.20.0.1\t51000\t10.20.0.2\t22\ttcp\tssh\t0.5\t400\t800\t5\t6\n"
    )
    held_log = tmp_path / "heldout.log"
    held_log.write_bytes(
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
        b"1700002000.0\tCh1\t10.20.0.1\t52000\t10.20.0.2\t22\ttcp\tssh\t0.4\t350\t700\t4\t5\n"
    )

    v1_art = build_zeek_research_artifact(dataset, input_manifest_sha256=manifest_sha)
    v1_bytes = (json.dumps(v1_art, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    v1_path = tmp_path / "v1.json"
    v1_path.write_bytes(v1_bytes)
    v1_sha = hashlib.sha256(v1_bytes).hexdigest()

    v2_art = build_causal_zeek_artifact(
        dataset, captures, input_manifest_sha256=manifest_sha, target_benign_logs=[cal_log.read_bytes()],
    )
    v2_bytes = (json.dumps(v2_art, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    v2_path = tmp_path / "v2.json"
    v2_path.write_bytes(v2_bytes)
    v2_sha = hashlib.sha256(v2_bytes).hexdigest()

    report = run_frozen_verification(
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        v2_model_path=v2_path,
        v2_model_sha256=v2_sha,
        v1_model_path=v1_path,
        v1_model_sha256=v1_sha,
        cal_logs=[cal_log],
        heldout_logs=[held_log],
    )
    assert report["v2_artifact_lineage"]["reproducible_exact_sha256_match"] is True
    assert report["v2_default_promotion"] == "NOT_PROMOTED_PENDING_G6"
    held = report["models"]["v2_frozen_domain_adapted"]["vmware_strictly_heldout_benign"]
    assert held["cohort_provenance_status"] == "strictly_heldout_unseen_benign"
    assert held["attack_recall_status"] == "PENDING_STUDENT_EVIDENCE"
    assert json.dumps(report).find("10.20.0.") == -1
