"""Optional research scoring for a capture with a separately pinned model and manifest."""
import hashlib
import json
import os
from pathlib import Path

from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.new_log_inference import score_new_zeek_log
from blue_team_ai.new_log_review import MAX_NEW_LOG_REPORT_BYTES
from blue_team_ai.originator_split import screen_originator_ip_disjoint_splits
from blue_team_ai.partition_guard import verify_declared_partition_exclusion
from blue_team_ai.trusted_model import load_pinned_zeek_research_model
from evaluate_zeek_lab import load_experiment_manifest
from score_zeek_new_log import _write_new_report_atomically


def prepare(profile):
    if profile["model_path"] is None:
        return None
    manifest = Path(os.environ.get("DA005_ZEEK_MANIFEST", ""))
    pin = os.environ.get("DA005_MANIFEST_SHA256", "")
    if not manifest.is_absolute() or manifest.is_symlink() or manifest.resolve().is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError("Missing private manifest")
    model = load_pinned_zeek_research_model(Path(profile["model_path"]), expected_sha256=profile["expected_model_sha256"])
    if model["input_manifest_sha256"] != pin:
        raise ValueError("Model lineage mismatch")
    captures, _ = load_experiment_manifest(manifest, lab_cidrs=[profile["cidr"]], require_label_sha256=True,
                                           expected_manifest_sha256=pin)
    screen_originator_ip_disjoint_splits(captures)
    return model, build_labeled_lab_dataset(captures), captures


def score(prepared, profile, raw, digest, uids, directory):
    model, dataset, captures = prepared
    verify_declared_partition_exclusion(model, dataset, manifest_sha256=model["input_manifest_sha256"],
                                        new_capture_sha256=digest, declared_captures=captures, new_source_data=raw)
    report = score_new_zeek_log(raw, model, expected_log_sha256=digest, lab_cidrs=[profile["cidr"]],
                                model_sha256=profile["expected_model_sha256"])
    payload = (json.dumps(report, allow_nan=False) + "\n").encode()
    if len(payload) > MAX_NEW_LOG_REPORT_BYTES:
        raise ValueError("Research report too large for manual review")
    candidates = [{"index": i, "uid": row["uid"], "probability": row["attack_probability"]}
                  for i, row in enumerate(report["predictions"]) if row["uid"] in uids and row["research_candidate"]]
    _write_new_report_atomically(directory / "predictions.json", payload.decode())
    return {"model_sha256": profile["expected_model_sha256"], "manifest_sha256": model["input_manifest_sha256"],
            "report_sha256": hashlib.sha256(payload).hexdigest(), "threshold": model["selected_threshold"],
            "scored": len(uids), "candidates": candidates}
